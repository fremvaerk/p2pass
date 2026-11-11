# 0024 — CLI as a read-only companion of the desktop app

Status: accepted · Date: 2026-10-31, note 2026-11-10 (option 2 built in part as the backup node, ADR 0026)

## Context
The user wants p2pass secrets in a terminal, read by other tools without
interaction:

- sops: `SOPS_AGE_KEY_CMD` runs a command that prints the age identity.
- AWS: `credential_process` in `~/.aws/config` runs a command that prints
  JSON with `Version`, `AccessKeyId` and `SecretAccessKey`.
- ssh keys are already covered by the phase-4 ssh-agent (ADR 0017); the CLI
  does not print ssh private keys.

The values live in `Secret` entries (ADR 0023). The desktop app already
serves one local client, the Chrome extension, over a unix socket with
pair-once tokens and a per-browser vault ACL (ADR 0013, 0014).

## Options considered
Where the CLI gets its data:

1. **Thin client of the running desktop app** over the extension's unix
   socket — chosen. No keys or vault data in the CLI; unlock, lock and the
   ACL stay in one process.
2. Standalone (headless) binary linking the core, with its own device
   identity, vault membership and sync. Works without the desktop (servers,
   CI), but is a second full replica with its own key storage and pairing.
   Deferred: the user wants to "start as a companion to p2pass desktop"; a
   headless mode can come later.

How a CLI client is authorized:

- a. **Pair once, approve each vault once, plus the per-entry
  `confirm_on_use` flag** — chosen (user decision). Matches the browser
  model (ADR 0014) and leaves non-interactive calls non-interactive.
- b. Per-session Touch ID (1Password-style: each terminal session unlocks
  the CLI once). More prompts, and a "session" is hard to define for a
  `credential_process` call started by the AWS SDK.
- c. Prompt on every call. Secure, but unusable for sops and AWS, which call
  the command many times.

How AWS credentials are produced:

- i. A dedicated `p2pass aws-credentials` command. AWS-specific code in
  p2pass for one output format.
- ii. A generic `inject` template command (`{{ p2pass://... }}` in a file).
  Useful, but a templating language is a larger surface than needed now.
- iii. **Generic `read` plus a short wrapper script** — chosen (user
  decision).

## Decision
Option 1 + a + iii, in phase 2 together with the extension.

- `apps/cli` is a small Rust binary `p2pass`. It holds no keys and no vault
  data. It connects to the same socket with the same framing as the native
  host (spec §9.1: `ext.sock`, u32 length prefix + JSON). The socket server
  is part of the desktop app's Rust side, not of its UI layer, so a change
  of UI toolkit does not affect the CLI.
- Commands (read-only):
  - `p2pass read <ref>` prints one field to stdout exactly as stored (text
    as-is, `Bytes` as raw bytes, no added newline).
  - `p2pass list` shows the entries of approved vaults: vault, folder,
    title, kind and field names, never values.
  - `p2pass generate` makes a password with the desktop generator's options.
- Reference: `p2pass://<vault>/<entry>/<field>`. Folders are not part of it.
  Designer's calls: exactly three components, split before one strict
  percent-decode; a raw vault or entry component that starts with `@` is
  an ID (`@<hex>`), anything else is a name (`%40` for a leading `@`), and
  components travel tagged as `Name` or `Id`. Entry lookup happens only in
  an approved vault. If a vault name matches only approved vaults and more
  than one, or an entry title matches more than one entry, `read` fails
  non-zero and prints the matching IDs. If any vault that matches the name
  is unapproved, the desktop opens the approval dialog (a chooser with ID
  prefixes and member devices if several match) and never returns
  unapproved IDs (spec §9.7).
- Designer's call: `read` works on `Secret` fields and on Login `username`,
  `password` and `totp` (the current code). It refuses all other kinds,
  including SshKey private keys (the ssh-agent covers them) and Passkey
  keys.
- Authorization:
  - The first connection opens the desktop pairing dialog (the same
    mechanism as browser pairing, ADR 0014), which mints a client id and a
    token. Designer's call: the CLI keeps its token in the macOS Keychain.
  - The first request that touches a vault not yet approved for this client
    opens a desktop dialog "p2pass CLI wants access to vault *name*"; allow
    adds the vault to that client's ACL. No further prompts per call.
  - `confirm_on_use` on a `Secret` entry opens a confirm dialog on each CLI
    read of it (and on each extension popup copy, ADR 0023).
  - Designer's calls (after review): a pending request is bound to one entry
    version and checked again (token, ACL, lock, version) just before the
    value is sent; revoke, ACL removal, leave and lock cancel it. The desktop
    enforces one 60-second budget per request and closes a request's dialog
    when it times out, its connection closes or the CLI sends `Cancel`; a
    late click has no effect. `List` answers in pages that each fit the
    1 MiB frame limit.
  - Designer's calls (open questions settled, second review applied): one
    CLI client per macOS user (one shared item in the file-based login
    keychain, never synced; every Keychain change, including recovery from
    `Unpaired`, under one file lock so a late answer never deletes a newer
    token); the desktop shows one dialog at a time, with `Busy` limits on
    queued requests and pairing, and one shared unlock prompt for all
    waiting requests; before it sends its token, the CLI checks the socket
    server's code signature (audit token, Team ID and desktop bundle id).
  - The waiting-read rules (version binding, revalidation, deadline,
    cancellation) also cover the extension popup's `CopySecretField`, the
    only other connected-app read that can wait for a dialog.
  - Settings → Browsers becomes Settings → Connected apps: browsers and CLI
    clients, per-client vault checkboxes, revoke.
  - Designer's call: message sets are separated by client kind. A CLI token
    cannot send browser messages (`ListMatching`, `GetCredential`, ...), and
    a browser token cannot send `Read`. Origin binding does not apply to CLI
    requests.
- Desktop not running: the CLI starts it, as the native host does. Desktop
  locked: the app shows its unlock prompt (Touch ID or password); the CLI
  waits at most 60 seconds, then exits with an error code. Lock also fails
  in-flight CLI reads with `Locked`.
- AWS: no AWS-specific command. The docs show wrapper scripts. The
  recommended one keeps the whole credential JSON in one `Text` field, so
  one read gives one consistent version (and temporary credentials fit):

  ```sh
  #!/bin/sh
  exec p2pass read 'p2pass://Dev/aws-prod/credential_process'
  ```

  With two fields, each read is checked before any JSON is printed (review
  2026-10-31: the first draft printed empty keys and exited 0 when a read
  failed):

  ```sh
  #!/bin/sh
  access_key_id=$(p2pass read 'p2pass://Dev/aws-prod/access_key_id') || exit "$?"
  secret_access_key=$(p2pass read 'p2pass://Dev/aws-prod/secret_access_key') || exit "$?"
  printf '{"Version":1,"AccessKeyId":"%s","SecretAccessKey":"%s"}' \
    "$access_key_id" "$secret_access_key"
  ```

  AWS key values contain only letters, digits, `+` and `/`, so no JSON
  escaping is needed; p2pass does not check this. Two reads can see two
  versions of the entry if it changes between them.
- sops: `export SOPS_AGE_KEY_CMD="p2pass read p2pass://Dev/sops-age/key"`.

## Consequences
- Local threat model, stated plainly: any process running as the user can
  run `p2pass` and use its Keychain token, and a holder of a browser token
  can send popup messages directly to the socket. A token alone does not
  stop same-user malware; the per-vault approval and `confirm_on_use` limit
  what it can read, and a caller learns that an unapproved vault name exists
  only by causing a dialog the user sees. This is the same boundary as the extension socket and the
  user's keychain (ADR 0013).
- The CLI is useless without a running, unlockable desktop: no servers, no
  CI. A headless mode (option 2) is the later answer.
- The browser ACL generalizes to connected-app clients (ADR 0014's status
  is updated); one table holds browsers and CLI clients with a client kind.
- Phase 2 grows from "extension + ACL" to "extension + native host + CLI +
  connected-app ACL" (ADR 0019 revised).
- Non-goals of this decision: write commands, vault administration
  (create, invite, join, lock), a standalone/headless CLI, an MCP server,
  `inject`/`run` templating, an AWS command, attachments and large files.

## Note 2026-11-10 — the headless option is built in part
Option 2 (a standalone binary that links the core, with its own device identity and sync) is now
built as the headless backup node, ADR 0026 (`apps/headless`, `p2pass-headless`). It has no
`read` (the user, 2026-11-10: "let's skip read for now"), no write commands and no vault
creation. A `read` on the node needs its own design: it would make the node a second place
where secrets are readable. The desktop-companion decision (option 1 + a + iii) for `p2pass read`
is unchanged.
