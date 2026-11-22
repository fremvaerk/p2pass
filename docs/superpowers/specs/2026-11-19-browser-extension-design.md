# p2pass browser extension, phase 2a (pairing, popup autofill, save-on-submit, popup search) — design

Date: 2026-11-19 · Status: approved by the user on 2026-11-19 ("just review it one more time with
codex and we are good to go"), after a Claude builder check, Codex reviews and scoped checks (the
last verdict "approve with changes", fixed in 240e26a; §15) and with the user's answers of
2026-11-19 (§13) ·
Builds on: the p2pass design (`docs/superpowers/specs/2026-08-23-p2pass-design.md` §9, the "spec"),
ADR 0013 (thin client over Native Messaging, origin binding) and ADR 0014 (pair once, vault ACL per
browser).

This document says what to build and why. The implementation plan comes after the user approves it
(superpowers:writing-plans). "Designer's call" marks a choice made without the user; the user can
still change it. §12 lists every designer's call in one place.

## 1. Intent

The user keeps real passwords in p2pass. Today (2026-11-19) a login in Chrome works like this: the
user switches to the p2pass app, finds the entry, copies the password and pastes it in Chrome. The
user said on 2026-11-10: "For real usage I need browser extension."

The spec's phase 2 is large (extension, native host, CLI, TOTP, passkeys, connected-app ACL). The
user chose (2026-11-19) this first part: **browser pairing, autofill, save-on-submit and popup
search**. In the user's words for the list under the field: "It would be great to have account list
directly under the field, but we can start with the click on the toolbar icon".

Success for the user: on a login page, a click on the p2pass toolbar icon (or a keyboard shortcut)
and a click on the account fill the username and the password. A new or changed password is saved
from the popup, without a switch to the desktop app, and a wrong update can be undone.

## 2. Goals, non-goals, anti-goals

Goals (the user's choices of 2026-11-19 unless marked):

- G1. **Pairing.** A Chrome profile connects one time. The desktop app shows a dialog; the user
  allows it and selects the vaults that this browser can use. Settings in the desktop app list the
  browsers, change their vaults and remove a browser.
- G2. **Popup autofill.** The popup shows the Login entries that match the site of the current tab.
  A click on one fills the username and the password in the page. p2pass never fills when a page
  opens. The match uses the URLs in the entry (user: "Use URLs, specified in the entry"), with the
  rule of §6.2. `http:` sites are included (user: "Let's allow http as well", §13).
- G3. **Popup search.** A search field searches the Login entries of the browser's vaults. A result
  that matches the site can fill. A result for another site shows "Not for this site" and an "Open
  in p2pass" button (designer's call), which opens the entry in the desktop app so that the user can
  add the URL.
- G4. **Save-on-submit.** After the user submits a login form with a password that p2pass does not
  know, and the login worked (G6), the toolbar icon gets a badge. The popup shows the save question
  at the top (user: "in the popup, with a badge on the toolbar icon").
- G5. **Update-on-submit.** When the site and the username match an entry but the password is
  different, and the login worked (G6), the popup offers an update of that entry (user: "yes, offer
  an update").
- G6. **Only after a working login** (user, answer B of §13): p2pass offers a save or an update only
  after a sign that the site accepted the login (§7.4 step 2), at the earliest 15 s after the
  submit. The sign is a guess from the page: a
  failed login that shows the form again gives no question, but a site that answers a failed login
  with a page without a password field can still give one (§7.4 names this risk; G7 is the way
  back).
- G7. **The previous password** (user, answer A of §13): the Login detail in the desktop app shows
  the previous password of the entry, hidden, with reveal and copy (§8). It is the way back after a
  wrong update, and after any edit of the password.
- G8. **Locked and not running.** If the desktop is locked, the popup says so and has an "Unlock
  p2pass" button that brings the desktop app to the front. If the desktop app does not run, the
  native host starts it when the popup opens.

Non-goals (later parts of phase 2, or later):

- The account list directly under the field (the in-page menu). Next part of phase 2.
- TOTP, passkeys, the CLI, the password generator in the popup.
- Copy of a password, a username or a `Secret` field from the popup (designer's call; the user did
  not ask for copy). `Secret` entries are not in the popup search results (designer's call: with no
  copy they have no use there, and their field names stay out of the browser).
- A history screen. G7 shows one previous password, not a list of versions, and has no "Restore"
  button (the user copies it).
- Other browsers (Brave, Edge, Arc, Firefox) and the Chrome Web Store. The user loads the extension
  as an unpacked extension.
- A per-entry `match: Exact` rule (spec §9.2) and `confirm_on_use` for a Login. Both need a new
  `Login` field (§2.1).
- A memory of the username across the steps of a multi-step login (a username page, then a password
  page). Each step is its own popup fill (designer's call).
- HTTP Basic authentication dialogs, fields in browser UI, PDF forms.

Anti-goals (a failure even if it works):

- A fill on a site that none of the entry's URLs covers (§6.2), or into a frame of another origin or
  another document than the one the entry matched.
- A password on disk in the extension. A password in the data that the popup page receives (the
  popup gets only redacted data, §6.1).
- A check of the ACL, the origin or the token in JavaScript only. The desktop decides (ADR 0014).
- A page or another extension that can make p2pass fill, read the result of a check, or read the
  token (§6.1).
- A broken page: the content script must not throw into the page or change a page without a login
  form.
- A change to the sync protocol or to a synced record format.

### 2.1 Correction to the chat of 2026-11-19

In the chat, the playback said: "If an entry has 'confirm on use', the desktop asks you before each
fill." This is wrong for this part: a `Login` has no `confirm_on_use` field (only `SshKey` and
`Secret` have one, spec §4.3), and autofill fills only Logins. The `Login` struct is
`#[serde(deny_unknown_fields)]` (`crates/core/src/model.rs:70-79`), so a new field in a synced
record would put the records in quarantine on every device with an older build, the backup node
included. Thus this part adds no `Login` field. A holder of the browser token can get the password
of any Login in the browser's vaults for the matching origin, with no dialog. The vault ACL is the
only limit (spec §9.1 "Local threat model"). The chat of 2026-11-19 told the user this correction.

## 3. Prerequisites and delivery

- P1. **Signing profile.** The provisioning profile expired on 2026-11-14 (09:10 local). The p2pass
  app that runs on 2026-11-19 started on 2026-11-13. A signed build of this part, and the manual
  run (§10.6), need a renewed profile. The user renews it.
- P2. **The first schema migration** (§4.3) runs on the user's real database. It is one-way: after
  the new build has opened `~/Library/Application Support/p2pass/p2pass.sqlite3`, an older build
  refuses it ("database is newer than this app"). Before the first start of the new build, with
  p2pass quit, the delivery copies the database and its `-wal` file to a dated backup next to it.
  The backup node's H6 restore check has no result yet, so this copy is the only proven backup.
- P3. The backup node needs no update for this part. A later node build migrates the node's own
  database the same way; its `.prev` binary then refuses that database.
- P4. Delivery order: core, desktop server and UI, native host in the bundle, extension. The user
  loads `apps/extension/dist` as an unpacked extension in `chrome://extensions` (developer mode).
  The user's Chrome is 157 (2026-11-19).

## 4. Architecture

```
page frame ── content script ──► background service worker ──► native host ──► desktop app ──► core
   (form detect, fill,             (observed origin, frame         (verbatim       (socket server,   (match rule,
    capture, success sign)          registry, port, pending        frames)         dialogs, ACL)     clients table,
                                    saves, badge, epochs)                                            password patch)
popup page ──────────────────────► background
   (UI only; receives no password)
```

The roles and the trust boundary are those of spec §9.1 and ADR 0013. The desktop app holds all
keys; the extension stores only its pairing token (`chrome.storage.local`, trusted contexts only,
§9).

### 4.1 Native host (`apps/native-host`)

- A Rust binary `p2pass-native-host` in `p2pass.app/Contents/MacOS/`, signed by
  `apps/desktop/bundle/make-app.sh` with the app's identity.
- Chrome starts it with the caller origin as its first argument. The host exits with an error if
  the argument is not `chrome-extension://<fixed id>/` (§9). Chrome's `allowed_origins` already
  limits it; this check is a second guard.
- It connects to `$HOME/Library/Application Support/p2pass/ext.sock`. Before it connects, it checks
  that the directory is owned by the user with mode 0700 (designer's call: the cheap part of the
  spec's server check). It does not do the spec's code-signature check of the server (designer's
  call): the browser token lives in Chrome's profile on disk, which every same-user process can
  read, so a check in the host would not protect the token.
- If the connect fails, it starts the app one time with LaunchServices without activation
  (`open -g -b dk.fremvaerk.p2pass.desktop` or the equivalent API) and tries the connect again for
  up to 10 s. If it still fails, it exits. The extension reads a port that closes with no frame as
  "p2pass is not running". The app starts as it does today, with its window and the lock screen
  (designer's call: no new start mode; the user must unlock anyway). The plan verifies on the
  user's Mac that `-g` keeps Chrome in front.
- After the connect, it forwards frames verbatim in both directions. Both hops use Chrome's native
  messaging framing (spec §9.1: `u32` native-endian length, UTF-8 JSON, ≤ 1 MiB). A frame over the
  limit closes both sides. It exits when either side closes.
- It holds no state and never writes a frame's content to stderr (Chrome logs the host's stderr).

The native messaging manifest (`dk.fremvaerk.p2pass.json`, type `stdio`, `allowed_origins` = the
fixed extension origin, `path` = the absolute path of the host next to the running executable):
the desktop app writes it to `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/`
at each start, when `~/Library/Application Support/Google/Chrome` exists, when the content differs,
and only when the running executable is inside an `.app` bundle with the host next to it
(designer's call: a `cargo run` build must not point Chrome at a `target/` path). The directory is
created if it is missing.

*Amended 2026-11-20 (execution, final review; `docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`):* R22: the host
does not start the app by its bundle id (`open -g -b dk.fremvaerk.p2pass.desktop`). It starts the
`.app` bundle that holds the host itself: it resolves the symbolic links of its own executable
path (`std::env::current_exe`), takes `…/<name>.app` from `…/<name>.app/Contents/MacOS/<file>` and
runs `/usr/bin/open -g <that bundle>`, at most one time. A start by bundle id could start any build
that LaunchServices knows, a development bundle too, against the user's real data directory, and a
build with a newer schema would migrate the real database one way. A host that is not in that
layout starts nothing: it writes one line to stderr, and the connect wait then ends as for an app
that does not come up (the extension shows "p2pass is not running").

### 4.2 Desktop socket server (`apps/desktop`)

- It starts after the runtime (`Rt::start`, which needs the Slint backend, so after
  `AppWindow::new()`, `apps/desktop/src/main.rs:85-90`) and before the event loop: it removes a
  stale `ext.sock` (the single-instance lock is already held), binds it, sets mode 0600 (the data
  directory is already 0700) and serves on the runtime. It serves while the app is locked (token
  checks need no key, §4.3).
- It never blocks the UI thread. Synchronous core calls run on the runtime's blocking pool
  (`spawn_blocking`); dialogs and window actions go to the UI through the event loop, as the
  join-confirm dialog does.
- It validates every frame against the message schema of §5 (unknown fields refused). A malformed,
  oversize or unknown message closes that connection.
- Limits (designer's call, from spec §9.7 where it has them): at most 16 connections, at most 8
  open requests per connection, one pairing dialog at a time (another `Pair` gets `Busy`).
- **Pushes.** On a core lock event it sends `Locked` to every connection, on unlock `Unlocked`. When
  a client's vault set changes (Settings, a vault left), it sends `AclChanged` to that client's
  connections. When a client is removed, it sends `Unpaired` to its connections and closes them.
- **Answers check again.** Just before it sends an answer that holds vault or entry data (`Status`,
  `Matches`, `Credential`, `SearchResults`, `LoginCheck`), the server checks again that the token is valid,
  that each vault is still in the client's set and that the core is unlocked. If not, it sends
  `Unpaired`, `NotFound` or `Locked` instead (for `Status`: `Unpaired`, or the locked answer with
  no vaults). A push and an answer on one connection go out in the
  order they were made.
- The server's logic (token, kind, ACL, lock, origin match, the message handlers) has no Slint
  dependency, so tests run it against a temp SQLite with a fake for the dialogs and the window
  (designer's call; the module or crate layout is the builder's).

### 4.3 Core: the `clients` table, the first migration, the password patch, the previous password

- New tables, schema version 2 (the content of spec §4.5 "clients"; the exact shape is the
  builder's):
  - a client: `client_id` (16 random bytes), `kind` (`Browser`; `Cli` is reserved for the CLI),
    `label` (≤ 64 UTF-8 bytes, designer's call), `token_hash` (BLAKE3 of the 32-byte token,
    unique), `created_at`;
  - its vaults: `(client_id, vault_id)` rows, deleted with the client.
- Plaintext, as spec §4.5 says: no secret is in it, and a token check works while locked.
- Leaving a vault deletes that vault's rows for every client (ADR 0014). Rejoining starts with none.
- `Store::open` today accepts only version 0 or the current version
  (`crates/core/src/store/mod.rs:87-97`). Version 2 adds: 0 → full schema, 1 → the new tables only,
  2 → nothing, newer → the existing error. The migration is one transaction.
- The client API: create a client (returns the token one time), find a client by token, list
  clients with their vaults, set a client's vaults, remove a client. The token is compared by its
  hash only and never stored or logged.
- **The password patch** (Codex finding 4): one core operation for `UpdatePassword`. Inside the same
  write section as other entry writes, it loads the current version of the entry and checks: the
  vault is open, the entry is a non-deleted Login, it matches the origin (§6.2), and its username
  equals the confirmed username (§7.4). Then it writes a new version with only the password changed.
  A failed check writes nothing and gives a distinct result (`NotFound` for a deleted or missing
  entry or another kind, `Refused` for no match, `Changed` for another username). Today's
  `EntryApi::get` and `EntryApi::save` are two calls (`crates/core/src/entry.rs:388,434`), so a
  read and a save from the server could overwrite a change between them.
- **Writes check the client in the same transaction** (final review finding 1): `SaveCredential`
  and the password patch take the client id. Inside the same store transaction as the write, under
  the store lock that serializes every write (`commit_writes`, `crates/core/src/vault.rs:168`),
  core checks that the client still exists, has kind `Browser` and has the vault in its set.
  Removing a client and changing its vault set take the same lock. Thus a write that waits behind
  a removal or a revocation fails with `Unpaired` or `NotFound` and writes nothing.
- **The previous password** (G7): a core read for a Login, from the entry's versions in the record
  log (`Store::records_for_entry`, `crates/core/src/store/mod.rs:571`): the password of the newest
  older version whose password differs from the current one, and the time of the version that
  changed it. `None` if no version differs. Versions that do not decrypt or parse are skipped. The
  value is zeroized like other secrets. A later log compaction (spec §10) must keep this value
  (a note in the spec).

*Amended 2026-11-20 (execution; `docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`):* R5: the previous-password read gives `None` when the current version of the entry is a tombstone or
not a Login (a deleted entry must not show an old password). R4: a read also checks that the client
has kind `Browser`, as the write check already says.

## 5. Messages

The framing is that of spec §9.1. Each message is a JSON object with a `"type"` tag and no unknown
fields. Every request carries a client-chosen `request_id`, unique among the open requests on its
connection; the answer echoes it (spec §9.3). Ids and tokens are lower-case hex.

**Secret values on the wire** (designer's call, from the backup node's finding F3): a password is a
hex string of its UTF-8 bytes, never a JSON string. serde would unescape a JSON string with escapes
into a buffer that is not zeroized; a hex string has no escapes. The extension encodes and decodes
the hex.

Requests (extension → desktop, client kind `Browser`). "Token" says whether the request carries
`token`; "Locked" says the answer while the desktop is locked:

| Request | Token | Answer | Locked | Notes |
|---|---|---|---|---|
| `Pair{kind: "Browser", label}` | no | `Paired{client_id, token}` · `Denied` · `Busy` | `Locked` | §7.1. Deviation: spec §9.1 lets the dialog show while locked; vault names are encrypted, so the dialog cannot list vaults then. |
| `Status` | yes | `Status{locked, vaults: [{vault_id, name}]}` | `Status{locked: true, vaults: []}` | New. The popup's first request. |
| `ListMatching{origin}` | yes | `Matches{items}` | `Locked` | Spec §9.3. Logins only. |
| `GetCredential{vault_id, entry_id, origin}` | yes | `Credential{username, password}` · `Refused` · `NotFound` | `Locked` | Spec §9.3; re-runs the match (§6.2). `vault_id` added: core addresses an entry by vault and entry. |
| `PopupSearch{query}` | yes | `SearchResults{items, truncated}` | `Locked` | Spec §9.3, Logins only (§2). At most 50 items, fewer if the frame would pass 1 MiB. |
| `CheckLogin{origin, username, password, current_password}` | yes | `LoginCheck{status, items}` | `Locked` | New, §7.4. `current_password` may be null. `status` is `Known`, `New` or `Changed`; `items` (item shape below) are the candidates for `Changed`, else empty. |
| `SaveCredential{origin, vault_id, username, password}` | yes | `Saved{entry_id}` · `NotFound` | `Locked` | Spec §9.3. |
| `UpdatePassword{vault_id, entry_id, origin, username, password}` | yes | `Updated` · `Refused` · `NotFound` · `Changed` | `Locked` | New, §7.4, the password patch of §4.3. |
| `OpenEntry{vault_id, entry_id}` | yes | `Done` · `NotFound` | `Locked` | New, §8. |
| `ShowApp{token}` | optional | `Done` | `Done` | New, §8. Works while locked (it shows the lock screen) and without a token, so that a browser that is not paired yet can bring a locked app to the front (§7.1). It gives nothing: every local process can bring an app to the front through LaunchServices. A token that is sent and unknown still gets `Unpaired`. |
| `Cancel{target_request_id}` | no | none | — | Spec §9.3. Connection-local: it can cancel only a request of its own connection; an unknown or finished target is ignored. |

An item of `Matches`, `SearchResults` and `LoginCheck` is `{vault_id, vault_name, entry_id, title,
username}`, never a password or a URL list. Items of `Matches` and `LoginCheck`, which belong to one
origin, also have `secure`: false when that origin is `http:` (§6.2). `SearchResults` has no origin
and no `secure`; for a search result that is also in the site's matches, the popup takes `secure`
from the `Matches` item. A request with a token can also get `Unpaired` (unknown or removed
token). Any request can get `ProtocolError`, and then the connection closes. A request for a vault
outside the token's vault set gets `NotFound`, the same answer as an entry that does not exist (no
leak of other vaults).

Pushes (desktop → extension, no `request_id`): `Locked`, `Unlocked`, `AclChanged`, `Unpaired`.

*Amended 2026-11-20 (execution; `docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`):* R7: `Status` after a vault leaves the client's set lists only the vaults still in the set, and
sends no `NotFound`. R8: besides the answers of the table, `Refused` is the answer of `ListMatching`,
`CheckLogin` and `SaveCredential` for an origin that does not parse, and `NotFound` is the answer of
`Status` on a store error (the extension must not delete its token for it). R9: a `LoginCheck` with
status `Known` or `New` (no items) re-checks only the client and the lock. R16: the extension
refuses a `Captured` field over 4096 UTF-8 bytes (it does not cut it), and `HostPort.request`
refuses a frame over 1,048,576 bytes without sending it.

## 6. Origin binding, the extension's own trust rules and the match rule

### 6.1 Contexts, the observed origin and the fill target

**Which context may ask for what** (Codex finding 1). The background service worker is the only
part that talks to the native host. It accepts internal messages by sender:

- From a **content script** (a sender with `sender.tab`, an `http:` or `https:` `sender.origin`, a
  `sender.documentId`, and `sender.id` = this extension): only `RegisterFrame` (no data),
  `PageState{has_password_field}` (for the success sign, §7.4) and `Captured{username, password,
  current_password}`. Every other message from a content script is refused and logged without its
  content.
- From the **popup page** (a sender whose `sender.url` is this extension's popup page and
  `sender.id` = this extension): the popup actions of §7 (state, fill, search, pair, save, update,
  not now, open entry, show app). A popup message never carries an origin, a password or a frame's
  metadata. It names an account or a pending save by an id that the background gave it.
- **Nothing from outside**: no `externally_connectable` in the manifest, no `onMessageExternal` or
  `onConnectExternal` listener. The content script takes no command from the page: it has no
  `window.postMessage` or DOM-event channel for commands, and the page cannot call it.
- Missing or unusual metadata fails closed: a message without `sender.documentId`, with an opaque
  origin (`"null"`), or from a frame whose scheme is not `http:` or `https:` is refused (Codex
  finding 7). The manifest's `minimum_chrome_version` is the first version that has every API the
  extension uses, at least 106 (the `documentId` fields).

**The popup receives no password.** The data that the background gives the popup (accounts, search
results, pending saves) has no password field. A pending save's password stays in the background's
storage (§7.4); the popup refers to it by its id. (`chrome.storage.session` is readable by every
trusted extension page, the popup included; the rule is that the popup code never reads it, and a
test checks the data it receives, Codex finding 8.)

**The observed origin of a popup fill.** Spec §9.2 takes the origin from the `chrome.runtime` sender
of a content-script message. A popup fill has no such message, because the user clicks in the
popup. Thus:

- When the popup opens, it asks the background for the state of its target tab: the active tab of
  the popup's window. Tests open the popup as a page, where the active tab is the popup itself; the
  builder gives tests a way to name the target tab that a web page cannot use (the popup page is
  not a web-accessible resource).
- The background then asks every frame of that tab to register (a `Probe` with
  `chrome.tabs.sendMessage` to the tab). Each content script whose frame has a login form (a visible
  password field, or a username field that the builder's detection accepts) answers with
  `RegisterFrame`. The background takes `{tab_id, frame_id, document_id, origin}` from that
  message's sender. The registry is built again at each popup open, so a service worker that
  stopped in between loses nothing (Codex finding 6).
- The background sends `ListMatching` for each distinct origin of the registered frames, the top
  frame first. A cross-origin iframe is its own origin (spec §9.2): its accounts show under its own
  site name, and its fill goes only to that frame.
- **A fill** (Codex finding 7): the background takes a snapshot of the target
  `{tab_id, frame_id, document_id, origin}` when the user clicks. It sends `GetCredential` with that
  origin. It delivers the answer only with
  `chrome.tabs.sendMessage(tab_id, message, {frameId, documentId})` from that snapshot, so that
  Chrome drops it when the frame has a new document (navigation invalidation, spec §9.2). There is
  no fallback to a delivery by frame or tab alone. The password goes from the background to the
  frame and never to the popup.

**Stale answers** (Codex finding 3). The background keeps an epoch number that it increases on
`Locked`, `AclChanged`, `Unpaired` and a closed port. A request remembers the epoch at the send; an
answer that arrives in a later epoch is dropped (a `Credential` is then never delivered). Each
pending save has its own id; a `LoginCheck` answer changes only the pending save with that id, if
it still exists, so an old `Known` cannot remove a newer capture.

*Amended 2026-11-20 (execution; `docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`):* R12: `minimum_chrome_version` is `"140"`, not "at least 106".
`chrome.storage.local.setAccessLevel(TRUSTED_CONTEXTS)` works for the `local` area only from Chrome
140, and the design keeps the token in `storage.local` away from content scripts (`storage.session`
would force a new pairing at each Chrome restart). The esbuild target is the same version. R15 adds
the internal message `ReportPageState` (background to content scripts, §7.4 step 2); the content
script allowlist of the senders above is unchanged.

*Amended 2026-11-20 (execution, final review; `docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`):* R21: a content
script sends `RegisterFrame`, `PageState` and `Captured` on a `chrome.runtime.connect` port named
`p2pass-content`, one port for each message, which the background closes after it; it no longer
uses `chrome.runtime.sendMessage`. Chrome gives a runtime message to every extension page with an
`onMessage` listener, so a `Captured` message with its passwords reached an open popup (which only
ignored it); a port goes only to a context with an `onConnect` listener, and only the background
has one. The sender checks above stay as they are, on `port.sender`, which Chrome sets at the
connect: one port for each message keeps `documentLifecycle` and the frame data of the time of the
message (a port that stays open would keep those of its connect). A runtime message of a content
script and a port of the popup, of another name or of an unknown sender are refused. The messages
from the background to the frames stay on `chrome.tabs.sendMessage`.

### 6.2 The match rule (core)

Spec §9.2, made exact (designer's calls where the spec is silent):

- The origin must be `https://host[:port]` or `http://host[:port]` (user, §13: `http:` is allowed
  for every host). Every other scheme, and an opaque origin, is refused.
- An entry URL is parsed with a URL parser. A URL without a scheme (`github.com`) is read as
  `https://github.com`; an `http:` site needs an entry URL that starts with `http://` (save-on-submit
  stores it so). A URL that does not parse never matches. Hosts compare in their ASCII (IDNA) form,
  lower case.
- The schemes must be equal. An `https:` entry never fills on an `http:` page, and an `http:` entry
  never fills on an `https:` page (no downgrade).
- Ports: a URL with an explicit port matches only that port; a URL without a port matches only the
  default port of its scheme.
- Hosts: equal, or both have the same registrable domain (eTLD+1) from the public suffix list,
  private section included (so `alice.github.io` does not match `bob.github.io`). An IP address or
  a single-label host (`localhost`, `router`) matches only itself.
- An entry matches if any of its URLs matches. Only non-deleted Login entries in the client's vaults
  take part. Because the schemes must be equal, every match for an `http:` origin is marked
  `secure: false`; the popup shows "Not secure (http)" on it (designer's call).
- The public suffix list comes compiled in (a pinned crate), updated with the dependency updates.

## 7. Flows

### 7.1 Pairing

1. The extension has no token. The popup shows "Connect this browser to p2pass", a name field
   (default "Chrome", designer's call: Chrome has no API for the profile name) and "Connect".
2. The background sends `Pair{kind: "Browser", label}`. If the desktop is locked, the answer is
   `Locked`, and the popup shows the locked state (§7.5). Its "Unlock p2pass" button sends
   `ShowApp` without a token (§5).
3. The desktop shows the pairing dialog (§8). Allow → it creates the client with the ticked vaults
   and answers `Paired{client_id, token}`; the extension stores both in `chrome.storage.local`,
   whose access level it set to trusted contexts first (§9). Don't Allow, a closed connection or
   2 minutes with no answer (designer's call) → `Denied` and no client. A late Allow after the
   connection closed adds no client.
4. With no vaults ticked, the popup shows "This browser has no vaults. Choose vaults in p2pass,
   Settings, Connected apps." and a button that sends `ShowApp`.

*Amended 2026-11-20 (execution; `docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`):* R18: the button of the no-vaults state (step 4 of §7.1) has the text `Open p2pass`; the search
field has the placeholder `Search` and the accessible names `Search`, `Username` and `Vault`.

### 7.2 Popup fill

1. The user clicks the toolbar icon or presses the shortcut (designer's call: suggested
   `Command+Shift+L`, changeable in `chrome://extensions/shortcuts`).
2. The popup shows, for the target tab, the accounts of each registered frame's origin (§6.1). With
   no registered frame, it shows only the search.
3. A click on an account (or the arrow keys and Enter) fills the username field and the password
   field of the form in that frame, whichever of the two exist (a multi-step login fills one step).
   The content script sets the values the way a typed value arrives (input and change events), so
   that page frameworks see them. The popup closes after the fill.

*Amended 2026-11-20 (execution; `docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`):* R13: a fill with an empty stored username does not write the username field. Writing "" would
erase what the user typed, and the user sees the username before the submit.

### 7.3 Popup search

The query goes to `PopupSearch`. A result whose entry is also in the target tab's matches has a fill
action; any other result shows "Not for this site" and "Open in p2pass" (`OpenEntry`).

### 7.4 Save and update on submit

1. **Capture** (Codex finding 5, final review finding 2). A capture needs a user action on the login
   form: a trusted (`isTrusted = true`) `click` on a submit button of a form that has a non-empty
   password field, or a trusted `keydown` of Enter in a field of such a form. The content script
   reads the values at that moment and sends `Captured` to the background. A `submit` event alone
   makes no capture, also a trusted one: `form.requestSubmit()` from a page script makes a trusted
   `submit` event without a user. A `button.click()` from a page script makes an untrusted `click`
   and no capture. A click that does not submit (the page's own validation refuses) gives no success
   sign (step 2), so nothing follows from it. For a login form without a `<form>` element, "form" is
   the group of fields that the builder's detection finds. At most one capture per frame per second
   (designer's call).
   - One password field: that is `password`, and `current_password` is null.
   - Two or three password fields (a change form): `password` is the value of the last field; if
     the first field's value differs from it, that value is `current_password`.
   - The username is the field marked `autocomplete="username"`, else the nearest text or email
     field before the first password field, else empty. It is trimmed of leading and trailing
     whitespace.
   - The content script never gets an answer about the capture (no check result reaches the page's
     process).
2. **Pending save and the success sign** (user, answer B; final review findings 3 and 5). The
   background keeps at most one pending save per tab (the latest wins): `{id, origin and document
   from the sender, username, password, current_password, capture time, sign state, time the
   state started}`, in `chrome.storage.session` (memory only, not readable by content scripts, kept
   over a service worker restart; the builder verifies both points). The background records the
   **success sign** as a state, from the `PageState` reports of that tab (designer's calls for the
   times):
   - `Watching`: from the capture. The form is visible at the capture, so a report of a visible
     password field changes nothing in this state.
   - `Gone`: no frame of that tab, of any origin, reports a visible password field: the capturing
     frame reports none and no other frame reports one, or the tab's top frame has a new document
     and none of its frames reports one. The background records when `Gone` started. (A redirect to
     a login or error form of another site thus never reaches `Gone`, scoped check finding.)
   - `Back`: after `Gone`, any frame of that tab, of any origin, reports a visible password field.
     `Back` is final: the pending save is dropped.
   - **The decision**, 15 s after the capture: the sign holds only if the state is `Gone` and `Gone`
     started at least 3 s before (the settle time). Else the pending save is dropped.
   - Before the decision, the pending save is not visible: no badge, no prompt, no Save and no
     Update. Thus a form that comes back within 15 s can never lead to a write. A failed login that
     shows the form again (on the same page or after a reload) never reaches `Gone` and gives no
     sign. A remaining risk: a site that answers a failed login with a page without a password
     field, or that shows the form again later than 15 s, gives a sign. The user still decides with
     "Update", and the previous password (G7) is the way back.
   - **Times without a running worker:** the decision runs from a timer, and also from the stored
     times when the worker starts again, when the popup opens and before every action on a pending
     save, so a stopped worker cannot skip it. The 10-minute expiry of a pending save (designer's
     call) uses a `chrome.alarms` alarm and the same checks, so an expired password does not stay
     in storage.
   - A pending save is also dropped when the tab closes, after Save, Update or Not now, when the
     desktop sends `Locked`, and when the native port closes (the app quit).
3. **Check.** After the decision: if the port is open and the desktop unlocked, the background
   sends `CheckLogin`. If the port is not open, the background does not open it for a capture
   (designer's call: a login in Chrome does not start p2pass); the check waits until the popup opens
   the port. If the desktop is locked, the check waits for `Unlocked`. The desktop compares against
   the candidates, the matching Logins of §6.2, with usernames equal only when they are exactly
   equal (Codex finding 9). The desktop first selects the account set, then decides inside it
   (re-review finding 2):
   - With a captured username: the set is the candidates with that username. `Known` if one of them
     has the captured password; else `Changed` with the set if the set is not empty; else `New`.
   - With an empty username and a `current_password` (a change-password page without a username
     field): the set is the candidates whose password equals `current_password`. `Changed` with the
     set if it is not empty (another account that already has the new password does not stop it);
     else `Known` if any candidate has the captured password; else `New`.
   - With an empty username and no `current_password` (the password page of a multi-step login):
     `Known` if any candidate has the captured password; else `New`.
   - `Known`: the background drops the pending save. No badge.
   For `Changed`, `New`, and a capture whose check waits, the background sets a badge on the
   toolbar icon for that tab.
4. **Prompt.** When the popup opens on a tab with a pending save after its decision, the background
   also sends `ListMatching` for the pending save's origin (final review finding 4), not only for
   the frames that have a login form now: after a working login the form is usually gone. It gives
   the popup those accounts without passwords. The popup on that tab shows at the top:
   - `New`: "Save login for *site*?" with the username (editable), the vault list (the vaults of
     this browser; the last vault used in this browser is selected, designer's call), "Save" and
     "Not now". The password is not shown. Save sends `SaveCredential`; the desktop writes a Login
     with title = the origin's host, the username, the password, `urls = [origin]`, no TOTP and no
     notes, in that vault, with `folder = None` (spec §9.1). If the user types a username that
     exactly equals the username of one or more of the pending origin's matches, the prompt changes
     to the `Changed` prompt for those entries, and with more than one the user selects the entry
     (designer's call, so that Save does not write a second entry for one account).
   - `Changed`: "Update password for *username*?" with the site, the vault name and the exact stored
     username of the entry (Codex finding 9), "Update" and "Not now". With more than one candidate,
     the user selects the entry first. Update sends `UpdatePassword` with that username; the
     desktop applies the password patch (§4.3). After an update, the previous password shows in the
     entry's detail in the desktop app (G7).
   - A check that waits: "Unlock p2pass to save the login for *site*." and "Unlock p2pass".

*Amended 2026-11-20 (execution; `docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`):* R15: the "frame" rule of the `Gone` and `Back` states is this model. The background keeps for each
tab the latest `PageState` of each frame, keyed by Chrome's frame id, always and in
`chrome.storage.session`. A new top document clears the entries of the other frames and the
background broadcasts `ReportPageState` to the tab; a content script answers it even if its state
is unchanged. A content script also sends `PageState` false on `pagehide`, so that the removal of
an iframe is seen. A redirect to a login or error form of another site never reaches `Gone`.
R16: `Captured` fields over 4096 UTF-8 bytes make no pending save. R19: step 3 does not set a
badge while the check of a decided pending save runs; the badge shows for `New` and `Changed`, and
for a save that waits only when the check cannot run now (port closed or desktop locked) or ended
with no answer. R20: Chrome clears the badge of a tab at a navigation; a page with a content script
gets its badge again at its next report. A page without one (`chrome://`, a PDF, `about:blank`) has
no cue in v1, and the popup still shows the prompt. R17: the `Changed` prompt shows no heading
`Update password for *username*?` while no candidate is chosen and the candidates' usernames
differ; after the choice it shows `Update password for <stored username>?`, with the entry title in
the slot when the stored username is empty. R14: the `PageState` reports are throttled (the last
state of a burst is still checked), not debounced with a restarting timer.

### 7.5 Locked, not running, removed

- Locked: the popup shows "p2pass is locked" and "Unlock p2pass" (`ShowApp`, with the token if the
  browser has one). On `Unlocked`, an open popup refreshes.
- Not running: when the popup opens the port, the native host starts the app (§4.1). If the port
  closes with no frame, the popup shows "p2pass is not running. Start p2pass, then open this popup
  again."
- Removed: on `Unpaired`, the extension deletes its token and the popup shows the pairing state.
- The background opens the native port only when a popup opens and keeps it open; after it closes,
  it opens it again only at the next popup open (designer's call: a Chrome start or a login does not
  start p2pass). An open port keeps the service worker alive; without one, the worker can stop, and
  nothing that the design needs is lost (§6.1, §7.4).

## 8. Desktop UI

- **Pairing dialog** (a modal sheet in the main window, brought forward like the join-confirm
  dialog; the window shows and the app activates): title "Connect Chrome?", text "Chrome (*label*)
  wants to connect to p2pass.", the vault checkboxes "Vaults this browser can use" (none ticked,
  designer's call), "Allow" and "Don't Allow". It closes when its request is cancelled, its
  connection closes, or after 2 minutes.
- **Settings, Connected apps** (spec §8): a section in the Settings sheet with one row per browser:
  the label, the vault checkboxes, and "Remove…" with a confirmation ("Remove Chrome (*label*)? It
  must connect again before it can fill."). Locked: the Settings sheet is not reachable (as today).
- **Previous password** (G7): in a Login's detail, under the password, a row "Previous password"
  with the value hidden, a reveal button and a copy button, as the password row has, and the date
  of the change ("changed 19 Nov 10:40"). No row when the core read gives `None`. It is read when
  the detail opens, off the UI thread.
- **Open in p2pass** (`OpenEntry`): the main window shows, the app activates, and the entry is
  selected in its vault, as a click in the list does.
- **Show app** (`ShowApp`): the main window shows and the app activates, as "Open main window" in
  the menu bar menu does (with the same display and Space rules).

New UI texts follow the desktop's existing text style; snapshot tests cover the dialog, the Settings
section and the previous-password row in light and dark.

*Amended 2026-11-20 (execution; `docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`):* R11: the "Previous password" row has no row either when the previous password is empty. The
detail line reads "Changed *time*" with the time text of the sync details.

## 9. Extension

- `apps/extension`: Chrome MV3, TypeScript, no UI framework (designer's call; the spec §9.4 says
  React, but the popup is small, and fewer packages give fewer supply-chain risks). Bundled with
  esbuild (designer's call; spec §11 says Vite, which needs a plugin for three MV3 entry points).
  No runtime npm dependencies; dev dependencies at exact versions with a committed lock file,
  installed with `npm ci --ignore-scripts`.
- The manifest has a `key`, so the extension id is fixed and the host manifest can name it. The
  public key is committed; the private key is not needed for an unpacked extension.
- Permissions: `nativeMessaging`, `storage`; content scripts for `http://*/*` and `https://*/*` in
  all frames. No `externally_connectable`. The builder adds a permission only with a reason in the
  plan.
- **The token's storage** (Codex finding 2): at each service worker start, before any read or write
  of the token, the background sets the access level of `chrome.storage.local` to trusted contexts
  only (`setAccessLevel`), so that content scripts cannot read it. The builder verifies the API for
  the `local` area; if Chrome does not support it there, the plan says so and chooses another place
  that content scripts cannot read.
- The look follows the design canvas ("quiet native", teal accent; the "Extension · Popup" and
  "Extension · Locked" artboards), adapted to the states of §7.
- The popup's state is cleared when it closes and on `Locked` (spec §9.4).

*Amended 2026-11-20 (execution; `docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`):* The manifest permissions are `nativeMessaging`, `storage` and `alarms` (the alarm of the 10-minute
expiry of a pending save, §7.4 step 2). R12: `minimum_chrome_version` is `"140"` (§6.1).

*Amended 2026-11-22 (after delivery, user-approved small fix):* The manifest adds the permission
`scripting` and `host_permissions` for `http://*/*` and `https://*/*`. Reason: Chrome puts the
manifest's content script only into documents that load after an install or a reload of the
extension. A tab that was open kept no working script, so its login form did not register and the
popup marked every Login "Not for this site" until the user reloaded the tab (seen in the user's
first real use). At `onInstalled` with the reason `install` or `update` (a reload of an unpacked
extension is an update), the background puts `content.js` into every frame of each open http and
https tab (`background/inject.ts`). The content script starts only in an http or https frame, and
only once in a frame: a marker in the extension's isolated world stops a second copy; the script
of the extension before a reload runs in its own world, so it does not stop the new one (verified
in Chromium). The host access adds no install warning, because the content scripts already match
every http and https site. It also lets the background read the URLs of http and https tabs and
make cross-origin requests; the background reads the URLs only in that tab query and makes no web
requests. Known limit (accepted): Chrome refuses the injection into all frames of a tab whose top
document is not http or https (a `file:` or `about:blank` page), so an http or https login iframe
in such a tab works only after the tab loads again; a fix would need `webNavigation` (a possible
new install warning). Each reload also leaves the earlier script's page listeners in a tab that
stays open; they can no longer send anything (parked, execution notes).

## 10. Testing

- **10.1 Core:** the match rule (each line of §6.2, with tables: subdomain, other domain, private
  suffix, IP, single-label host, ports, `http:` and `https:` both ways, IDNA, URL without a scheme,
  a broken URL, a deleted entry); the migration of a version-1 fixture database with data to
  version 2, data intact; the client API; the ACL rows deleted when a vault is left; the password
  patch (each failed check writes nothing; a concurrent edit or delete between the check and the
  patch gives the right result; only the password changes); a save or a patch after the client was
  removed or its vault taken away, between the request's admission and the commit, writes nothing; the previous password (none, one
  change, several changes, an edit of another field only, a version that does not decrypt).
- **10.2 Desktop server** (no window; a fake for dialogs): each message's answer and its locked
  answer (§5 table); a credential listed for `a.example` refused for `b.example` (spec §12);
  token, kind, ACL and lock refusals; `NotFound` for an entry of another vault; malformed,
  oversize and unknown-field frames close the connection; a second `Pair` gets `Busy`; a closed
  connection closes its dialog, and a late Allow adds no client; the pushes; an answer whose vault
  left the ACL, or whose core locked, while the request ran gives `NotFound` or `Locked`; every
  `CheckLogin` case of §7.4 step 3 (exact and case-different usernames, empty username with and
  without `current_password`, two accounts where one has the old and the other already has the new
  password); `SaveCredential` writes the Login of §7.4; `UpdatePassword` refuses an entry that does
  not match the origin or has another username; `ShowApp` without a token works and with an unknown
  token gets `Unpaired`; `Status` after a lock during the request gives the locked answer.
- **10.3 Native host:** verbatim forwarding both ways; a wrong origin argument exits; an oversize
  frame closes; the app start path (with a seam); the directory mode check.
- **10.4 Extension unit tests:** form detection and the capture rules of §7.4 on fixtures; a capture
  from an untrusted event is ignored; the context rules of §6.1 (every popup-only and privileged
  message refused from a content script; a message without `documentId` or with an opaque origin
  refused); the data given to the popup has no password; the epochs (an answer after `Locked`,
  `AclChanged` or a port close is dropped; an old `LoginCheck` does not change a newer pending
  save); the pending-save rules (success sign, no sign, expiry, tab close, `Locked`, port close,
  one per tab); the success sign (the states `Watching`, `Gone`, `Back`; the form gone for 3 s at
  the decision; a form hidden while it waits, then shown again with an error, gives no sign; a
  redirect to another origin's page with a password field gives no sign; no
  badge, prompt, Save or Update before the decision, so an Update cannot run before a late error
  form; a worker stopped during the 15 s window or the 10 minutes still decides and expires from the
  stored times; a new document with a password field gives no sign; no sign
  within 15 s).
- **10.5 Extension end-to-end** (Playwright, Chromium with the unpacked extension and a mock native
  host that speaks §5): fill in the top frame; fill in a cross-origin iframe reaches only that
  frame; a navigation while `GetCredential` waits drops the fill; a service worker stopped before
  the popup opens still fills; a content script cannot read the token; a page script that
  dispatches a synthetic submit, calls `form.requestSubmit()` or calls `button.click()` makes no
  capture; after a working login that leaves the form, a typed existing username switches the save
  prompt to the update prompt; save after a submit and a success sign (badge,
  Save, the mock gets `SaveCredential`); a failed login (the form shows again) gives no badge;
  update after a changed password, on a login form and on a change-password form without a username
  field; `Known` sets no badge; an `http:` fixture site fills and shows "Not secure (http)"; the
  locked, not-paired, not-running and removed states. Hints for the builder, to verify: Chromium
  reads `NativeMessagingHosts` inside a custom `--user-data-dir`, so tests need not write to the
  user's real Chrome directory; `--host-resolver-rules` and a test certificate give `https`
  origins such as `a.example`.
- **10.6 Manual** (`docs/testing/extension-manual.md`, new; with the signed app and the user's
  Chrome): the host manifest is written; load unpacked; pairing with vaults; fill on real sites,
  one with a login in an iframe, one on `http:` in the LAN; save; update, then the previous password
  in the desktop detail; a failed login gives no question; locked; p2pass quit, then the popup
  starts it (and Chrome stays in front); remove the browser.
- `scripts/check.sh` runs the new Rust tests and the extension's type check, unit and end-to-end
  tests. If the Playwright browser is missing, it fails with the install command.
- Done when: the automated tests are green, `scripts/check.sh` passes, and the manual run of 10.6
  passes on the user's Mac.

## 11. Spec and ADR changes (made with the implementation)

- Spec §9.1: `Pair` while locked answers `Locked`; the pairing dialog has the vault checkboxes; the
  native host checks only the directory mode (§4.1).
- Spec §9.2: `http:` origins allowed with equal schemes (user, 2026-11-19); the popup fill, the
  frame registration and the fill snapshot (§6.1); the extension's context rules; the exact match
  rule (§6.2).
- Spec §9.3: `Status`, `CheckLogin`, `UpdatePassword`, `OpenEntry`, `ShowApp`; `vault_id` in
  `GetCredential`; Logins only in `PopupSearch` for now; passwords as hex on the wire; the
  token and locked behavior per message.
- Spec §9.4: no React; esbuild instead of Vite (§11 layout).
- Spec §8: the previous-password row in the Login detail; spec §10: a log compaction keeps the
  previous password.
- Spec §13: phase 2 splits into 2a (this design) and 2b (the in-page list, TOTP, passkeys, popup
  copy, the generator in the popup, the CLI).
- ADR 0013 and ADR 0014: dated notes for the popup-first fill, `http:` and the pairing dialog's
  checkboxes. ADR 0019: a dated note for the split and for the previous password (one value, not
  the history UI that stays a non-goal).

## 12. Designer's calls

1. "Open in p2pass" for a search result of another site (§2 G3).
2. No copy from the popup; no `Secret` entries in popup search (§2).
3. No new `Login` field; no `match: Exact`; no `confirm_on_use` for Logins (§2.1).
4. A multi-step login: one fill per step, no username memory (§2).
5. The native host checks the directory mode, not the server's code signature (§4.1).
6. The host manifest is written only from an `.app` bundle (§4.1).
7. The host starts the app as today (window with the lock screen), without activation (§4.1).
8. Limits: 16 connections, 8 open requests, one pairing dialog (§4.2).
9. A server module without Slint, tested with a fake (§4.2).
10. Label ≤ 64 bytes (§4.3).
11. Passwords as hex on the wire (§5).
12. `Pair` while locked answers `Locked`; `ShowApp` works while locked and without a token (§5).
13. URLs without a scheme are `https:`; ports; IDNA; the private suffix section; single-label hosts
    match only themselves; "Not secure (http)" (§6.2).
14. Default label "Chrome"; 2-minute pairing timeout (§7.1).
15. Shortcut `Command+Shift+L` (§7.2).
16. Capture rules (a trusted click or Enter on the form, not a `submit` event alone), one capture
    per frame per second, the success sign (the decision 15 s after the capture, a 3 s settle time,
    nothing visible before the decision), the 10-minute pending save with an alarm, exact usernames, the `Known`/`Changed`/`New` rules, the
    switch from Save to Update for a typed existing username, the last used vault (§7.4).
17. The port opens only for a popup; a login in Chrome does not start p2pass (§7.4, §7.5).
18. No vault ticked by default in the pairing dialog (§8).
19. The previous password: the newest older version with a different password, with its date, no
    "Restore" button (§4.3, §8).
20. TypeScript without a UI framework; esbuild (§9).

## 13. The user's answers (2026-11-19)

- **A way back after an update.** The question: a capture happens before the site accepts the
  password, so a typo can lead to a wrong update, and the app has no history screen. The user chose
  "A and B": A, the previous password in the desktop's Login detail (G7, §4.3, §8); B, a question
  only after a sign that the login worked (G6, §7.4 step 2).
- **HTTP sites.** The question: do you have logins on `http:` sites that p2pass must fill? The
  user: "Let's allow http as well." The design reads this as every `http:` site, not only local
  network addresses (the recommendation in the question). The equal-scheme rule keeps an `https:`
  entry from filling on an `http:` page (§6.2). If the user meant only the local network, §6.2
  changes in one line.

## 14. Left to the builder

The form detection heuristics, the success-sign detection inside the rule of §7.4, the popup layout
inside the canvas style, the module and crate layout of the server, the Rust crates for URL parsing
and the public suffix list, the Playwright setup, the badge text, and the exact table shapes of
§4.3.

## 15. Review log

Claude builder check (2026-11-19), three questions:

1. `CheckLogin` with no username field (a password page of a multi-step login, a change-password
   page, a typed existing username in the Save prompt) → the rules of §7.4 step 3, `current_password`
   in `CheckLogin`, and the switch to Update in step 4.
2. A way back after an update → asked the user (§13): previous password and the success sign.
3. Does the main window show when the host starts p2pass → designer's call 7 (as today, without
   activation), and a capture does not start the app (call 17).

Codex review (2026-11-19, verdict "not ready"), eleven findings:

1. Blocker, the context rules for extension messages → §6.1 "Which context may ask for what".
2. The token readable by content scripts → §9 "The token's storage".
3. No ordering for stale answers after lock or ACL changes → §4.2 "Answers check again", §6.1
   "Stale answers".
4. `UpdatePassword` not atomic → §4.3 "The password patch".
5. `CheckLogin` as a page-controlled oracle → §7.4 step 1 (trusted events, a rate limit, no answer
   to the content script).
6. The frame registry lost when the service worker stops → §6.1 (a probe at each popup open).
7. The fill target and missing metadata → §6.1 (the snapshot, no fallback, fail closed,
   `minimum_chrome_version`).
8. `chrome.storage.session` readable by the popup → §6.1 "The popup receives no password" (the
   rule is about the popup's data, with a test).
9. Case-insensitive usernames → exact usernames, and the update prompt shows site, vault and
   username (§7.4).
10. The server's start order against the runtime → §4.2 (after `Rt::start`, `spawn_blocking`).
11. Contradictions in §5 → the per-message table (token, locked answer), `Cancel` connection-local,
    the item shape of `LoginCheck`.

Codex re-review (2026-11-19, verdict "not ready"): findings 1, 2 and 4–11 fixed, 3 partly fixed;
four new findings:

- Finding 3, rest: `Status` was not in the final check → §4.2 "Answers check again" includes it.
- New 1, major: a form that is hidden for a short time counts as success → §7.4 step 2 (the 3 s
  settle time, the cancel rule, the remaining risk).
- New 2, major: `Known` can stop a valid update when another account already has the new password
  → §7.4 step 3 (the account set first).
- New 3, major: a browser that is not paired cannot send `ShowApp` while the app is locked →
  `ShowApp` without a token (§5, §7.1).
- New 4, minor: `secure` has no meaning in search results → only in `Matches` and `LoginCheck`
  items (§5, §6.2).

Codex scoped check of `ed3bff0` (2026-11-19, verdict "approve with changes"): all fixed except new
1, partly: a form shown again after the settle time → it cancels until 15 s after the capture
(§7.4 step 2); G6 now says that the sign is a guess, with the named risk.

Codex final full review (2026-11-19, at the user's request; verdict "not ready"), five findings:

1. Major: a queued save or update can commit after the client is removed or its vault taken away →
   §4.3 "Writes check the client in the same transaction".
2. Major: `isTrusted` on `submit` does not prove a user action (`form.requestSubmit()`) → §7.4
   step 1 (a trusted click or Enter on the form).
3. Major: an Update could run before a late error form cancels the sign → §7.4 step 2 (the states,
   the decision at 15 s, nothing visible before it).
4. Major: the save prompt has no matches after the form is gone → §7.4 step 4 (`ListMatching` for
   the pending save's origin).
5. Minor: the 10-minute expiry needs a mechanism without a running worker → §7.4 step 2
   (`chrome.alarms` and checks from the stored times).

Codex scoped check of `a6f47e8` (2026-11-19, verdict "approve with changes"): the five findings
fixed; one new major finding: after a navigation, a password field of another origin did not stop
the sign → `Gone` and `Back` look at every frame of the tab, of any origin (§7.4 step 2).
