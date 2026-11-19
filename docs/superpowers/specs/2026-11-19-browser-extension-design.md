# p2pass browser extension, phase 2a (pairing, popup autofill, save-on-submit, popup search) — design

Date: 2026-11-19 · Status: draft, waits for the builder check, a Codex review and the user's approval ·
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
from the popup, without a switch to the desktop app.

## 2. Goals, non-goals, anti-goals

Goals (the user's choices of 2026-11-19 unless marked):

- G1. **Pairing.** A Chrome profile connects one time. The desktop app shows a dialog; the user
  allows it and selects the vaults that this browser can use. Settings in the desktop app list the
  browsers, change their vaults and remove a browser.
- G2. **Popup autofill.** The popup shows the Login entries that match the site of the current tab.
  A click on one fills the username and the password in the page. p2pass never fills when a page
  opens. The match uses the URLs in the entry (user, 2026-11-19: "Use URLs, specified in the
  entry"), with the rule of §6.2.
- G3. **Popup search.** A search field searches the Login entries of the browser's vaults. A result
  that matches the site can fill. A result for another site shows "Not for this site" and an "Open
  in p2pass" button (designer's call), which opens the entry in the desktop app so that the user can
  add the URL.
- G4. **Save-on-submit.** After the user submits a login form with a password that p2pass does not
  know, the toolbar icon gets a badge. The popup shows the save question at the top (user: "in the
  popup, with a badge on the toolbar icon").
- G5. **Update-on-submit.** When the site and the username match an entry but the password is
  different, the popup offers an update of that entry (user: "yes, offer an update").
- G6. **Locked and not running.** If the desktop is locked, the popup says so and has an "Unlock
  p2pass" button that brings the desktop app to the front. If the desktop app does not run, the
  native host starts it.

Non-goals (later parts of phase 2, or later):

- The account list directly under the field (the in-page menu). Next part of phase 2.
- TOTP, passkeys, the CLI, the password generator in the popup.
- Copy of a password, a username or a `Secret` field from the popup (designer's call; the user did
  not ask for copy). `Secret` entries are not in the popup search results (designer's call: with no
  copy they have no use there, and their field names stay out of the browser).
- Other browsers (Brave, Edge, Arc, Firefox) and the Chrome Web Store. The user loads the extension
  as an unpacked extension.
- A per-entry `match: Exact` rule (spec §9.2) and `confirm_on_use` for a Login. Both need a new
  `Login` field (§2.1).
- A memory of the username across the steps of a multi-step login (a username page, then a
  password page). Each step is its own popup fill; a save from the password page has an empty
  username field that the user types (designer's call).
- HTTP Basic authentication dialogs, `<input>` fields outside a page (browser UI), PDF forms.

Anti-goals (a failure even if it works):

- A fill on a site that none of the entry's URLs covers (§6.2), or into a frame of another origin
  than the one the entry matched.
- A password on disk in the extension, or a password that passes through the popup page.
- A check of the ACL, the origin or the token in JavaScript only. The desktop decides (ADR 0014).
- A page script that can read a filled value before the fill, or make p2pass fill.
- A broken page: the content script must not throw into the page or change a page without a login
  form.
- A change to the sync protocol or to a synced record format.

### 2.1 Correction to the chat of 2026-11-19

In the chat, the playback said: "If an entry has 'confirm on use', the desktop asks you before each
fill." This is wrong for this part: a `Login` has no `confirm_on_use` field (only `SshKey` and
`Secret` have one, spec §4.3), and autofill fills only Logins. The `Login` struct is
`#[serde(deny_unknown_fields)]` (`crates/core/src/model.rs`), so a new field in a synced record
would put the records in quarantine on every device with an older build, the backup node included.
Thus this part adds no `Login` field. A holder of the browser token can get the password of any
Login in the browser's vaults for the matching origin, with no dialog. The vault ACL is the only
limit (spec §9.1 "Local threat model"). The hand-over to the user states this correction.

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
- P4. Delivery order: core and desktop server, native host in the bundle, extension. The user loads
  `apps/extension/dist` as an unpacked extension in `chrome://extensions` (developer mode).

## 4. Architecture

```
page frame ── content script ──► background service worker ──► native host ──► desktop app ──► core
   (fill, form detect,             (observed origin,              (verbatim       (socket server,   (match rule,
    submit capture)                 port, pending saves,           frames)         dialogs, ACL)     clients table)
                                    badge)
popup page ──────────────────────► background
   (UI only; never gets a password)
```

The roles and the trust boundary are those of spec §9.1 and ADR 0013. The desktop app holds all
keys; the extension stores only its pairing token (`chrome.storage.local`).

### 4.1 Native host (`apps/native-host`)

- A Rust binary `p2pass-native-host` in `p2pass.app/Contents/MacOS/`, signed by
  `apps/desktop/bundle/make-app.sh` with the app's identity. No new runtime dependency beyond what
  the workspace has.
- Chrome starts it with the caller origin as its first argument. The host exits with an error if
  the argument is not `chrome-extension://<fixed id>/` (§9.1). Chrome's `allowed_origins` already
  limits it; this check is a second guard.
- It connects to `$HOME/Library/Application Support/p2pass/ext.sock`. Before it connects, it checks
  that the directory is owned by the user with mode 0700 (designer's call: the cheap part of the
  spec's server check). It does not do the spec's code-signature check of the server (designer's
  call): the browser token lives in Chrome's profile on disk, which every same-user process can
  read, so a check in the host would not protect the token.
- If the connect fails, it starts the app one time with LaunchServices in the background, without
  focus (`open -g -b dk.fremvaerk.p2pass.desktop` or the equivalent API), and tries the connect
  again for up to 10 s. If it still fails, it exits. The extension reads a port that closes with no
  frame as "p2pass is not running".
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

### 4.2 Desktop socket server (`apps/desktop`)

- It starts at app start, after the single-instance lock (`app.lock`) and before the window: it
  removes a stale `ext.sock`, binds it, and sets mode 0600 (the data directory is already 0700). It
  runs on the app's tokio runtime and serves while the app is locked (token checks need no key,
  §4.3).
- It never blocks the UI thread. Core calls run off the UI thread; dialogs and window actions go to
  the UI through the event loop, as the join-confirm dialog does.
- It validates every frame against the message schema of §5 (unknown fields refused). A malformed,
  oversize or unknown message closes that connection.
- Limits (designer's call, from spec §9.7 where it has them): at most 16 connections, at most 8
  open requests per connection, one pairing dialog at a time (another `Pair` gets `Busy`).
- On a core lock event it sends `Locked` to every connection, on unlock `Unlocked`. When a client's
  vault set changes (Settings, a vault left), it sends `AclChanged` to that client's connections.
  When a client is removed, it sends `Unpaired` to its connections and closes them.
- The server's logic (token, kind, ACL, lock, origin match, the message handlers) has no Slint
  dependency, so tests run it against a temp SQLite with a fake for the dialogs and the window
  (designer's call; the module or crate layout is the builder's).

### 4.3 The `clients` table and the first migration (core)

- New tables, schema version 2 (the content of spec §4.5 "clients"; the exact shape is the
  builder's):
  - a client: `client_id` (16 random bytes), `kind` (`Browser`; `Cli` is reserved for the CLI),
    `label` (≤ 64 UTF-8 bytes, designer's call), `token_hash` (BLAKE3 of the 32-byte token,
    unique), `created_at`;
  - its vaults: `(client_id, vault_id)` rows, deleted with the client.
- Plaintext, like spec §4.5 says: no secret is in it, and a token check works while locked.
- Leaving a vault deletes that vault's rows for every client (ADR 0014). Rejoining starts with none.
- `Store::open` today accepts only version 0 or the current version
  (`crates/core/src/store/mod.rs`). Version 2 adds: 0 → full schema, 1 → the new tables only, 2 →
  nothing, newer → the existing error. The migration is one transaction.
- The core API for the desktop: create a client (returns the token one time), find a client by
  token, list clients with their vaults, set a client's vaults, remove a client. The token is
  compared by its hash only and never stored or logged.

## 5. Messages

The framing is that of spec §9.1. Each message is a JSON object with a `"type"` tag. Every request
carries a client-chosen `request_id`, unique among the open requests on its connection; the answer
echoes it (spec §9.3). Every request except `Pair` carries `token` (hex). Ids are lower-case hex.

**Secret values on the wire** (designer's call, from the backup node's finding F3): a password is a
hex string of its UTF-8 bytes, never a JSON string. serde would unescape a JSON string with escapes
into a buffer that is not zeroized; a hex string has no escapes. The extension encodes and decodes
the hex.

Requests (extension → desktop, client kind `Browser`):

| Request | Answer | Notes |
|---|---|---|
| `Pair{kind: "Browser", label}` | `Paired{client_id, token}` · `Denied` · `Busy` · `Locked` | §7.1. Deviation: `Locked` while locked (spec §9.1 lets the dialog show while locked; vault names are encrypted, so the dialog cannot list vaults then). |
| `Status{token}` | `Status{locked, vaults: [{vault_id, name}]}` | `vaults` is the client's vault set, empty while locked. New; replaces a vault list message. |
| `ListMatching{token, origin}` | `Matches{items}` | Spec §9.3. Logins only. |
| `GetCredential{token, vault_id, entry_id, origin}` | `Credential{username, password}` · `Refused` · `NotFound` | Spec §9.3; re-runs the match (§6.2). `vault_id` added: core addresses an entry by vault and entry. |
| `PopupSearch{token, query}` | `SearchResults{items, truncated}` | Spec §9.3, but Logins only (§2). At most 50 items, fewer if the frame would pass 1 MiB. |
| `CheckLogin{token, origin, username, password}` | `LoginCheck{status, items}` | New, §7.4. `status` is `Known`, `New` or `Changed`; `items` are the candidates for `Changed`. |
| `SaveCredential{token, origin, vault_id, username, password}` | `Saved{entry_id}` · `Refused` | Spec §9.3. |
| `UpdatePassword{token, vault_id, entry_id, origin, password}` | `Updated` · `Refused` · `NotFound` | New, §7.4. Re-runs the match. |
| `OpenEntry{token, vault_id, entry_id}` | `Done` · `NotFound` | New, §8. |
| `ShowApp{token}` | `Done` | New, §8. |
| `Cancel{target_request_id}` | none | Spec §9.3. |

An item of `Matches` and `SearchResults` is `{vault_id, vault_name, entry_id, title, username}`;
never a password or a URL list. Every request with a token can also get `Unpaired` (unknown or
removed token), `Locked` (except `Pair` and `ShowApp`), or `ProtocolError` (then the connection
closes). A request outside the token's vault set gets `NotFound`, the same answer as an entry that
does not exist (no leak of other vaults).

Pushes (desktop → extension, no `request_id`): `Locked`, `Unlocked`, `AclChanged`, `Unpaired`.

`PopupSearch` is for the popup page only: the background accepts it only from the popup, never
from a content script (spec §9.3). The desktop cannot tell the two apart; the token is a bearer
token for every message.

## 6. Origin binding and the match rule

### 6.1 The observed origin of a popup fill

Spec §9.2 takes the origin from the `chrome.runtime` sender of a content-script message. A popup
fill has no such message, because the user clicks in the popup. Thus:

- Each content script whose frame has a login form (a visible password field, or a username field
  that the builder's detection accepts) registers its frame with the background, with a message
  that carries no data. The background stores `{tab_id, frame_id, document_id, origin}` from the
  sender (`sender.tab.id`, `sender.frameId`, `sender.documentId`, `sender.origin`). A frame
  registers again when a form appears later (a single-page app), and the background forgets the
  frames of a document that is gone (navigation, tab close).
- When the popup opens, it asks the background for the state of its target tab: the active tab of
  the popup's window. The popup never sends an origin. (Tests open the popup as a page, where the
  active tab is the popup itself; the builder gives tests a way to name the target tab that a web
  page cannot use. The popup page is not a web-accessible resource.)
- The background sends `ListMatching` for each distinct origin of the registered frames, the top
  frame first. A cross-origin iframe is its own origin (spec §9.2): its accounts show under its
  own site name, and its fill goes only to that frame.
- A fill: the popup tells the background which account and which frame. The background sends
  `GetCredential` with that frame's origin. It delivers the answer with
  `chrome.tabs.sendMessage(tab_id, message, {frameId, documentId})`, so that Chrome drops it when
  the frame has a new document (navigation invalidation, spec §9.2). The password goes from the
  background to the frame and never to the popup. The builder verifies the `documentId` option in
  the Chrome version the user runs.
- Origins other than `https:` (and `http:` on localhost, §6.2) are refused in the background and
  again in the desktop.

### 6.2 The match rule (core)

Spec §9.2, made exact (designer's calls where the spec is silent):

- The origin must be `https://host[:port]`, or `http://` with the host `localhost`, `127.0.0.1` or
  `[::1]`. Every other scheme is refused. (Open question Q1, §13: http sites on the LAN.)
- An entry URL is parsed with a URL parser. A URL without a scheme (`github.com`) is read as
  `https://github.com`. A URL that does not parse never matches. Hosts compare in their ASCII
  (IDNA) form, lower case.
- The schemes must be equal.
- Ports: a URL with an explicit port matches only that port; a URL without a port matches only the
  default port of its scheme.
- Hosts: equal, or both have the same registrable domain (eTLD+1) from the public suffix list,
  private section included (so `alice.github.io` does not match `bob.github.io`). An IP address or
  `localhost` matches only itself.
- An entry matches if any of its URLs matches. Only non-deleted Login entries in the client's
  vaults take part.
- The public suffix list comes compiled in (a pinned crate), updated with the dependency updates.

## 7. Flows

### 7.1 Pairing

1. The extension has no token. The popup shows "Connect this browser to p2pass", a name field
   (default "Chrome", designer's call: Chrome has no API for the profile name) and "Connect".
2. The background sends `Pair{kind: "Browser", label}`. If the desktop is locked, the answer is
   `Locked`, and the popup shows the locked state (§7.5).
3. The desktop shows the pairing dialog (§8). Allow → it creates the client with the ticked vaults
   and answers `Paired{client_id, token}`; the extension stores both in `chrome.storage.local`.
   Don't Allow, a closed connection or 2 minutes with no answer (designer's call) → `Denied` and no
   client. A late Allow after the connection closed adds no client.
4. With no vaults ticked, the popup shows "This browser has no vaults. Choose vaults in p2pass,
   Settings, Connected apps." and a button that sends `ShowApp`.

### 7.2 Popup fill

1. The user clicks the toolbar icon or presses the shortcut (designer's call: suggested
   `Command+Shift+L`, changeable in `chrome://extensions/shortcuts`).
2. The popup shows, for the target tab, the accounts of each registered frame's origin (§6.1). With
   no registered frame, it shows only the search.
3. A click on an account (or the arrow keys and Enter) fills the username field and the password
   field of the form in that frame, whichever of the two exist (a multi-step login fills one
   step). The content script sets the values the way a typed value arrives (input and change
   events), so that page frameworks see them. The popup closes after the fill.

### 7.3 Popup search

The query goes to `PopupSearch`. A result whose entry is also in the target tab's matches has a
fill action; any other result shows "Not for this site" and "Open in p2pass" (`OpenEntry`).

### 7.4 Save and update on submit

1. **Capture.** When the user submits a form with a non-empty password field, the content script
   reads the username and the password at that moment and sends them to the background. Submit
   means a form `submit` event, a click on the form's submit button, or Enter in the password
   field. The builder may add other submit signals of single-page apps, with fixtures.
   - One password field: that is the password.
   - Two or three password fields (a change form): the new password is the value of the last field;
     the current password is not used.
   - The username is the field the form marks with `autocomplete="username"`, else the nearest text
     or email field before the first password field, else empty.
2. **Pending save.** The background keeps at most one pending save per tab (the latest wins):
   `{origin from the sender, username, password, time}`, in `chrome.storage.session` (memory
   only, not readable by content scripts, and kept over a service worker restart; the builder
   verifies both points). It is dropped after 10 minutes (designer's call), when the tab closes,
   after Save, Update or Not now, when the desktop sends `Locked`, and when the native port closes
   (the app quit). A capture while the desktop is locked waits for `Unlocked`, then goes to step 3.
3. **Check.** If the desktop is unlocked, the background sends `CheckLogin`. The desktop compares
   against the matching Logins (§6.2), usernames compared case-insensitively after trimming
   whitespace (designer's call):
   - `Known`: a matching entry has the same username and the same password. The background drops
     the pending save. No badge.
   - `Changed`: no `Known`, and one or more matching entries have the same username. `items` lists
     them.
   - `New`: everything else. With an empty username, only `Known` or `New` (designer's call).
   For `Changed`, `New`, and a capture that waits for unlock, the background sets a badge on the
   toolbar icon for that tab.
4. **Prompt.** The popup on that tab shows at the top:
   - `New`: "Save login for *site*?" with the username (editable), the vault list (the vaults of
     this browser; the last vault used in this browser is selected, designer's call), "Save" and
     "Not now". The password is not shown. Save sends `SaveCredential`; the desktop writes a Login
     with title = the origin's host, the username, the password, `urls = [origin]`, no TOTP and no
     notes, in that vault, with `folder = None` (spec §9.1).
   - `Changed`: "Update password for *username*?" with "Update" and "Not now". With more than one
     candidate, the user selects the entry first. Update sends `UpdatePassword`; the desktop
     re-runs the match for that entry and the origin, then writes only the new password. The
     record log keeps the old version.
   - Waits for unlock: "Unlock p2pass to save the login for *site*." and "Unlock p2pass".

### 7.5 Locked, not running, removed

- Locked: the popup shows "p2pass is locked" and "Unlock p2pass" (`ShowApp`). On `Unlocked`, an open
  popup refreshes.
- Not running: the native host starts the app (§4.1). If the port closes with no frame, the popup
  shows "p2pass is not running. Start p2pass, then open this popup again."
- Removed: on `Unpaired`, the extension deletes its token and the popup shows the pairing state.
- The background opens the native port on demand (a popup opens, a capture) and keeps it open;
  after it closes, it opens it again only at the next demand (designer's call: a Chrome start does
  not start p2pass).

## 8. Desktop UI

- **Pairing dialog** (a modal sheet in the main window, brought forward like the join-confirm
  dialog; the window shows and the app activates): title "Connect Chrome?", text "Chrome
  (*label*) wants to connect to p2pass.", the vault checkboxes "Vaults this browser can use" (none
  ticked, designer's call), "Allow" and "Don't Allow". It closes when its request is cancelled,
  its connection closes, or after 2 minutes.
- **Settings, Connected apps** (spec §8): a section in the Settings sheet with one row per browser:
  the label, the vault checkboxes, and "Remove…" with a confirmation ("Remove Chrome (*label*)? It
  must connect again before it can fill."). Locked: the Settings sheet is not reachable (as today).
- **Open in p2pass** (`OpenEntry`): the main window shows, the app activates, and the entry is
  selected in its vault, as a click in the list does.
- **Show app** (`ShowApp`): the main window shows and the app activates, as "Open main window" in
  the menu bar menu does (with the same display and Space rules).

New UI texts follow the desktop's existing text style; snapshot tests cover the dialog and the
Settings section in light and dark.

## 9. Extension

- `apps/extension`: Chrome MV3, TypeScript, no UI framework (designer's call; the spec §9.4 says
  React, but the popup is small, and fewer packages give fewer supply-chain risks). Bundled with
  esbuild (designer's call; spec §11 says Vite, which needs a plugin for three MV3 entry points).
  No runtime npm dependencies; dev dependencies at exact versions with a committed lock file,
  installed with `npm ci --ignore-scripts`.
- The manifest has a `key`, so the extension id is fixed and the host manifest can name it. The
  public key is committed; the private key is not needed for an unpacked extension.
- Permissions: `nativeMessaging`, `storage`; content scripts for `http://*/*` and `https://*/*` in
  all frames. The builder adds a permission only with a reason in the plan.
- The look follows the design canvas ("quiet native", teal accent; the "Extension · Popup" and
  "Extension · Locked" artboards), adapted to the states of §7.
- The popup's state is cleared when it closes and on `Locked` (spec §9.4).

## 10. Testing

- **10.1 Core:** the match rule (each line of §6.2, with tables: subdomain, other domain, private
  suffix, IP, localhost, ports, schemes, IDNA, URL without a scheme, a broken URL, a deleted
  entry); the migration of a version-1 fixture database with data to version 2, data intact; the
  client API; the ACL rows deleted when a vault is left.
- **10.2 Desktop server** (no window; a fake for dialogs): each message's answer; a credential
  listed for `a.example` refused for `b.example` (spec §12); token, kind, ACL and lock refusals;
  `NotFound` for an entry of another vault; malformed, oversize and unknown-field frames close the
  connection; a second `Pair` gets `Busy`; a closed connection closes its dialog, and a late Allow
  adds no client; the pushes; every `CheckLogin` case of §7.4; `SaveCredential` writes the Login of
  §7.4; `UpdatePassword` refuses an entry that does not match the origin.
- **10.3 Native host:** verbatim forwarding both ways; a wrong origin argument exits; an oversize
  frame closes; the app start path (with a seam); the directory mode check.
- **10.4 Extension unit tests:** form detection and the capture rules of §7.4 on fixtures;
  `PopupSearch` refused from a content script; the pending-save rules (expiry, tab close, `Locked`,
  port close, one per tab).
- **10.5 Extension end-to-end** (Playwright, Chromium with the unpacked extension and a mock native
  host that speaks §5): fill in the top frame; fill in a cross-origin iframe reaches only that
  frame; a navigation between the list and the fill drops the fill; save after a submit (badge,
  Save, the mock gets `SaveCredential`); update after a changed password; `Known` sets no badge; the
  locked, not-paired, not-running and removed states. Hints for the builder, to verify: Chromium
  reads `NativeMessagingHosts` inside a custom `--user-data-dir`, so tests need not write to the
  user's real Chrome directory; `--host-resolver-rules` and a test certificate give `https`
  origins such as `a.example`.
- **10.6 Manual** (`docs/testing/extension-manual.md`, new; with the signed app and the user's
  Chrome): the host manifest is written; load unpacked; pairing with vaults; fill on real sites,
  one with a login in an iframe; save; update; locked; p2pass quit, then the host starts it;
  remove the browser.
- `scripts/check.sh` runs the new Rust tests and the extension's type check, unit and end-to-end
  tests. If the Playwright browser is missing, it fails with the install command.
- Done when: the automated tests are green, `scripts/check.sh` passes, and the manual run of 10.6
  passes on the user's Mac.

## 11. Spec and ADR changes (made with the implementation)

- Spec §9.1: `Pair` while locked answers `Locked`; the pairing dialog has the vault checkboxes; the
  native host checks only the directory mode (§4.1).
- Spec §9.2: the popup fill and the frame registration (§6.1); the exact match rule (§6.2).
- Spec §9.3: `Status`, `CheckLogin`, `UpdatePassword`, `OpenEntry`, `ShowApp`; `vault_id` in
  `GetCredential`; Logins only in `PopupSearch` for now; passwords as hex on the wire.
- Spec §9.4: no React; esbuild instead of Vite (§11 layout).
- Spec §13: phase 2 splits into 2a (this design) and 2b (the in-page list, TOTP, passkeys, popup
  copy, the generator in the popup, the CLI).
- ADR 0013 and ADR 0014: dated notes for the popup-first fill and the pairing dialog's checkboxes.
  ADR 0019: a dated note for the split.

## 12. Designer's calls

1. "Open in p2pass" for a search result of another site (§2 G3).
2. No copy from the popup; no `Secret` entries in popup search (§2).
3. No new `Login` field; no `match: Exact`; no `confirm_on_use` for Logins (§2.1).
4. A multi-step login: one fill per step; an empty username in a save from a password page (§2).
5. The native host checks the directory mode, not the server's code signature (§4.1).
6. The host manifest is written only from an `.app` bundle (§4.1).
7. Limits: 16 connections, 8 open requests, one pairing dialog (§4.2).
8. A server module without Slint, tested with a fake (§4.2).
9. Label ≤ 64 bytes (§4.3).
10. Passwords as hex on the wire (§5).
11. `Pair` while locked answers `Locked` (§5).
12. Ports, URLs without a scheme, IDNA, the private suffix section (§6.2).
13. Default label "Chrome"; 2-minute pairing timeout (§7.1).
14. Shortcut `Command+Shift+L` (§7.2).
15. Capture rules, 10-minute pending save, case-insensitive usernames, `Known`/`New` only for an
    empty username, the last used vault (§7.4).
16. The port opens on demand; a Chrome start does not start p2pass (§7.5).
17. No vault ticked by default in the pairing dialog (§8).
18. TypeScript without a UI framework; esbuild (§9).

## 13. Open questions for the user

- Q1. **HTTP sites.** The spec fills only `https:` sites (and `http:` on localhost), because a
  network attacker can read or change an `http:` page. Do you have logins on `http:` sites, for
  example a router or a home server on the LAN, that p2pass must fill?

## 14. Left to the builder

The form detection heuristics, the frame registry's data structure, the popup layout inside the
canvas style, the module and crate layout of the server, the Rust crates for URL parsing and the
public suffix list, the Playwright setup, the badge text, and the exact table shapes of §4.3.
