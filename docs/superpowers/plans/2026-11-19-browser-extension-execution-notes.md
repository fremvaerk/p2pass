# Browser extension (phase 2a) — execution notes (rulings and carry-forward)

Design: `docs/superpowers/specs/2026-11-19-browser-extension-design.md` (approved by the user 2026-11-19, `cc3ef79`). Plan: `docs/superpowers/plans/2026-11-19-browser-extension.md` (`db11955`, interface gaps closed in `83b85cf`). Branch: `main` (no branch, no worktree; the user's standing rule). Range `83b85cf..2a666b4` for Tasks 1–16, then Task 17 (this documentation, `fc741e9`), then the fixes of the final review of the whole branch (`fc741e9..`, section "Final review fixes" below). Executed 2026-11-19/20 subagent-driven: each task had a Claude task review and a Codex review (`codex exec --sandbox read-only`), with findings merged and up to two fix rounds per task (Tasks 2–6, 8–10, 12, 13, 15, 16 had one; Task 14 had two; Tasks 1, 7 and 11 none).

Result at `2a666b4` (Task 16): 146 unit tests and the e2e suite (75 tests, run 4 times in a row) green. After the final review fixes: 153 unit tests and the e2e suite (79 tests, run 2 times in a row) green. `CARGO_INCREMENTAL=0 scripts/check.sh` now also runs the extension's type check, unit tests, build and e2e suite.

| Task | Content | Commits |
|---|---|---|
| 1 | `ipc` framing (`read_frame`, `write_frame`, `MAX_FRAME`, `HexSecret`) | `83b85cf..2c53972` |
| 2 | `Origin` and the match rule (`entry_matches`, public suffix list, strict parse) | `2c53972..de3a1d1` |
| 3 | `clients` tables, schema version 2, `ClientApi`, `ClientsChanged` | `de3a1d1..42266a8` |
| 4 | `ConnectedApi`: list, credential, check, save, password patch, previous password | `42266a8..0c979c1` |
| 5 | desktop socket server: connections, token, pairing, pushes | `0c979c1..05b9ec6` |
| 6 | message handlers, answers check again | `05b9ec6..0a774ed` |
| 7 | extension protocol types, hex, host name, `EXTENSION_ID` | `0a774ed..d9b06a7` |
| 8 | native host (`apps/native-host`), signed in the bundle | `d9b06a7..b5bd882` |
| 9 | host manifest write, pairing dialog, `OpenEntry`, `ShowApp` | `b5bd882..959e588` |
| 10 | Settings › Connected apps | `959e588..1a11cd9` |
| 11 | "Previous password" row in the Login detail | `1a11cd9..4806e43` |
| 12 | extension background: port, API, frame registry, popup actions | `4806e43..82d3058` |
| 13 | content script: detection, fill, capture, page state; Playwright config and fixture server | `82d3058..2248916` |
| 14 | pending saves, success sign, badge, expiry | `2248916..a61678c` |
| 15 | popup UI | `a61678c..a31e7f9` |
| 16 | end-to-end tests with a mock native host | `a31e7f9..2a666b4` |
| 17 | spec amendments, ADR notes, manual test, README, these notes | `2a666b4..fc741e9` |

## Rulings made during execution

Each line: what was decided — why — cost if wrong. Copied from the SDD ledger (git-ignored), in ledger order.

- R1: Task 5 adds `PairingReply::for_test()` behind `test-seams` — Task 9 needs it and Task 5 owns the type — cost if wrong: Task 9 adds it.
- R2: Task 6's truncation test uses 50 Logins with ~40,000-byte usernames — titles are capped at 512 bytes by `NAME_LIMIT`, so titles alone cannot pass 1 MiB — cost if wrong: none, test data only.
- R3: Task 9's `host_manifest.rs` also gets an `extension_id_matches_manifest` test like Task 8 — the id lives in three places and each Rust copy needs its own guard — cost: one small duplicate test.
- R4: `ConnectedApi` also checks that the client kind is `Browser` (reads and the in-transaction write check) — design §4.3 says "has kind `Browser`" and binds over the brief's omission — cost if wrong: one extra column read.
- R5: `previous_password` gives `Ok(None)` when the current version is a tombstone or not a Login — a deleted entry must not show an old password; the design is silent — cost if wrong: none (no row for a deleted entry).
- R6: the `Status` final re-check (Codex Task 5 F1) is deferred to Task 6 — the plan's Task 6 owns "answers check again" — cost if wrong: none, Task 6 implemented it.
- R7: `Status` after a vault leaves the set sends only the vaults still in the set (no `NotFound`) — design §4.2 gives `Status` only `Unpaired` or the locked answer — cost if wrong: the extension shows one fewer vault until `AclChanged` makes it ask again.
- R8: `Refused` for an origin that does not parse (`ListMatching`, `CheckLogin`, `SaveCredential`) and `NotFound` for `Status` on a store error stay — the brief asks for `Refused`, and a store error must not make the extension delete its token — cost if wrong: Task 7 types accept two extra answers.
- R9: `LoginCheck` `Known`/`New` (no items) re-checks only the client and the lock — literal brief text, no vault data in the answer — cost if wrong: none.
- R10: `minimum_chrome_version` stays "106" until a task uses a newer API, then it is raised to that API's first version and stated in the report (`alarms.create` Promise → 111; `toSorted`/`toReversed`/`with` → 110) — superseded by R12 — cost if wrong: a runtime `TypeError` on Chrome 106–110, caught only by e2e on a new Chrome.
- R11: an empty previous password gives no row — design §8 says "as the password row has" and "No row when the core read gives None" and is silent on `Some("")`; the detail already omits empty fields, and a mask over an empty value suggests a value that is not there — cost if wrong: the user does not see that a password was set where none was before (drop two filters and change one test).
- R12: `minimum_chrome_version` "140" — `chrome.storage.local.setAccessLevel(TRUSTED_CONTEXTS)` works for `local` only from Chrome 140 (Chromium branches 7258/7339); the design keeps the token in `storage.local` away from content scripts, and `storage.session` would force a new pairing after each Chrome restart; the user's Chrome is newer than 140 — cost if wrong: Chrome 106–139 cannot install the extension (not the user's case).
- R13: a fill with an empty stored username does not write the username field (Codex F2 rejected) — design §7.2 step 3 fills "whichever of the two exist"; writing "" erases what the user typed; the user sees the username before the submit — cost if wrong: a password-only Login can be submitted with a username already on the page.
- R14: the throttle (not a restarting debounce) for `PageState` stays; "debounce" in the brief reads as "coalesce" — cost if wrong: none (the last state of a burst is still checked).
- R15: the brief's frame model (frames keyed by `documentId`, reset on a new top `documentId`) is replaced — design §7.4 step 2 ("a redirect to a login or error form of another site never reaches `Gone`") is binding and the brief's rule fails it in some report orders — model: a per-tab table of the latest state of each frame keyed by `frameId`, kept always and stored in `storage.session`; a new top document clears non-top entries and broadcasts `ReportPageState` (content answers even if unchanged); content sends `PageState` false on `pagehide` — cost if wrong: one more internal message type and content-script changes in Task 13 files.
- R16: `Captured` fields over 4096 UTF-8 bytes are refused (not cut); `HostPort.request` refuses a frame over 1,048,576 bytes without sending — the global framing rule — cost if wrong: no save prompt for absurd values.
- R17: the changed prompt shows no `Update password for …?` heading while no candidate is chosen and the candidates' usernames differ; after a choice, `Update password for <stored username>?`, with the entry title in the slot when the stored username is empty — the exact text needs a username and design §7.4 selects the entry first — cost if wrong: a prompt with no heading line until the user picks.
- R18: builder's texts `Open p2pass` (no-vaults button, design §7.1 step 4 gives no text), `placeholder="Search"` and the accessible names `Search`, `Username`, `Vault` are approved — cost if wrong: a text change.
- R19: design §7.4 step 3 wins over the Task 14 brief: a decided pending whose check is in flight shows no badge; the badge shows for new/changed, and for waiting only when the check cannot run now (port closed/locked) or ended without an answer — cost if wrong: a pending with a slow check shows its badge only after the answer.
- R20: Chrome clears a tab's badge on navigation; accepted as a v1 limit (pages with a content script re-badge at their next report; the popup still shows the prompt) — cost if wrong: no cue on `chrome://`, PDF, `about:blank` pages.
- R21 (final review A): a content script sends `RegisterFrame`, `PageState` and `Captured` on a `chrome.runtime.connect` port named `p2pass-content`, one port for each message, which the background closes after the message (a close by the content side could drop a message while Chrome starts the worker); a content script's runtime message and a port of the popup, of another name or of an unknown sender are refused — `chrome.runtime.sendMessage` reaches every extension page with an `onMessage` listener, so an open popup received each `Captured` with its passwords (design anti-goal: no password reaches the popup); one port for each message, not one long-lived port, because Chrome sets `port.sender` at the connect, and a long-lived port would keep an old `documentLifecycle` (a `pagehide` report of a removed frame would read `active`, a shown prerendered page `prerender`) — cost if wrong: one channel for each message, as with `sendMessage` before.
- R22 (final review E): the native host starts the `.app` bundle that holds it (`current_exe`, symbolic links resolved, `…/<name>.app/Contents/MacOS/<file>` → `/usr/bin/open -g …/<name>.app`), not the app of bundle id `dk.fremvaerk.p2pass.desktop`; outside that layout it starts nothing (one stderr line, then the connect wait ends with "p2pass does not listen on its socket", as for an app that does not come up) — a start by bundle id could start a development bundle that LaunchServices knows against the user's real data directory, and a newer schema would migrate the real database one way — cost if wrong: a host copied out of its bundle never starts the app (the extension shows "p2pass is not running").

## Spec amendments these rulings make

Recorded as dated paragraphs in `docs/superpowers/specs/2026-08-23-p2pass-design.md` (§8, §9.1–§9.4, §9.7, §10, §11, §13), and as "Amended 2026-11-20 (execution)" notes at the end of the affected sections of the browser extension design.

- §9.1 (R12, R22): `minimum_chrome_version` "140" (base spec); design §6.1 said "at least 106". The host starts the bundle that holds it, not an app by bundle id (also a note in §9.7, whose CLI text said "as the native host does"), and the app writes the host manifest only if its content differs.
- §9.2 (R21): content scripts send on a `p2pass-content` port, one port for each message.
- §9.2 (R13, R16, R8): a fill with an empty stored username does not write the username; `Captured` fields over 4096 bytes are refused; `Refused` for an origin that does not parse.
- §9.3 (R4, R7, R8, R9): the message list with the extra `Refused` / `NotFound` answers; `Status` lists only the vaults still in the set; the `Browser` kind check on reads and writes.
- §9.4 (R15, R19, R20, R18): the success-sign frame model, the badge rules, the popup texts.
- §8 (R5, R11): the "Previous password" row has no row for an empty value, a deleted entry or a non-Login.
- Design §7.4 (R14, R15, R16, R17, R19, R20), §7.2 (R13), §7.1 (R18), §6.1 (R12, R15, R21), §5 (R7, R8, R9, R16), §4.3 (R4, R5), §4.1 (R22), §8 (R11), §9 (the `alarms` permission, R12): notes at the section ends.
- Manifest permissions: `nativeMessaging`, `storage` and `alarms` (the design §9 listed the first two); the alarm expires a pending save after 10 minutes.

## Known residuals (accepted)

- Task 13 (formless login): a Cancel control inside the formless group's container captures; the container's worst case is `body` (no control near the fields → any non-toggle, non-reset formless button captures); a former password field turned into a permanent visible text field still counts. Cost: a capture that the user did not mean, which still needs the success sign and the user's click on Save or Update.
- R20: no badge cue on pages without a content script after a navigation (the popup still shows the prompt).
- Task 8 (accepted in the final review): the frame bytes in the native host's 64 KiB copy buffer and the std stdin/stdout buffers are not zeroized. The token is on disk in the Chrome profile anyway (design §4.1), and the host lives only as long as its port.
- Final review: with the real host, a popup action after p2pass quits or crashes opens the port again, the host starts p2pass again, and the popup shows "p2pass is locked". The e2e mock models "the app does not come back" (`quitOn`), so the suite shows "p2pass is not running" there.
- Task 14 (fixed in the final review, H): a prerendered page that the tab later shows now reports again at `prerenderingchange`; the e2e Chromium does not prerender, so only the content suite (a dispatched event) and manual check X18 cover it.
- Task 16 (real Chrome): an old document's truly late `pagehide` report did not happen in any run; the rule is covered only by unit tests (manual check X17). The save and update in the real toolbar popup are not automated (X15), and the 10-minute expiry needs wall time (X14).
- Task 9: `ld: __eh_frame section too large (max 16MB)` for the debug `p2pass-desktop` binary; not checked whether it is new.

## Deferred minors (for later work)

Core
- Task 2: an entry URL with `://` in its query gets no `https://` prefix, so it never matches; missing test rows (single-label vs dotted origin, trailing-dot origin, IPv6 `to_entry_url`, mixed-case scheme).
- Task 3: `token_is_stored_hashed` checks three columns, not the db and `-wal` files; no test that a failed v1→v2 migration rolls back; the token's hex encode/decode leaves non-zeroized stack copies; one corrupt `clients` row makes `ClientApi::list` fail as a whole; `set_test_hook` doc lacks `clients_after_commit`.
- Task 4: the client-removed race tests remove before the call (a `write_before_store` hook test would prove the in-transaction check); reads give `Unpaired` before `Locked`, writes `Locked` first (untested order); `check_login` holds the store mutex during all candidate decrypts; repeated code in `check_login` closures and the save/update prologue; `connected.rs` is 1211 lines.
- Task 10: the worker's get+set_vaults is not atomic in core and does not recheck the kind (safe: the UI serializes changes).

Desktop server
- Task 5: the pairing tail (`is_waiting` guard, remove-on-failed-ack) has no test that fails when removed; Cancel frees the open-request slot while a started `spawn_blocking` call still runs; `ConnectServer` drop always removes the socket file (could delete a newer server's socket); two concurrent client checks can store an older vault set (missed `AclChanged`); the oversize test also accepts a plain close and nothing tests the `Lagged` path.
- Task 6: no test for the `Unpaired` result of the final check, for core's `more` flag in `PopupSearch`, for the stop after 4 re-checks, the retry panic arm and a data answer behind an `Unpaired` push; `Matches` and `LoginCheck` have no 1 MiB fit (an oversize answer closes the connection); `server.rs` is 848 lines.

Native host and manifest
- Task 8: `main` reads `HOME` before `check_caller`; `check_socket_dir` then connect is not atomic and has no symlink test; any first-connect error triggers the launch (could be only ENOENT/ECONNREFUSED); no test for "app sends a final frame, then closes at once".
- Task 9: the host manifest write is not atomic (`fs::write`, not temp file + rename); no stderr line when `HOME` is unset in the manifest step.

Desktop UI
- Task 9: `open_entry` for the entry being edited drops the typed changes when a folder, search or other vault is shown; under an open sheet it selects the entry behind it; `push_prompt` puts a later Confirm in front of an open Pairing; an event lag closes the pairing dialog and sends `Denied`; no tests for the untick on vault leave, the still-listed filter in `answer_pairing` and a Don't Allow click; the Checkbox elide can elide a generator label in a narrow layout.
- Task 10: `select_settings_section` returns `Vec<Followup>` without `#[must_use]`; accessible names repeat across browsers (add the browser label as a description); a click while a change runs is dropped with no busy sign; `connected_apps_setting()` is a test-only public getter; a test can skip `app.hide()` on `Err`; the `Loading…` constant is in three modules.
- Task 11: (fixed in the final review, G: "Changed never" for a change time ahead of the local clock) a hidden revealed previous password can stay in `UiState.revealed` when the row vanishes without an `updated_at` change; a failed `previous_password` read hides the row with no hint.

Extension background
- Task 7: `parseInbound` refuses a locked `Status` with vaults (stricter than needed); unit tests are not typechecked (no `@types/node`); lib ES2023 + DOM allow APIs newer than the minimum version and DOM globals in the service worker (R10, R12 cover the version).
- Task 12: a port close changes the epoch but does not clear `#refs`; `setToken` failure after `Paired` is silent and keeps the port open; the password deep scan uses `texts.has`, not `includes`; `main.ts` listener has no test; `register` accepts a prerendered or bfcache document as a fill target; the registry keeps closed tabs while the worker lives; `tsconfig` includes DOM for the worker; `api.ts` repeats answer-type checks 9 times; search/fill/openEntry use the newest state, not the caller's tab (two popup contexts can cross).
- Task 14: after `AclChanged` a decided pending keeps its old check result and candidates (Update then gets `NotFound`); a badge with no prompt (ready with no check answer); `api.ts` is 737 lines and `Target` has three roles; each `PageState` writes the full state to `storage.session`; a worker crash between the stored clear and the `ReportPageState` broadcast loses the ask.
- Task 16: (fixed in the final review, D: `Unpaired` while locked showed the locked state) `port.ts` has no request timeout (a `CheckLogin` that never answers keeps the tab without a badge until the port closes).

Content script
- Task 13: no test runs the content script in Chrome's isolated world (add a manifest test that the content entry has no `"world": "MAIN"`); bfcache — send `PageState` again on `pageshow` persisted; two full-document `MutationObserver`s per frame; old content scripts after an extension reload keep their observers (stop when `chrome.runtime.id` is undefined); shadow-root submit buttons make no capture (`composedPath()[0]`); `isVisible` ignores opacity 0, off-screen and clip; `formlessContainer` runs `querySelectorAll` at each ancestor level.
- Task 14: `Captured` does not check `documentLifecycle` (safe in practice: only a trusted click or Enter).

Popup
- Task 15: the popup spec runs under `file://` with `--allow-file-access-from-files`, not under a real extension origin; two look-alike accounts swapped in order move the focus; `actionFocus` is not reset in a `finally`; an empty username and an empty title give `Update password for ?`; a failed Save keeps the focus on Save; a click between `acting=false` and the `loadState` answer can use a stale ref.

Tests
- Task 13: Playwright e2e was not in `scripts/check.sh` (now it is) and `test/` is not typechecked.
- Task 16: the mock models neither `Cancel` nor `Busy`, and differs in small ways (`ShowApp` token null, `CheckLogin` without `current_password`, no own output size check, exact-origin matching); `late_form_fills` uses a fixed 2 s wait; `test/e2e` (~1300 lines) is not typechecked; errors in the stop window are not checked.

## Final review fixes (2026-11-20)

The final review of the whole branch (`83b85cf..fc741e9`, a Claude and a Codex reviewer) found the items below; one fix wave, each with a test that failed before the fix (docs excepted).

- A (Important): content scripts sent `Captured` (with the passwords), `PageState` and `RegisterFrame` with `chrome.runtime.sendMessage`, which Chrome gives to every extension page, an open popup too → R21, a `p2pass-content` port for each message. Tests: the unit tests of the port wiring (`main.test.ts`), the content suite's stand-in for `chrome.runtime.connect` (it fails a test on `sendMessage`, a port of another name, a second message on a port or a close by the content script), the e2e test `popup_page_receives_no_content_message` (a popup page in a tab records its `onMessage` during a real capture: no content message, no password, no `onConnect` listener; the background got the capture) and `capture_after_worker_stop_reaches_new_worker`. Commit `6daf208`.
- B (Important, docs): the manual test (X2, X3, X10, X11, X14, X16, X18, X20) and the README: the toolbar popup closes when p2pass takes the focus; reload the tabs that were open before the extension was loaded; concrete procedures for the worker stop and the storage reads.
- C (Minor): an answer to a request sent before an `Unlocked` push could set `locked` back to true → `HostPort` counts the `Locked`/`Unlocked` pushes, and an answer to a request sent before the latest one does not change `locked`. Commit `a22f718`.
- D (Minor): an `Unpaired` push or answer while the extension last heard "locked" showed the locked state → without a token the state is `locked` only after a `Pair` that got `Locked` (design §7.1 step 2), else `not-paired` (design §7.5); the e2e test now sends `Unpaired` right after `Locked`. Commit `a22f718`.
- E (Minor, safety): the host started the app by bundle id → R22. Commit `af955f5`.
- F (Minor, docs): these notes (§6.1, the Task 17 commit, no Chrome build number), the base spec amendments (§9.3 kind check on reads and writes, §9.1 "if the content differs", a blank line after each inserted paragraph), the residuals above.
- G (Minor): the previous-password line said "Changed never" for a change time ahead of the local clock → the time is clamped to the core clock before `sync_time_text`. Commit `daef8a9`.
- H (Minor): a prerendered page that the tab later shows never reported again → the content script reports at `prerenderingchange`. Commit `a22f718`.

Open finding of the fix wave (not fixed; for the user to decide): a capture is lost when the service worker is stopped at the submit and the page goes to the next page at once. The capture's port (and, before A, the runtime message) starts the worker, but the frame that opened it is gone before the worker runs, and Chrome drops the message. Checked in the e2e Chromium on the builds before and after A: the same loss, and the next page's report arrives. The worker stops after about 30 s with no event, so a login typed more than about 30 s after the page's last report, with no popup use since the Chrome start (an open native port keeps the worker alive), gives no Save question. A single-page login (no navigation) is not affected (`capture_after_worker_stop_reaches_new_worker`). X16 tells the tester to log in within about 20 s.

## Parked in the final review (later work)

Added by the controller after the fix wave's re-review; this section was not reviewed.

- No shared golden fixture ties the three copies of the protocol (`proto.rs` tests, `protocol.test.ts`, `mock-host.mjs`); the final reviewer compared all 11 requests, 17 answers and 4 pushes and found them in agreement.
- A save on an IDN site gets a punycode title (`connected.rs`, `title: origin.host()`); cosmetic.
- Two `NotFound` answers to `Status` (a store error) show the "not running" text while p2pass runs; rare.
- The `prerenderingchange` listener (like `pagehide` and `pageshow`) accepts synthetic events: a page can force extra reports of the real DOM state, never a false one; later: check `document.prerendering` at start or `event.isTrusted`.
- R22 holds while the host manifest names the installed bundle's host: the app rewrites the manifest at each start when it differs, so starting a development bundle once points Chrome at that bundle's host (that bundle already uses the real data directory itself).

## After delivery (2026-11-22)

Changes after the install, from the user's first real use. The icons had no independent review; the open-tabs change had a Codex review.

- Toolbar and extension icons (`4bd6273`): the manifest had none, so Chrome showed a grey placeholder.
- The content script for the open tabs at an install or a reload (`e153500`, design §9 amendment of 2026-11-22): a tab that was open showed every Login as "Not for this site" until the user reloaded it. Codex review: CHANGES NEEDED with three findings.
  - Ruling P1 (Important, accepted as a known limit): Chrome refuses the `allFrames` injection when the top frame is not accessible (verified: an `about:blank` top and a `file:` top both give "Cannot access contents of the page"), so an https login iframe under such a top gets the script only at its next load. A fix needs `webNavigation` (frames listed, injection by document id) — why not now: a possible new install warning for a rare case that a tab reload fixes — cost if wrong: such a frame shows "Not for this site" until a tab reload, as before the fix.
  - Ruling P2 (Minor, parked): each reload leaves the earlier content script's DOM observers and capture listeners in a tab that stays open; they still scan the DOM and read a submitted form, but `connect` fails, so nothing leaves the old world. Fix later: an invalidated copy (`chrome.runtime.id` undefined, or `connect` throws) disconnects its observers and removes its listeners at its next callback (`capture.ts`, `pagestate.ts`) — cost if wrong: CPU in long-lived tabs after many reloads or updates.
  - Fixed (Minor): the e2e reload test now requires the probe answer from the same document, so a tab that loaded again cannot pass it.

## Manual checks for the user (after install)

`docs/testing/extension-manual.md`: X1–X12 (the design §10.6 run) and X13–X20 (what the e2e suite could not automate: `codesign --verify --strict --deep` of the signed bundle with the host inside, the 10-minute expiry, Save and Update in the real toolbar popup, the idle stop of the worker, a late `pagehide`, a prerendered page, no badge on `chrome://`, the pairing kept over a Chrome restart). The pairing dialog in front of Chrome is checked in X3 and X10.

## Delivery order (controller, with the user)

1. The user renews the provisioning profile (design P1).
2. With p2pass quit (`pgrep` first), copy `p2pass.sqlite3` and `p2pass.sqlite3-wal` to `….backup-2026-11-<day>` (design P2; the schema migration is one way).
3. `apps/desktop/bundle/make-app.sh --sign … --profile …`, install to `~/Applications/p2pass.app`, `codesign --verify --deep --strict`.
4. The user starts p2pass, loads `apps/extension/dist` unpacked and runs X1–X20.

## Environment notes

- The Bash tool of the agent has no macOS Local Network access, so LAN checks (X6) run from a normal terminal.
- The e2e suite needs the Playwright Chromium build and its headless shell: `cd apps/extension && npx playwright install chromium` one time. `scripts/check.sh` fails with that command if they are missing.
- The extension's lock file is installed with `npm ci --ignore-scripts`; the dev dependencies are at exact versions.
