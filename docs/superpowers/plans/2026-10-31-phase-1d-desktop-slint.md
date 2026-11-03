# Phase 1D — macOS Desktop App (Slint) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `apps/desktop`, the Slint macOS app with the phase-1 screens of §8, Touch ID unlock through the ADR 0010 Keychain item, and QR + SAS pairing — and run the §13 phase-1 acceptance on two Macs.

**Architecture:** Three layers. `.slint` files hold layout, styling and bindings only. A pure-Rust `controller` (no Slint types) turns `Core` / `Node` calls into view models and is tested against a temp SQLite and the in-memory transport. A thin `bridge` maps view models to Slint structs and wires callbacks. Core calls run on a tokio runtime on its own thread; results return with `slint::Weak::upgrade_in_event_loop` (ADR 0025, prototype pattern).

**Tech Stack:** Slint 1.18.x (`backend-winit`, `renderer-skia`, `accessibility`), slint-build, tokio, `p2pass-core`, `p2pass-net-iroh`, arboard (clipboard), qrcode + rqrr (QR encode / decode), nokhwa (camera, AVFoundation), rfd (open / save panels), objc2 + objc2-foundation + objc2-app-kit + objc2-local-authentication + objc2-core-graphics, security-framework / Security.framework via objc2 (Keychain).

**Spec:** `docs/superpowers/specs/2026-08-23-p2pass-design.md` §4.1 (Biometric cache), §6, §7, §8, §12 (desktop); ADR 0010, 0022, 0023, 0025. Cross-plan API: `docs/superpowers/plans/2026-10-31-phase-1-index.md`. Visual reference: the design canvas named in ADR 0025 ("quiet native": system font, neutral greys, teal accent `#0E7C66` / dark `#3CCBA8`, light and dark follow the OS). Patterns (not code) from branch `feat/slint-prototype`: `prototypes/slint/FINDINGS.md`, `proto/src/main.rs`, `proto/ui/app.slint`.

## Global Constraints

- Rust 1.99.1; package `p2pass-desktop`, `license = "GPL-3.0-or-later"`; conventional commits without AI co-author lines.
- Slint 1.18.x with `renderer-skia` on macOS (ADR 0025); macOS first, Apple Silicon.
- No business logic in `.slint` files: they hold layout, styling and bindings (§8, ADR 0025).
- UIs "never see keys or ciphertext" (§3): the desktop uses only the index API. Secrets from `entry().get()` are one-shot; the UI keeps them only while displayed (§7).
- Lock: the desktop drops all entry state and shows the lock screen (§7). Auto-lock after N minutes idle (default 15), on system sleep, on explicit lock.
- `p2pass-desktop` never enables `p2pass-core` features `test-keystore`, `mem-transport` or `testutil` in a non-test build (check in Task 2).
- Data directory: `$HOME/Library/Application Support/p2pass/` (mode 0700), database `p2pass.sqlite3`; one app instance (file lock `app.lock`).
- Bundle id `dk.fremvaerk.p2pass.desktop` (SQ16); Keychain service for generic passwords `dk.fremvaerk.p2pass.desktop`.
- `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass after every task.

## Review Focus

1. **Lock with a password revealed and an edit form half filled** — lock clears revealed values, the open form and all list models; unlock shows the vault list, not the old form. Test: Task 4 `lock_clears_all_entry_state`.
2. **Unlock with Argon2id at 64 MiB** — the KDF runs off the UI thread; the window keeps painting and the button shows progress. Test: Task 3 `core_calls_run_off_ui_thread`.
3. **A copied password left on the clipboard** — cleared after 90 s, and on lock, but only if the clipboard still holds the value p2pass put there (SQ15). Test: Task 6 `clipboard_cleared_after_90s_and_on_lock_if_unchanged`.
4. **A join request while the user edits an entry or the app is in the background** — the confirm dialog comes to the front and is not lost; a second request queues behind it. Test: Task 9 `join_confirm_preempts_and_queues`.
5. **512-byte names, emoji, right-to-left text in sidebar and list** — text elides, rows keep their height, nothing overlaps. Test: Task 5 snapshot `long_names_elide`.
6. **The user clicks "Don't Allow" on the macOS Local Network alert** — the app still syncs over the internet and shows "LAN sync is blocked by macOS settings" with the System Settings path, not a generic error. Test: Task 5 `lan_blocked_banner_shows_settings_path`; manual D9.
7. **Two devices edited the same item offline** — the item shows the lost-version notice; "Dismiss" or a save clears it. Test: Task 6 `lost_version_notice_dismiss_and_save`.

---

## File Structure

```
apps/desktop/Cargo.toml
apps/desktop/build.rs                       # slint-build
apps/desktop/bundle/Info.plist              # bundle id, NSCameraUsageDescription
apps/desktop/bundle/p2pass.entitlements     # keychain-access-groups (Task 12, fork a)
apps/desktop/bundle/make-app.sh             # cargo build → p2pass.app (+ codesign if an identity is set)
apps/desktop/src/main.rs                    # startup, single instance, window
apps/desktop/src/runtime.rs                 # tokio thread, spawn_ui helper
apps/desktop/src/controller/mod.rs          # AppController<T: Transport>, view models
apps/desktop/src/controller/{lock,vaults,entries,secret,folders,invite,settings}.rs
apps/desktop/src/bridge/mod.rs              # Slint <-> controller wiring
apps/desktop/src/platform/{clipboard,idle,sleep,attention,device_name,camera}.rs
apps/desktop/src/qr.rs                      # encode to slint::Image, decode frames
apps/desktop/ui/app.slint                   # AppWindow: page switch, modals
apps/desktop/ui/theme.slint                 # Theme global (canvas colours)
apps/desktop/ui/widgets/*.slint             # buttons, rows, field rows, size meter
apps/desktop/ui/{onboarding,lock,main,detail,edit,secret_edit,generator,invite,join,join_confirm,settings,dialogs}.slint
apps/desktop/tests/controller.rs            # controller tests (temp SQLite + MemTransport)
apps/desktop/tests/snapshots.rs             # harness = false, Window::take_snapshot
apps/desktop/tests/snapshots/*.png          # goldens
crates/core/src/biometric.rs                # BiometricApi (Task 12)
docs/testing/desktop-manual.md              # §12 manual checklist + §13 acceptance record
```

---

### Task 1: Re-check this plan's Interfaces against the real core and net-iroh API

Read `docs/superpowers/plans/2026-11-02-phase-1b-execution-notes.md` → Carry-forward to plan 1D first (it also points to the 1A carry-forward); fold each item into the owning 1D task.

Read `docs/superpowers/plans/2026-11-03-phase-1c-execution-notes.md` → Carry-forward to plan 1D first; fold each item into the owning 1D task.

**Files:**
- Modify: this plan file, and the index if a signature moved.

- [ ] **Step 1:** Read `crates/core/src/{lib,core,vault,entry,node,invite,join}.rs` public items and `crates/net-iroh/src/lib.rs`.
- [ ] **Step 2:** Compare with every **Interfaces** block below and the index sections "Core API", "`Node` and invites", "Biometric API". List each difference.
- [ ] **Step 3:** Fix this plan (and the index) to match the code, or stop and report to the user if the code breaks the spec. No desktop code in this task.
- [ ] **Step 4:** Confirm in docs.rs / Slint 1.18 docs: `Window::take_snapshot`, `slint::Image::from_rgba8`, `SharedPixelBuffer`, `MenuBar`, `DragArea` / `DropArea` (if absent in 1.18, Task 8 uses the pointer-tracking fallback written there), `Palette.color-scheme`, `TextEdit`, `LineEdit { input-type: password }`.
- [ ] **Step 5: Commit** `git commit -m "docs(plan): align phase 1d interfaces with core"` (only if something changed).

### Task 2: App skeleton, bundle, snapshot harness

**Files:**
- Create: `apps/desktop/Cargo.toml`, `build.rs`, `src/main.rs`, `src/runtime.rs`, `ui/app.slint`, `ui/theme.slint`, `bundle/Info.plist`, `bundle/make-app.sh`, `tests/snapshots.rs`
- Modify: root `Cargo.toml` (`members += "apps/desktop"`), `scripts/check.sh`

**Interfaces:**
- Produces:
  - `slint = { version = "1.18", default-features = false, features = ["std", "compat-1-2", "backend-winit", "renderer-skia", "accessibility"] }`; `build.rs` compiles `ui/app.slint` with style `"cupertino"`.
  - `runtime.rs`: `pub struct Rt { handle: tokio::runtime::Handle }` started on a thread named `p2pass-rt` (multi-thread runtime, 2 workers) after `AppWindow::new()` (prototype finding: `invoke_from_event_loop` needs the backend); `pub fn spawn_ui<R: Send + 'static>(&self, w: slint::Weak<AppWindow>, fut: impl Future<Output = R> + Send + 'static, done: impl FnOnce(AppWindow, R) + Send + 'static)`.
  - `ui/theme.slint`: `export global Theme` with the canvas palette (prototype `Theme` values: `accent` `#0E7C66` / dark `#3CCBA8`, greys, `warning-bg`/`warning-text`), `dark` follows `Palette.color-scheme`.
  - `main.rs`: create the data directory (0700), take `app.lock` with `fs2`/`flock` (second instance: focus the first by `NSRunningApplication` activate and exit 0), open `Core` (`KeyStore::Keychain { service: "dk.fremvaerk.p2pass.desktop" }`, `KdfParams::DESKTOP`, `Clock::System`, `device_name` from `platform::device_name()` = `NSHost.currentHost.localizedName`), show the window.
  - `bundle/make-app.sh [--sign "<identity>"]`: `cargo build --release -p p2pass-desktop`, assemble `target/p2pass.app` with `Info.plist` (`CFBundleIdentifier dk.fremvaerk.p2pass.desktop`, `NSCameraUsageDescription "p2pass uses the camera to scan a vault invite QR code."`, `NSLocalNetworkUsageDescription "p2pass finds and syncs with your other devices on this network."`, `LSMinimumSystemVersion 13.0`; no `NSBonjourServices` — net-iroh does not use the Bonjour APIs — and no multicast entitlement, which macOS does not require (Apple TN3179)); with `--sign "<identity>" --profile <path>`, copy the profile to `Contents/embedded.provisionprofile`, then `codesign --force --options runtime --entitlements bundle/p2pass.entitlements --sign "<identity>"`. `keychain-access-groups` is a restricted entitlement on macOS: without an embedded profile that authorizes it, the app does not launch or gets `errSecMissingEntitlement` (-34018) (Apple TN3125).
  - `tests/snapshots.rs` (`[[test]] harness = false`, runs on the main thread because winit needs it): `fn snapshot(name: &str, setup: impl FnOnce(&AppWindow))` renders at 1100×700, scale 2, light and dark, compares with `tests/snapshots/<name>-{light,dark}.png` (pass if ≥ 99.5 % of pixels differ by ≤ 8 per channel); `P2PASS_UPDATE_SNAPSHOTS=1` rewrites the goldens.
  - `scripts/check.sh` adds: `cargo tree -p p2pass-desktop -e features --edges normal | grep -E 'test-keystore|mem-transport|testutil' && exit 1 || true`.

- [ ] **Step 1: Write the failing test**: snapshot `empty_window` (AppWindow with the default page).
- [ ] **Step 2: Run** `cargo test -p p2pass-desktop --test snapshots` — Expected: FAIL (crate missing).
- [ ] **Step 3: Implement** the files above; create the goldens with `P2PASS_UPDATE_SNAPSHOTS=1` and inspect the PNGs by eye.
- [ ] **Step 4: Run** `scripts/check.sh`, then `apps/desktop/bundle/make-app.sh && open target/p2pass.app` — Expected: PASS; the window opens; `otool -L target/p2pass.app/Contents/MacOS/p2pass-desktop | grep -ci webkit` prints `0`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): Slint app skeleton with Skia renderer and snapshot tests"`

### Task 3: Controller, bridge, threading

**Files:**
- Create: `apps/desktop/src/controller/mod.rs`, `apps/desktop/src/bridge/mod.rs`, `apps/desktop/tests/controller.rs`

**Interfaces:**
- Consumes: `Core`, `Node<T>`, `CoreEvent` (index).
- Produces:

```rust
pub struct AppController<T: Transport> { node: Node<T>, ui: UiState }
pub enum Page { Onboarding, Lock, Main }
pub struct UiState {                        // everything the UI shows; cleared on lock
    pub page: Page,
    pub selected_vault: Option<VaultId>, pub selected_folder: FolderFilter, pub selected_kind: Option<Kind>,
    pub selected_entry: Option<EntryId>, pub query: String,
    pub revealed: Option<(EntryId, String /* field */, zeroize::Zeroizing<String>)>,
    pub edit: Option<EditForm>, pub modals: std::collections::VecDeque<Modal>,
    pub toast: Option<String>, pub busy: bool,
}
impl<T: Transport> AppController<T> {
    pub fn new(node: Node<T>) -> Self;
    pub fn handle_event(&mut self, ev: CoreEvent);          // Locked → clear_entry_state(); JoinConfirm → push modal; …
    pub fn clear_entry_state(&mut self);
}
```

- `bridge::install(app: &AppWindow, ctl: Arc<Mutex<AppController<IrohTransport>>>, rt: &Rt)`: forwards `core.events()` to `handle_event` on the UI thread, re-renders the touched models, and wires each Slint callback to one controller method. Every controller method that calls core runs through `rt.spawn_ui` (core work on `p2pass-rt`, model update on the UI thread).
- `main.rs` starts `IrohTransport::bind(core.transport_secret_key(), IrohConfig { relay: Default, mdns: true, pkarr_dns: true, .. })` and `Node::start` on the runtime; sync runs while locked (ADR 0009).

- [ ] **Step 1: Write the failing tests** (`tests/controller.rs`; `KeyStore::Memory`, `KdfParams::TEST`, `MemNetwork`):

```rust
#[tokio::test] async fn locked_event_clears_entry_state() {}
#[test] fn core_calls_run_off_ui_thread() {
    // a spawn_ui call records std::thread::current().name() inside the future → "p2pass-rt",
    // and inside `done` → the calling thread
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop --test controller`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): controller, bridge and runtime thread"`

### Task 4: Onboarding and lock screen (password)

**Files:**
- Create: `apps/desktop/src/controller/lock.rs`, `apps/desktop/ui/onboarding.slint`, `apps/desktop/ui/lock.slint`

**Interfaces:**
- Produces: `AppController::{setup(pw, confirm), unlock_password(pw), lock()}`; Slint callbacks `setup(string, string)`, `unlock-password(string)`, `lock()`; properties `lock-error`, `busy`.
- Onboarding (§7 First run): master password + confirmation (refuse empty or mismatched, message under the field), then `core.setup`. The Touch ID enrolment offer is added by Task 12. Lock screen: password field (`input-type: password`, reveal button), Return = unlock, "Wrong password" on `WrongPassword`, busy state during Argon2id. Lock = `core.lock()`; the `Locked` event clears state (Task 3).

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn setup_mismatch_is_refused_without_core_call() {}
#[tokio::test] async fn wrong_password_shows_message_and_stays_locked() {}
#[tokio::test] async fn lock_clears_all_entry_state() {
    // unlocked, entry selected, password revealed, edit form open with changes → lock →
    // revealed None, edit None, models empty, page Lock; unlock → page Main, edit None
}
```

Snapshots: `onboarding`, `lock`, `lock-wrong-password`.

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): onboarding and password lock screen"`

### Task 5: Main window — sidebar, list, search, status, banner

**Files:**
- Create: `apps/desktop/src/controller/vaults.rs`, `apps/desktop/ui/main.slint`, `apps/desktop/ui/widgets/*.slint`

**Interfaces:**
- Produces view models: `SidebarRow { key: RowKey, label: String, count: usize, depth: u8 }` with `RowKey::{Vault(VaultId), Folder(VaultId, EntryId), NoFolder(VaultId), Kind(Kind)}`; `EntryRow { vault, id, kind, title, subtitle }` (subtitle = username, `rp_id`, or `Secret` field names); `VaultStatusVm { text: String, warning: bool, show_relay_toggle: bool, allow_relay: bool }`.
- Layout (§8): three panes — sidebar (each vault with its folders and "No folder"; a "Kinds" section filtering the list by kind), entry list, detail. ⌘K focuses search; search spans all vaults and folders (`core.search`). Create vault (name dialog). Per-vault status line: "In sync", "Syncing…", "No other device online", or "*device* reachable only via relay — sync paused" with the toggle "Allow relayed sync (still end-to-end encrypted)" (§2, §8). A warning banner when `quarantine_count > 0`: "Some items in *vault* could not be read on this device." (§8).
- Text elides at the right; titles use `overflow: elide`.
- Warnings added 2026-11-01 (§3.1, §5, §8): a per-vault fork banner when `VaultSummary.forked` is non-empty: "This device identity is in use on two computers. Remove p2pass data on one of them and pair it again." (names the device); a window-level banner while `node.lan_blocked()` / `CoreEvent::LanBlocked { blocked: true }`: "LAN sync is blocked by macOS settings. Allow p2pass in System Settings → Privacy & Security → Local Network." with a button that opens `x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork` (SQ32).

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn sidebar_lists_vaults_folders_and_no_folder() {}
#[tokio::test] async fn fork_banner_names_device() {}
#[tokio::test] async fn lan_blocked_banner_shows_settings_path() {}
#[tokio::test] async fn kind_filter_and_folder_filter_combine() {}
#[tokio::test] async fn search_spans_vaults_and_clears_selection() {}
#[tokio::test] async fn paused_status_names_device_and_shows_toggle() {}
#[tokio::test] async fn quarantine_banner_appears() {}
```

Snapshots: `main-empty`, `main-two-vaults`, `main-paused`, `main-forked`, `main-lan-blocked`, `long_names_elide` (512-byte title, emoji, Arabic text).

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): three-pane main window with search and sync status"`

### Task 6: Detail and edit — Login, SshKey, Card, Identity, Passkey; generator; clipboard; TOTP

**Files:**
- Create: `apps/desktop/src/controller/entries.rs`, `apps/desktop/src/platform/clipboard.rs`, `apps/desktop/ui/{detail,edit,generator}.slint`

**Interfaces:**
- Produces: `DetailVm { title, kind, rows: Vec<FieldRow>, folder_name: Option<String> }`, `FieldRow { label, value: String /* masked "••••••" when concealed */, concealed: bool, copyable: bool, multiline: bool }`; `EditForm` per kind (one struct per kind, fields as `String`); `AppController::{select_entry, reveal(field), hide, copy(field), new_entry(kind), edit_entry, save_edit, cancel_edit, delete_entry, generate(mode)}`.
- Concealed fields (password, cvv, card number, private key, TOTP secret) show only after a click (§8); `reveal` calls `entry().get()` and keeps the value only in `UiState.revealed`; selection change, hide and lock drop it. Copy writes with arboard, starts a 90 s timer, and clears the clipboard then — and on lock — only if it still holds the copied value (SQ15). Login detail shows the current TOTP code and seconds left (`p2pass_core::totp::code`, 1 s `slint::Timer`).
- Passkey (SQ12): detail shows `rp_id`, `rp_name`, `user_name`, created date; edit allows `rp_name` and `user_name`; delete; no "New Passkey" in the new-item menu.
- Lost-version notice (§4.4, §8, SQ27): when `EntrySummary.lost_version`, the detail shows "Another version of this item was saved on another device at the same time. It is stored but not shown." with a "Dismiss" button (`entry().dismiss_lost_versions`); the list row shows a small warning mark.
- Generator panel in the Login edit form: length 4–128 (default 20), lower / upper / digits / symbols, passphrase mode (words 3–20, separator), "Use" fills the password field.
- Edit forms refuse a title over 512 bytes with an inline message (§4.3).

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn crud_login_card_identity_sshkey() {}
#[tokio::test] async fn passkey_edit_limited_and_no_new_passkey() {}
#[tokio::test] async fn reveal_is_one_shot_and_cleared_on_selection_change() {}
#[tokio::test(start_paused = true)] async fn clipboard_cleared_after_90s_and_on_lock_if_unchanged() {
    // uses platform::clipboard::Clipboard::Memory in tests (enum with Arboard | Memory)
}
#[tokio::test] async fn generator_options_map_to_core_mode() {}
#[tokio::test] async fn title_over_512_bytes_refused_in_form() {}
```

Snapshots: `detail-login`, `detail-login-revealed`, `edit-login-generator`, `detail-card`, `detail-identity`, `detail-lost-version`.

Add to the test list: `#[tokio::test] async fn lost_version_notice_dismiss_and_save() {}` (two controllers on a `MemNetwork`, partitioned edits of one Login, heal → notice; Dismiss → gone; new parallel edit → back; save → gone).

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): entry detail and edit, generator, clipboard, TOTP"`

### Task 7: `Secret` detail and edit

**Files:**
- Create: `apps/desktop/src/controller/secret.rs`, `apps/desktop/ui/secret_edit.slint`

**Interfaces:**
- Produces: `SecretForm { title: String, fields: Vec<SecretFieldForm>, notes: String, confirm_on_use: bool, size: usize, limit: usize, errors: Vec<String> }`, `SecretFieldForm { name: String, value: FieldValueForm, concealed: bool }`, `enum FieldValueForm { Text(Zeroizing<String>), Bytes { len: usize, data: Zeroizing<Vec<u8>> } }`; `AppController::{secret_add_field, secret_rename_field, secret_move_field(from, to), secret_remove_field, secret_set_text, secret_load_file(path), secret_save_file(field, path), secret_toggle_concealed, secret_toggle_confirm}`.
- Behaviour (§8, ADR 0023): add, rename, reorder (up / down buttons) and remove fields; each field is multiline text (`TextEdit`) or bytes ("Load from file", `rfd` open panel); concealed or not. The form shows "*size* of 65,536 bytes" from `entry().measure()` after each change (debounced 300 ms) and disables Save above the limit, on an empty or duplicate field name, or a name over 128 bytes, each with a message. Detail: concealed values after a click; a bytes value shows its size and "Save to file" (`rfd` save panel), never the content; text fields have a copy button; the `confirm_on_use` flag is shown.

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn secret_text_and_bytes_roundtrip_via_files() { /* load 20 KiB file, save, save-to-file → identical bytes */ }
#[tokio::test] async fn duplicate_empty_and_long_field_names_block_save() {}
#[tokio::test] async fn size_meter_matches_core_measure_and_blocks_over_limit() {}
#[tokio::test] async fn reorder_and_remove_fields() {}
#[tokio::test] async fn bytes_value_never_rendered_as_text() { /* FieldRow.value == "20,480 bytes" */ }
```

Snapshots: `secret-edit`, `secret-edit-over-limit`, `secret-detail`.

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): Secret entry edit and detail (ADR 0023)"`

### Task 8: Folders and "Move to vault…"

**Files:**
- Create: `apps/desktop/src/controller/folders.rs`, `apps/desktop/ui/dialogs.slint`
- Modify: `apps/desktop/ui/main.slint`, `apps/desktop/ui/edit.slint`

**Interfaces:**
- Produces: `AppController::{create_folder(vault, name), rename_folder, delete_folder, set_entry_folder(entry, Option<EntryId>), move_to_vault_prompt(entry), move_to_vault_confirm(target)}`.
- Sidebar: create / rename / delete a folder (delete confirmation: "Delete folder *name*? Its items move to No folder."). Edit forms have a Folder picker (folders of the entry's vault + "No folder"). Drag an item from the list onto a sidebar folder of the same vault to move it there: use `DragArea`/`DropArea` if Slint 1.18 has them (Task 1 Step 4); otherwise a pointer-tracking `TouchArea` on the row that, on release over a folder row, calls `set_entry_folder`.
- "Move to vault…" is a separate action with its own dialog (§8): "Move *title* to *target vault*? This re-encrypts the item under the other vault's key and changes which devices hold it. After sync, devices that hold only *source vault* normally no longer show the item. Earlier versions stay in *source vault*'s history." Confirm → `entry().move_to_vault`.

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn delete_folder_moves_items_to_no_folder() {}
#[tokio::test] async fn folder_picker_lists_only_same_vault_folders() {}
#[tokio::test] async fn drop_on_folder_moves_entry() {}
#[tokio::test] async fn move_to_vault_needs_confirm_and_selects_new_entry() {}
```

Snapshots: `sidebar-folders`, `move-to-vault-dialog`.

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): folders and move to vault (ADR 0022)"`

### Task 9: Invite, join by string, join confirm, leave, devices

**Files:**
- Create: `apps/desktop/src/controller/invite.rs`, `apps/desktop/src/qr.rs`, `apps/desktop/src/platform/attention.rs`, `apps/desktop/ui/{invite,join,join_confirm,settings}.slint`

**Interfaces:**
- Consumes: `InviteApi::{create, cancel, confirm, accept}`, `JoinSession::{sas, finish}`, `Node::leave`, `VaultApi::{members, set_allow_relay}`, events `JoinConfirm`, `JoinConfirmClosed`, `JoinAdmittedNoAck`.
- Produces: `qr::encode(code: &str) -> slint::Image` (qrcode, alphanumeric mode, error correction M, 8 px modules, quiet zone 4); `enum Modal { JoinConfirm { request, device_name, vault_name, sas }, Info(String), Confirm(..) }`; `AppController::{open_invite(vault), close_invite, join_with_code(code), allow_join(request), decline_join(request), leave_vault(vault)}`.
- Invite sheet (§6, §8): QR + the copyable string + a countdown to the 10-minute expiry; closing the sheet cancels the invite.
- Join sheet: paste field, "Join" → shows "Code: 123 456 — check that the other Mac shows the same code", then waits; outcomes: "Joined *vault*", "Join was rejected", "The other Mac is reachable only via relay — joining needs a direct connection" (`Transport(RelayOnly)`).
- Join-confirm modal, verbatim §6: "*device_name* wants to join *vault name*. Code: **123 456** — does the joining device show the same code? Allow?" with Allow / Decline. It goes in front of any open form (the form stays underneath), a second request queues; `JoinConfirmClosed` removes its modal. When the app is not active: `NSApplication.activateIgnoringOtherApps` + `requestUserAttention(.critical)` (`platform::attention`) — §8 "system notification brings it forward" (SQ24: dock attention, not a `UNUserNotification`, because a notification needs a signed bundle).
- `JoinAdmittedNoAck` → info modal, verbatim: "*device_name* was added to *vault name* but may not have received the key. If it doesn't appear in sync, create a new invite."
- Leave vault: confirm "Leave *vault*? This Mac deletes its copy. Other devices keep the vault." → `node.leave`.
- Settings → Devices: per vault, the member list (`name` or the first 8 hex characters of the `PeerId`, "this Mac" for self).

- [ ] **Step 1: Write the failing tests** (two controllers on one `MemNetwork`):

```rust
#[tokio::test] async fn invite_and_join_by_string_end_to_end() { /* codes equal; allow; joiner lists the vault */ }
#[tokio::test] async fn join_confirm_preempts_and_queues() {}
#[tokio::test] async fn decline_shows_rejected_on_joiner() {}
#[tokio::test] async fn closing_invite_sheet_cancels_invite() {}
#[tokio::test] async fn no_ack_shows_spec_message() {}
#[tokio::test] async fn leave_vault_removes_it_from_sidebar() {}
#[test] fn qr_roundtrips_through_rqrr() { /* encode → rqrr decode of the pixel buffer == code */ }
```

Snapshots: `invite-sheet`, `join-confirm`, `join-waiting`, `settings-devices`.

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): invite, join with SAS confirm, leave, devices"`

### Task 10: Scan the invite QR with the camera

**Files:**
- Create: `apps/desktop/src/platform/camera.rs`
- Modify: `apps/desktop/src/qr.rs`, `apps/desktop/ui/join.slint`

**Interfaces:**
- Produces: `qr::decode(frame: &image::GrayImage) -> Option<String>` (rqrr; returns only strings that start with `P2PASS1:`); `platform::camera::Scanner::start(on_frame: impl Fn(slint::SharedPixelBuffer<Rgb8Pixel>) + Send, on_code: impl FnOnce(String) + Send) -> Result<Scanner>` (nokhwa, AVFoundation backend, 1280×720 or the nearest, ~10 decoded frames per second), `Scanner::stop()`.
- Join sheet "Scan QR": camera preview in an `Image`; the first decoded code fills the field and starts the join; camera stops on success, on cancel and when the sheet closes. If camera access is denied: "Camera access is off. Allow it in System Settings → Privacy & Security → Camera, or paste the code."

- [ ] **Step 1: Write the failing test** `decode_finds_code_in_photo_like_frame` — render a code with `qr::encode`, paste it rotated 7° and scaled into a 1280×720 noisy gray frame, `qr::decode` returns it; a QR with another payload returns `None`.
- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop qr`.
- [ ] **Step 5: Manual check** (bundled app, `make-app.sh`): show an invite on a phone screen photo or the second Mac, scan it; record the result in `docs/testing/desktop-manual.md` item D3.
- [ ] **Step 6: Commit** `git commit -m "feat(desktop): scan invite QR with the camera"`

### Task 11: Auto-lock, sleep, menu bar, settings

**Files:**
- Create: `apps/desktop/src/platform/{idle,sleep}.rs`, `apps/desktop/src/controller/settings.rs`
- Modify: `apps/desktop/ui/{app,settings}.slint`

**Interfaces:**
- Produces: `pub fn should_lock(idle_secs: u64, minutes: u32) -> bool` (`idle_secs >= minutes × 60`, `minutes == 0` = never); `platform::idle::system_idle_secs() -> u64` (`CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateCombinedSessionState, kCGAnyInputEventType)`, SQ17); `platform::sleep::on_will_sleep(f: impl Fn() + Send + 'static)` (`NSWorkspaceWillSleepNotification` observer).
- A 15 s `slint::Timer` checks idle while unlocked; system sleep locks; menu bar (`MenuBar`): p2pass → Lock (⌘L), Settings… (⌘,), Quit (⌘Q); Edit menu with the standard text commands. Settings → General: auto-lock after 1, 5, 15 (default), 30, 60 minutes, or Never (`settings().set_auto_lock_minutes`). "Change master password" (§7): current / new / confirm fields, inline errors (`WrongPassword`, mismatch, empty), busy state during the two Argon2id runs, then `core.change_password`; afterwards, if `biometric().status() != Unavailable` (Task 12), offer re-enrolment (§7 step 4). `AppController::change_password(old, new, confirm)`.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn should_lock_table() { assert!(!should_lock(899, 15)); assert!(should_lock(900, 15)); assert!(!should_lock(u64::MAX, 0)); }
#[tokio::test] async fn auto_lock_setting_persists() {}
#[tokio::test] async fn change_password_then_old_fails_and_reenrol_offered() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Manual check** D5 (idle lock with 1 minute, lid-close lock) in `docs/testing/desktop-manual.md`.
- [ ] **Step 6: Commit** `git commit -m "feat(desktop): auto-lock, sleep lock and menu bar"`

### Task 12: Touch ID through the ADR 0010 Keychain item — **fork on Open decision 1**

**Gate:** Before Step 1, read the user's answer to the index "Open decisions for the user" item 1. (2026-11-01: the user chose (a); the index lists the identity, Team ID and profile path. The free profile expires every 7 days: if `make-app.sh --sign` reports an expired profile, rebuild the temporary Xcode project and use the new profile path.)
- **(a) a signing identity exists**: do all steps.
- **(b) no identity**: do not start this task. Leave it unchecked with the note "blocked on signing identity (index Open decision 1)". The app ships with password unlock (Task 4); `docs/testing/desktop-manual.md` records §13 "lock/unlock with Touch ID" as **not met**. Do not build a substitute (for example an `LAContext` check that gates a key held in memory): it does not meet ADR 0010.

**Files:**
- Create: `crates/core/src/biometric.rs`, `apps/desktop/bundle/p2pass.entitlements`
- Modify: `crates/core/src/{core,keystore,password}.rs`, `crates/core/Cargo.toml` (macOS: objc2, objc2-foundation, objc2-local-authentication, block2, Security via objc2-security or security-framework), `apps/desktop/ui/{onboarding,lock}.slint`, `apps/desktop/src/controller/lock.rs`

**Interfaces:**
- Produces: `BiometricApi::{status, enroll, disable, unlock}`, `BiometricStatus` (index). Internals:

```rust
pub(crate) struct CachePayload { generation: u64, boot_session: u64, local_key: [u8; 32] } // canonical CBOR (1A Task 12)
pub(crate) enum Verdict { Use, DeleteAndRequirePassword }
pub(crate) fn check_cache(p: &CachePayload, key_generation: u64, boot_session: u64) -> Verdict;
pub(crate) fn boot_session() -> u64;   // sysctl kern.boottime (tv_sec * 1_000_000 + tv_usec)
pub(crate) enum Prompt { LocalAuthentication(Retained<LAContext>), #[cfg(test)] Manual(tokio::sync::oneshot::Receiver<bool>) }
```

- Keychain item (§4.1): generic password, service `dk.fremvaerk.p2pass.desktop`, account `biometric-local-key`, `kSecUseDataProtectionKeychain = true`, `kSecAttrAccessGroup = "<TeamID>.dk.fremvaerk.p2pass.desktop"`, access control `SecAccessControlCreateWithFlags(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, kSecAccessControlBiometryCurrentSet)`. `KeyStore`'s `"biometric-local-key"` account maps to this item on macOS; `MemoryKeyStore` keeps the 1A behaviour for tests.
- `unlock()`: one objc2 `LAContext` per attempt (SQ8; no robius-authentication, because `invalidate()` must reach the context that shows the prompt). `evaluatePolicy(DeviceOwnerAuthenticationWithBiometrics, "unlock p2pass")`; the reply runs on a LocalAuthentication queue and completes a oneshot. On success: `SecItemCopyMatching` with `kSecUseAuthenticationContext = ctx` (no second prompt) → payload → `check_cache` with `devices.key_generation` and `boot_session()` → `Use`: unlock with the local key; `DeleteAndRequirePassword`: delete the item, return `BiometricInvalidated`. The future also `select!`s on the core's lock channel: `lock()` calls `ctx.invalidate()` (reply `LAError.appCancel`, -9) and the call returns `BiometricCancelled` (§7, ADR 0025). OS lockout or `errSecItemNotFound` (biometry set changed) → `BiometricInvalidated` → password.
- `enroll()` (needs `Unlocked`): delete any old item, add a new one with the current generation and boot session. `status()`: `Unavailable` if `canEvaluatePolicy` fails or the item cannot be added (`errSecMissingEntitlement` -34018: unsigned build), `Enrolled` if the item exists, else `NotEnrolled`. `change_password` already deletes the item (1A Task 17); the controller then offers re-enrolment.
- UI: onboarding offers "Use Touch ID to unlock" after setup when `status() == NotEnrolled`; the lock screen shows "Unlock with Touch ID" when `Enrolled` and starts it once on app activation; Settings has a Touch ID switch.
- `p2pass.entitlements`: `com.apple.application-identifier = "<TeamID>.dk.fremvaerk.p2pass.desktop"`, `com.apple.developer.team-identifier = "<TeamID>"`, `keychain-access-groups = ["<TeamID>.dk.fremvaerk.p2pass.desktop"]`; `make-app.sh --sign` substitutes the Team ID. The values must match the provisioning profile (the Xcode-generated macOS development profile for `dk.fremvaerk.p2pass.desktop` with the Keychain Sharing capability; a free Personal Team profile can expire after a few days — regenerate it in Xcode).

- [ ] **Step 1: Write the failing core tests** (`biometric.rs`, `Prompt::Manual`, `MemoryKeyStore`):

```rust
#[test] fn check_cache_table() {
    assert!(matches!(check_cache(&p(gen 3, boot 9), 3, 9), Verdict::Use));
    assert!(matches!(check_cache(&p(gen 2, boot 9), 3, 9), Verdict::DeleteAndRequirePassword)); // password changed
    assert!(matches!(check_cache(&p(gen 3, boot 8), 3, 9), Verdict::DeleteAndRequirePassword)); // reboot
}
#[tokio::test] async fn lock_cancels_pending_biometric_unlock() { /* Manual prompt pending; core.lock() → Err(BiometricCancelled) */ }
#[tokio::test] async fn enroll_then_unlock_with_manual_prompt() {}
#[tokio::test] async fn reboot_deletes_item_and_requires_password() {}
```

- [ ] **Step 2: Run** `cargo test -p p2pass-core biometric` — Expected: FAIL; implement; Expected: PASS.
- [ ] **Step 3: Probe the entitlement first.** A 20-line `#[ignore]` test (or `examples/keychain_probe.rs`) run from a bundle signed with `make-app.sh --sign` (Task 2) adds and reads one `biometryCurrentSet` item. Expected: add succeeds (not -34018), read shows the Touch ID prompt. Only then implement the macOS backend (`LocalAuthentication` prompt + Keychain item) and the UI pieces above.
- [ ] **Step 4: Build signed** `apps/desktop/bundle/make-app.sh --sign "Apple Development: <name> (<id>)" --profile <path>.provisionprofile` — Expected: `codesign -d --entitlements - target/p2pass.app` lists the access group, `security cms -D -i target/p2pass.app/Contents/embedded.provisionprofile` shows the same Team ID and bundle id, and the app launches.
- [ ] **Step 5: Manual checks** (record in `docs/testing/desktop-manual.md`, items T1–T6): **T1** enrol → lock → Touch ID unlocks; **T2** Cancel in the prompt → stays locked, password works; **T3** ⌘L (or auto-lock) while the prompt is open → the prompt closes, app locked; **T4** reboot → Touch ID refused, password required, re-enrol offered; **T5** change password → item deleted, re-enrol offered; **T6** add a fingerprint in System Settings → `biometryCurrentSet` invalidates the item → password required.
- [ ] **Step 6: Commit** `git commit -m "feat(desktop): Touch ID unlock via biometry-bound Keychain item (ADR 0010)"`

### Task 13: Phase-1 acceptance on two Macs

**Files:**
- Create / Modify: `docs/testing/desktop-manual.md`

- [ ] **Step 1: Measure and record** (ADR 0025 asks for Skia numbers): release binary size (`stat -f %z`), first-frame time, RSS after 30 s on the main window (`ps -o rss=`).
- [ ] **Step 2: Run the §12 desktop manual checklist** and record pass / fail with date, macOS version and build: D1 Touch ID incl. cancel (Task 12, or "blocked" under fork b); D2 reboot invalidation; D3 QR scan; D4 join-confirm incl. disconnect-after-admit (quit the joiner right after Allow → the no-ack message); D5 auto-lock and sleep; D6 IME — Ukrainian `пароль` and Japanese `ぱすわーど` → Space: composition inline, candidate window near the field; D7 typing, paste, selection, reveal button in the password field; D8 VoiceOver smoke test (lock screen, sidebar, list, detail, Copy / Show buttons, join-confirm dialog; a password field must not be read aloud); D9 Local Network permission on the **signed** app (Terminal runs do not count, TN3179): first launch → the macOS alert names p2pass with the `NSLocalNetworkUsageDescription` text; "Allow" → LAN sync works with the router uplink unplugged; "Don't Allow" → the LAN-blocked banner appears and internet sync still works. Caution: on macOS 27.2 and later, reset the decision with the remove (−) button in System Settings → Privacy & Security → Local Network (TN3179, updated 2026-10-06); on earlier macOS the decision cannot be reset, so test "denied" on a second macOS user account or in a VM; D10 device-key migration (Open decision 2): migrate or restore the device to a second macOS user account or a VM (Migration Assistant or a Time Machine restore); confirm the device key is readable and the `PeerId` is unchanged; if not, the user reconsiders decision 2; D11 forked identity: run the restored copy and the original against one vault → the fork banner appears on the third device and nothing loops in "syncing".
- [ ] **Step 3: Run the index "Phase-1 end-to-end acceptance checklist"** on Macs A and B, every row, incl. internet-direct (B on a phone hotspot), LAN, and relay-only (`scripts/block-udp.sh on` on B). Record each row with its evidence (screenshot path or log line).
- [ ] **Step 4: Run** `scripts/check.sh` — Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "test(desktop): phase 1 acceptance record"`. If any row fails, open a follow-up task in this plan instead of marking phase 1 done.
