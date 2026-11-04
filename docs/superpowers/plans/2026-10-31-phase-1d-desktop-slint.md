# Phase 1D — macOS Desktop App (Slint) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `apps/desktop`, the Slint macOS app with the phase-1 screens of §8, Touch ID unlock through the ADR 0010 Keychain item, and QR + SAS pairing — and run the §13 phase-1 acceptance on two Macs.

**Architecture:** Three layers. `.slint` files hold layout, styling and bindings only. A pure-Rust `controller` (no Slint types) turns `Core` / `Node` calls into view models and is tested against a temp SQLite and the in-memory transport. A thin `bridge` maps view models to Slint structs and wires callbacks. Core calls run on a tokio runtime with its own threads; results return to the UI thread through `slint::invoke_from_event_loop` behind the `UiPost` seam of Task 2 (ADR 0025, prototype pattern; R2).

**Tech Stack:** Slint 1.18.x (`backend-winit`, `renderer-skia`, `accessibility`; tests add `renderer-software` for headless snapshots, Task 2), slint-build, tokio, `p2pass-core`, `p2pass-net-iroh`, arboard (clipboard), qrcode + rqrr (QR encode / decode), nokhwa (camera, AVFoundation), rfd (open / save panels), objc2 + objc2-foundation + objc2-app-kit + objc2-local-authentication + objc2-core-graphics, security-framework / Security.framework via objc2 (Keychain).

**Spec:** `docs/superpowers/specs/2026-08-23-p2pass-design.md` §4.1 (Biometric cache), §6, §7, §8, §12 (desktop); ADR 0010, 0022, 0023, 0025. Cross-plan API: `docs/superpowers/plans/2026-10-31-phase-1-index.md`. Visual reference: the design canvas named in ADR 0025 ("quiet native": system font, neutral greys, teal accent `#0E7C66` / dark `#3CCBA8`, light and dark follow the OS). Patterns (not code) from branch `feat/slint-prototype`: `prototypes/slint/FINDINGS.md`, `proto/src/main.rs`, `proto/ui/app.slint`.

## Global Constraints

- Rust 1.99.1; package `p2pass-desktop`, `license = "GPL-3.0-or-later"`; conventional commits without AI co-author lines.
- Slint 1.18.x with `renderer-skia` on macOS (ADR 0025); macOS first, Apple Silicon.
- No business logic in `.slint` files: they hold layout, styling and bindings (§8, ADR 0025).
- UIs "never see keys or ciphertext" (§3): the desktop uses only the index API. Secrets from `entry().get()` are one-shot; the UI keeps them only while displayed (§7).
- Lock: the desktop drops all entry state and shows the lock screen (§7). Auto-lock after N minutes idle (default 15), on system sleep, on explicit lock.
- `p2pass-desktop` never enables `p2pass-core` features `test-keystore`, `mem-transport` or `testutil` in a non-test build (two guards in Task 2: the `cargo tree` line in `scripts/check.sh`, and `main` refuses to start when `p2pass_desktop::core_api::TEST_FEATURES_ENABLED`, the re-export of the core constant, is true).
- Data directory: `$HOME/Library/Application Support/p2pass/` (mode 0700), database `p2pass.sqlite3`; one app instance (file lock `app.lock`).
- Bundle id `dk.fremvaerk.p2pass.desktop` (SQ16); Keychain service for generic passwords `dk.fremvaerk.p2pass.desktop`.
- `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass after every task.

## Core and net-iroh API as built (Task 1, checked against `3163237`)

Every later task works from these facts. The index sections "Core API" and "`Node` and invites" match the code in names and shapes; the lines below add the import paths and the behaviour that the index does not show.

- **Import paths.** Crate root: `Core, CoreConfig, CoreEvent, LockState, SyncStatus, Sas, JoinRequestId, KdfParams, Clock, EntryApi, EntrySummary, FolderFilter, FolderSummary, VaultApi, VaultSummary, MemberInfo, SettingsApi, Node, InviteApi, InviteTicket, JoinSession, Invite, VaultId, EntryId, PeerId, Error, Result, Transport, TransportError`. Not at the root: `p2pass_core::keystore::{KeyStore, MemoryKeyStore}`; `p2pass_core::model::{Entry, EntryBody, Kind, Login, SshKey, Card, Identity, Passkey, Secret, SecretField, SecretValue, Folder}`; `p2pass_core::generator::{generate, Mode}`; `p2pass_core::totp::code`; `p2pass_core::schema::{NAME_LIMIT /* 512 */, FIELD_NAME_LIMIT /* 128 */}`; `p2pass_core::record::RECORD_LIMIT` (65,536). Tests only: `p2pass_core::transport::mem::{MemNetwork, MemTransport}` (feature `mem-transport`; `MemNetwork::new().transport(core.peer_id())` gives an `Arc<MemTransport>`), `p2pass_core::testutil` (feature `testutil`).
- **Allowlist of core names (§3, 1A carry-forward).** `apps/desktop/src/core_api.rs` is the only file of `apps/desktop/src` that names `p2pass_core`. It re-exports, one name per line, exactly: the crate-root names above, `TEST_FEATURES_ENABLED` (Task 2), `Diagnostics` (Task 4a), `BiometricApi` and `BiometricStatus` (Task 12), `keystore::KeyStore`, the `model` names above, `generator::{generate, Mode}`, `totp::code`, `schema::{NAME_LIMIT, FIELD_NAME_LIMIT}` and `record::RECORD_LIMIT`. Every other file imports from `crate::core_api`. Never in the list: `LocalKey`, `TopicKey`, `VaultKey`, `DeviceIdentity`, `Topic`, `MemoryKeyStore`, and the modules `store`, `crypto`, `codec`, `members`, `identity`, `wire`, `lww`, `failpoint`, `testutil`, `transport`. `KeyStore` is there only to build `CoreConfig`: `main.rs` writes `KeyStore::Keychain { .. }` inside the `CoreConfig` literal and never calls `get`, `put` or `delete`. `scripts/check.sh` enforces this (Task 2). Tests (`apps/desktop/tests`) may use `p2pass_core` directly. Core itself stays as wide as it is (deferred, see Task 1 "Carry-forward with no 1D task").
- **net-iroh.** `IrohTransport::bind(secret: Zeroizing<[u8; 32]>, cfg: IrohConfig) -> anyhow::Result<Arc<IrohTransport>>` (async). `IrohConfig::default()` holds the desktop values: `relay: RelayChoice::Default`, `mdns: true`, `pkarr_dns: true`, `bind_port: None` (ephemeral), `allow_loopback: false`, `direct_upgrade_window` 10 s, `idle_timeout` 30 s, `keep_alive` 5 s, `write_stall` 30 s, `conn_idle_close` 60 s. `IrohTransport::online(&self, timeout: Duration) -> bool` (true when the home relay is connected now; false after `timeout`, and at once with `RelayChoice::Disabled`). `IrohTransport::close(&self)` (async, about 3 s at most). `RelayChoice::{Default, Disabled, Custom(iroh::RelayMap)}`.
- **`Node`.** `Node::start(core: Core, transport: Arc<T>) -> Node<T>` spawns on the current tokio runtime and panics outside one. `Node` is `Clone` and does not give out its transport: keep your own `Arc<IrohTransport>` for `online` and `close`. `Node::shutdown()` stops the node but does not close the transport.
- **Events.** `Core::events()` is a `tokio::sync::broadcast` receiver with capacity 64: on `RecvError::Lagged` the controller recovers as in Task 3 (R14). `ForkDetected` comes without a `VaultsChanged` (`ingest.rs:279`, `sync/session.rs:813`). Order (1A carry-forward): the `QuarantineChanged` and `VaultsChanged` events of unlock processing come before `Unlocked`; `EntriesChanged` can arrive after `Locked`. `VaultsChanged` is also sent on a member change and on `set_allow_relay`; a vault that was left gets no final `SyncStatus` (1B carry-forward).
- **Speed (1A carry-forward).** `entry().list(vault, FolderFilter::All)` takes about 85 ms at 10,000 entries (one lost-version query per row); `core.search(query)` takes about 1 ms. Never call `list` per keystroke.
- **Folders (ADR 0022).** Core has no folder calls: a folder is an `EntryBody::Folder(Folder { name })` entry, written with `entry().save` and removed with `entry().delete`. `EntrySummary.folder` and `Entry.folder` are the raw ids: an id that is not in `entry().folders(vault)` means "No folder" (`entry.rs` `live_folders` / `resolved_folder`). Deleting a folder rewrites no item. Core accepts an empty folder name (`schema.rs` checks only the 512-byte limit); the controller refuses it.
- **Settings.** `settings().set_auto_lock_minutes(m)` accepts 0 to 1,440; 0 = never.
- **Errors the UI shows** (in every task that writes): `OwnHistoryBehind` → "Catching up with your other devices — try again in a moment." (SQ34); `TooLarge { size, limit }` → "This item is too large (*size* of *limit* bytes)."; `Locked` → no message (the `Locked` event shows the lock screen); `Schema(_)` → the form's own inline message (the forms check limits first).
- **`get` errors as built (R11).** `entry().get` opens the newest usable record of the entry (`open_current`, `entry.rs:220-229`). A listed entry with no usable record returns `NotFound`; a damaged newest record falls back to an older usable version, with no sign. `Schema` comes only from a stored wire row that does not decode (`Record::from_wire` in `store/mod.rs:1157`), and `Storage` from a store failure. The UI cannot detect the silent fallback; Task 4a's `damaged_entries` counts processing failures.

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
apps/desktop/src/lib.rs                     # crate root for the tests: modules + slint::include_modules!()
apps/desktop/src/core_api.rs                # the only file that names p2pass_core: allowlisted re-exports (§3)
apps/desktop/src/main.rs                    # startup, single instance, window, quit sequence
apps/desktop/src/runtime.rs                 # tokio runtime, UiPost seam, spawn_ui helper
apps/desktop/src/controller/mod.rs          # AppController<T: Transport>, view models
apps/desktop/src/controller/{lock,vaults,entries,secret,folders,invite,settings}.rs
apps/desktop/src/bridge/mod.rs              # Slint <-> controller wiring
apps/desktop/src/platform/{mod,clipboard,idle,sleep,terminate,attention,device_name,camera}.rs
apps/desktop/src/qr.rs                      # encode to slint::Image, decode frames
apps/desktop/ui/app.slint                   # AppWindow: page switch, modals
apps/desktop/ui/theme.slint                 # Theme global (canvas colours)
apps/desktop/ui/widgets/*.slint             # buttons, rows, field rows, size meter, password_field (Task 4, R8)
apps/desktop/ui/{onboarding,lock,main,detail,edit,secret_edit,generator,invite,join,join_confirm,settings,dialogs}.slint
apps/desktop/tests/controller.rs            # controller tests (temp SQLite + MemTransport)
apps/desktop/tests/snapshots.rs             # harness = false, headless software renderer, Window::take_snapshot
apps/desktop/tests/snapshots/*.png          # goldens
crates/core/src/lib.rs                      # + TEST_FEATURES_ENABLED (Task 2), Diagnostics re-export (Task 4a)
crates/core/src/core.rs                     # + Core::diagnostics (Task 4a), lock-request watch (Task 12)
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

Result (2026-11-04, review fixes the same day): the facts are in "Core and net-iroh API as built" above; each carry-forward item of the 1A, 1B and 1C notes is in the task that owns it, except the items below. Damage diagnostics (1A: `unreadable_vaults`, damaged vaults and entries; 1B: skipped member rows, `index_skipped`) and the missing topic-key item (1B) are in the new Task 4a (R7) and in Task 5.

**Carry-forward with no 1D task** (each: what, why it is not in 1D):

- "`get`/`save` of a damaged entry return `Schema`/`Storage`, not `NotFound`" (1A; R11): not in 1D. Disk damage after ingest is a storage-integrity case; `get` keeps its mapping ("`get` errors as built" above), and Task 4a's `damaged_entries` shows processing failures.
- Recreating a missing topic-key item from the vault key at unlock (1B option; R7): not in phase 1 (no keystore write in the unlock path). Task 4a reports the item as missing; the user leaves and joins the vault again.
- Narrowing core's public surface (1A: `pub mod store`, `KeyStore::get/put/delete`, `DeviceIdentity::to_bytes`, `crypto`, `codec`, `record`, `members`): deferred. net-iroh uses `codec` and `wire` in production code and the tests use `testutil`, `keystore` and `model`; `crates/ffi` (phase 3) will define the outside surface. 1D enforces §3 on its own side with the allowlist (`apps/desktop/src/core_api.rs`) and its `check.sh` guard (Task 2). Ruled R10.
- `RelayChoice::Custom` setting (1C manual L2): deferred. Spec §1 lists "self-hosted relay tooling" as a v1 non-goal and §10 puts the "self-hosted relay guide" and the "strict no-relay mode UI toggle" in later phases. It would also need `iroh::RelayMap` in the desktop and a persisted desktop setting (`SettingsApi` holds only auto-lock). Task 5 shows the reason ("No relay server is reachable …") instead. Ruled R10; surfaced to the user at the 1D finish.
- Persisted `bind_port` (1C): not needed in 1D. The desktop uses `RelayChoice::Default` with pkarr/DNS and mDNS, which find a new port again; a fixed port matters only with `RelayChoice::Disabled`, which 1D does not offer.
- S8 per-stream policy on the accepting side (core `Stream` API change) and final M1 (a stranger holds an open slot; needs a core signal): phase 2 design items.
- Final M4 (a rare false relay-only mark) and the topic-key items left behind by a failed delete on leave (1B): accepted, no UI.
- The `LanBlocked` re-emit after a transport-event lag (1C hardening): later. The desktop reads `node.lan_blocked()` again after a core-event lag (Task 3).
- `sync_now` (1B): no "Sync now" control in 1D.
- `fast-apple-datapath` (iroh default feature, private XNU API): fine for Developer ID; re-check before any App Store build (notarization work after 1D). Task 13 writes this note into `docs/testing/desktop-manual.md`.
- The `yield_now()` re-read against `Syncing` flaps (1C residual): only if L1, L2 or L4 show flaps; L1 and L4 passed on 2026-11-03.
- `VaultApi::create` holds the store mutex across the keychain write (1A): accepted; Task 5 runs `create` off the UI thread.

### Task 2: App skeleton, bundle, snapshot harness

**Files:**
- Create: `apps/desktop/Cargo.toml`, `build.rs`, `src/lib.rs`, `src/core_api.rs`, `src/main.rs`, `src/runtime.rs`, `src/platform/mod.rs`, `src/platform/device_name.rs`, `ui/app.slint`, `ui/theme.slint`, `bundle/Info.plist`, `bundle/make-app.sh`, `tests/snapshots.rs`
- Modify: root `Cargo.toml` (`members += "apps/desktop"`), `scripts/check.sh`, `crates/core/src/lib.rs` (`TEST_FEATURES_ENABLED`)

**Interfaces:**
- Produces:
  - `slint = { version = "1.18", default-features = false, features = ["std", "compat-1-2", "backend-winit", "renderer-skia", "accessibility"] }`; `build.rs` compiles `ui/app.slint` with style `"cupertino"`. `[dev-dependencies]`: `slint = { version = "1.18", default-features = false, features = ["std", "renderer-software"] }` (the snapshot harness; without `default-features = false` the dev entry would turn the default features back on, FemtoVG among them; dev-dependency features reach test builds only, so `make-app.sh` builds without the software renderer), `p2pass-core = { path = "../../crates/core", features = ["mem-transport"] }` (add `testutil` only if a test needs it), `tempfile`, `png`.
  - `src/lib.rs`: the crate root. It declares `core_api`, `controller`, `bridge`, `runtime`, `platform`, `qr` (as later tasks create them) and `slint::include_modules!()`, so `tests/*.rs` can use `AppWindow` and `AppController`. `main.rs` is the thin binary over it.
  - `src/core_api.rs`: the allowlist of "Core and net-iroh API as built" (one `pub use p2pass_core::…;` per name; Tasks 4a and 12 add their names).
  - `runtime.rs` (R2: a dispatch seam, so the controller and its tests have no Slint types):

    ```rust
    pub trait UiPost: Send + Sync + 'static { fn post(&self, f: Box<dyn FnOnce() + Send>); }
    pub struct SlintPost;   // post = slint::invoke_from_event_loop(f); an Err (event loop gone: quitting) drops f
    pub struct Rt { /* tokio::runtime::Runtime, Arc<dyn UiPost> */ }
    impl Rt {
        /// Multi-thread runtime, 2 workers, `thread_name("p2pass-rt")`, `enable_all()`.
        pub fn start(ui: std::sync::Arc<dyn UiPost>) -> Rt;
        pub fn handle(&self) -> &tokio::runtime::Handle;
        /// Start-up (bind) and the quit sequence (Task 3) only; never from another UI callback.
        pub fn block_on<F: Future>(&self, f: F) -> F::Output;
        /// `fut` runs on a `p2pass-rt` worker; `done(result)` runs where `UiPost` puts it (the UI thread).
        pub fn spawn_ui<R: Send + 'static>(&self, fut: impl Future<Output = R> + Send + 'static,
                                           done: impl FnOnce(R) + Send + 'static);
    }
    ```

    The bridge passes a `done` closure that holds a `slint::Weak<AppWindow>` and upgrades it there (it runs on the UI thread). `Rt::start(Arc::new(SlintPost))` runs after `AppWindow::new()` (prototype finding: `invoke_from_event_loop` needs the backend).
  - `ui/theme.slint`: `export global Theme` with the canvas palette (prototype `Theme` values: `accent` `#0E7C66` / dark `#3CCBA8`, greys, `warning-bg`/`warning-text`), `dark` follows `Palette.color-scheme`. `ui/app.slint`: `AppWindow` has `public function set-dark(dark: bool) { Palette.color-scheme = dark ? ColorScheme.dark : ColorScheme.light; }` for the snapshot harness (`Palette.color-scheme` is `in-out` in the cupertino style). The app never calls it: light and dark follow the OS.
  - `crates/core/src/lib.rs` (R6): `pub const TEST_FEATURES_ENABLED: bool = cfg!(any(feature = "test-keystore", feature = "mem-transport", feature = "testutil"));` with a doc line: "true when a test feature is on, also through feature unification (for example `cargo build --workspace --all-targets`)". It cannot be a `compile_error!` in core: the manual checks install `p2pass-node` with `cargo install --path crates/net-iroh --features dev-node`, a release build with `test-keystore` (`docs/testing/net-iroh-manual.md`). It cannot be a compile-time assert in the desktop either: net-iroh's dev-dependency turns on all three features of the one shared `p2pass-core` build (`cargo tree --workspace -e features -i p2pass-core` lists them; with `-e normal,features` it lists none), so `cargo test --workspace` would fail.
  - `main.rs`: first, if `p2pass_desktop::core_api::TEST_FEATURES_ENABLED` (the binary reads the core constant through the lib's allowlist; guard (a) below refuses `p2pass_core` outside `core_api.rs`), print "p2pass-desktop was built with p2pass-core test features (test-keystore, mem-transport or testutil). Build it with `cargo build -p p2pass-desktop`." to stderr and exit 2 (R6; tests never run `main`). Then create the data directory (0700); take `app.lock` with `std::fs::File::try_lock` (stable since Rust 1.89, checked on 1.99.1; no `fs2`) — second instance: focus the first by `NSRunningApplication` activate and exit 0; open `Core` with `CoreConfig { db_path: <data>/p2pass.sqlite3, keystore: KeyStore::Keychain { service: "dk.fremvaerk.p2pass.desktop".into() }, kdf: KdfParams::DESKTOP, clock: Clock::System, device_name: platform::device_name() }` (`device_name()` = `NSHost.currentHost.localizedName`; on an unsigned build `Core::open` can show a keychain prompt before the window); show the window. Task 3 adds the transport, the `Node` and the quit sequence.
  - `bundle/make-app.sh [--sign "<identity>"]`: `cargo build --release -p p2pass-desktop`, assemble `target/p2pass.app` with `Info.plist` (`CFBundleIdentifier dk.fremvaerk.p2pass.desktop`, `NSCameraUsageDescription "p2pass uses the camera to scan a vault invite QR code."`, `NSLocalNetworkUsageDescription "p2pass finds and syncs with your other devices on this network."`, `LSMinimumSystemVersion 13.0`; no `NSBonjourServices` — net-iroh does not use the Bonjour APIs — and no multicast entitlement, which macOS does not require (Apple TN3179)); with `--sign "<identity>" --profile <path>`, copy the profile to `Contents/embedded.provisionprofile`, then `codesign --force --options runtime --entitlements bundle/p2pass.entitlements --sign "<identity>"`. `keychain-access-groups` is a restricted entitlement on macOS: without an embedded profile that authorizes it, the app does not launch or gets `errSecMissingEntitlement` (-34018) (Apple TN3125).
  - `tests/snapshots.rs` (`[[test]] harness = false`: one process sets the Slint platform once, then runs every case in turn; R5): a headless platform, no winit. Reason (Task 1 Step 4): under winit the scale factor is 1 until the window exists (the window is created when shown), and the winit backend needs AppKit on the main thread, so scale-2 goldens would need a shown window. Recipe, public API only: `slint::platform::set_platform(Box::new(Headless))` where `Headless: slint::platform::Platform` returns `slint::platform::software_renderer::MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer)` from `create_window_adapter`; per case `AppWindow::new()`, `app.window().dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor: 2.0 })`, `app.window().set_size(slint::LogicalSize::new(1100.0, 700.0))` (2200×1400 pixels), `setup(&app)`, `app.invoke_set_dark(..)`, `app.show()`, `slint::platform::update_timers_and_animations()`, `app.window().take_snapshot()`. `fn snapshot(name: &str, setup: impl FnOnce(&AppWindow))` does this light and dark and compares with `tests/snapshots/<name>-{light,dark}.png` (pass if ≥ 99.5 % of pixels differ by ≤ 8 per channel); `P2PASS_UPDATE_SNAPSHOTS=1` rewrites the goldens. The goldens show layout, not the Skia pixels of the app: the software renderer draws no `drop-shadow` and clips rounded rectangles as plain rectangles. No `invoke_from_event_loop` here: cases set properties directly. The first run must pass from the Bash tool (no WindowServer needed).
  - `scripts/check.sh` adds: `cargo tree -p p2pass-desktop -e features --edges normal | grep -E 'test-keystore|mem-transport|testutil' && exit 1 || true`, and the §3 allowlist guard: (a) `grep -rln 'p2pass_core' apps/desktop/src | grep -vx 'apps/desktop/src/core_api.rs' && exit 1 || true` (only `core_api.rs` names core); (b) every line of `core_api.rs` that contains `p2pass_core` must be exactly `pub use p2pass_core::<allowed path>;` from the allowlist of "Core and net-iroh API as built", checked by `grep 'p2pass_core' apps/desktop/src/core_api.rs | grep -vxE 'pub use p2pass_core::(<one alternation of the allowed paths>);' && exit 1 || true` (so a `use p2pass_core::store::…;`, a `pub(crate) use`, a brace group, a `*` or a comment that names `p2pass_core` fails; each line holds one name); (c) `grep -rnE 'KeyStore::(get|put|delete)|\.(get|put|delete)\("(device-identity|topic-key|biometric-local-key)' apps/desktop/src && exit 1 || true`.

- [ ] **Step 1: Write the failing test**: snapshot `empty_window` (AppWindow with the default page).
- [ ] **Step 2: Run** `cargo test -p p2pass-desktop --test snapshots` — Expected: FAIL (crate missing).
- [ ] **Step 3: Implement** the files above; create the goldens with `P2PASS_UPDATE_SNAPSHOTS=1` and inspect the PNGs by eye.
- [ ] **Step 4: Run** `scripts/check.sh`, then `apps/desktop/bundle/make-app.sh && open target/p2pass.app` — Expected: PASS; the window opens; `otool -L target/p2pass.app/Contents/MacOS/p2pass-desktop | grep -ci webkit` prints `0`. Then `cargo build --workspace --all-targets && target/debug/p2pass-desktop` — Expected: the test-features message and exit status 2 (the R6 guard).
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): Slint app skeleton with Skia renderer and snapshot tests"`

### Task 3: Controller, bridge, threading

**Files:**
- Create: `apps/desktop/src/controller/mod.rs`, `apps/desktop/src/bridge/mod.rs`, `apps/desktop/src/platform/terminate.rs`, `apps/desktop/tests/controller.rs`
- Modify: `apps/desktop/src/main.rs`, `crates/core/src/core.rs` (doc comment only: the event-order contract of "Core and net-iroh API as built" on `CoreEvent`)

**Interfaces:**
- Consumes: `Core`, `Node<T>`, `CoreEvent` (index); `IrohTransport::{bind, online, close}`, `IrohConfig::default()` (net-iroh).
- Produces (R3: `EditForm` and `Modal` are defined here with the variants later tasks fill, so no task refers forward):

```rust
/// How the controller asks "is the home relay connected?" (IrohTransport::online; tests: always true).
pub type OnlineCheck = std::sync::Arc<dyn Fn(std::time::Duration)
    -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> + Send + Sync>;
pub struct AppController<T: Transport> { node: Node<T>, online: OnlineCheck, epoch: Epoch, pub ui: UiState }
/// The session counter (R13). It changes only in `new_session()`: on `lock()` (Task 4, also from
/// idle and sleep, Task 11), on `CoreEvent::Locked` and on an event lag (R14).
#[derive(Clone, Copy, PartialEq, Eq, Debug)] pub struct Epoch(pub u64);
/// Core work that a `&mut self` method asks for (it cannot call `dispatch` itself: the bridge holds
/// the std `Mutex` guard, which is not reentrant). The bridge runs them with `run_followups` after
/// it drops the guard. Later tasks add variants.
pub enum Followup { ReloadAll, ReloadVaults, ReloadRows(VaultId), ReloadSummary(VaultId), ReloadStatus }
pub enum Page { Onboarding, Lock, Main }
pub struct UiState {                        // everything the UI shows; entry state is cleared on lock
    pub page: Page,
    pub selected_vault: Option<VaultId>, pub selected_folder: FolderFilter, pub selected_kind: Option<Kind>,
    pub selected_entry: Option<EntryId>, pub query: String,
    pub revealed: Option<(EntryId, String /* field */, zeroize::Zeroizing<String>)>,
    pub edit: Option<EditForm>, pub modals: std::collections::VecDeque<Modal>,
    pub toast: Option<String>, pub busy: bool,
    pub relay_online: Option<bool>,         // last OnlineCheck result; None before the first (Task 5)
}
pub struct EditForm { pub vault: VaultId, pub entry: Option<EntryId> /* None = new */,
                      pub folder: Option<EntryId>, pub kind: KindForm }
pub enum KindForm { Login(LoginForm), SshKey(SshKeyForm), Card(CardForm), Identity(IdentityForm),
                    Passkey(PasskeyForm), Secret(SecretForm) }
// Each payload is `#[derive(Default)] pub struct LoginForm {}` here; Task 6 adds the fields of the
// first five, Task 7 those of `SecretForm`. (`VaultId` has no `Default`, so the target sits in `EditForm`.)
pub enum Modal {
    JoinConfirm { request: JoinRequestId, device_name: String, vault_name: String, sas: Sas }, // Task 9
    Info(String),                                                                              // Task 9
    Confirm { text: String, action: ConfirmAction },
}
pub enum ConfirmAction {
    DeleteEntry { vault: VaultId, entry: EntryId },                // Task 6
    DeleteFolder { vault: VaultId, folder: EntryId },              // Task 8
    MoveToVault { from: VaultId, entry: EntryId, to: VaultId },    // Task 8
    LeaveVault(VaultId),                                           // Task 9
}
impl<T: Transport> AppController<T> {
    pub fn new(node: Node<T>, online: OnlineCheck) -> Self;
    pub fn handle_event(&mut self, ev: CoreEvent) -> Vec<Followup>;   // rules below
    pub fn on_events_lagged(&mut self) -> Vec<Followup>;              // R14, rule below
    pub fn clear_entry_state(&mut self);
    /// Every epoch change goes through here (R13, review N1): epoch + 1, `clear_entry_state()`,
    /// `ui.busy = false`, and the lock screen back to idle (field enabled, no error text, no unlock
    /// or Touch ID attempt shown; Tasks 4 and 12 add their fields to this reset). R17: it also
    /// clears the clipboard if it still holds the value p2pass put there. Task 3 has no clipboard
    /// yet, so that step is a hook here; Task 6 fills it.
    fn new_session(&mut self);
    pub fn epoch(&self) -> Epoch;
    /// The one way the UI calls core (R13): captures `epoch()`, runs `fut` on `rt` (`spawn_ui`),
    /// and on the UI thread calls `apply` only if the epoch is still the same. Otherwise the
    /// result is dropped (a secret in it zeroizes on drop) before any model update or effect.
    pub fn dispatch<R: Send + 'static>(this: &std::sync::Arc<std::sync::Mutex<Self>>, rt: &Rt,
        fut: impl Future<Output = R> + Send + 'static, apply: impl FnOnce(&mut Self, R) + Send + 'static);
    /// Runs each followup through `dispatch`. The caller does not hold the guard.
    pub fn run_followups(this: &std::sync::Arc<std::sync::Mutex<Self>>, rt: &Rt, f: Vec<Followup>);
}
```

- Method shape (review N2), for this task and every later one: a controller method that starts core work is an associated function `fn name(this: &Arc<Mutex<Self>>, rt: &Rt, ..)`. It takes the guard, reads what it needs and sets `busy`, drops the guard, then calls `dispatch`. A `&mut self` method never calls `dispatch`; it returns `Vec<Followup>` when it needs core work. The method lists of Tasks 4–12 (`setup`, `unlock_password`, `reveal`, `copy`, `save_edit`, `open_invite`, `change_password`, …) have the first shape; pure state changes (`hide`, `cancel_edit`, `secret_add_field`, …) and `lock()` (Task 4) are `&mut self`.

- `handle_event` rules (event order of "Core and net-iroh API as built"), one line per `CoreEvent` variant; "reload" means a returned `Followup`:
  - `Locked` → `new_session()`: selection, query, revealed value, edit form, list models, every modal (core closes its join dialogs on lock with `JoinConfirmClosed` and burns every invite), `busy` and any unlock in progress go; page `Lock`.
  - `Unlocked` → page `Main` and `Followup::ReloadAll`; do not rely on the `VaultsChanged` / `QuarantineChanged` that unlock processing sent before it.
  - `EntriesChanged` and `QuarantineChanged` while the page is not `Main` → ignored; on `Main` → `ReloadRows(vault)` (Task 5).
  - `VaultsChanged` → `ReloadVaults` (and Settings → Devices, Task 9); drop the status of a vault that is no longer listed.
  - `ForkDetected { vault, .. }` → while not `Main` ignored (the `Unlocked` reload covers it); on `Main` `ReloadSummary(vault)` (core sends no `VaultsChanged` with it), which refreshes the fork banner (Task 5) and the own-identity warning near the edit controls (Task 6).
  - `SyncStatus { vault, status }` → the vault's status line (Task 5). `LanBlocked { blocked }` → the window banner (Task 5).
  - `JoinConfirm` → insert after the last queued `JoinConfirm`, before every other modal; `JoinConfirmClosed { request }` → remove that modal wherever it is; `JoinAdmittedNoAck` → `Modal::Info` with the text of Task 9.
- `on_events_lagged` (R14; the bridge calls it on `RecvError::Lagged`, because a lost `Locked` must not leave entry state on screen): `new_session()`, then `core.lock_state()` picks the page (`NeedsSetup` → `Onboarding`, `Locked` → `Lock`, `Unlocked` → `Main`), then followups for only what that state allows: `ReloadStatus` (`node.lan_blocked()`, `node.sync_status(v)`) always; `ReloadAll` (vault list and rows; Task 5 adds the diagnostics there) only when `Unlocked`.
- `bridge::install(app: &AppWindow, ctl: Arc<Mutex<AppController<IrohTransport>>>, rt: &Rt)`: forwards `core.events()` to `handle_event` on the UI thread (a task on the runtime receives and posts each event), drops the guard, runs the returned followups with `run_followups`, re-renders the touched models, and wires each Slint callback to one controller method. Every core call goes through `AppController::dispatch` (core work on `p2pass-rt`, model update on the UI thread, stale results dropped). The node runs on the runtime threads too (1B carry-forward): during a first sync the store mutex can make a UI call wait, and on an unsigned build a keychain prompt blocks a runtime worker, so UI calls show `busy` and never block the UI thread.
- `main.rs`, in this order (1C carry-forward): `let rt = Rt::start(Arc::new(SlintPost))` after `AppWindow::new()`; `let transport = rt.block_on(IrohTransport::bind(core.transport_secret_key(), IrohConfig::default()))` (an `Arc<IrohTransport>`; on `Err`, print it and exit 1 — phase 1 has no offline mode); `let node = { let _g = rt.handle().enter(); Node::start(core.clone(), Arc::clone(&transport)) }` (`Node::start` panics outside a runtime); `online` = a closure over the `Arc<IrohTransport>` that calls `transport.online(timeout)`. Sync runs while locked (ADR 0009).
- Quit sequence, at most 5 s: `rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), async { node.shutdown().await; transport.close().await }).await })` (the timer is built inside the runtime), `shutdown` then `close`; a drop without `close()` keeps connections about 60 s and iroh logs an error (1C). It runs once (a `std::sync::Once`) on either quit path:
  - the window's close button: `run()` returns and `main` runs it;
  - ⌘Q or Quit in the app menu: Slint builds the macOS app menu with a predefined Quit item (`NSApp terminate:`), and AppKit calls `exit()` after `applicationWillTerminate`, so code after `run()` never runs. `platform::terminate::on_will_terminate(f: impl FnOnce() + 'static)` registers an `NSApplicationWillTerminateNotification` observer on `NSNotificationCenter` (main thread; Task 11's `platform::sleep` uses the same pattern with `NSWorkspace`) that runs the sequence.

- Test shape for every controller test of Tasks 3–12 (review): plain `#[test]` functions over a `TestRig` in `tests/controller.rs`, never `#[tokio::test]` (`dispatch` needs an `Rt`, and an owned tokio `Runtime` must not be dropped inside an async context). The rig: `Rt::start` with a test `UiPost` that sends each closure into a `std::sync::mpsc` channel; cores with `KeyStore::Memory`, `KdfParams::TEST` and a temp dir; one `MemNetwork`; each `Node::start` inside `rt.handle().enter()`; each controller in an `Arc<Mutex<_>>`; the rig plays the bridge (a receiver task per core forwards events; on the test thread `handle_event`, then `run_followups` without the guard); `rig.drain()` runs every posted closure on the test thread; `rig.settle(|ctl| cond, 5 s)` drains until `cond` holds, else the test fails. The test lists below write `#[test] fn` for this shape.

- [ ] **Step 1: Write the failing tests** (`tests/controller.rs`, `TestRig`; the `OnlineCheck` is `let online: OnlineCheck = Arc::new(|_: Duration| -> Pin<Box<dyn Future<Output = bool> + Send>> { Box::pin(async { true }) });`):

```rust
#[test] fn locked_event_clears_entry_state() {}
#[test] fn core_calls_run_off_ui_thread() {
    // Rt::start with a test UiPost that sends each closure into a std::sync::mpsc channel; the test
    // thread receives and runs it (R2). Inside the future std::thread::current().name() is
    // Some("p2pass-rt"); inside `done` it is the test thread's name.
}
#[test] fn stale_completion_after_lock_is_dropped() {
    // R13: test UiPost as above. Unlocked controller; dispatch a call whose `apply` sets `ui.toast`;
    // before draining the channel, handle_event(CoreEvent::Locked); then drain → `apply` did not run
    // (toast None, page Lock).
}
#[test] fn lagged_events_recover_lock_state() {
    // R14: unlocked controller with entry state set; core.lock() but the Locked event is not delivered;
    // on_events_lagged() → epoch changed, entry state cleared, page Lock.
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop --test controller`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): controller, bridge and runtime thread"`

### Task 4: Onboarding and lock screen (password)

**Files:**
- Create: `apps/desktop/src/controller/lock.rs`, `apps/desktop/ui/onboarding.slint`, `apps/desktop/ui/lock.slint`, `apps/desktop/ui/widgets/password_field.slint`, `docs/testing/desktop-manual.md` (item D8a only; later tasks add their items)
- Modify: `apps/desktop/build.rs` (`slint_build::CompilerConfiguration::with_debug_info(true)` when the cargo `PROFILE` is `debug`, for the element search below), `apps/desktop/Cargo.toml` (`[dev-dependencies] i-slint-backend-testing = "=1.18.1"`), `apps/desktop/tests/snapshots.rs`

**Interfaces:**
- Produces: `AppController::{setup(pw, confirm), unlock_password(pw), lock()}`; Slint callbacks `setup(string, string)`, `unlock-password(string)`, `lock()`; properties `lock-error`, `busy`; `export component PasswordField` in `ui/widgets/password_field.slint`.
- `PasswordField` (R8; spec §12 D8 "a password field must not be read aloud"). Do not use the stock cupertino `LineEdit` for a password: it binds `accessible-value <=> text` (`lineedit.slint:15`), and Slint's accesskit adapter gives that value to macOS as the `accessibilityValue` of the `PasswordInput` node (`i-slint-backend-winit accesskit.rs:845-852`, `accesskit_macos node.rs:332`). `PasswordField` wraps a `TextInput { input-type: password; }`, has its own reveal button, and its `accessible-value` never holds the typed text. The mechanism (for example a constant `accessible-value`, and what the adapter's text-run nodes of the inner `TextInput` expose) is Task 4's to choose, with the evidence in the task report. Every password-like field uses it: the lock screen, onboarding, change password (Task 11), and the concealed fields of the edit forms (Tasks 6 and 7).
- Onboarding (§7 First run): master password + confirmation (refuse empty or mismatched, message under the field), then `core.setup`. The Touch ID enrolment offer is added by Task 12. Lock screen: one `PasswordField`, Return = unlock, "Wrong password" on `WrongPassword`, busy state during Argon2id.
- `setup` / `unlock_password` → `Err(Locked)` (a `lock()` came during the Argon2id run; 1A carry-forward): every such `lock()` goes through `AppController::lock()`, which ran `new_session()`, so the completion is dropped by `dispatch` and `lock()` already reset the lock screen (busy off, field enabled, no "Wrong password" text). A `lock()` while locked sends no `Locked` event, so nothing else resets it (review N1).
- Lock = `core.lock()`; the `Locked` event clears state (Task 3). `AppController::lock(&mut self)` is the explicit lock (⌘L / menu Lock, Task 11): `new_session()` first (epoch + 1, entry state, `busy` and the lock-screen state reset; this task adds its lock-screen fields, such as the `lock-error` text, to `new_session()`), then `core.lock()` on the UI thread (it only swaps the core state: no KDF, no SQLite). It always calls `core.lock()`, also while an unlock or a Touch ID prompt (Task 12) is in progress, because the user asked for it (R16). Idle and sleep call it only while unlocked (Task 11).
- Checks of `PasswordField`: automated in `tests/snapshots.rs` (headless platform of Task 2): `i_slint_backend_testing::ElementHandle::find_by_accessible_label(&app, "Master password")`, type `hunter2` into the field, then `accessible_value()` is not `Some("hunter2")` and does not contain it (`search_api.rs:426`, `:638`; descendant search needs the debug info of `build.rs`). The automated check cannot see the macOS tree, so D8a in `docs/testing/desktop-manual.md` is a manual item for the user, run after this task and before Task 5 starts: bundled app, Accessibility Inspector on the lock-screen field with `hunter2` typed → neither its value nor any child shows the text; record the result.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn setup_mismatch_is_refused_without_core_call() {}
#[test] fn wrong_password_shows_message_and_stays_locked() {}
#[test] fn lock_clears_all_entry_state() {
    // unlocked, entry selected, password revealed, edit form open with changes → lock →
    // revealed None, edit None, models empty, page Lock; unlock → page Main, edit None.
    // R3: set `ui.revealed` and `ui.edit` directly through the pub fields of Task 3:
    // EditForm { vault, entry: None, folder: None, kind: KindForm::Login(Default::default()) }
    // (EditForm has no Default). Tasks 6 and 7 build the real reveal and forms.
}
#[test] fn lock_during_unlock_resets_lock_screen() {
    // review N1: setup with a KDF that takes ≥ 1 s, lock; unlock_password(pw) → busy true; lock()
    // (⌘L) while it derives → at once busy false, field enabled, page Lock, no error text, with no
    // Locked event; rig.drain() after the derive ends → the dropped completion changes nothing
}
```

Snapshot-harness check (`tests/snapshots.rs`): `password_field_hides_text_from_accessibility` (above).

Snapshots: `onboarding`, `lock`, `lock-wrong-password`.

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): onboarding and password lock screen"`

### Task 4a: Core diagnostics (R7)

Added by the Task 1 review (1A carry-forward "expose `unreadable_vaults` / damaged-vault diagnostics as a UI warning"; 1B carry-forward "a vault whose topic-key item is missing never syncs … show a diagnostic"). Core work only; Task 5 shows the result.

**Files:**
- Modify: `crates/core/src/core.rs` (`Diagnostics`, `Core::diagnostics`, tests in its test module), `crates/core/src/lib.rs` (re-export `Diagnostics` at the root; rename the existing `pub(crate) struct Diagnostics` of `core.rs` to `ProcessingDiagnostics` so the names do not clash), `crates/core/src/ingest.rs` (doc comments that name the old struct), `apps/desktop/src/core_api.rs` (allowlist: `Diagnostics`), `docs/superpowers/plans/2026-10-31-phase-1-index.md` (Core API block, if this task changes the shape below)

**Interfaces:**
- Produces:

```rust
/// What this device could not read or cannot sync. `Err(Locked)` while locked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diagnostics {
    /// Wrapped key did not unwrap at unlock (`Unlocked::unreadable_vaults`), only vaults still in the store.
    pub unreadable_vaults: Vec<VaultId>,
    /// Record headers did not load in unlock processing (`damaged_vaults` of the processing diagnostics).
    pub damaged_vaults: Vec<VaultId>,
    /// Entries whose processing failed (`damaged_entries.len()`).
    pub damaged_entries: usize,
    /// Index rows skipped at unlock (`Unlocked::index_skipped`) + member rows `Store::members` skipped, all vaults.
    pub skipped_rows: usize,
    /// Vaults whose topic-key item is missing or not 32 bytes (`Core::vault_topic` is `Ok(None)`):
    /// `vault_topics` skips such a vault, so it never syncs. A keystore read error (`Err`) is also
    /// listed here, per vault; note that in `vault_topics` one `Err` aborts the whole list
    /// (`?`, `core.rs:847`), so the scheduler then gets no topics at all until a later read works.
    pub missing_topic_keys: Vec<VaultId>,
}
impl Core { pub fn diagnostics(&self) -> Result<Diagnostics>; }
```

- One keystore read per vault: call it on `Unlocked` and on `VaultsChanged`, off the UI thread. No recreation of a missing topic-key item (R7: no keystore write in the unlock path in phase 1).

- [ ] **Step 1: Write the failing tests** (`core.rs` test module, `MemoryKeyStore`):

```rust
#[test] fn diagnostics_of_a_clean_core_are_empty() {}
#[test] fn diagnostics_need_unlocked() {}                // Err(Locked)
#[test] fn diagnostics_report_a_missing_topic_key() {}   // delete the "topic-key/<vault hex>" item
#[test] fn diagnostics_report_an_unreadable_vault() {}   // damaged wrapped key, as damaged_wrapped_key_skips_only_that_vault
#[test] fn diagnostics_count_skipped_index_and_member_rows() {}
#[test] fn diagnostics_drop_a_left_vault() {}            // unreadable vault, then leave_vault → not listed
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core diagnostics`, then `scripts/check.sh`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): diagnostics for damaged data and missing topic keys"`

### Task 5: Main window — sidebar, list, search, status, banner

**Files:**
- Create: `apps/desktop/src/controller/vaults.rs`, `apps/desktop/ui/main.slint`, `apps/desktop/ui/widgets/*.slint`
- Modify: `apps/desktop/src/main.rs` (the relay poll below)

**Interfaces:**
- Produces view models: `SidebarRow { key: RowKey, label: String, count: usize, depth: u8 }` with `RowKey::{Vault(VaultId), Folder(VaultId, EntryId), NoFolder(VaultId), Kind(Kind)}`; `EntryRow { vault, id, kind, title, subtitle, lost_version: bool }` (subtitle = username, `rp_id`, or `Secret` field names; `lost_version` from `EntrySummary.lost_version`, for the warning mark of Task 6); `VaultStatusVm { text: String, detail: Option<String>, warning: bool, show_relay_toggle: bool, allow_relay: bool }`; `AppController::set_relay_online(online: bool)`.
- Layout (§8): three panes — sidebar (each vault with its folders and "No folder"; a "Kinds" section filtering the list by kind), entry list, detail. ⌘K focuses search; search spans all vaults and folders (`core.search`). Create vault (name dialog; 1 to 512 bytes, `Schema` otherwise; `vault().create` runs off the UI thread). Per-vault status line: "In sync", "Syncing…", "No other device online", or "*device* reachable only via relay — sync paused" with the toggle "Allow relayed sync (still end-to-end encrypted)" (§2, §8). A warning banner when `quarantine_count > 0`: "Some items in *vault* could not be read on this device." (§8).
- Lists and search (1A carry-forward): while the query is not empty, each edit calls `core.search(query)` (about 1 ms). `entry().list(vault, filter)` runs only when the selection changes or on `EntriesChanged { vault }` for the selected vault, never per keystroke (about 85 ms at 10,000 entries). The kind filter applies in the controller to the list result (core has no kind filter). Folder rows and counts come from `entry().folders(vault)`; "No folder" counts `list(vault, FolderFilter::NoFolder)`.
- Text elides at the right; titles use `overflow: elide`.
- Warnings added 2026-11-01 (§3.1, §5, §8): a per-vault fork banner when `VaultSummary.forked` is non-empty: "This device identity is in use on two computers. Remove p2pass data on one of them and pair it again." (names the device); a window-level banner while `node.lan_blocked()` / `CoreEvent::LanBlocked { blocked: true }`: "LAN sync is blocked by macOS settings. Allow p2pass in System Settings → Privacy & Security → Local Network." with a button that opens `x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork` (SQ32).
- Status detail lines (1C carry-forward; `VaultStatusVm.detail`, small text under the status line):
  - `NoPeers` and `relay_online == Some(false)`: "No relay server is reachable from this network, so devices on other networks cannot be found. Devices on this network still sync." (1C manual L2: a carrier DNS hid the n0 relay, and the only sign was `NoPeers`). `relay_online` comes from the `OnlineCheck` of Task 3: `main` calls it with 5 s once after bind, then with 2 s every 60 s on the runtime, and passes the result to `set_relay_online`.
  - `NoPeers` otherwise, for a vault with another member: "If your other device is on, the path to it may be relay-only. A slow first connection can show this instead of 'sync paused'." (1C final M3: a `DirectOnly` connect can outlast core's 30 s wait and end as `Unreachable`.)
  - `Syncing` for more than 2 minutes without a change: "Sync is taking long. On a very slow connection (below about 21 KB/s) sync restarts often." (1C residual: the 30 s write stall with the 1.25 MB stream window.)
- "About sync" sheet (static text, opened from a "?" button next to the status line): relayed sync is off by default and both devices must turn it on (§2, ADR 0002); what the LAN-blocked banner means; the slow-link note; and the accepted limits (1C Known residuals): "Sync can be slow or fail for some devices when more than 4 of your devices share one public IP address, when you share more than 32 vaults with one device, or when more than about 16 devices share one IPv6 network." Also SQ39: "After a device leaves a vault over a relayed path, it can still show as 'reachable only via relay' until a direct path appears."
- Known behaviour for tests and Task 13 (1C manual notes 4 and 5): only the side that dialed shows `Paused`; the other side shows `NoPeers` until its own next dial.
- Device names in `Paused { relay_only }` (`MemberInfo.name`) and in the fork banner come from other devices: untrusted text (1B carry-forward). Show them in a plain `Text` with `overflow: elide`, never as styled text; a name that is `None` shows the first 8 hex characters of the `PeerId`.
- Diagnostics (R7, Task 4a): `handle_event` returns a new `Followup::Diagnostics` on `Unlocked` (with `ReloadAll`) and on `VaultsChanged`, and `on_events_lagged` returns it when unlocked; `run_followups` calls `core.diagnostics()` through `dispatch` (Task 3 method shape). A window warning when `unreadable_vaults`, `damaged_vaults`, `damaged_entries` or `skipped_rows` is not empty or zero: "Some data on this Mac could not be read. Your other devices still hold it." A per-vault warning for each vault in `missing_topic_keys`: "*vault* cannot sync on this Mac: its sync key is missing from the keychain."
- `ForkDetected` (Task 3 rule): the vault's summary reloads, so the fork banner appears without an unlock or a `VaultsChanged`.
- Not in this task: the custom relay setting (deferred, see Task 1 "Carry-forward with no 1D task").

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn sidebar_lists_vaults_folders_and_no_folder() {}
#[test] fn fork_banner_names_device() {}
#[test] fn lan_blocked_banner_shows_settings_path() {}
#[test] fn kind_filter_and_folder_filter_combine() {}
#[test] fn search_spans_vaults_and_clears_selection() {}
#[test] fn paused_status_names_device_and_shows_toggle() {}
#[test] fn quarantine_banner_appears() {}
#[test] fn no_relay_reason_shown_for_no_peers() {} // set_relay_online(false) → the relay detail line
#[test] fn fork_detected_after_window_populated_shows_banner() {}
    // two controllers on a MemNetwork, main window loaded; a fork is detected during sync (ForkDetected,
    // no VaultsChanged) → the fork banner appears
#[test] fn damage_and_missing_sync_key_warnings() {}
    // delete the vault's "topic-key/<hex>" item from the MemoryKeyStore, unlock → the per-vault warning
```

Snapshots: `main-empty`, `main-two-vaults`, `main-paused`, `main-forked`, `main-lan-blocked`, `main-diagnostics`, `long_names_elide` (512-byte title, emoji, Arabic text).

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): three-pane main window with search and sync status"`

### Task 6: Detail and edit — Login, SshKey, Card, Identity, Passkey; generator; clipboard; TOTP

**Files:**
- Create: `apps/desktop/src/controller/entries.rs`, `apps/desktop/src/platform/clipboard.rs`, `apps/desktop/ui/{detail,edit,generator}.slint`

**Interfaces:**
- Produces: `DetailVm { title, kind, rows: Vec<FieldRow>, folder_name: Option<String> }`, `FieldRow { label, value: String /* masked "••••••" when concealed */, concealed: bool, copyable: bool, multiline: bool }`; the fields of `LoginForm`, `SshKeyForm`, `CardForm`, `IdentityForm`, `PasskeyForm` (Task 3 defined them empty; types and conversions below); `AppController::{select_entry, reveal(field), hide, copy(field), new_entry(kind), edit_entry, save_edit, cancel_edit, delete_entry, generate(mode)}`.
- Form fields per kind (`p2pass_core::model`, `model.rs` `Login`, `SshKey`, `Card`, `Identity`, `Passkey`). Concealed values are `Zeroizing<String>` and are edited in the `PasswordField` of Task 4 (R8); the rest are `String`.
  - `LoginForm { title, username, password: Zeroizing<String>, urls: String, totp_secret: Zeroizing<String>, notes }`: `urls` is one URL per line (save: split on newlines, trim, drop empty lines → `Vec<String>`; load: join with `\n`); `totp_secret` empty → `None`, else `Some(..)`.
  - `SshKeyForm { title, private_key_pem: Zeroizing<String>, public_key, comment, confirm_on_use: bool }`.
  - `CardForm { title, holder, number: Zeroizing<String>, expiry, cvv: Zeroizing<String>, notes }`.
  - `IdentityForm { title, first_name, middle_name, last_name, company, address_line1, address_line2, city, region, postal_code, country, phone, email, notes }` (all `String`).
  - `PasskeyForm { rp_name, user_name }` only. Save gets the original entry again with `entry().get` and changes only `rp_name` and `user_name`; `rp_id`, `user_handle`, `credential_id`, `private_key` and `created_at` stay as stored.
  - A new entry is `Entry::new(EntryBody::…)` with `folder` from the form; an edit gets the entry, replaces the body fields and keeps `entry_id`, `folder` (unless the picker of Task 8 changed it) and `created_at`.
- Concealed fields (password, cvv, card number, private key, TOTP secret) show only after a click (§8); `reveal` calls `entry().get()` through `dispatch` (R13: a completion after a lock is dropped, so no value reaches `UiState.revealed`) and keeps the value only in `UiState.revealed`; selection change, hide and lock drop it. Copy also goes through `dispatch` (no clipboard write after a lock); it writes with arboard, starts a timer of `AppController.clipboard_clear_after` (a field Task 6 adds: 90 s, SQ15), and clears the clipboard then — and on lock — only if it still holds the copied value (SQ15). The clear timer does not go through the epoch-guarded `dispatch` (R17): it is `rt.spawn_ui(async move { tokio::time::sleep(clipboard_clear_after).await }, done)` directly, so an epoch bump never cancels a pending clear. The `sleep` is created inside the `async` block, on a `p2pass-rt` worker. Do not pass `tokio::time::sleep(..)` itself as the argument: it is evaluated on the UI thread, outside the tokio runtime, and `tokio::time::sleep` panics there (tokio 1.54.1 `time::sleep`, "Panics"). A copy counter keeps the timer of an older copy from clearing a newer one: `AppController.clipboard_copies: u64` (a field Task 6 adds) goes up by 1 on each clipboard write, and the timer captures the new value `n`. Its `done` holds a clone of the controller `Arc`, takes the guard and calls `clear_clipboard_if_unchanged(Some(n))`, which clears only if `clipboard_copies` is still `n` and the clipboard still holds the copied value. Example with 90 s: copy A at 0 s, copy B at 50 s → A's timer at 90 s leaves B alone; B's timer clears it at 140 s. `new_session()` (Task 3 hook) calls `clear_clipboard_if_unchanged(None)` (no counter check, so it clears at once) on every call: lock, `Locked`, and an event lag while unlocked (which locks nothing). The clear stays conditional everywhere: a clipboard the user changed since the copy is left alone. The edit-form fill of `edit_entry` goes through `dispatch`. Login detail shows the current TOTP code and seconds left (`p2pass_core::totp::code(secret, unix_s) -> Result<(String, u32)>`, 1 s `slint::Timer`).
- `get` errors (R11, "`get` errors as built"): `NotFound` for an entry that is still in the list (no usable record) → reload the list and show "This item could not be read on this device."; `Schema` or `Storage` → the same text. The UI does not try to detect the silent fallback to an older version. `folder_name` resolves `Entry.folder` against `entry().folders(vault)`; an id that is not there shows no folder name.
- Passkey (SQ12): detail shows `rp_id`, `rp_name`, `user_name`, created date; edit allows `rp_name` and `user_name`; delete; no "New Passkey" in the new-item menu.
- Lost-version notice (§4.4, §8, SQ27): when `EntrySummary.lost_version`, the detail shows "Another version of this item was saved on another device at the same time. It is stored but not shown." with a "Dismiss" button (`entry().dismiss_lost_versions`); the list row shows a small warning mark (`EntryRow.lost_version`, Task 5). A save also dismisses (core does it).
- Generator panel in the Login edit form: length 4–128 (default 20), lower / upper / digits / symbols, passphrase mode (words 3–20, separator, capitalize), "Use" fills the password field. `generate` maps to `generator::Mode::Chars { length, lower, upper, digits, symbols }` or `Mode::Passphrase { words, separator, capitalize }`; core returns `Schema` for a bad length, word count or an empty set selection.
- Edit forms refuse a title over 512 bytes (`schema::NAME_LIMIT`) with an inline message (§4.3). Save errors as in "Core and net-iroh API as built" (`TooLarge`, `OwnHistoryBehind`, `Locked`). Delete asks first (`Modal::Confirm` with `ConfirmAction::DeleteEntry`; R12: a delete syncs to every device and v1 has no restore UI).
- Own device identity forked (1B carry-forward, SQ40): local writes still succeed but never sync. When the entry's `VaultSummary.forked` holds a member with `is_self`, the edit form shows above Save: "Changes saved on this Mac do not sync while its device identity is in use on two computers."

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn crud_login_card_identity_sshkey() {}
#[test] fn passkey_edit_limited_and_no_new_passkey() {}
#[test] fn passkey_save_keeps_binary_fields_and_created_at() {}
    // a Passkey saved through core with user_handle, credential_id, private_key bytes and created_at;
    // edit rp_name and user_name in the form, save → get: the three byte fields, rp_id and created_at are unchanged
#[test] fn login_urls_one_per_line_and_empty_totp_is_none() {}
#[test] fn reveal_is_one_shot_and_cleared_on_selection_change() {}
#[test] fn clipboard_cleared_after_90s_and_on_lock_if_unchanged() {
    // uses platform::clipboard::Clipboard::Memory in tests (enum with Arboard | Memory); the test sets
    // clipboard_clear_after to 300 ms and waits with rig.settle (real time; no paused tokio clock in the rig)
}
#[test] fn clipboard_cleared_after_lag_while_unlocked() {
    // R17: copy → on_events_lagged() while Unlocked (no lock) → the clipboard is cleared, by new_session();
    // copy again → on_events_lagged() → after clipboard_clear_after the clipboard is empty and the timer of
    // the first copy, which no epoch bump cancels, ran without error; a clipboard the test changed before
    // the lag is left alone
}
#[test] fn clipboard_timer_of_older_copy_does_not_clear_newer_copy() {
    // review round 4: clipboard_clear_after = 1 s; copy field A and rig.drain() (the write and the timer start
    // in `apply`), 500 ms later copy field B and rig.drain() (the copy counter is 2); std::thread::sleep until
    // 1.25 s after A's drain, then rig.drain() runs A's `done` → B is still on the clipboard; rig.settle → empty
}
#[test] fn generator_options_map_to_core_mode() {}
#[test] fn title_over_512_bytes_refused_in_form() {}
```

Snapshots: `detail-login`, `detail-login-revealed`, `edit-login-generator`, `detail-card`, `detail-identity`, `detail-lost-version`.

Add to the test list: `#[test] fn lost_version_notice_dismiss_and_save() {}` (two controllers on a `MemNetwork`, partitioned edits of one Login, heal → notice; Dismiss → gone; new parallel edit → back; save → gone).

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): entry detail and edit, generator, clipboard, TOTP"`

### Task 7: `Secret` detail and edit

**Files:**
- Create: `apps/desktop/src/controller/secret.rs`, `apps/desktop/ui/secret_edit.slint`

**Interfaces:**
- Produces: the fields of `SecretForm`, the `KindForm::Secret` payload that Task 3 defined empty (R3): `SecretForm { title: String, fields: Vec<SecretFieldForm>, notes: String, confirm_on_use: bool, size: usize, limit: usize, errors: Vec<String> }` (`limit` = `record::RECORD_LIMIT`; field names at most `schema::FIELD_NAME_LIMIT` bytes; core types `model::{Secret, SecretField, SecretValue::{Text, Bytes}}`), `SecretFieldForm { name: String, value: FieldValueForm, concealed: bool }`, `enum FieldValueForm { Text(Zeroizing<String>), Bytes { len: usize, data: Zeroizing<Vec<u8>> } }`; `AppController::{secret_add_field, secret_rename_field, secret_move_field(from, to), secret_remove_field, secret_set_text, secret_load_file(path), secret_save_file(field, path), secret_toggle_concealed, secret_toggle_confirm}`.
- Behaviour (§8, ADR 0023): add, rename, reorder (up / down buttons) and remove fields; each field is multiline text (`TextEdit`) or bytes ("Load from file", `rfd` open panel); concealed or not. A concealed text field is edited in the `PasswordField` of Task 4 (R8) until the user clicks "Show"; then it is the multiline `TextEdit` (the cupertino `TextEdit` also binds `accessible-value <=> text`, `textedit.slint:91`, so a shown value is exposed like any shown text). The form shows "*size* of 65,536 bytes" from `entry().measure()` after each change (debounced 300 ms) and disables Save above the limit, on an empty or duplicate field name, or a name over 128 bytes, each with a message. Detail: concealed values after a click; a bytes value shows its size and "Save to file" (`rfd` save panel), never the content; text fields have a copy button; the `confirm_on_use` flag is shown.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn secret_text_and_bytes_roundtrip_via_files() { /* load 20 KiB file, save, save-to-file → identical bytes */ }
#[test] fn duplicate_empty_and_long_field_names_block_save() {}
#[test] fn size_meter_matches_core_measure_and_blocks_over_limit() {}
#[test] fn reorder_and_remove_fields() {}
#[test] fn bytes_value_never_rendered_as_text() { /* FieldRow.value == "20,480 bytes" */ }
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
- Core has no folder calls (see "Core and net-iroh API as built"): `create_folder` = `entry().save(vault, &Entry::new(EntryBody::Folder(Folder { name })))`; `rename_folder` = `get` → change `name` → `save`; `delete_folder` = `entry().delete(vault, folder)` (items are not rewritten; they show under "No folder" at list time, ADR 0022); `set_entry_folder` = `get` → set `entry.folder` → `save` (a new record). Folder names: 1 to 512 bytes; core accepts an empty name (`schema.rs` checks only the limit), so the controller refuses an empty one with "Enter a folder name." before any core call.
- Sidebar: create / rename / delete a folder (delete confirmation, `ConfirmAction::DeleteFolder`: "Delete folder *name*? Its items move to No folder."). Edit forms have a Folder picker (`entry().folders(vault)` of the entry's vault + "No folder"; an `Entry.folder` that is not in that list shows as "No folder"). Drag an item from the list onto a sidebar folder of the same vault to move it there with `DragArea` / `DropArea` (in Slint 1.18.1; winit has no native drag, so Slint runs the in-window drag). Pattern from `slint-1.18.1/tests/native_drag.rs`: the row has `DragArea { allow-move: true; data: root.entry-drag-data(index); }` with `pure callback entry-drag-data(int) -> data-transfer` (Rust: `slint::DataTransfer::from(SharedString::from("<vault hex>:<entry hex>"))`); the folder row has `DropArea { can-drop(e) => { root.can-drop-entry(e.data, index) ? DragAction.move : DragAction.none } dropped(e) => { root.drop-entry(e.data, index); return e.proposed-action; } }`; Rust reads `data.plain_text()`, refuses a folder of another vault in `can-drop-entry`, and calls `set_entry_folder` in `drop-entry`.
- "Move to vault…" is a separate action with its own dialog (§8), `ConfirmAction::MoveToVault`: "Move *title* to *target vault*? This re-encrypts the item under the other vault's key and changes which devices hold it. After sync, devices that hold only *source vault* normally no longer show the item. Earlier versions stay in *source vault*'s history." Confirm → `entry().move_to_vault(from, entry, to)`, which returns the new id (select it). Core refuses a folder (`Schema`), so a folder has no "Move to vault…".

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn delete_folder_moves_items_to_no_folder() {}
#[test] fn folder_picker_lists_only_same_vault_folders() {}
#[test] fn drop_on_folder_moves_entry() {}
#[test] fn move_to_vault_needs_confirm_and_selects_new_entry() {}
```

Snapshots: `sidebar-folders`, `move-to-vault-dialog`.

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-desktop`.
- [ ] **Step 5: Commit** `git commit -m "feat(desktop): folders and move to vault (ADR 0022)"`

### Task 9: Invite, join by string, join confirm, leave, devices

**Files:**
- Create: `apps/desktop/src/controller/invite.rs`, `apps/desktop/src/qr.rs`, `apps/desktop/src/platform/attention.rs`, `apps/desktop/ui/{invite,join,join_confirm,settings}.slint`
- Modify: `apps/desktop/src/main.rs` (the quit sequence first drops every `JoinConfirm` modal)

**Interfaces:**
- Consumes: `InviteApi::{create, cancel, confirm, accept}`, `JoinSession::{sas, vault_id, finish}`, `Node::leave`, `VaultApi::{members, set_allow_relay}`, events `JoinConfirm`, `JoinConfirmClosed`, `JoinAdmittedNoAck`, `VaultsChanged`; `OnlineCheck` (Task 3).
- Produces: `qr::encode(code: &str) -> slint::Image` (qrcode, alphanumeric mode, error correction M, 8 px modules, quiet zone 4; pixels into a `slint::SharedPixelBuffer<Rgba8Pixel>`, then `slint::Image::from_rgba8`; build the image on the UI thread); the handling of `Modal::{JoinConfirm, Info}` and `ConfirmAction::LeaveVault` (Task 3 defined them); `AppController::{open_invite(vault), close_invite, join_with_code(code), allow_join(request), decline_join(request), leave_vault(vault)}`.
- Invite sheet (§6, §8): QR + the copyable string + a countdown to the 10-minute expiry; closing the sheet cancels the invite (`invite().cancel(&ticket)`). `open_invite` first awaits `(online)(2 s)` and then calls `invite().create(vault)` (1C carry-forward: right after bind `addr_hints()` has no relay URL, so an invite made in the first seconds holds direct addresses only; keep the wait short, because on a LAN without internet it always runs out; with `RelayChoice::Disabled` `online` returns false at once, so there is no wait; the result of `online` does not block the invite). Countdown from `InviteTicket.expires_at` (the inviter's wall clock in ms, advisory; the node's own 10-minute timer decides). `create` errors: `Locked` → nothing; `NotFound` → "This vault cannot be shared from this Mac."; `Transport(Closed)` (after shutdown) → nothing. On `Locked` the sheet closes (core burns every pending invite on lock).
- Join sheet: paste field, "Join" → `invite().accept(code)` → shows "Code: 123 456 — check that the other Mac shows the same code" (`JoinSession::sas()`, `Display` gives "123 456"), then awaits `finish()`. Outcomes, each core result to one text:
  - `accept` → `Err(Schema(_))` (not an invite): "This is not a p2pass invite code."
  - `accept` → `Err(JoinRejected)` (an invite of this Mac); `finish` → `Err(JoinRejected)` (decline, the 2 min 30 s wait, an offer that does not check, a failed install): "Join was rejected"
  - `accept` or `finish` → `Err(Transport(RelayOnly))`: "The other Mac is reachable only via relay — joining needs a direct connection"
  - `accept` → `Err(Transport(Unreachable | Timeout | Closed | Other(_)))`: "Could not reach the other Mac. Keep its invite open and try again."
  - `finish` → `Err(Transport(_))` other than `RelayOnly`: "The connection to the other Mac was lost. Create a new invite and try again."
  - `finish` → `Ok(vault)`: "Joined *vault*" (name from `vault().list()`).
  - `Err(Locked)`, or any result that arrives after `Locked`: no text (the lock clears the sheet). A vault that was installed just before the lock shows after unlock (1B final M7).
  - Any other error: "Join failed. Try again with a new invite."
- Join-confirm modal, verbatim §6: "*device_name* wants to join *vault name*. Code: **123 456** — does the joining device show the same code? Allow?" with Allow / Decline (`invite().confirm(request, allow)`). It goes in front of any open form (the form stays underneath), a second request queues behind the first (Task 3 order rule); `JoinConfirmClosed` removes its modal. Every name that comes from another device is untrusted text (1B carry-forward; core strips control and bidi characters and cuts it at 512 bytes): the `device_name` of this modal and of `JoinAdmittedNoAck`, and `MemberInfo.name` in Settings → Devices (and in Task 5's `Paused` line and fork banner). Show each in a plain `Text` with `overflow: elide`, never as styled text. When the app is not active: `NSApplication.activateIgnoringOtherApps` + `requestUserAttention(.critical)` (`platform::attention`) — §8 "system notification brings it forward" (SQ24: dock attention, not a `UNUserNotification`, because a notification needs a signed bundle).
- Core sends no `JoinConfirmClosed` when the node shuts down, and a dialog can open after a leave of its vault (it stays until the answer or the timeout; 1B carry-forward): the quit sequence (Task 3) drops every `JoinConfirm` modal first. After "Allow" core sends no event if the admit fails (1B carry-forward): the modal closes, and Settings → Devices shows the new device when `VaultsChanged` comes.
- `JoinAdmittedNoAck` → info modal, verbatim: "*device_name* was added to *vault name* but may not have received the key. If it doesn't appear in sync, create a new invite."
- Leave vault: confirm (`ConfirmAction::LeaveVault`) "Leave *vault*? This Mac deletes its copy. Other devices keep the vault." → `node.leave(vault)`. Errors: `Transport(Timeout)` → "Could not leave *vault* now. Try again in a moment." (the call may already have cut its sessions or burned its invite, 1B carry-forward); `NotFound` → reload the list; `Locked` → nothing.
- Settings → Devices: per vault, the member list (`name` or the first 8 hex characters of `PeerId::to_hex()`, "this Mac" for `is_self`); it reloads on `VaultsChanged` (also sent on a member change and on `set_allow_relay`) through a new `Followup::Devices` that `handle_event` returns and `run_followups` runs (Task 3 method shape).

- [ ] **Step 1: Write the failing tests** (two controllers on one `MemNetwork`):

```rust
#[test] fn invite_and_join_by_string_end_to_end() { /* codes equal; allow; joiner lists the vault */ }
#[test] fn join_confirm_preempts_and_queues() {}
#[test] fn decline_shows_rejected_on_joiner() {}
#[test] fn closing_invite_sheet_cancels_invite() {}
#[test] fn no_ack_shows_spec_message() {}
#[test] fn leave_vault_removes_it_from_sidebar() {}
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
- Produces: `qr::decode(frame: &image::GrayImage) -> Option<String>` (rqrr; returns only strings that start with `P2PASS1:`); `platform::camera::Scanner::start(on_frame: impl Fn(slint::SharedPixelBuffer<slint::Rgb8Pixel>) + Send + 'static, on_code: impl FnOnce(String) + Send + 'static) -> Result<Scanner>` (nokhwa, AVFoundation backend, 1280×720 or the nearest, ~10 decoded frames per second; the callbacks run on the scanner's worker thread), `Scanner::stop(self)`. `stop()` and `Drop` end the worker and wait for it: no callback runs after either returns. The pixel buffer crosses threads (`SharedPixelBuffer` of `Rgb8Pixel` is `Send`); `slint::Image::from_rgb8(buffer)` runs in the UI-thread closure.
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
- A 15 s `slint::Timer` checks idle (`AppController::on_idle_tick(idle_secs)`); system sleep locks (`AppController::on_system_sleep()`). Both lock only when `core.lock_state() == LockState::Unlocked`, and then through `AppController::lock()` (review N5), so the epoch moves and the session reset of Task 4 runs before `core.lock()`. While locked they do nothing (R16; 1A carry-forward: a `lock()` while locked cancels an unlock in progress, so the password the user just typed would be lost, and it would also close an open Touch ID prompt). Only an explicit lock (⌘L / menu Lock, Task 4) cancels an unlock or a Touch ID prompt in progress.
- Menu bar (`MenuBar`; Task 1 Step 4): on macOS Slint 1.18.1 builds the app menu itself (About, Services, Hide, Hide Others, Show All, Quit ⌘Q) and adds the `MenuBar` menus after it. It has no menu roles, so Settings cannot go into the app menu, and a Slint "Edit" menu cannot use the native text commands (its ⌘C would take the key from the text fields). So: one menu `Menu { title: "Vault"; MenuItem { title: "Lock"; shortcut: @keys(Control + L); } MenuSeparator {} MenuItem { title: "Settings…"; shortcut: @keys(Control + ","); } }`; Slint's `Control` is ⌘ on macOS. No Edit menu: the text fields handle ⌘C, ⌘V, ⌘X, ⌘A and ⌘Z themselves (Task 13 D7 checks them). Quit is the app menu's own item; Task 3's will-terminate observer runs the quit sequence.
- Settings → General: auto-lock after 1, 5, 15 (default), 30, 60 minutes, or Never (`settings().set_auto_lock_minutes`, 0 = Never). "Change master password" (§7): current / new / confirm fields (each a `PasswordField`, Task 4, R8), inline errors (`WrongPassword` → "Wrong password", mismatch, empty), busy state during the two Argon2id runs, then `core.change_password(old, new)`; `Err(Locked)` → no text. `AppController::change_password(old, new, confirm)`. After a success the controller calls one hook, `after_password_change()`, which does nothing in this task; Task 12 gives it the argument `status: BiometricStatus` and the re-enrolment offer (§7 step 4) when `status != Unavailable` (R4: `BiometricApi` does not exist before Task 12).

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn should_lock_table() { assert!(!should_lock(899, 15)); assert!(should_lock(900, 15)); assert!(!should_lock(u64::MAX, 0)); }
#[test] fn auto_lock_setting_persists() {}
#[test] fn change_password_then_old_fails() {} // R4: the re-enrol assertion is in Task 12
#[test] fn idle_and_sleep_never_lock_while_locked() {
    // setup with KdfParams { m_kib: 16_384, t: 2, p: 1 } (assert the derive takes ≥ 1 s in the test
    // build; raise t if not), lock; run
    // core.unlock(pw) with rt.handle().spawn_blocking; then wait 300 ms and call on_system_sleep() and
    // on_idle_tick(u64::MAX) → the unlock ends Ok. Then handle_event(Unlocked) → page Main.
    // Accepted limit: the 300 ms sleep does not prove that the worker reached the derive (unlock reads
    // lock_requests before it derives, core.rs:532; core has no "derive started" signal, and this test
    // adds no core API for one). The assert that the derive takes ≥ 1 s keeps the window wide.
}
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
- Modify: `crates/core/src/{lib,core,keystore,password}.rs` (`core.rs`: the lock-request watch below), `crates/core/Cargo.toml` (macOS: objc2, objc2-foundation, objc2-local-authentication, block2, Security via objc2-security or security-framework), `apps/desktop/ui/{onboarding,lock,settings}.slint` (`settings.slint`: the Touch ID switch), `apps/desktop/src/controller/{lock,settings}.rs`, `apps/desktop/src/bridge/mod.rs`, `apps/desktop/src/core_api.rs` (allowlist: `BiometricApi`, `BiometricStatus`), `apps/desktop/tests/controller.rs`

**Interfaces:**
- Produces: `BiometricApi::{status, enroll, disable, unlock}`, `BiometricStatus` (index), `Core::biometric()`, re-exported from the crate root. Internals:

```rust
// The payload exists since 1A: `pub(crate) struct BiometricCachePayload { generation: u64, boot_session: u64,
// local_key: Vec<u8> }` in core.rs (canonical CBOR with serde names, deny_unknown_fields). Reuse it; no second struct.
// `Core::open` already deletes an item of another generation (`drop_stale_biometric_cache`), and
// `change_password` deletes it after the commit (SQ38). Unlock still compares the generation (1A carry-forward).
pub(crate) enum Verdict { Use, DeleteAndRequirePassword }
pub(crate) fn check_cache(p: &BiometricCachePayload, key_generation: u64, boot_session: u64) -> Verdict;
pub(crate) fn boot_session() -> u64;   // sysctl kern.boottime (tv_sec * 1_000_000 + tv_usec)
/// R15: `LAContext` is not `Send` (objc2-local-authentication-0.3.2 `src/generated/LAContext.rs:198`
/// declares no `Send`/`Sync`), so one attempt's context lives on one owner thread (a dedicated
/// `std::thread` per attempt) and the `Send` unlock future holds only these channels.
pub(crate) struct PromptHandle {
    result: tokio::sync::oneshot::Receiver<Result<zeroize::Zeroizing<Vec<u8>>>>, // the item payload, read on the owner thread
    to_owner: std::sync::mpsc::Sender<OwnerMsg>,                                 // the future sends Cancel here
}
/// The owner thread waits on one channel (review N4: it cannot wait on the LocalAuthentication
/// reply and a separate cancel channel at once). The reply block sends `Reply`, the future `Cancel`.
pub(crate) enum OwnerMsg { Reply { ok: bool, la_error: Option<isize> }, Cancel }
pub(crate) enum Prompt { LocalAuthentication(PromptHandle), #[cfg(test)] Manual(tokio::sync::oneshot::Receiver<bool>) }
// core.rs addition (R15): `lock_request_tx: watch::Sender<u64>`, sent in `lock()` right after
// `lock_requests.fetch_add` (core.rs:621), so every `lock()` call wakes it, also while locked;
// `pub(crate) fn lock_request_watch(&self) -> watch::Receiver<u64>`.
```

- Keychain item (§4.1): generic password, service `dk.fremvaerk.p2pass.desktop`, account `biometric-local-key`, `kSecUseDataProtectionKeychain = true`, `kSecAttrAccessGroup = "<TeamID>.dk.fremvaerk.p2pass.desktop"`, access control `SecAccessControlCreateWithFlags(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, kSecAccessControlBiometryCurrentSet)`. `KeyStore`'s `"biometric-local-key"` account maps to this item on macOS; `MemoryKeyStore` keeps the 1A behaviour for tests.
- `unlock()`: one objc2 `LAContext` per attempt (SQ8; no robius-authentication, because `invalidate()` must reach the context that shows the prompt), created and used only on the attempt's owner thread (R15). The owner thread calls `evaluatePolicy(DeviceOwnerAuthenticationWithBiometrics, "unlock p2pass")` with a reply block that sends `OwnerMsg::Reply` into the owner's channel (the reply runs on a LocalAuthentication queue), then loops on `recv()` of that one channel: `Cancel` → `ctx.invalidate()`, then it waits for the `Reply` (`LAError.appCancel`, -9) and sends `Err(BiometricCancelled)` on `result`; `Reply { ok: true }` → `SecItemCopyMatching` with `kSecUseAuthenticationContext = ctx` (no second prompt), payload on `result`; `Reply { ok: false }` → the mapped error on `result`. The thread ends after it sent on `result`. The future then: payload → `check_cache` with `devices.key_generation` and `boot_session()` → `Use`: unlock with the local key; `DeleteAndRequirePassword`: delete the item, return `BiometricInvalidated`. OS lockout or `errSecItemNotFound` (biometry set changed) → `BiometricInvalidated` → password.
- Cancel by lock (R15, checked in `core.rs`): a password unlock reads `lock_requests` before it derives (`core.rs:532`); every `lock()` call bumps it, also while locked (`core.rs:621`); `install` refuses with `Err(Locked)` when it changed (`core.rs:798-801`). There is no wake signal for a lock while locked: the lock watch `lock_tx` changes only in `end_session` (`core.rs:782-786`), when an unlocked session ends. So the biometric unlock uses the same counter plus the new `lock_request_watch()`: subscribe to the watch, read `lock_requests`, start the prompt, then `select!` on `result` and on `watch.changed()`. A change → send `OwnerMsg::Cancel` and return `BiometricCancelled` (§7, ADR 0025); the future ignores a `send` error, which only means the owner thread has already ended because the reply came first. The key install goes through `install(.., requests, ..)`, so a lock between the reply and the install returns `Err(Locked)` as on the password path. The `Locked` event is unchanged: a `lock()` while already locked sends none (`Core::lock`: "Without unlocked state there is nothing to zeroize and no event"), and the `Err(BiometricCancelled)` completion is dropped by `dispatch`, because ⌘L / menu Lock went through `AppController::lock()`, whose `new_session()` already reset the lock screen (Touch ID attempt no longer shown, password field enabled; review N1). Only ⌘L / menu Lock cancels the prompt; idle and sleep do not lock while locked (R16).
- `enroll()` (needs `Unlocked`): delete any old item, add a new one with the current generation and boot session. `status()`: `Unavailable` if `canEvaluatePolicy` fails or the item cannot be added (`errSecMissingEntitlement` -34018: unsigned build), `Enrolled` if the item exists, else `NotEnrolled`. `change_password` already deletes the item (1A Task 17); the controller then offers re-enrolment: Task 12 changes the hook of Task 11 to `after_password_change(status: BiometricStatus)` (R4); the bridge reads `core.biometric().status()` through `dispatch` after a successful change and passes it, so the controller test can pass each value.
- UI: onboarding offers "Use Touch ID to unlock" after setup when `status() == NotEnrolled`; the lock screen shows "Unlock with Touch ID" when `Enrolled` and starts it once on app activation; Settings has a Touch ID switch; the controller's Touch ID attempt flag (prompt shown, button busy) is reset by `new_session()` like the password field (review N1).
- `p2pass.entitlements`: `com.apple.application-identifier = "<TeamID>.dk.fremvaerk.p2pass.desktop"`, `com.apple.developer.team-identifier = "<TeamID>"`, `keychain-access-groups = ["<TeamID>.dk.fremvaerk.p2pass.desktop"]`; `make-app.sh --sign` substitutes the Team ID. The values must match the provisioning profile (the Xcode-generated macOS development profile for `dk.fremvaerk.p2pass.desktop` with the Keychain Sharing capability; a free Personal Team profile can expire after a few days — regenerate it in Xcode).

- [ ] **Step 1: Write the failing core tests** (`biometric.rs`, `Prompt::Manual`, `MemoryKeyStore`):

```rust
fn p(generation: u64, boot_session: u64) -> BiometricCachePayload {
    BiometricCachePayload { generation, boot_session, local_key: vec![7; 32] }
}
#[test] fn check_cache_table() {
    assert!(matches!(check_cache(&p(3, 9), 3, 9), Verdict::Use));
    assert!(matches!(check_cache(&p(2, 9), 3, 9), Verdict::DeleteAndRequirePassword)); // password changed
    assert!(matches!(check_cache(&p(3, 8), 3, 9), Verdict::DeleteAndRequirePassword)); // reboot
}
#[tokio::test] async fn lock_cancels_pending_biometric_unlock() {
    // core locked; Manual prompt pending; core.lock() (a lock while locked: no Locked event) →
    // the unlock future returns Err(BiometricCancelled) through lock_request_watch
}
#[tokio::test] async fn lock_after_prompt_reply_never_unlocks() {}
    // Manual prompt answers true, then core.lock() before the future runs on → Err(Locked) or
    // Err(BiometricCancelled), never Ok, and lock_state() stays Locked
#[tokio::test] async fn enroll_then_unlock_with_manual_prompt() {}
#[tokio::test] async fn reboot_deletes_item_and_requires_password() {}
```

Controller tests (`apps/desktop/tests/controller.rs`, `TestRig` of Task 3): `#[test] fn lock_during_touch_id_attempt_resets_lock_screen() {}` (review N1: start the Touch ID unlock, then `lock()` before `rig.drain()` → the Touch ID attempt is no longer shown, the password field is enabled, page Lock, no error text, with no `Locked` event; `rig.drain()` → the dropped completion changes nothing). R4: `#[test] fn change_password_offers_reenrol_when_available() {}` — after `change_password`, `after_password_change(BiometricStatus::NotEnrolled)` (and `Enrolled`) shows the re-enrol offer; `after_password_change(BiometricStatus::Unavailable)` does not.

- [ ] **Step 2: Run** `cargo test -p p2pass-core biometric` — Expected: FAIL; implement; Expected: PASS.
- [ ] **Step 3: Probe the entitlement first.** A 20-line `#[ignore]` test (or `examples/keychain_probe.rs`) run from a bundle signed with `make-app.sh --sign` (Task 2) adds and reads one `biometryCurrentSet` item. Expected: add succeeds (not -34018), read shows the Touch ID prompt. Only then implement the macOS backend (`LocalAuthentication` prompt + Keychain item) and the UI pieces above.
- [ ] **Step 4: Build signed** `apps/desktop/bundle/make-app.sh --sign "Apple Development: <name> (<id>)" --profile <path>.provisionprofile` — Expected: `codesign -d --entitlements - target/p2pass.app` lists the access group, `security cms -D -i target/p2pass.app/Contents/embedded.provisionprofile` shows the same Team ID and bundle id, and the app launches.
- [ ] **Step 5: Manual checks** (record in `docs/testing/desktop-manual.md`, items T1–T6): **T1** enrol → lock → Touch ID unlocks; **T2** Cancel in the prompt → stays locked, password works; **T3** ⌘L / menu Lock while the prompt is open → the prompt closes, app locked; this meets the index acceptance phrase "lock while the Touch ID prompt is open closes it" (R16: idle and sleep do not call `lock()` while locked, Task 11, so they leave the prompt to macOS); **T4** reboot → Touch ID refused, password required, re-enrol offered; **T5** change password → item deleted, re-enrol offered; **T6** add a fingerprint in System Settings → `biometryCurrentSet` invalidates the item → password required.
- [ ] **Step 6: Commit** `git commit -m "feat(desktop): Touch ID unlock via biometry-bound Keychain item (ADR 0010)"`

### Task 13: Phase-1 acceptance on two Macs

**Files:**
- Create / Modify: `docs/testing/desktop-manual.md`

- [ ] **Step 1: Measure and record** (ADR 0025 asks for Skia numbers): release binary size (`stat -f %z`), first-frame time, RSS after 30 s on the main window (`ps -o rss=`). Also write two notes into `docs/testing/desktop-manual.md` (1C carry-forward): "Known limits" — the accepted limits of the Task 5 "About sync" text (more than 4 member devices behind one public IP, more than 32 vaults shared with one device, more than about 16 devices on one IPv6 /64); and "Before an App Store build" — iroh's default feature `fast-apple-datapath` uses a private XNU API (fine for Developer ID).
- [ ] **Step 2: Run the §12 desktop manual checklist** and record pass / fail with date, macOS version and build: D1 Touch ID incl. cancel (Task 12, or "blocked" under fork b); D2 reboot invalidation; D3 QR scan; D4 join-confirm incl. disconnect-after-admit (quit the joiner right after Allow → the no-ack message); D5 auto-lock and sleep; D6 IME — Ukrainian `пароль` and Japanese `ぱすわーど` → Space: composition inline, candidate window near the field; D7 typing, paste, selection, reveal button in the password field, and ⌘C, ⌘V, ⌘X, ⌘A, ⌘Z in a text field (there is no Edit menu, Task 11); D8 VoiceOver smoke test (lock screen, sidebar, list, detail, Copy / Show buttons, join-confirm dialog; a password field must not be read aloud; D8a — run by the user after Task 4, before Task 5 — is repeated here on the signed app for every `PasswordField`: lock, onboarding, change password, concealed edit fields); D9 Local Network permission on the **signed** app (Terminal runs do not count, TN3179): first launch → the macOS alert names p2pass with the `NSLocalNetworkUsageDescription` text; "Allow" → LAN sync works with the router uplink unplugged; "Don't Allow" → the LAN-blocked banner appears and internet sync still works. Caution: on macOS 27.2 and later, reset the decision with the remove (−) button in System Settings → Privacy & Security → Local Network (TN3179, updated 2026-10-06); on earlier macOS the decision cannot be reset, so test "denied" on a second macOS user account or in a VM; D10 device-key migration (Open decision 2): migrate or restore the device to a second macOS user account or a VM (Migration Assistant or a Time Machine restore); confirm the device key is readable and the `PeerId` is unchanged; if not, the user reconsiders decision 2; D11 forked identity: run the restored copy and the original against one vault → the fork banner appears on the third device and nothing loops in "syncing".
- [ ] **Step 3: Run the index "Phase-1 end-to-end acceptance checklist"** on Macs A and B, every row, incl. internet-direct, LAN, and relay-only (`scripts/block-udp.sh on` on B). Record each row with its evidence (screenshot path or log line). Internet-direct: put B on a second network without a symmetric NAT. The phone hotspot of 2026-11-03 had one and gave no direct path (`docs/testing/net-iroh-manual.md` L2), so that row is not proven yet. On the same two networks also run the open net-iroh item L2 with `p2pass-node` (`docs/testing/net-iroh-manual.md`: relay→direct upgrade, relay byte counters at keep-alive level during a large `DirectOnly` transfer). Evidence for the row (index, R9): the app's status "In sync" and the `p2pass-node` L2 log line with a direct `Ip(...)` path. If B's network hides the n0 relay (L2 found a carrier DNS that did), the status shows the "No relay server is reachable" line of Task 5: record it and use another network. Relay-only: the side that dials shows "*device* reachable only via relay — sync paused"; the other side can show "No other device online" until its own next dial (1C manual notes 4 and 5).
- [ ] **Step 4: Run** `scripts/check.sh` — Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "test(desktop): phase 1 acceptance record"`. If any row fails, open a follow-up task in this plan instead of marking phase 1 done.
