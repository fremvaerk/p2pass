//! The app controller: pure Rust, no Slint types. It turns core events and core calls into the
//! [`UiState`] that the bridge shows (plan 1D Architecture).
//!
//! Threads (R2, R13, R23). The controller lives in an `Arc<Mutex<_>>` and is used on the UI
//! thread. Every core call goes through [`AppController::dispatch_blocking`] or
//! [`AppController::dispatch`]: the call runs on the runtime, and its result comes back to the
//! UI thread, where it is applied only if the session [`Epoch`] is still the one the call
//! started in.
//!
//! - Synchronous core calls (anything on `Core` or its vault, entry or settings APIs: they can
//!   derive a key, touch the keychain or wait on the store mutex) use `dispatch_blocking`, which
//!   runs them on tokio's blocking pool. They must never occupy the two async workers: the node,
//!   the event pump and the timers need those.
//! - Async `Node` and invite calls (`leave`, `invite().accept`, `JoinSession::finish`, the
//!   `OnlineCheck`) use `dispatch`, which runs the future on an async worker.
//! - The plan keeps three short core calls on the UI thread: `lock_state()` (here, in `new` and
//!   `on_events_lagged`; in `lock.rs`, where [`AppController::lock`] decides on it, R28; in
//!   `settings.rs`, where the idle tick and the system sleep check it, R16) and `lock()`
//!   (`AppController::lock_now`, `lock.rs`). They read or swap the core state only; no store
//!   mutex, no KDF, no keychain. Task 12 adds the call of `core.biometric().unlock()` in
//!   `unlock_touch_id` (`lock.rs`): it only subscribes to core's lock-request watch, reads the
//!   lock count and returns the future, which `dispatch` runs (R15, R24). The sync details plan
//!   (Task 6) adds `open_sync_times` (`sync_details.rs`): once at start, before the event loop,
//!   it reads `health.json`, the core clock and `vault().ids()` (a store read).
//!
//! Method shape (review N2), for this module and every later one: a method that starts core
//! work is an associated function `fn name(this: &Arc<Mutex<Self>>, rt: &RtHandle, ..)`. It
//! takes the guard, reads what it needs and sets `busy`, drops the guard, then calls
//! `dispatch_blocking` or `dispatch`. A `&mut self` method never calls them; it returns
//! `Vec<Followup>` when it needs core work, and the caller runs them with
//! [`AppController::run_followups`] after it drops the guard (the std `Mutex` is not
//! reentrant). An `apply` closure is `&mut self` too: it returns its followups, and the
//! completion runs them after it drops the guard.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::future::Future;
use std::hash::RandomState;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::sync::broadcast::error::RecvError;
use zeroize::Zeroizing;

use crate::connect::{PairingId, PairingReply};
use crate::core_api::{
    BiometricStatus, ClientId, CoreEvent, Diagnostics, EntryId, EntrySummary, FolderFilter,
    JoinRequestId, Kind, LockState, Node, Sas, Transport, VaultId,
};
use crate::platform::clipboard::Clipboard;
use crate::runtime::RtHandle;

mod connected;
mod copy;
mod detail;
mod devices;
mod entries;
mod folders;
mod forms;
mod invite;
mod join;
mod lock;
mod secret;
mod settings;
mod sync_details;
mod vaults;
mod window;

pub use connected::{ClientRowVm, ConnectedAppsState, ConnectedAppsVm, PairingVm};
pub use detail::{DetailRead, DetailVm, EntryDetail, FieldRow, TotpVm};
pub use devices::{DeviceRowVm, VaultMembers};
pub use entries::{ConfirmVm, EntryStats};
pub(crate) use entries::{unix_now, unix_now_ms};
pub use folders::{
    FolderChoice, FolderSheet, FolderSheetVm, MoveSheet, MoveSheetVm, MoveTarget, PendingMove,
};
pub use forms::{GeneratorOptions, GeneratorState, NEW_ITEM_KINDS};
pub use invite::{InviteSheet, InviteState, InviteVm, JoinConfirmVm, NoAckNotice, NoticeVm};
pub use join::{
    JoinEnd, JoinSheet, JoinStage, JoinVm, ScanCamera, ScanHandle, ScanState, StartToken, join_text,
};
pub use secret::{
    CONFIRM_LINE, FieldValueForm, FileTarget, MeasureTarget, SecretFieldForm, SecretForm,
};
pub use settings::{
    AUTO_LOCK_DEFAULT, AutoLockChoice, GeneralState, GeneralVm, PasswordProblem, PasswordState,
    SettingsSection, SettingsSheet, SettingsVm, should_lock,
};
pub use sync_details::{
    SYNC_MINUTE, SyncDetailsRead, SyncDetailsSheet, SyncDetailsVm, SyncDeviceRowVm, SyncShown,
    SyncTimesSaver, sync_time_text,
};
pub use vaults::{
    Banner, BannerAction, CreateVaultForm, EntryRow, LOCAL_NETWORK_SETTINGS_URL, MainVm, Reads,
    RowKey, SidebarRow, SlowTimerProbe, SyncMap, Timing, VaultStatusVm, VaultSync, VaultView,
    device_label, status_detail, vault_status_vm,
};
pub use window::{CloseAction, TrayLockItem};

/// How the controller asks "is the home relay connected?" (`IrohTransport::online`; tests:
/// always true).
pub type OnlineCheck =
    Arc<dyn Fn(Duration) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Called on the UI thread after the controller changed [`UiState`] outside a UI callback: an
/// applied completion, or a core event. The bridge re-renders in it.
pub type ChangeHook = Arc<dyn Fn() + Send + Sync>;

/// The toast of a core call that panicked (R22).
const PANIC_TOAST: &str = "Something went wrong. Try again.";

/// The period of the idle check (R121): the bridge's timer. A gap of twice this between two
/// checks is a missed check (`settings.rs`).
pub const IDLE_CHECK: Duration = Duration::from_secs(15);

/// The type of an absent `finish` (`dispatch_blocking_finally`).
type Finish<C> = fn(&mut C) -> Vec<Followup>;

pub struct AppController<T: Transport> {
    node: Node<T>,
    /// The relay poll (R33, `start_relay_poll`); Task 9 asks it before it makes an invite.
    online: OnlineCheck,
    epoch: Epoch,
    /// Set by the bridge (`set_on_change`); tests have none.
    on_change: Option<ChangeHook>,
    /// A `lock()` came while a setup ran (R28): the lock runs when the setup ends. It survives
    /// `new_session()`.
    lock_after_setup: bool,
    /// R135, R139: the lock fence. One counter, never reset (not by a new session, not by a lag),
    /// that stamps each attempt start (every unlock and every setup, on the UI thread when it is
    /// dispatched) and each lock. `in_flight`: the stamps of the attempts that have not ended;
    /// `ok_stamp`: the newest attempt that ended Ok; `newest_lock`: the newest lock. Page Main
    /// needs `ok_stamp > newest_lock` (`enter_main`).
    lock_fence: u64,
    in_flight: Vec<u64>,
    ok_stamp: u64,
    newest_lock: u64,
    /// The unlock attempts that have ended (tests).
    unlock_ends: u64,
    /// Test seam (`lan_grace_starts`): the grace timers started. Only in test builds (R183).
    #[cfg(feature = "test-seams")]
    lan_grace_starts: u64,
    /// Test seam (`advance_clock`): added to the monotonic clock of the idle check
    /// (`monotonic_now`). Only in test builds (R183).
    #[cfg(feature = "test-seams")]
    clock_offset: Duration,
    /// R140 test seam (`set_unlock_gate`): runs in each unlock attempt's worker before core reads
    /// its lock count. Only in test builds (R183).
    #[cfg(feature = "test-seams")]
    unlock_gate: Option<Arc<dyn Fn(u64) + Send + Sync>>,
    /// The timers of the main window (R33, R34): `Timing::DEFAULT`; tests make them short.
    timing: Timing,
    /// The reads of the list models, one at a time each (`vaults.rs`). They end in any session.
    loads: vaults::Loads,
    /// Counts the `SyncStatus` and `LanBlocked` events, so a status read that an event
    /// overtook does not apply (`vaults.rs`).
    status_events: u64,
    /// The `status_events` value of the last `LanBlocked` event.
    lan_event: u64,
    /// A vault this session created: selected when the vault list shows it.
    new_vault: Option<VaultId>,
    /// The slow-sync timer of each vault that syncs (R38): its token and abort handle.
    slow_timers: vaults::SlowTimers,
    /// Where the Copy action writes (Task 6): arboard in the app, a memory slot in tests.
    clipboard: Clipboard,
    /// Clipboard writes so far (Task 6). Each clear timer holds the number of its copy, so the
    /// timer of an older copy does not clear a newer one.
    clipboard_copies: u64,
    /// The last copy that may still be on the clipboard: a keyed digest of its text (with
    /// `clipboard_key`), not the text itself (§7: the UI keeps no copy of a secret).
    copied: Option<u64>,
    clipboard_key: RandomState,
    /// The clear timers that have run, and the entry reads that have ended (tests settle on
    /// them, R41).
    clear_timers: u64,
    entry_gets: u64,
    entry_saves: u64,
    /// The newest read of the detail: an older one that ends later does not apply.
    detail_token: u64,
    /// The number of the last edit form opened; the bridge writes a form's fields into the window
    /// once per number.
    form_generation: u64,
    /// The Secret form's counters and its measure timer (Task 7, `secret.rs`).
    secret: secret::SecretTrack,
    /// The number of the last folder sheet opened (Task 8, `folders.rs`).
    folder_sheets: u64,
    /// The number of the last move to another vault started (R86): never reset, also not by a
    /// new session.
    move_serial: u64,
    /// Task 9 (R91): called on the UI thread for each new join request; the bridge brings the
    /// app forward. Tests set their own (no AppKit call).
    on_attention: Option<ChangeHook>,
    /// Task 9: the number of the last invite sheet opened, and of the last join started (R88,
    /// R89). Never reset, also not by a new session: a late result never matches a newer one.
    invite_serial: u64,
    join_serial: u64,
    /// R88: the codes of invites to cancel (a ticket that came for a sheet that has closed), with
    /// their `expires_at`; `Followup::CancelInvites` takes them.
    late_invites: Vec<(Zeroizing<String>, u64)>,
    /// Task 9: the cancels of invites that have ended (tests settle on them).
    invite_cancels: u64,
    /// R93: the vaults whose leave runs. Not session state: a leave ends in any session, and only
    /// its own completion takes its vault out.
    leaving: HashSet<VaultId>,
    /// R94: the newest read of Settings → Devices, and the reads that have ended.
    devices_token: u64,
    devices_reads: u64,
    /// R98: the front join request and when it became the front one (`note_front`).
    front_request: Option<(JoinRequestId, Instant)>,
    /// R100: goes up with each successful leave: a vault-list read or a search that started
    /// before it is dropped when it ends (it can still hold the left vault).
    read_fence: u64,
    /// Task 10 (R107): the camera of "Scan QR"; the bridge sets the app's, a test a fake. None: a
    /// scan says that there is no camera (no test reaches a real one by default).
    camera: Option<Arc<dyn join::ScanCamera>>,
    /// Task 10: the number of the last scan started. Never reset, also not by a new session: what
    /// an older scan sends never matches a newer one.
    scan_serial: u64,
    /// Task 11 (R130): the reads of the auto-lock minutes for the picker (and its sets) so far;
    /// the newest applies. Never reset.
    auto_lock_reads: u64,
    /// R124: a set of the auto-lock runs (one at a time, in any session).
    auto_lock_saving: bool,
    /// A set of the auto-lock has started since the app start (set at its dispatch): from then on
    /// the start read does not write the cache. Never reset.
    auto_lock_set_started: bool,
    /// The cached auto-lock minutes (0 is Never) of the idle check (`settings.rs`). Only two
    /// writers: the start read (while no set has started) and the end of a set; 15 (the core
    /// default) before the start read and after a read error. Not session state.
    auto_lock_minutes: u32,
    /// The observation record of the idle check (`settings.rs`): the monotonic time and the idle
    /// time of the previous observation of the unlocked interval. Seeded at an unlock, kept over a
    /// new session while unlocked, cleared by a lock and at quit. Not session state.
    idle_record: Option<(Instant, u64)>,
    /// R125: the number of the last change of the master password started. Never reset.
    password_serial: u64,
    /// The calls of `after_password_change` (tests).
    password_changes: u64,
    /// R132: core committed a change of the master password whose result a lock dropped: the next
    /// `Unlocked` runs `after_password_change` with the newest Touch ID status (R153). Not session
    /// state, and no secret.
    reenrol_pending: bool,
    /// R150, R159, R163: a Touch ID attempt ended `BiometricInvalidated`, or a status read saw
    /// `LockedOut` (core deleted the item), with the newest status stamp (R160) of what set it: a
    /// page Main after an unlock offers Touch ID again, once the newest status is `NotEnrolled`.
    /// Spent when a Touch ID offer shows (R162), or by an enrolment whose read-back is newer and
    /// says `Enrolled`. Not session state.
    reset_offer: Option<u64>,
    /// Task 12, R153, R160: the newest Touch ID status (`BiometricApi::status`), and the stamp of
    /// the read that gave it; `None` before the first. Every status read (a read of its own, or
    /// the read-back of an enrolment, a disable, a password change or a setup) takes its stamp
    /// from `touch_id_clock` in the worker, right before it reads; its `finish` (in any session)
    /// stores the status only when its stamp is newer. The lock screen shows "Unlock with Touch
    /// ID" and Settings → General shows its switch from it. Not session state, no secret.
    touch_id: Option<BiometricStatus>,
    touch_id_stamp: u64,
    touch_id_clock: Arc<AtomicU64>,
    /// R152: the lock-fence stamp of the Touch ID attempt that runs (its prompt can show). Not
    /// session state: an event lag keeps it; a lock (`lock_now`) frees it at once, as its
    /// `core.lock()` closes the prompt; else only the attempt's own `finish` (a stamp match).
    /// While it lives, no other attempt starts and the lock screen shows it busy.
    touch_id_attempt: Option<u64>,
    /// R145: the automatic Touch ID attempt of this lock has not started: set by each lock, spent
    /// by the start of any Touch ID attempt (so a Cancel in the prompt does not start it again).
    touch_id_auto: bool,
    /// R145: the app became active, and no automatic attempt has used that yet; each lock
    /// clears it (the next activation counts).
    touch_id_activated: bool,
    /// R145: the onboarding offer waits for page Main after the setup (once).
    setup_offer: bool,
    /// R146: a change of Touch ID (the Settings switch, or the offer) runs: one at a time, in any
    /// session; and the number of the newest (R53).
    touch_id_setting: bool,
    touch_id_serial: u64,
    /// The status reads started, and those that have ended, and the Touch ID attempts that have
    /// ended, in any session (tests).
    touch_id_reads_started: u64,
    touch_id_reads: u64,
    touch_id_ends: u64,
    /// "Keep running in the menu bar when the window closes" (`window.rs`): the cache of the
    /// device setting. Not session state (R13).
    keep_running: window::KeepRunning,
    /// Sync details design §6: the saved sync times (`health.json`), their minute tick and the
    /// save at quit (`sync_details.rs`). Not session state: sync runs while locked.
    sync_times: sync_details::SyncTimes,
    /// Sync details design §5: the read counters of the "Sync details" sheet. Never reset.
    sync_sheet: sync_details::SheetTrack,
    /// Design 2026-11-19 §7.1: the answer of the open `Modal::Pairing` (`connected.rs`). It goes
    /// with its modal: a drop without an answer is Don't Allow for the server.
    pairing: Option<(PairingId, PairingReply)>,
    /// Design 2026-11-19 §8: the read counter and the running change of Settings › Connected apps
    /// (`connected.rs`). Not session state.
    connected_apps: connected::AppsTrack,
    pub ui: UiState,
}

/// The session counter (R13). It changes only in `new_session()`: on `lock()` (Task 4, also from
/// idle and sleep, Task 11), on `CoreEvent::Locked` and on an event lag (R14).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Epoch(pub u64);

/// Core work that a `&mut self` method asks for (it cannot call `dispatch_blocking` or
/// `dispatch` itself: the bridge holds the std `Mutex` guard, which is not reentrant). The
/// bridge runs them with `run_followups` after it drops the guard. Later tasks add variants.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Followup {
    /// The vault list, the sync status and (through the vault list) the list of the selection.
    ReloadAll,
    /// The vault list: summaries, folders, counts.
    ReloadVaults,
    /// Entries of this vault changed: the counts, the list if it shows this vault, the search.
    ReloadRows(VaultId),
    /// The summary of this vault (a fork, `ForkDetected`): the vault list.
    ReloadSummary(VaultId),
    /// The LAN state and the sync status of each vault (`node.lan_blocked`, `sync_status`).
    ReloadStatus,
    /// The list of the selected vault and folder (`entry().list`).
    LoadList,
    /// The search of the current query (`core.search`).
    Search,
    /// `core.diagnostics()` (R7, Task 4a).
    Diagnostics,
    /// The one-shot timer of a new `Syncing` of `vault` (R34, R38): a render when
    /// `Timing::slow_sync_after` has passed, unless a newer status (a newer `token`) replaced it.
    SlowSyncCheck { vault: VaultId, token: u64 },
    /// The read of the selected item for the detail pane (`entry().get`, Task 6).
    LoadDetail,
    /// The clear timer of clipboard write number `copy` (Task 6, SQ15, R17): not epoch-guarded.
    ClipboardTimer { copy: u64 },
    /// The size meter of the open Secret form (Task 7, R63): a measure after
    /// `Timing::measure_debounce`, replacing a pending one.
    MeasureSecret,
    /// Task 9 (R88): `invite().create` for the invite sheet number `serial`, after its online
    /// wait.
    CreateInvite { serial: u64 },
    /// R88: `invite().cancel` of every late invite (`AppController::late_invites`).
    CancelInvites,
    /// R89: the name of `vault` that join number `serial` joined (`vault().list()`).
    JoinedName { serial: u64, vault: VaultId },
    /// R94: the member lists of Settings → Devices, while the sheet is open.
    Devices,
    /// R91: a new join request: the attention hook (the bridge brings the app forward).
    Attention,
    /// Task 12: a read of the Touch ID status (`BiometricApi::status`), on the blocking pool.
    TouchIdStatus,
    /// Task 12 (R145): the automatic Touch ID attempt of the lock screen.
    TouchIdUnlock,
    /// Sync details design §5: a read of the open "Sync details" sheet
    /// (`refresh_sync_details`), on the blocking pool.
    SyncDetails,
    /// Design 2026-11-19 §8: a read of the browsers of Settings › Connected apps
    /// (`clients().list()`), while the section shows.
    ConnectedApps,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Onboarding,
    Lock,
    Main,
}

/// Everything the UI shows. The entry state (`clear_entry_state`) goes on every lock.
///
/// No `Debug`: `revealed` holds a secret.
pub struct UiState {
    pub page: Page,
    pub selected_vault: Option<VaultId>,
    pub selected_folder: FolderFilter,
    pub selected_kind: Option<Kind>,
    pub selected_entry: Option<EntryId>,
    pub query: String,
    /// The one revealed value: entry, field name, value.
    pub revealed: Option<(EntryId, String, Zeroizing<String>)>,
    /// The item of the detail pane (Task 6): the one `selected_entry` names.
    pub detail: Option<EntryDetail>,
    /// R53: Show, Copy and Edit carry this number when they start, and their result applies only
    /// while it is still current. It goes up on Hide, on any change of the selected item, when a
    /// form opens or closes, and on every new session, so a late result cannot reveal a hidden
    /// value, write the clipboard for an old selection, or replace a newer form.
    pub action_generation: u64,
    pub edit: Option<EditForm>,
    /// The front modal shows; the others wait behind it.
    pub modals: VecDeque<Modal>,
    pub toast: Option<String>,
    pub busy: bool,
    /// The last `OnlineCheck` result; `None` before the first (R33). Not session state.
    pub relay_online: Option<bool>,
    /// The vault list of the sidebar, sorted by name (Task 5).
    pub vaults: Vec<VaultView>,
    /// The list of the selected vault and folder, before the kind filter.
    pub rows: Vec<EntrySummary>,
    /// The search results of `query` (every vault and folder).
    pub results: Vec<EntrySummary>,
    /// The last `core.diagnostics()` of this session (R7).
    pub diagnostics: Option<Diagnostics>,
    /// The open "New vault" dialog.
    pub create_vault: Option<CreateVaultForm>,
    /// Task 8: the open "New folder" or "Rename folder" sheet.
    pub folder_sheet: Option<FolderSheet>,
    /// Task 8: the open "Move to vault…" sheet (its target picker).
    pub move_sheet: Option<MoveSheet>,
    /// R81: the item whose move to another vault runs. Its actions are refused until the move
    /// ends, and a reload that no longer finds it does not drop its selection.
    pub moving: Option<PendingMove>,
    /// Task 9 (R88): the open invite sheet; its code is a secret.
    pub invite: Option<InviteSheet>,
    /// Task 9 (R89): the open join sheet.
    pub join: Option<JoinSheet>,
    /// Task 9 (R94): the open Settings sheet.
    pub settings: Option<SettingsSheet>,
    /// Sync details design §5: the open "Sync details" sheet (`sync_details.rs`).
    pub sync_details: Option<SyncDetailsSheet>,
    /// R95: the "may not have received the key" messages (`JoinAdmittedNoAck`). Not session state:
    /// a new session keeps them, and they show on the main window only, after the next unlock.
    pub notices: VecDeque<NoAckNotice>,
    /// The sync status of each vault. Not session state: sync runs while locked.
    pub sync: SyncMap,
    /// The macOS Local Network permission is denied (SQ32). Not session state.
    pub lan_blocked: bool,
    /// The start grace of the Local Network banner is over (`Timing::lan_banner_grace`): the
    /// banner shows only when this and `lan_blocked` hold. Not session state: a lock keeps it.
    pub lan_grace_over: bool,
    /// The message under the onboarding fields: an empty or mismatched password, or a failed
    /// setup.
    pub setup_error: Option<String>,
    /// The message under the lock-screen field: "Wrong password", or a failed unlock.
    pub lock_error: Option<String>,
    /// A setup runs (R28). Unlike `busy`, it survives `new_session()` (an event lag, R14): the
    /// onboarding form stays busy until the setup ends, so no second setup can start. The setup's
    /// completion (in any session) or its `Unlocked` event, whichever comes first, clears it.
    /// The bridge shows `busy || setup_in_flight`.
    pub setup_in_flight: bool,
}

impl UiState {
    fn new(page: Page) -> UiState {
        UiState {
            page,
            selected_vault: None,
            selected_folder: FolderFilter::All,
            selected_kind: None,
            selected_entry: None,
            query: String::new(),
            revealed: None,
            detail: None,
            action_generation: 0,
            edit: None,
            modals: VecDeque::new(),
            toast: None,
            busy: false,
            relay_online: None,
            vaults: Vec::new(),
            rows: Vec::new(),
            results: Vec::new(),
            diagnostics: None,
            create_vault: None,
            folder_sheet: None,
            move_sheet: None,
            moving: None,
            invite: None,
            join: None,
            settings: None,
            sync_details: None,
            notices: VecDeque::new(),
            sync: SyncMap::new(),
            lan_blocked: false,
            lan_grace_over: false,
            setup_error: None,
            lock_error: None,
            setup_in_flight: false,
        }
    }

    /// The selection goes (a list change, a deleted item): with it the detail, the revealed value
    /// (§7) and the open edit form.
    pub fn deselect_entry(&mut self) {
        self.action_generation += 1;
        self.selected_entry = None;
        self.detail = None;
        // `Zeroizing`: the value is wiped on drop.
        self.revealed = None;
        self.edit = None;
    }
}

/// The open edit form. `VaultId` has no `Default`, so the target sits here and not in the
/// per-kind payloads. No `Debug`: the payload holds secrets.
pub struct EditForm {
    pub vault: VaultId,
    /// `None`: a new entry.
    pub entry: Option<EntryId>,
    pub folder: Option<EntryId>,
    pub kind: KindForm,
    /// The window shows the fields of the form with this number (`AppController` numbers each
    /// form it opens); the user's typing stays in the window until Save hands it over.
    pub generation: u64,
    /// The message under the title (§4.3: at most 512 bytes).
    pub title_error: Option<String>,
    /// The message over the buttons: why the last save failed.
    pub error: Option<String>,
    /// A save runs.
    pub busy: bool,
    /// The generator panel of a Login form, while it is open.
    pub generator: Option<GeneratorState>,
    /// A passkey's site (`rp_id`): the form shows it and does not edit it.
    pub site: Option<String>,
    /// The item whose detail showed when the form opened (R54: a form drops the detail, §7);
    /// Cancel shows it again.
    pub shown_before: Option<(VaultId, EntryId)>,
    /// R57: the `updated_at` of the stored item that filled an edit form; a save refuses when
    /// the item changed since. `None` for a new item.
    pub filled_from: Option<u64>,
    /// R70 (Task 8): the user picked `folder` in the form's Folder picker. An edit writes the
    /// picked folder; without a pick it keeps the folder id as stored.
    pub folder_picked: bool,
}

impl EditForm {
    /// A form with no message, not busy, the generator closed, number 1.
    pub fn new(
        vault: VaultId,
        entry: Option<EntryId>,
        folder: Option<EntryId>,
        kind: KindForm,
    ) -> EditForm {
        EditForm {
            vault,
            entry,
            folder,
            kind,
            generation: 1,
            title_error: None,
            error: None,
            busy: false,
            generator: None,
            site: None,
            shown_before: None,
            filled_from: None,
            folder_picked: false,
        }
    }
}

/// One payload per kind: Task 6 the first five, Task 7 `SecretForm` (`secret.rs`). No `Debug`:
/// the concealed values are secrets (`Zeroizing`, wiped on drop).
#[derive(Clone, PartialEq)]
pub enum KindForm {
    Login(LoginForm),
    SshKey(SshKeyForm),
    Card(CardForm),
    Identity(IdentityForm),
    Passkey(PasskeyForm),
    Secret(SecretForm),
}

/// `urls`: one URL per line. `totp_secret`: empty for none.
#[derive(Clone, Default, PartialEq)]
pub struct LoginForm {
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub urls: String,
    pub totp_secret: Zeroizing<String>,
    pub notes: String,
}

#[derive(Clone, Default, PartialEq)]
pub struct SshKeyForm {
    pub title: String,
    pub private_key_pem: Zeroizing<String>,
    pub public_key: String,
    pub comment: String,
    pub confirm_on_use: bool,
}

#[derive(Clone, Default, PartialEq)]
pub struct CardForm {
    pub title: String,
    pub holder: String,
    pub number: Zeroizing<String>,
    pub expiry: String,
    pub cvv: Zeroizing<String>,
    pub notes: String,
}

#[derive(Clone, Default, PartialEq)]
pub struct IdentityForm {
    pub title: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub company: String,
    pub address_line1: String,
    pub address_line2: String,
    pub city: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
    pub phone: String,
    pub email: String,
    pub notes: String,
}

/// A passkey edit changes only these two (SQ12); the save keeps every other field as stored.
#[derive(Clone, Default, PartialEq)]
pub struct PasskeyForm {
    pub rp_name: String,
    pub user_name: String,
}

/// A dialog of the main window. Task 9's no-ack message is not one: it waits in its own queue,
/// `UiState::notices` (R95).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Modal {
    /// Task 9: a join request (§6 step 3), in front of every other modal (R90).
    JoinConfirm {
        request: JoinRequestId,
        device_name: String,
        vault_name: String,
        sas: Sas,
        /// The join stream ran through a relay as the dialog opened (`CoreEvent::JoinConfirm`,
        /// §4.8 step 3). The dialog then shows the relay line (`join_confirm_vm`).
        relayed: bool,
        /// R99: the invite sheet (its serial) that was open for a vault of this name when the
        /// request came; only that sheet closes with the request.
        invite: Option<u64>,
    },
    Confirm {
        text: String,
        action: ConfirmAction,
    },
    /// Design 2026-11-19 §7.1, §8: a browser asks to connect (`connected.rs`). Behind the join
    /// requests, in front of the other modals. `label` is the browser's text as it came; the
    /// dialog shows it cleaned. The answer goes to the reply in `AppController::pairing`.
    Pairing {
        id: PairingId,
        label: String,
        ticked: BTreeSet<VaultId>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfirmAction {
    /// Task 6.
    DeleteEntry { vault: VaultId, entry: EntryId },
    /// Task 8.
    DeleteFolder { vault: VaultId, folder: EntryId },
    /// Task 8.
    MoveToVault {
        from: VaultId,
        entry: EntryId,
        to: VaultId,
    },
    /// Task 9.
    LeaveVault(VaultId),
    /// Task 12 (R4, R145): the offer to unlock with Touch ID, after the setup or after a change of
    /// the master password.
    EnrollTouchId,
    /// Design 2026-11-19 §8: "Remove…" of a browser in Settings › Connected apps.
    RemoveClient(ClientId),
}

/// What reached the UI thread from the event pump.
enum Delivery {
    Event(CoreEvent),
    Lagged,
}

/// How a dispatched call ended, on the runtime side.
enum Outcome<R> {
    Done(R),
    Panicked,
    /// The runtime shuts down (the app quits), or the call was aborted (a cancelled join).
    Cancelled,
}

impl<R> Outcome<R> {
    /// R22: a panic is printed here, on the runtime, whatever the epoch.
    fn of(joined: Result<R, tokio::task::JoinError>) -> Outcome<R> {
        match joined {
            Ok(result) => Outcome::Done(result),
            Err(e) if e.is_panic() => {
                eprintln!(
                    "p2pass-desktop: a core call panicked: {}",
                    panic_text(e.into_panic())
                );
                Outcome::Panicked
            }
            Err(_) => Outcome::Cancelled,
        }
    }
}

impl<T: Transport> AppController<T> {
    /// The page follows the core state now (`Core::open` never unlocks, so not `Main` at start).
    pub fn new(node: Node<T>, online: OnlineCheck) -> Self {
        let page = page_for(node.core().lock_state());
        AppController {
            node,
            online,
            epoch: Epoch(0),
            on_change: None,
            lock_after_setup: false,
            lock_fence: 0,
            in_flight: Vec::new(),
            ok_stamp: 0,
            newest_lock: 0,
            unlock_ends: 0,
            #[cfg(feature = "test-seams")]
            unlock_gate: None,
            #[cfg(feature = "test-seams")]
            lan_grace_starts: 0,
            #[cfg(feature = "test-seams")]
            clock_offset: Duration::ZERO,
            timing: Timing::DEFAULT,
            loads: vaults::Loads::default(),
            status_events: 0,
            lan_event: 0,
            new_vault: None,
            slow_timers: vaults::SlowTimers::default(),
            clipboard: Clipboard::Arboard,
            clipboard_copies: 0,
            copied: None,
            clipboard_key: RandomState::new(),
            clear_timers: 0,
            entry_gets: 0,
            entry_saves: 0,
            detail_token: 0,
            form_generation: 0,
            secret: secret::SecretTrack::default(),
            folder_sheets: 0,
            move_serial: 0,
            on_attention: None,
            invite_serial: 0,
            join_serial: 0,
            late_invites: Vec::new(),
            invite_cancels: 0,
            leaving: HashSet::new(),
            devices_token: 0,
            devices_reads: 0,
            front_request: None,
            read_fence: 0,
            camera: None,
            scan_serial: 0,
            auto_lock_reads: 0,
            auto_lock_saving: false,
            auto_lock_set_started: false,
            auto_lock_minutes: AUTO_LOCK_DEFAULT,
            idle_record: None,
            password_serial: 0,
            password_changes: 0,
            reenrol_pending: false,
            reset_offer: None,
            touch_id: None,
            touch_id_stamp: 0,
            touch_id_clock: Arc::new(AtomicU64::new(0)),
            touch_id_attempt: None,
            // The lock screen at the start is a lock too (R145).
            touch_id_auto: true,
            touch_id_activated: false,
            setup_offer: false,
            touch_id_setting: false,
            touch_id_serial: 0,
            touch_id_reads_started: 0,
            touch_id_reads: 0,
            touch_id_ends: 0,
            keep_running: window::KeepRunning::default(),
            sync_times: sync_details::SyncTimes::default(),
            sync_sheet: sync_details::SheetTrack::default(),
            pairing: None,
            connected_apps: connected::AppsTrack::default(),
            ui: UiState::new(page),
        }
    }

    /// The bridge's re-render, called after each applied completion and each core event.
    pub fn set_on_change(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        self.on_change = Some(Arc::new(hook));
    }

    /// R91: the hook of a new join request (`Followup::Attention`), on the UI thread. The bridge
    /// brings the app forward in it (`platform::attention`); a test counts the calls.
    pub fn set_on_attention(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        self.on_attention = Some(Arc::new(hook));
    }

    /// The rules of "Core and net-iroh API as built" (event order): a `Locked` ends the
    /// session; the events of unlock processing come before `Unlocked`, which reloads
    /// everything; `EntriesChanged` can come after `Locked`.
    pub fn handle_event(&mut self, ev: CoreEvent) -> Vec<Followup> {
        let main = self.ui.page == Page::Main;
        match ev {
            // Design 2026-11-19 §8: Settings › Connected apps reads again while it shows.
            CoreEvent::ClientsChanged => self.on_clients_changed(),
            CoreEvent::Locked => {
                // Selection, query, revealed value, edit form, list models, every modal (core
                // closes its join dialogs on lock and burns every invite), busy and any unlock
                // in progress go.
                self.clear_idle_record();
                self.new_session();
                self.ui.page = Page::Lock;
                self.arm_touch_id();
                // R152: only an attempt that started before the newest lock goes; a slow event
                // of a lock that came before an attempt started does not end that attempt.
                self.free_touch_id_before(self.newest_lock);
                Vec::new()
            }
            CoreEvent::Unlocked => {
                // R28: a setup that runs has ended with this event; a lock that came during it
                // runs now, instead of the main window.
                self.ui.setup_in_flight = false;
                if std::mem::take(&mut self.lock_after_setup) {
                    self.lock_now();
                    return Vec::new();
                }
                // R135: page Main only through `enter_main` (the fence). The `VaultsChanged` /
                // `QuarantineChanged` of unlock processing came before this event; the full
                // reload covers them. R7: the diagnostics of the unlock.
                self.enter_main()
            }
            CoreEvent::EntriesChanged { vault } | CoreEvent::QuarantineChanged { vault, .. } => {
                if main {
                    // Sync details design §5 (final review F3): an open sheet of the vault
                    // reads again, so its fingerprint follows a local save.
                    let mut followups = vec![Followup::ReloadRows(vault)];
                    followups.extend(self.sync_details_followup(vault));
                    followups
                } else {
                    Vec::new()
                }
            }
            // The vault list drops the status of a vault that is no longer listed. R7: a vault
            // came or went, so the diagnostics too (while locked both answer `Err(Locked)`, a
            // no-op, R35). R94: Settings → Devices, while it is open (also a member change).
            CoreEvent::VaultsChanged => {
                let mut followups = vec![Followup::ReloadVaults, Followup::Diagnostics];
                if self.ui.settings.is_some() {
                    followups.push(Followup::Devices);
                }
                followups
            }
            CoreEvent::ForkDetected { vault, .. } => {
                // Core sends no `VaultsChanged` with it. The summary refreshes the fork banner
                // (Task 5) and the own-identity warning near the edit controls (Task 6). While
                // not on the main window, the `Unlocked` reload covers it.
                if main {
                    vec![Followup::ReloadSummary(vault)]
                } else {
                    Vec::new()
                }
            }
            // The vault's status line, and the window banner; also while locked. Sync details
            // design §5: an open "Sync details" sheet of the vault reads again.
            CoreEvent::SyncStatus { vault, status } => {
                let mut followups = self.on_sync_status(vault, status);
                followups.extend(self.sync_details_followup(vault));
                followups
            }
            CoreEvent::LanBlocked { blocked } => {
                self.on_lan_blocked(blocked);
                Vec::new()
            }
            // Task 9 (`invite.rs`): after the last queued request, in front of every other
            // modal, and a request for attention (R91).
            CoreEvent::JoinConfirm {
                request,
                device_name,
                vault_name,
                sas,
                relayed,
                ..
            } => self.on_join_confirm(Modal::JoinConfirm {
                request,
                device_name,
                vault_name,
                sas,
                relayed,
                invite: None,
            }),
            CoreEvent::JoinConfirmClosed { request } => self.on_join_confirm_closed(request),
            CoreEvent::JoinAdmittedNoAck {
                device_name,
                vault_name,
            } => self.on_no_ack(device_name, vault_name),
        }
    }

    /// R14: the event receiver fell behind, so a `Locked` may be lost. A new session (entry
    /// state must not stay on screen), then the page from `core.lock_state()`, then reloads of
    /// only what that state allows. While core is unlocked, the join requests stay (R103).
    pub fn on_events_lagged(&mut self) -> Vec<Followup> {
        let unlocked = self.node.core().lock_state() == LockState::Unlocked;
        // R88: when core is still unlocked, the invite of the sheet that the new session takes
        // stays valid: it is cancelled. (A lock burns every invite in core.)
        let invite = self.take_invite().filter(|_| unlocked);
        // R103: and core still holds its join requests (it sends no new event for them): their
        // dialogs stay, in their order, with the time the front one showed (R98). They hold no
        // entry data; an answer to one that core closed meanwhile does nothing in core.
        let requests: Vec<Modal> = if unlocked {
            self.ui
                .modals
                .iter()
                .filter(|m| matches!(m, Modal::JoinConfirm { .. }))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let front = self.front_request;
        self.new_session();
        self.ui.modals.extend(requests);
        self.front_request = front;
        self.note_front(Instant::now());
        // R135: page Main only through `enter_main` (the fence; the `Unlocked` event may be lost).
        match self.node.core().lock_state() {
            // Its reloads are the page's (below). The idle record stays (still unlocked).
            LockState::Unlocked => {
                let _ = self.enter_main();
            }
            state => {
                self.clear_idle_record();
                self.ui.page = page_for(state);
            }
        }
        let mut followups = self.page_followups();
        if let Some(code) = invite {
            self.late_invites.push(code);
            followups.push(Followup::CancelInvites);
        }
        followups
    }

    /// Selection (vault, folder, kind, entry), query, revealed value, edit form, list models
    /// (vault list, rows, search results, diagnostics, the name dialog), the folder and move
    /// sheets, every modal and the toast (it can name an entry). The sync status, the LAN state and the relay check stay:
    /// they are not session state.
    pub fn clear_entry_state(&mut self) {
        let ui = &mut self.ui;
        ui.selected_vault = None;
        ui.selected_folder = FolderFilter::All;
        ui.selected_kind = None;
        ui.selected_entry = None;
        ui.query.clear();
        // `Zeroizing`: the value is wiped on drop.
        ui.revealed = None;
        // Task 6: the detail holds the one-time code secret.
        ui.detail = None;
        // R53: no Show, Copy or Edit of the old session applies.
        ui.action_generation += 1;
        ui.edit = None;
        ui.modals.clear();
        ui.toast = None;
        ui.vaults.clear();
        ui.rows.clear();
        ui.results.clear();
        ui.diagnostics = None;
        ui.create_vault = None;
        // Task 8: the sheets name a folder or an item.
        ui.folder_sheet = None;
        ui.move_sheet = None;
        ui.moving = None;
        // Task 9 (R50): the invite code (core burns the invite on a lock), the join field (its
        // join stops, and its camera: R109, the preview can show the invite QR code), the member
        // lists. The no-ack messages stay (R95).
        ui.invite = None;
        if let Some(join) = ui.join.take() {
            join.stop();
        }
        ui.settings = None;
        // Sync details design §5: it closes on lock, like the other sheets.
        ui.sync_details = None;
        // Browser extension design 2026-11-19 §7.1: the pairing dialog went with the modals; its
        // reply goes without an answer (Don't Allow for the server, which then frees its desk).
        self.pairing = None;
    }

    /// Every epoch change goes through here (R13, review N1): epoch + 1, `clear_entry_state()`,
    /// `ui.busy = false`, and the lock screen back to idle (field enabled, no error text, no
    /// unlock attempt shown). A Touch ID attempt that runs stays (R152): an event lag ends no
    /// prompt; a lock frees it in `lock_now`. The bridge
    /// renders the new epoch, and every mounted `PasswordField` empties and conceals itself
    /// (R25), also when the page stays the same. A setup in flight and a lock kept for its end
    /// stay (R28): they end with the setup. R17: it also clears the clipboard if it still holds
    /// the value p2pass put there.
    fn new_session(&mut self) {
        self.epoch = Epoch(self.epoch.0 + 1);
        self.clear_entry_state();
        self.new_vault = None;
        // R38: no slow-sync render from an earlier session.
        self.slow_timers.abort_all();
        // Task 7: the measure of a Secret form that is gone.
        self.secret.abort_timer();
        // The field of the lock screen (and of onboarding) is enabled again: it is `!busy`.
        self.ui.busy = false;
        self.ui.lock_error = None;
        self.ui.setup_error = None;
        // R17: the clipboard is cleared now if it still holds p2pass's copy (no copy-number
        // check). Directly, not through `dispatch_blocking` or `dispatch`, which an epoch change
        // would drop; a pending clear timer is not epoch-guarded either. R55: one try; after a
        // failure the copy stays tracked, and its timer clears it later.
        self.clear_clipboard_if_unchanged(None);
        // R98: no join request shows now.
        self.note_front(Instant::now());
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// The monotonic time (`Instant`: it does not advance while the Mac sleeps) of the idle check.
    /// Test builds add the seam's offset (`advance_clock`).
    pub(crate) fn monotonic_now(&self) -> Instant {
        #[cfg(feature = "test-seams")]
        return Instant::now() + self.clock_offset;
        #[cfg(not(feature = "test-seams"))]
        Instant::now()
    }

    /// Test seam: the idle check's clock moves on by `by` (R183: test builds only).
    #[cfg(feature = "test-seams")]
    pub fn advance_clock(&mut self, by: Duration) {
        self.clock_offset += by;
    }

    /// What a page loads when it comes back without its events (start, R14): `ReloadStatus`
    /// always, `ReloadAll` and the diagnostics (R7) only on the main window.
    pub(crate) fn page_followups(&self) -> Vec<Followup> {
        let mut followups = vec![Followup::ReloadStatus];
        if self.ui.page == Page::Main {
            followups.extend([Followup::ReloadAll, Followup::Diagnostics]);
        }
        followups
    }

    /// The controller behind `this`, also after a panic on the UI thread poisoned it.
    pub(crate) fn guard(this: &Mutex<Self>) -> MutexGuard<'_, Self> {
        this.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The way the UI makes a synchronous core call (R13, R23): captures `epoch()`, runs `f` on
    /// tokio's blocking pool (`spawn_blocking`, threads named `p2pass-rt`), and on the UI thread
    /// calls `apply` only if the epoch is still the same. Otherwise the result is dropped (a
    /// secret in it zeroizes on drop) before any model update or effect. The followups that
    /// `apply` returns run after the guard is dropped. Call it without holding the guard.
    ///
    /// R22: a panic in `f` does not leave `busy` on. In the same session the completion sets
    /// `busy = false` and the toast "Something went wrong. Try again."; the panic goes to
    /// stderr.
    pub fn dispatch_blocking<R: Send + 'static>(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        f: impl FnOnce() -> R + Send + 'static,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup> + Send + 'static,
    ) {
        Self::spawn_blocking_call(this, rt, f, None::<Finish<Self>>, apply);
    }

    /// `dispatch_blocking`, plus `finish`: it runs in every completion of the call, also a stale
    /// one and after a panic (not when the runtime shuts down), under the guard and before the
    /// epoch check; it does not see the result. It is for state that ends with the call whatever
    /// the session: the setup in flight (R28), a read of a list model in flight (`vaults.rs`).
    /// Its followups run with those of `apply`. When `finish` starts a new session, `apply` is
    /// skipped as for any stale result.
    pub(crate) fn dispatch_blocking_finally<R: Send + 'static>(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        f: impl FnOnce() -> R + Send + 'static,
        finish: impl FnOnce(&mut Self) -> Vec<Followup> + Send + 'static,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup> + Send + 'static,
    ) {
        Self::spawn_blocking_call(this, rt, f, Some(finish), apply);
    }

    fn spawn_blocking_call<R: Send + 'static>(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        f: impl FnOnce() -> R + Send + 'static,
        finish: Option<impl FnOnce(&mut Self) -> Vec<Followup> + Send + 'static>,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup> + Send + 'static,
    ) {
        let epoch = Self::guard(this).epoch;
        let ctl = Arc::clone(this);
        let then = rt.clone();
        rt.spawn_ui(
            async move { Outcome::of(tokio::task::spawn_blocking(f).await) },
            move |outcome| Self::complete(&ctl, &then, epoch, outcome, finish, apply),
        );
    }

    /// The way the UI makes an async `Node` or invite call: as `dispatch_blocking`, but `fut`
    /// runs on an async `p2pass-rt` worker. A synchronous core call never goes here (R23).
    pub fn dispatch<R: Send + 'static>(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        fut: impl Future<Output = R> + Send + 'static,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup> + Send + 'static,
    ) {
        Self::spawn_async_call(this, rt, fut, None::<Finish<Self>>, apply);
    }

    /// `dispatch`, plus `finish` (as in `dispatch_blocking_finally`): it runs in every completion
    /// of the call, also a stale one and after a panic, before the epoch check (Task 9: the end
    /// of a leave, R93; of a join, R89).
    pub(crate) fn dispatch_finally<R: Send + 'static>(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        fut: impl Future<Output = R> + Send + 'static,
        finish: impl FnOnce(&mut Self) -> Vec<Followup> + Send + 'static,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup> + Send + 'static,
    ) -> tokio::task::AbortHandle {
        Self::spawn_async_call(this, rt, fut, Some(finish), apply)
    }

    /// `fut` as its own task, so that the returned handle aborts the call itself (R89: Cancel of
    /// a join drops its `JoinSession`); an aborted call completes with nothing (no `finish`, no
    /// `apply`), as at the runtime shutdown.
    fn spawn_async_call<R: Send + 'static>(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        fut: impl Future<Output = R> + Send + 'static,
        finish: Option<impl FnOnce(&mut Self) -> Vec<Followup> + Send + 'static>,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup> + Send + 'static,
    ) -> tokio::task::AbortHandle {
        let epoch = Self::guard(this).epoch;
        let ctl = Arc::clone(this);
        let then = rt.clone();
        let call = rt.spawn_task(fut);
        let abort = call.abort_handle();
        rt.spawn_ui(async move { Outcome::of(call.await) }, move |outcome| {
            Self::complete(&ctl, &then, epoch, outcome, finish, apply);
        });
        abort
    }

    /// The UI-thread half of `dispatch`, `dispatch_blocking` and `dispatch_blocking_finally`.
    fn complete<R>(
        ctl: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        epoch: Epoch,
        outcome: Outcome<R>,
        finish: Option<impl FnOnce(&mut Self) -> Vec<Followup>>,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup>,
    ) {
        let result = match outcome {
            Outcome::Done(result) => Some(result),
            Outcome::Panicked => None,
            // The runtime shuts down (the app quits), or the call was aborted: nothing runs.
            Outcome::Cancelled => return,
        };
        let mut c = Self::guard(ctl);
        let finished = finish.is_some();
        let mut followups = finish.map_or_else(Vec::new, |finish| finish(&mut c));
        if c.epoch != epoch {
            // A stale result: dropped here, before any update. Only `finish` may have changed
            // the state; then the UI renders it.
            let hook = c.on_change.clone().filter(|_| finished);
            drop(c);
            drop(result);
            Self::run_followups(ctl, rt, followups);
            if let Some(hook) = hook {
                hook();
            }
            return;
        }
        followups.extend(match result {
            Some(result) => apply(&mut c, result),
            None => {
                c.ui.busy = false;
                c.ui.toast = Some(PANIC_TOAST.into());
                Vec::new()
            }
        });
        let hook = c.on_change.clone();
        drop(c);
        Self::run_followups(ctl, rt, followups);
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Runs each followup. Every reload is a synchronous core read through
    /// `dispatch_blocking_finally`, at most one at a time per list model (`vaults.rs`); the
    /// completions map the results into the vault list, the rows, the search, the status lines
    /// and the banners. Background reloads do not set `busy`. The caller does not hold the
    /// guard.
    pub fn run_followups(this: &Arc<Mutex<Self>>, rt: &RtHandle, followups: Vec<Followup>) {
        for followup in followups {
            match followup {
                Followup::ReloadAll => {
                    Self::load_vaults(this, rt);
                    Self::load_status(this, rt);
                }
                // The summary also holds the own-identity warning of the edit form (Task 6).
                Followup::ReloadVaults | Followup::ReloadSummary(_) => Self::load_vaults(this, rt),
                Followup::ReloadRows(vault) => Self::entries_changed(this, rt, vault),
                Followup::ReloadStatus => Self::load_status(this, rt),
                Followup::LoadList => Self::load_list(this, rt),
                Followup::Search => Self::load_search(this, rt),
                Followup::Diagnostics => Self::load_diagnostics(this, rt),
                Followup::SlowSyncCheck { vault, token } => {
                    Self::slow_sync_timer(this, rt, vault, token);
                }
                Followup::LoadDetail => Self::load_detail(this, rt),
                Followup::ClipboardTimer { copy } => Self::clipboard_timer(this, rt, copy),
                Followup::MeasureSecret => Self::measure_later(this, rt),
                Followup::CreateInvite { serial } => Self::create_invite(this, rt, serial),
                Followup::CancelInvites => Self::cancel_late_invites(this, rt),
                Followup::JoinedName { serial, vault } => {
                    Self::load_joined_name(this, rt, serial, vault);
                }
                Followup::Devices => Self::load_devices(this, rt),
                Followup::TouchIdStatus => Self::read_touch_id(this, rt),
                Followup::TouchIdUnlock => Self::unlock_touch_id(this, rt),
                Followup::SyncDetails => Self::refresh_sync_details(this, rt),
                Followup::ConnectedApps => Self::load_connected_apps(this, rt),
                Followup::Attention => {
                    let hook = Self::guard(this).on_attention.clone();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
            }
        }
    }

    /// The event pump of the bridge and of the test rig. It subscribes to `core.events()` now,
    /// and a task on `rt` posts each event to the UI thread, in order. There, under the guard,
    /// `handle_event` runs (`on_events_lagged` on `RecvError::Lagged`); then, without the
    /// guard, `run_followups` and the change hook. The task ends when the controller is gone.
    pub fn forward_events(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let mut events = Self::guard(this).node.core().events();
        let ctl = Arc::downgrade(this);
        let post = rt.clone();
        rt.spawn(async move {
            loop {
                let delivery = match events.recv().await {
                    Ok(ev) => Delivery::Event(ev),
                    Err(RecvError::Lagged(_)) => Delivery::Lagged,
                    Err(RecvError::Closed) => return,
                };
                if ctl.strong_count() == 0 {
                    return;
                }
                let ctl = Weak::clone(&ctl);
                let rt = post.clone();
                post.post(move || Self::deliver(&ctl, &rt, delivery));
            }
        });
    }

    /// The UI-thread half of `forward_events`.
    fn deliver(ctl: &Weak<Mutex<Self>>, rt: &RtHandle, delivery: Delivery) {
        let Some(ctl) = ctl.upgrade() else {
            return;
        };
        let (followups, hook) = {
            let mut c = Self::guard(&ctl);
            let followups = match delivery {
                Delivery::Event(ev) => c.handle_event(ev),
                Delivery::Lagged => c.on_events_lagged(),
            };
            (followups, c.on_change.clone())
        };
        Self::run_followups(&ctl, rt, followups);
        if let Some(hook) = hook {
            hook();
        }
    }
}

fn page_for(state: LockState) -> Page {
    match state {
        LockState::NeedsSetup => Page::Onboarding,
        LockState::Locked => Page::Lock,
        LockState::Unlocked => Page::Main,
    }
}

/// The message of a panic payload (`panic!` gives a `&str` or a `String`).
fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    match payload.downcast::<String>() {
        Ok(text) => *text,
        Err(payload) => payload
            .downcast_ref::<&str>()
            .map_or_else(|| "(no message)".to_owned(), |text| (*text).to_owned()),
    }
}
