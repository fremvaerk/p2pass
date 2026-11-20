//! Controller tests (plan 1D Tasks 3–12): plain `#[test]` functions over a [`TestRig`], never
//! `#[tokio::test]`. `dispatch` needs an `Rt`, and an owned tokio runtime must not be dropped
//! inside an async context.
//!
//! The rig plays the app: one `Rt` whose `UiPost` sends each closure into a channel, and the
//! test thread is the UI thread (it runs the closures in `drain` and `settle`). Each device has
//! its own core (`KeyStore::Memory`, `KdfParams::TEST`, a temp dir) and `Node` on one
//! `MemNetwork`, and its controller gets the core events through `AppController::forward_events`,
//! the same pump the bridge uses.
//!
//! `p2pass_core` is named here only for the test doubles that the desktop allowlist keeps out
//! (`MemoryKeyStore`, `MemNetwork`, `MemTransport`), for `crypto::derive_local_key`, which
//! times the Argon2id probe of `slow_kdf`, and for the `testutil` fixtures and record types that
//! make a quarantine and a fork (Task 5); every other name comes from `p2pass_desktop::core_api`.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use p2pass_core::keystore::MemoryKeyStore;
use p2pass_core::store::Store;
use p2pass_core::testutil::{
    TEST_NOW_MS, foreign_record, insert_foreign_record, paired_cores, second_member, vault_key,
};
use p2pass_core::transport::mem::{MemNetwork, MemTransport};
use p2pass_core::{Hlc, VaultKey};
use p2pass_desktop::bridge;
use p2pass_desktop::connect::{PairingId, PairingReply};
use p2pass_desktop::controller::{
    AppController, Banner, BannerAction, CardForm, ClientRowVm, CloseAction, ConfirmAction,
    ConfirmVm, ConnectedAppsVm, DetailVm, DeviceRowVm, EditForm, EntryDetail, EntryRow, Epoch,
    FieldRow, FieldValueForm, FileTarget, FolderChoice, FolderSheet, FolderSheetVm, Followup,
    GeneralState, GeneralVm, GeneratorOptions, IdentityForm, InviteSheet, InviteState, JoinEnd,
    JoinStage, KindForm, LOCAL_NETWORK_SETTINGS_URL, LoginForm, MainVm, Modal, MoveSheet,
    MoveSheetVm, MoveTarget, NEW_ITEM_KINDS, NoAckNotice, OnlineCheck, Page, PairingVm,
    PasskeyForm, PasswordState, RowKey, ScanCamera, ScanHandle, ScanState, SecretFieldForm,
    SecretForm, SettingsSection, SettingsSheet, SidebarRow, SlowTimerProbe, SshKeyForm,
    SyncDetailsVm, SyncDeviceRowVm, Timing, TrayLockItem, VaultMembers, VaultStatusVm, VaultView,
    join_text, should_lock, sync_time_text,
};
use p2pass_desktop::core_api::{
    BiometricStatus, Card, ClientKind, Clock, Core, CoreConfig, CoreEvent, Diagnostics, Entry,
    EntryBody, EntryId, EntrySummary, Error, Floor, Folder, FolderFilter, Identity, JoinRequestId,
    KdfParams, KeyStore, Kind, LockState, Login, MemberInfo, Mode, Node, Passkey, PeerId, Sas,
    Secret, SecretField, SecretValue, SshKey, SyncStatus, TransportError, VaultId, VaultSummary,
    code,
};
use p2pass_desktop::health_store;
use p2pass_desktop::platform::camera::{CameraAccess, StartError};
use p2pass_desktop::platform::clipboard::{Clipboard, MemoryClipboard};
use p2pass_desktop::platform::local_offset_secs;
use p2pass_desktop::runtime::{Rt, RtHandle, UiPost};
use tempfile::TempDir;
use tokio::sync::broadcast;
use tokio::sync::oneshot::error::TryRecvError;
use zeroize::Zeroizing;

type Ctl = AppController<MemTransport>;
type Job = Box<dyn FnOnce() + Send>;

const PASSWORD: &str = "correct horse battery staple";
/// The bound of every `settle`.
const WAIT: Duration = Duration::from_secs(5);
const PANIC_TOAST: &str = "Something went wrong. Try again.";
/// The messages of the onboarding and lock screens (Task 4).
const SETUP_EMPTY: &str = "Enter a master password.";
const SETUP_MISMATCH: &str = "The passwords do not match.";
const WRONG_PASSWORD: &str = "Wrong password";

/// A password as the bridge hands it to the controller.
fn secret(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

/// Argon2id parameters whose derive takes about `target` on this machine and build (a debug
/// build derives many times slower than a release build): one timed probe pass, then as many
/// passes as `target` needs.
fn slow_kdf(target: Duration) -> KdfParams {
    let probe = KdfParams {
        m_kib: 4 * 1024,
        t: 1,
        p: 1,
    };
    let started = Instant::now();
    p2pass_core::crypto::derive_local_key("probe", &[0; 16], &probe).expect("the probe derives");
    let pass = started.elapsed().as_secs_f64().max(1e-4);
    let t = (target.as_secs_f64() / pass).ceil() as u32;
    KdfParams {
        t: t.max(1),
        ..probe
    }
}

/// A device set up with `PASSWORD` and an Argon2id cost whose setup derive took at least
/// `at_least`, and that derive time. The probe of `slow_kdf` is only a first guess (other tests
/// load the CPU at the same time): while a setup is faster, a new device gets more passes.
fn add_slow_device(rig: &mut TestRig, name: &str, at_least: Duration) -> (usize, Duration) {
    let mut kdf = slow_kdf(at_least.mul_f64(1.5));
    loop {
        let d = rig.add_device_with_kdf(name, kdf);
        let started = Instant::now();
        rig.core(d).setup(PASSWORD).expect("setup");
        let derive = started.elapsed();
        if derive >= at_least {
            return (d, derive);
        }
        let more = at_least.as_secs_f64() * 1.5 / derive.as_secs_f64().max(1e-4);
        kdf.t = (f64::from(kdf.t) * more).ceil() as u32;
    }
}

/// The test `UiPost`: the test thread receives each closure and runs it.
struct ChannelPost(mpsc::Sender<Job>);

impl UiPost for ChannelPost {
    fn post(&self, f: Job) {
        let _ = self.0.send(f);
    }
}

/// The `OnlineCheck` of the tests: the relay is always connected.
fn always_online() -> OnlineCheck {
    Arc::new(
        |_: Duration| -> Pin<Box<dyn Future<Output = bool> + Send>> { Box::pin(async { true }) },
    )
}

struct Device {
    core: Core,
    ctl: Arc<Mutex<Ctl>>,
    node: Node<MemTransport>,
    /// The key store of the core (it shares its items); `None` for a core made elsewhere
    /// (`add_core`).
    keystore: Option<MemoryKeyStore>,
    /// The clipboard of the controller (Task 6): every device gets its own memory clipboard, so
    /// no test writes the system clipboard.
    clipboard: MemoryClipboard,
}

/// Fields drop in declaration order: the devices and the queued closures before the runtime,
/// the temp dirs (the databases) last.
struct TestRig {
    devices: Vec<Device>,
    jobs: mpsc::Receiver<Job>,
    net: MemNetwork,
    rt: Rt,
    dirs: Vec<TempDir>,
}

impl TestRig {
    fn new() -> TestRig {
        let (tx, jobs) = mpsc::channel();
        TestRig {
            devices: Vec::new(),
            jobs,
            net: MemNetwork::new(),
            rt: Rt::start(Arc::new(ChannelPost(tx))),
            dirs: Vec::new(),
        }
    }

    fn handle(&self) -> RtHandle {
        self.rt.handle()
    }

    /// A new device that needs setup (page `Onboarding`). Its controller gets every core event
    /// from now on. Returns the device index.
    fn add_device(&mut self, name: &str) -> usize {
        self.add_device_with_kdf(name, KdfParams::TEST)
    }

    /// `add_device` with the Argon2id cost `kdf` for its setup.
    fn add_device_with_kdf(&mut self, name: &str, kdf: KdfParams) -> usize {
        self.add_device_with(name, kdf, always_online(), true)
    }

    /// A new device with its own `OnlineCheck`. Without `events`, its controller gets no core
    /// event (no pump): a test then plays the events itself, or checks a completion that a lock
    /// raced.
    fn add_device_with(
        &mut self,
        name: &str,
        kdf: KdfParams,
        online: OnlineCheck,
        events: bool,
    ) -> usize {
        let dir = tempfile::tempdir().expect("temp dir");
        let keystore = MemoryKeyStore::default();
        let core = Core::open(CoreConfig {
            db_path: dir.path().join("p2pass.sqlite3"),
            keystore: KeyStore::Memory(keystore.clone()),
            kdf,
            clock: Clock::System,
            device_name: name.into(),
        })
        .expect("core opens");
        self.push_device(core, dir, Some(keystore), online, events)
    }

    /// A device on a core made elsewhere (`testutil::paired_cores`), with the event pump. An
    /// unlocked core starts on page `Main`, so the device loads what the main window shows now,
    /// as the bridge does at start (`page_followups`, then the diagnostics of an unlock).
    fn add_core(&mut self, core: Core, dir: TempDir) -> usize {
        let d = self.push_device(core, dir, None, always_online(), true);
        if self.guard(d).ui.page == Page::Main {
            AppController::run_followups(
                self.ctl(d),
                &self.handle(),
                vec![
                    Followup::ReloadStatus,
                    Followup::ReloadAll,
                    Followup::Diagnostics,
                ],
            );
        }
        d
    }

    fn push_device(
        &mut self,
        core: Core,
        dir: TempDir,
        keystore: Option<MemoryKeyStore>,
        online: OnlineCheck,
        events: bool,
    ) -> usize {
        // `Node::start` spawns on the current runtime; the guard ends before the rig can drop
        // the runtime.
        let node = {
            let _rt = self.rt.tokio().enter();
            Node::start(core.clone(), self.net.transport(core.peer_id()))
        };
        let mut controller = AppController::new(node.clone(), online);
        let clipboard = MemoryClipboard::default();
        controller.set_clipboard(Clipboard::Memory(clipboard.clone()));
        let ctl = Arc::new(Mutex::new(controller));
        if events {
            AppController::forward_events(&ctl, &self.handle());
        }
        self.dirs.push(dir);
        self.devices.push(Device {
            core,
            ctl,
            node,
            keystore,
            clipboard,
        });
        self.devices.len() - 1
    }

    /// The memory clipboard of device `d`.
    fn clipboard(&self, d: usize) -> &MemoryClipboard {
        &self.devices[d].clipboard
    }

    /// `add_unlocked` with the core clock `clock` (sync details Task 6: a manual clock).
    fn add_unlocked_at(&mut self, name: &str, clock: Clock) -> usize {
        let dir = tempfile::tempdir().expect("temp dir");
        let keystore = MemoryKeyStore::default();
        let core = Core::open(CoreConfig {
            db_path: dir.path().join("p2pass.sqlite3"),
            keystore: KeyStore::Memory(keystore.clone()),
            kdf: KdfParams::TEST,
            clock,
            device_name: name.into(),
        })
        .expect("core opens");
        let d = self.push_device(core, dir, Some(keystore), always_online(), true);
        self.core(d).setup(PASSWORD).expect("setup");
        self.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
        d
    }

    /// The `health.json` path in the data dir of device `d` (sync details Task 6). No device
    /// uses it until its test calls `open_sync_times`.
    fn health_path(&self, d: usize) -> std::path::PathBuf {
        self.dirs[d].path().join("health.json")
    }

    /// A new device, set up with `PASSWORD` and settled on page `Main`.
    fn add_unlocked(&mut self, name: &str) -> usize {
        let d = self.add_device(name);
        self.core(d).setup(PASSWORD).expect("setup");
        self.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
        d
    }

    fn core(&self, d: usize) -> &Core {
        &self.devices[d].core
    }

    fn node(&self, d: usize) -> &Node<MemTransport> {
        &self.devices[d].node
    }

    /// The database file of a device of `add_device_with` (the temp dirs follow the devices).
    fn db_path(&self, d: usize) -> std::path::PathBuf {
        self.dirs[d].path().join("p2pass.sqlite3")
    }

    fn keystore(&self, d: usize) -> &MemoryKeyStore {
        self.devices[d]
            .keystore
            .as_ref()
            .expect("a device of add_device_with")
    }

    fn ctl(&self, d: usize) -> &Arc<Mutex<Ctl>> {
        &self.devices[d].ctl
    }

    /// The controller of device `d`. Do not hold it across `drain` or `settle`.
    fn guard(&self, d: usize) -> MutexGuard<'_, Ctl> {
        self.devices[d]
            .ctl
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs every closure posted so far, on the test thread (the UI thread of the rig).
    fn drain(&self) {
        while let Ok(job) = self.jobs.try_recv() {
            job();
        }
    }

    /// `settle_on` for device 0.
    fn settle(&self, cond: impl FnMut(&Ctl) -> bool, wait: Duration) {
        self.settle_on(0, cond, wait);
    }

    /// Runs posted closures until `cond` holds for the controller of device `d`; the test fails
    /// after `wait`.
    fn settle_on(&self, d: usize, cond: impl FnMut(&Ctl) -> bool, wait: Duration) {
        assert!(
            self.try_settle_on(d, cond, wait),
            "the condition did not hold within {wait:?}"
        );
    }

    /// `settle_on` that returns `false` after `wait` instead of failing the test (a test then
    /// cleans up before it fails).
    fn try_settle_on(&self, d: usize, mut cond: impl FnMut(&Ctl) -> bool, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        loop {
            self.drain();
            if cond(&self.guard(d)) {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            if let Ok(job) = self.jobs.recv_timeout(left.min(Duration::from_millis(50))) {
                job();
            }
        }
    }
}

/// Sets its flag when dropped: as a secret in a result zeroizes on drop, and to see that a
/// completion has run (it drops its `apply` closure also when it does not call it).
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Fills every part of the entry state, as a user with an open vault, a revealed password, a
/// half-filled edit form and queued dialogs has it.
fn fill_entry_state(c: &mut Ctl, vault: VaultId) {
    let entry = EntryId::random();
    c.ui.selected_vault = Some(vault);
    c.ui.selected_folder = FolderFilter::Folder(EntryId::random());
    c.ui.selected_kind = Some(Kind::Login);
    c.ui.selected_entry = Some(entry);
    c.ui.query = "bank".into();
    c.ui.revealed = Some((entry, "password".into(), Zeroizing::new("hunter2".into())));
    // Task 6: the detail of the item, with its one-time code secret.
    let mut shown = login("bank", "me");
    shown.entry_id = entry;
    if let EntryBody::Login(l) = &mut shown.body {
        l.totp_secret = Some(TOTP_SECRET.into());
    }
    c.ui.detail = Some(EntryDetail::of(vault, &shown));
    c.ui.edit = Some(EditForm::new(
        vault,
        Some(entry),
        None,
        KindForm::Login(Default::default()),
    ));
    c.ui.modals.push_back(Modal::JoinConfirm {
        request: JoinRequestId(7),
        device_name: "Mac B".into(),
        vault_name: "Work".into(),
        sas: Sas(123_456),
        relayed: false,
        invite: None,
    });
    c.ui.modals.push_back(Modal::Confirm {
        text: "Delete this item?".into(),
        action: ConfirmAction::DeleteEntry { vault, entry },
    });
    c.ui.toast = Some("Copied".into());
    c.ui.busy = true;
    // Task 5: the list models, the search results, the diagnostics and an open name dialog.
    let summary = |name: &str| VaultSummary {
        id: vault,
        name: name.into(),
        entry_count: 1,
        quarantined: 0,
        allow_relay: false,
        forked: Vec::new(),
    };
    c.ui.vaults = vec![VaultView {
        summary: summary("Work"),
        folders: Vec::new(),
        no_folder: 1,
        others: false,
    }];
    let row = EntrySummary {
        vault,
        id: entry,
        kind: Kind::Login,
        title: "bank".into(),
        username: Some("me".into()),
        urls: Vec::new(),
        rp_id: None,
        folder: None,
        field_names: Vec::new(),
        lost_version: false,
    };
    c.ui.rows = vec![row.clone()];
    c.ui.results = vec![row];
    c.ui.diagnostics = Some(Diagnostics {
        damaged_entries: 1,
        ..Diagnostics::default()
    });
    c.open_create_vault();
    // Task 8: an open folder sheet and an open "Move to vault…" picker; they name a folder and
    // an item.
    c.ui.folder_sheet = Some(FolderSheet {
        vault,
        folder: Some(EntryId::random()),
        name: "Dev".into(),
        error: None,
        busy: true,
        generation: 1,
    });
    c.ui.move_sheet = Some(MoveSheet {
        from: vault,
        entry,
        title: "bank".into(),
    });
    // Task 9: an invite with its code, a join field with a typed code, the member lists.
    c.ui.invite = Some(InviteSheet {
        vault,
        serial: 1,
        state: InviteState::Ready {
            code: Zeroizing::new("P2PASS1:SECRETCODE".into()),
            expires_at: u64::MAX,
        },
    });
    c.open_join();
    c.set_join_code(secret("P2PASS1:TYPEDCODE"));
    c.ui.settings = Some(SettingsSheet {
        section: SettingsSection::Devices,
        devices: Some(vec![VaultMembers {
            vault,
            name: "Work".into(),
            members: Vec::new(),
        }]),
        error: None,
        read: 0,
        // Task 11: a change of the master password that failed, with its texts.
        general: GeneralState {
            stored: Some(5),
            save_failed: true,
            password: PasswordState {
                failed: true,
                ..PasswordState::default()
            },
            ..GeneralState::default()
        },
        apps: Default::default(),
    });
}

fn assert_entry_state_cleared(c: &Ctl) {
    assert!(c.ui.modals.is_empty(), "every modal is gone");
    assert_cleared_but_modals(c);
}

/// R103: after an event lag while core is unlocked, the join request of `fill_entry_state` stays
/// (core still holds it); everything else is cleared.
fn assert_entry_state_cleared_but_requests(c: &Ctl) {
    assert_eq!(
        c.ui.modals.iter().collect::<Vec<_>>(),
        [&Modal::JoinConfirm {
            request: JoinRequestId(7),
            device_name: "Mac B".into(),
            vault_name: "Work".into(),
            sas: Sas(123_456),
            relayed: false,
            invite: None,
        }],
        "only the join request stays"
    );
    assert_cleared_but_modals(c);
}

fn assert_cleared_but_modals(c: &Ctl) {
    assert_eq!(c.ui.selected_vault, None);
    assert_eq!(c.ui.selected_folder, FolderFilter::All);
    assert_eq!(c.ui.selected_kind, None);
    assert_eq!(c.ui.selected_entry, None);
    assert_eq!(c.ui.query, "");
    assert!(c.ui.revealed.is_none(), "the revealed value is gone");
    assert!(c.ui.detail.is_none(), "the detail is gone");
    assert!(c.ui.edit.is_none(), "the edit form is gone");
    assert_eq!(c.ui.toast, None);
    assert!(!c.ui.busy, "busy is off");
    // Task 5: the list models (Review Focus 1).
    assert!(c.ui.vaults.is_empty(), "the vault list is gone");
    assert!(c.ui.rows.is_empty(), "the rows are gone");
    assert!(c.ui.results.is_empty(), "the search results are gone");
    assert!(c.ui.diagnostics.is_none(), "the diagnostics are gone");
    assert!(c.ui.create_vault.is_none(), "the name dialog is gone");
    // Task 8.
    assert!(c.ui.folder_sheet.is_none(), "the folder sheet is gone");
    assert!(c.ui.move_sheet.is_none(), "the move sheet is gone");
    // Task 9 (R50).
    assert!(
        c.ui.invite.is_none(),
        "the invite sheet and its code are gone"
    );
    assert!(c.ui.join.is_none(), "the join sheet and its field are gone");
    assert!(c.ui.settings.is_none(), "the member lists are gone");
}

#[test]
fn locked_event_clears_entry_state() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let vault = rig.core(d).vault().create("Work").expect("create vault");
    let before = {
        let mut c = rig.guard(d);
        fill_entry_state(&mut c, vault);
        c.epoch()
    };

    rig.core(d).lock();
    rig.settle(|c| c.ui.page == Page::Lock, WAIT);

    let c = rig.guard(d);
    assert_ne!(c.epoch(), before, "a lock starts a new session");
    assert_entry_state_cleared(&c);
}

#[test]
fn core_calls_run_off_ui_thread() {
    #[derive(Debug)]
    struct Seen {
        thread: ThreadId,
        name: Option<String>,
    }
    fn here() -> Seen {
        let t = thread::current();
        Seen {
            thread: t.id(),
            name: t.name().map(str::to_owned),
        }
    }

    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let ui = here();
    let core = rig.core(d).clone();
    let seen = Arc::new(Mutex::new(Vec::new()));

    // Nothing else reads now, so the status read after the call is its followup's.
    rig.settle(|c| c.reads().idle, WAIT);
    let statuses = rig.guard(d).reads().statuses;

    // A real synchronous core call (R23: `dispatch_blocking`): on an unlocked core, `unlock`
    // runs the Argon2id check of the password.
    let seen_in_apply = Arc::clone(&seen);
    AppController::dispatch_blocking(
        rig.ctl(d),
        &rig.handle(),
        move || (core.unlock(PASSWORD), here()),
        move |c: &mut Ctl, (result, work)| {
            result.expect("the password is right");
            seen_in_apply.lock().unwrap().push((work, here()));
            c.ui.toast = Some("blocking done".into());
            // Runs after the completion drops the guard: it takes the guard again.
            vec![Followup::ReloadStatus]
        },
    );
    // R182: the followup that `apply` returned ran (a status read ended).
    rig.settle(
        |c| {
            c.ui.toast.as_deref() == Some("blocking done")
                && c.reads().statuses == statuses + 1
                && c.reads().idle
        },
        WAIT,
    );

    // An async call.
    let seen_in_apply = Arc::clone(&seen);
    AppController::dispatch(
        rig.ctl(d),
        &rig.handle(),
        async { here() },
        move |c: &mut Ctl, work| {
            seen_in_apply.lock().unwrap().push((work, here()));
            c.ui.toast = Some("async done".into());
            Vec::new()
        },
    );
    rig.settle(|c| c.ui.toast.as_deref() == Some("async done"), WAIT);

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for (work, done) in seen.iter() {
        assert_eq!(work.name.as_deref(), Some("p2pass-rt"), "{work:?}");
        assert_ne!(work.thread, ui.thread, "{work:?}");
        assert_eq!(done.thread, ui.thread, "{done:?}");
        assert_eq!(done.name, ui.name, "{done:?}");
    }
}

/// R23: synchronous core calls run on the blocking pool, so they never take the two async
/// workers that the node, the event pump and the timers need.
#[test]
fn blocking_calls_leave_the_async_workers_free() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let finished = Arc::new(AtomicUsize::new(0));
    // More waiting synchronous calls than async workers. Dropping `holds` (also on a failed
    // assert) lets them end before the rig drops the runtime.
    let mut holds = Vec::new();
    let (started_tx, started) = mpsc::channel::<()>();
    for _ in 0..3 {
        let (hold, release) = mpsc::channel::<()>();
        holds.push(hold);
        let finished = Arc::clone(&finished);
        let started_tx = started_tx.clone();
        AppController::dispatch_blocking(
            rig.ctl(d),
            &rig.handle(),
            move || {
                let _ = started_tx.send(());
                let _ = release.recv();
            },
            move |_: &mut Ctl, ()| {
                finished.fetch_add(1, Ordering::SeqCst);
                Vec::new()
            },
        );
    }

    // R182: all three hold their thread before the timer call starts.
    for _ in 0..3 {
        started.recv_timeout(WAIT).expect("a blocking call started");
    }

    // An async call that needs a timer completes while they wait.
    AppController::dispatch(
        rig.ctl(d),
        &rig.handle(),
        async { tokio::time::sleep(Duration::from_millis(10)).await },
        |c: &mut Ctl, ()| {
            c.ui.toast = Some("timer".into());
            Vec::new()
        },
    );
    rig.settle(|c| c.ui.toast.as_deref() == Some("timer"), WAIT);
    assert_eq!(
        finished.load(Ordering::SeqCst),
        0,
        "the blocking calls wait"
    );

    drop(holds);
    rig.settle(|_| finished.load(Ordering::SeqCst) == 3, WAIT);
}

#[test]
fn stale_completion_after_lock_is_dropped() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let dropped_async = Arc::new(AtomicBool::new(false));
    let dropped_blocking = Arc::new(AtomicBool::new(false));
    let result_async = DropFlag(Arc::clone(&dropped_async));
    let result_blocking = DropFlag(Arc::clone(&dropped_blocking));

    AppController::dispatch(
        rig.ctl(d),
        &rig.handle(),
        async move { result_async },
        |c: &mut Ctl, _secret: DropFlag| {
            c.ui.toast = Some("applied".into());
            Vec::new()
        },
    );
    AppController::dispatch_blocking(
        rig.ctl(d),
        &rig.handle(),
        move || result_blocking,
        |c: &mut Ctl, _secret: DropFlag| {
            c.ui.toast = Some("applied".into());
            Vec::new()
        },
    );
    // Before the completions run on the UI thread.
    let followups = rig.guard(d).handle_event(CoreEvent::Locked);
    assert_eq!(followups, []);
    rig.settle(
        |_| dropped_async.load(Ordering::SeqCst) && dropped_blocking.load(Ordering::SeqCst),
        WAIT,
    );

    let c = rig.guard(d);
    assert_eq!(c.ui.toast, None, "the stale completions did not apply");
    assert_eq!(c.ui.page, Page::Lock);
}

#[test]
fn lagged_events_recover_lock_state() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let vault = rig.core(d).vault().create("Work").expect("create vault");
    let before = {
        let mut c = rig.guard(d);
        fill_entry_state(&mut c, vault);
        c.epoch()
    };

    // The `Locked` event is lost: its closure waits in the channel, and the test does not run
    // it before the checks.
    rig.core(d).lock();
    let followups = rig.guard(d).on_events_lagged();
    let after_lag = {
        let c = rig.guard(d);
        assert_ne!(c.epoch(), before, "a lag starts a new session");
        assert_entry_state_cleared(&c);
        assert_eq!(c.ui.page, Page::Lock);
        c.epoch()
    };
    assert_eq!(
        followups,
        [Followup::ReloadStatus],
        "nothing to load while locked"
    );
    // The late `Locked` arrives (it starts one more session) and changes nothing that shows.
    rig.settle(|c| c.epoch() != after_lag, WAIT);
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    assert_entry_state_cleared(&rig.guard(d));

    // While unlocked, a lag clears the entry state too, keeps the main window and reloads
    // everything; the invite of the sheet it took is cancelled (R88, Task 9).
    rig.core(d).unlock(PASSWORD).expect("unlock");
    rig.settle(|c| c.ui.page == Page::Main, WAIT);
    let before = {
        let mut c = rig.guard(d);
        fill_entry_state(&mut c, vault);
        c.epoch()
    };
    let followups = rig.guard(d).on_events_lagged();
    {
        let c = rig.guard(d);
        assert_ne!(c.epoch(), before, "a lag starts a new session");
        // R103: core still holds the join request: its dialog stays, the confirmation goes.
        assert_entry_state_cleared_but_requests(&c);
        assert_eq!(c.ui.page, Page::Main);
    }
    assert_eq!(
        followups,
        [
            Followup::ReloadStatus,
            Followup::ReloadAll,
            Followup::Diagnostics,
            Followup::CancelInvites
        ]
    );

    // A core that needs setup goes to onboarding.
    let fresh = rig.add_device("Mac B");
    let followups = rig.guard(fresh).on_events_lagged();
    assert_eq!(rig.guard(fresh).ui.page, Page::Onboarding);
    assert_eq!(followups, [Followup::ReloadStatus]);
}

/// The pump's `RecvError::Lagged` arm (R14), with a real lag: both async workers are blocked,
/// so the pump cannot receive while core sends more events than its receiver holds (64).
#[test]
fn event_pump_recovers_from_a_real_lag() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let vault = rig.core(d).vault().create("Work").expect("create vault");
    let before = {
        let mut c = rig.guard(d);
        fill_entry_state(&mut c, vault);
        c.epoch()
    };

    let (started_tx, started) = mpsc::channel();
    let mut holds = Vec::new();
    for _ in 0..2 {
        let (hold, release) = mpsc::channel::<()>();
        holds.push(hold);
        let started_tx = started_tx.clone();
        rig.handle().spawn(async move {
            started_tx.send(()).unwrap();
            // Blocks this worker until the test drops `hold`.
            let _ = release.recv();
        });
    }
    for _ in 0..2 {
        started.recv_timeout(WAIT).expect("both workers block");
    }
    // 100 `VaultsChanged` events: none of them starts a session.
    for i in 0..100 {
        rig.core(d)
            .vault()
            .set_allow_relay(vault, i % 2 == 0)
            .expect("set allow relay");
    }
    drop(holds);

    rig.settle(|c| c.epoch() != before, WAIT);
    let c = rig.guard(d);
    assert_eq!(c.epoch(), Epoch(before.0 + 1), "one lag, one new session");
    assert_entry_state_cleared_but_requests(&c);
    assert_eq!(c.ui.page, Page::Main, "the core is still unlocked");
}

#[test]
fn panicking_call_clears_busy() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");

    rig.guard(d).ui.busy = true;
    AppController::dispatch(
        rig.ctl(d),
        &rig.handle(),
        async { panic!("an async call panics on purpose") },
        |_: &mut Ctl, (): ()| Vec::new(),
    );
    rig.settle(|c| !c.ui.busy, WAIT);
    assert_eq!(rig.guard(d).ui.toast.as_deref(), Some(PANIC_TOAST));

    {
        let mut c = rig.guard(d);
        c.ui.busy = true;
        c.ui.toast = None;
    }
    AppController::dispatch_blocking(
        rig.ctl(d),
        &rig.handle(),
        || panic!("a synchronous call panics on purpose"),
        |_: &mut Ctl, (): ()| Vec::new(),
    );
    rig.settle(|c| !c.ui.busy, WAIT);
    assert_eq!(rig.guard(d).ui.toast.as_deref(), Some(PANIC_TOAST));

    // The runtime still runs calls after the panics.
    AppController::dispatch(
        rig.ctl(d),
        &rig.handle(),
        async { 2 + 2 },
        |c: &mut Ctl, four: i32| {
            c.ui.toast = Some(format!("{four}"));
            Vec::new()
        },
    );
    rig.settle(|c| c.ui.toast.as_deref() == Some("4"), WAIT);
}

#[test]
fn panicking_call_after_lock_changes_nothing() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let completed = Arc::new(AtomicBool::new(false));
    let marker = DropFlag(Arc::clone(&completed));
    let (release, wait) = mpsc::channel::<()>();

    AppController::dispatch_blocking(
        rig.ctl(d),
        &rig.handle(),
        move || {
            // Held until the lock below; then the call ends with a panic.
            let _ = wait.recv_timeout(WAIT);
            panic!("a synchronous call panics on purpose after a lock");
        },
        move |_: &mut Ctl, (): ()| {
            drop(marker);
            Vec::new()
        },
    );
    let _ = rig.guard(d).handle_event(CoreEvent::Locked);
    // A call of the new session (an unlock on the lock screen) is in progress.
    rig.guard(d).ui.busy = true;
    release.send(()).expect("the call waits");
    rig.settle(|_| completed.load(Ordering::SeqCst), WAIT);

    let c = rig.guard(d);
    assert_eq!(c.ui.toast, None, "a panic of an old session shows nothing");
    assert!(c.ui.busy, "the new session's call is still in progress");
    assert_eq!(c.ui.page, Page::Lock);
}

#[test]
fn handle_event_rules() {
    let mut rig = TestRig::new();
    let d = rig.add_device("Mac A");
    let mut c = rig.guard(d);
    assert_eq!(
        c.ui.page,
        Page::Onboarding,
        "the page follows the core state"
    );
    let vault = VaultId::random();
    let author = PeerId([9; 32]);

    // Not on the main window: entry, quarantine and fork events wait for the unlock reload.
    for ev in [
        CoreEvent::EntriesChanged { vault },
        CoreEvent::QuarantineChanged { vault, count: 1 },
        CoreEvent::ForkDetected { vault, author },
    ] {
        assert_eq!(c.handle_event(ev), []);
    }
    // R7: the diagnostics reload with the vault list (a locked core answers `Err(Locked)`, a
    // no-op, R35).
    assert_eq!(
        c.handle_event(CoreEvent::VaultsChanged),
        [Followup::ReloadVaults, Followup::Diagnostics]
    );

    let epoch: Epoch = c.epoch();
    assert_eq!(
        c.handle_event(CoreEvent::Unlocked),
        [Followup::ReloadAll, Followup::Diagnostics]
    );
    assert_eq!(c.ui.page, Page::Main);
    assert_eq!(c.epoch(), epoch, "an unlock keeps the session");
    assert_eq!(
        c.handle_event(CoreEvent::EntriesChanged { vault }),
        [Followup::ReloadRows(vault)]
    );
    assert_eq!(
        c.handle_event(CoreEvent::QuarantineChanged { vault, count: 2 }),
        [Followup::ReloadRows(vault)]
    );
    assert_eq!(
        c.handle_event(CoreEvent::ForkDetected { vault, author }),
        [Followup::ReloadSummary(vault)]
    );

    // A join request goes in front of every other modal, behind the requests before it.
    c.ui.modals.push_back(Modal::Confirm {
        text: "earlier".into(),
        action: ConfirmAction::DeleteEntry {
            vault,
            entry: EntryId::random(),
        },
    });
    let join = |n: u64| CoreEvent::JoinConfirm {
        request: JoinRequestId(n),
        device_name: format!("Mac {n}"),
        vault_name: "Work".into(),
        sas: Sas(111_222),
        relayed: false,
        vault: VaultId([7; 32]),
        peer: PeerId([8; 32]),
    };
    // R91: each new request asks for attention.
    assert_eq!(c.handle_event(join(1)), [Followup::Attention]);
    assert_eq!(c.handle_event(join(2)), [Followup::Attention]);
    let requests: Vec<_> =
        c.ui.modals
            .iter()
            .map(|m| match m {
                Modal::JoinConfirm { request, .. } => Some(request.0),
                _ => None,
            })
            .collect();
    assert_eq!(requests, [Some(1), Some(2), None]);

    assert_eq!(
        c.handle_event(CoreEvent::JoinConfirmClosed {
            request: JoinRequestId(1)
        }),
        []
    );
    assert!(matches!(
        c.ui.modals.front(),
        Some(Modal::JoinConfirm {
            request: JoinRequestId(2),
            ..
        })
    ));
    assert_eq!(c.ui.modals.len(), 2);

    // R95: the no-ack message waits in its own queue, not among the modals.
    assert_eq!(
        c.handle_event(CoreEvent::JoinAdmittedNoAck {
            device_name: "Mac C".into(),
            vault_name: "Work".into(),
        }),
        []
    );
    assert_eq!(c.ui.modals.len(), 2);
    assert_eq!(
        c.ui.notices.back(),
        Some(&NoAckNotice {
            device_name: "Mac C".into(),
            vault_name: "Work".into(),
        })
    );

    let epoch = c.epoch();
    assert_eq!(c.handle_event(CoreEvent::Locked), []);
    assert_eq!(c.ui.page, Page::Lock);
    assert_ne!(c.epoch(), epoch);
    assert!(c.ui.modals.is_empty());
    assert_eq!(
        c.ui.notices.len(),
        1,
        "R95: a new session keeps the message"
    );
}

// ------------------------------------------------------------------ Task 4: onboarding, lock

#[test]
fn setup_mismatch_is_refused_without_core_call() {
    let mut rig = TestRig::new();
    let d = rig.add_device("Mac A");

    for (password, confirm, message) in [
        ("hunter2", "hunter3", SETUP_MISMATCH),
        ("", "", SETUP_EMPTY),
        ("", "hunter2", SETUP_EMPTY),
    ] {
        AppController::setup(rig.ctl(d), &rig.handle(), secret(password), secret(confirm));
        let c = rig.guard(d);
        assert_eq!(
            c.ui.setup_error.as_deref(),
            Some(message),
            "{password:?} / {confirm:?}"
        );
        assert!(!c.ui.busy, "no core call started");
        assert_eq!(c.ui.page, Page::Onboarding);
    }
    // Nothing was dispatched: no completion comes, and the core still needs setup.
    assert!(
        rig.jobs.recv_timeout(Duration::from_millis(300)).is_err(),
        "a refused setup posts nothing"
    );
    assert_eq!(rig.core(d).lock_state(), LockState::NeedsSetup);

    // A matching pair: busy and no message while Argon2id runs, then the main window.
    AppController::setup(
        rig.ctl(d),
        &rig.handle(),
        secret(PASSWORD),
        secret(PASSWORD),
    );
    {
        let c = rig.guard(d);
        assert!(c.ui.busy, "busy during the derive");
        assert_eq!(c.ui.setup_error, None);
    }
    rig.settle(|c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
    assert_eq!(rig.guard(d).ui.setup_error, None);
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
}

#[test]
fn wrong_password_shows_message_and_stays_locked() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    rig.core(d).lock();
    rig.settle(|c| c.ui.page == Page::Lock, WAIT);

    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret("wrong"));
    {
        let c = rig.guard(d);
        assert!(c.ui.busy, "busy during the derive");
        assert_eq!(c.ui.lock_error, None);
    }
    rig.settle(|c| !c.ui.busy, WAIT);
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.lock_error.as_deref(), Some(WRONG_PASSWORD));
        assert_eq!(c.ui.page, Page::Lock);
    }
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);

    // A lock (⌘L on the lock screen) resets the lock screen: the message goes.
    rig.guard(d).lock();
    assert_eq!(rig.guard(d).ui.lock_error, None);
    assert_eq!(rig.guard(d).ui.page, Page::Lock);

    // A second wrong password, then the right one: the message (and a toast of an earlier
    // failure, which the lock screen shows in the same row) goes when the attempt starts.
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret("wrong again"));
    rig.settle(|c| !c.ui.busy, WAIT);
    assert_eq!(rig.guard(d).ui.lock_error.as_deref(), Some(WRONG_PASSWORD));
    rig.guard(d).ui.toast = Some(PANIC_TOAST.into());
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    {
        let c = rig.guard(d);
        assert!(c.ui.busy);
        assert_eq!(c.ui.lock_error, None);
        assert_eq!(c.ui.toast, None);
    }
    rig.settle(|c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
    assert_eq!(rig.guard(d).ui.lock_error, None);
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
}

/// Review Focus 1: a lock with a password revealed and an edit form half filled.
#[test]
fn lock_clears_all_entry_state() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let vault = rig.core(d).vault().create("Work").expect("create vault");
    let before = {
        let mut c = rig.guard(d);
        fill_entry_state(&mut c, vault);
        // R3: a new entry's form with typed fields.
        c.ui.edit = Some(EditForm::new(
            vault,
            None,
            None,
            login_form("Bank", "me", "hunter2", "https://bank.example", TOTP_SECRET),
        ));
        assert!(c.ui.revealed.is_some());
        c.epoch()
    };

    // The explicit lock (⌘L, Task 11): at once, before any event.
    rig.guard(d).lock();
    {
        let c = rig.guard(d);
        assert_eq!(
            c.epoch(),
            Epoch(before.0 + 1),
            "a lock starts a new session"
        );
        assert_entry_state_cleared(&c);
        assert_eq!(c.ui.page, Page::Lock);
        // Task 5: `assert_entry_state_cleared` checks the list models too.
    }
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);

    // The `Locked` event of that lock starts one more session and changes nothing that shows.
    rig.settle(|c| c.epoch() == Epoch(before.0 + 2), WAIT);
    {
        let c = rig.guard(d);
        assert_entry_state_cleared(&c);
        assert_eq!(c.ui.page, Page::Lock);
    }

    // Unlock: the main window with no old form and no revealed value.
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    rig.settle(|c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
    let c = rig.guard(d);
    assert!(c.ui.edit.is_none(), "unlock does not bring back the form");
    assert!(c.ui.revealed.is_none());
    assert_eq!(c.ui.selected_entry, None);
}

/// Review N1: ⌘L while the Argon2id run of an unlock is in progress.
#[test]
fn lock_during_unlock_resets_lock_screen() {
    let mut rig = TestRig::new();
    let (d, derive) = add_slow_device(&mut rig, "Mac A", Duration::from_secs(1));
    rig.core(d).lock();
    rig.settle_on(d, |c| c.ui.page == Page::Lock, WAIT);

    let ends = rig.guard(d).unlock_ends();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    let asked = Instant::now();
    let before = {
        let c = rig.guard(d);
        assert!(c.ui.busy, "busy during the derive");
        c.epoch()
    };
    // Well into the derive: the blocking thread runs `core.unlock` now. A placement in the window
    // of the derive, not a wait for a result (R182): nothing outside core marks the moment core
    // reads its lock count, and the other order (the lock first) would make core unlock and the
    // window lock it again, which the checks below see (a second session, a `Locked` event).
    thread::sleep(derive / 5);
    rig.guard(d).lock();
    assert!(asked.elapsed() < derive, "the lock came during the derive");
    // At once, with no `Locked` event (the core was locked already).
    {
        let c = rig.guard(d);
        assert!(!c.ui.busy, "busy off: the field is enabled");
        assert_eq!(c.ui.page, Page::Lock);
        assert_eq!(c.ui.lock_error, None, "no error text");
        assert_eq!(c.epoch(), Epoch(before.0 + 1));
    }

    // After the derive: the completion is dropped and changes nothing (R182: the attempt's end,
    // then every job it posted).
    rig.settle_on(d, |c| c.unlock_ends() == ends + 1, SLOW);
    rig.drain();
    let c = rig.guard(d);
    assert_eq!(
        c.epoch(),
        Epoch(before.0 + 1),
        "no `Locked` event and no other session"
    );
    assert!(!c.ui.busy);
    assert_eq!(c.ui.page, Page::Lock);
    assert_eq!(c.ui.lock_error, None);
    drop(c);
    assert_eq!(
        rig.core(d).lock_state(),
        LockState::Locked,
        "core refused the unlock (`Err(Locked)`)"
    );
}

/// The bound of a settle that waits for a slow (calibrated) Argon2id run.
const SLOW: Duration = Duration::from_secs(30);

/// Starts a setup of `PASSWORD` through the controller on device `d` (a slow KDF) and waits until
/// the blocking thread runs `core.setup`. Returns the epoch at the start.
fn start_slow_setup(rig: &TestRig, d: usize) -> Epoch {
    AppController::setup(
        rig.ctl(d),
        &rig.handle(),
        secret(PASSWORD),
        secret(PASSWORD),
    );
    let epoch = {
        let c = rig.guard(d);
        assert!(c.ui.busy && c.ui.setup_in_flight, "busy during the derive");
        c.epoch()
    };
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        rig.core(d).lock_state(),
        LockState::NeedsSetup,
        "the setup still derives"
    );
    epoch
}

/// R28: ⌘L while the setup derives is kept until the setup ends, then locks: the user's lock
/// wins, and UI and core end in the same state.
#[test]
fn lock_during_setup_locks_when_setup_ends() {
    let mut rig = TestRig::new();
    let d = rig.add_device_with_kdf("Mac A", slow_kdf(Duration::from_millis(1500)));
    let before = start_slow_setup(&rig, d);

    rig.guard(d).lock();
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.page, Page::Onboarding);
        assert!(c.ui.busy && c.ui.setup_in_flight, "the form stays busy");
        assert_eq!(c.epoch(), before, "no new session yet");
    }
    assert_eq!(rig.core(d).lock_state(), LockState::NeedsSetup);

    // The setup ends; the kept lock runs (one session), then its `Locked` event (one more).
    rig.settle_on(
        d,
        |c| c.epoch() == Epoch(before.0 + 2) && !c.ui.setup_in_flight,
        SLOW,
    );
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.page, Page::Lock);
        assert!(!c.ui.busy);
    }
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);

    // The stored password is the first (and only) one.
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, SLOW);
    assert_eq!(rig.guard(d).ui.lock_error, None);
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
}

/// R28 (b): the setup is done in core (Unlocked) but neither its completion nor its `Unlocked`
/// event has reached the UI thread: the page is still Onboarding. A lock then locks at once.
#[test]
fn lock_after_setup_before_unlocked_event_locks() {
    let mut rig = TestRig::new();
    let d = rig.add_device("Mac A");
    AppController::setup(
        rig.ctl(d),
        &rig.handle(),
        secret(PASSWORD),
        secret(PASSWORD),
    );
    let before = rig.guard(d).epoch();
    let deadline = Instant::now() + WAIT;
    while rig.core(d).lock_state() != LockState::Unlocked {
        assert!(
            Instant::now() < deadline,
            "the setup did not end within {WAIT:?}"
        );
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        rig.guard(d).ui.page,
        Page::Onboarding,
        "nothing delivered yet"
    );

    rig.guard(d).lock();
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.page, Page::Lock);
        assert_eq!(c.epoch(), Epoch(before.0 + 1));
    }
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);

    // The setup's completion (dropped), its `Unlocked` event and the lock's `Locked` event.
    rig.settle_on(
        d,
        |c| c.epoch() == Epoch(before.0 + 2) && !c.ui.setup_in_flight,
        WAIT,
    );
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
}

/// R28 (Codex re-check): an event lag during a setup starts a new session, but the onboarding
/// form stays busy until the setup ends, so no second setup can start.
#[test]
fn lag_during_setup_keeps_form_busy() {
    let mut rig = TestRig::new();
    let d = rig.add_device_with_kdf("Mac A", slow_kdf(Duration::from_millis(1500)));
    let before = start_slow_setup(&rig, d);

    let _ = rig.guard(d).on_events_lagged();
    {
        let c = rig.guard(d);
        assert_eq!(c.epoch(), Epoch(before.0 + 1));
        assert_eq!(c.ui.page, Page::Onboarding);
        assert!(c.ui.setup_in_flight, "the form stays busy after the lag");
    }
    // A second setup is refused: nothing is dispatched (it would set `busy`).
    AppController::setup(rig.ctl(d), &rig.handle(), secret("other"), secret("other"));
    {
        let c = rig.guard(d);
        assert!(!c.ui.busy, "no second setup started");
        assert_eq!(c.ui.setup_error, None);
    }

    // The first setup ends: its completion is dropped (old session), its `Unlocked` event shows
    // the main window, and the form is free again.
    rig.settle_on(
        d,
        |c| c.ui.page == Page::Main && !c.ui.setup_in_flight,
        SLOW,
    );
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
    rig.guard(d).lock();
    let locked = rig.guard(d).epoch();
    rig.settle_on(d, |c| c.epoch() != locked, WAIT);
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, SLOW);
    assert_eq!(
        rig.guard(d).ui.lock_error,
        None,
        "the first password is stored"
    );
}

// ---------------------------------------------------------------- Task 5: the main window

/// The texts of the main window (plan 1D Task 5, verbatim).
const IN_SYNC: &str = "In sync";
const NO_PEERS: &str = "No other device online";
const PAUSED: &str = "reachable only via relay — sync paused";
const RELAY_DETAIL: &str = "No relay server is reachable from this network, so devices on other \
                            networks cannot be found. Devices on this network still sync.";
const SLOW_PATH_DETAIL: &str = "If your other device is on, the path to it may be relay-only. A \
                                slow first connection can show this instead of 'sync paused'.";
const SLOW_SYNC_DETAIL: &str = "Sync is taking long. On a very slow connection (below about 21 \
                                KB/s) sync restarts often.";
const FORK_TEXT: &str = "This device identity is in use on two computers. Remove p2pass data on \
                         one of them and pair it again.";
const LAN_TEXT: &str = "LAN sync is blocked by macOS settings. Allow p2pass in System Settings → \
                        Privacy & Security → Local Network.";
const DAMAGE_TEXT: &str =
    "Some data on this Mac could not be read. Your other devices still hold it.";

fn quarantine_text(vault: &str) -> String {
    format!("Some items in {vault} could not be read on this device.")
}

fn missing_key_text(vault: &str) -> String {
    format!("{vault} cannot sync on this Mac: its sync key is missing from the keychain.")
}

fn lan_banner() -> Banner {
    Banner {
        vault: None,
        subject: None,
        text: LAN_TEXT.into(),
        action: Some(BannerAction::OpenLocalNetworkSettings),
    }
}

/// A window warning (no vault).
fn window_banner(text: &str) -> Banner {
    Banner {
        vault: None,
        subject: None,
        text: text.into(),
        action: None,
    }
}

/// A warning about `vault` (R40, R42: the vault on its own line).
fn vault_banner(vault: &str, text: String) -> Banner {
    Banner {
        vault: Some(vault.into()),
        subject: None,
        text,
        action: None,
    }
}

/// The fork banner of `vault`, naming `devices`.
fn fork_banner(vault: &str, devices: String) -> Banner {
    Banner {
        subject: Some(devices),
        ..vault_banner(vault, FORK_TEXT.into())
    }
}

/// The main window as the bridge renders it now.
fn vm(c: &Ctl) -> MainVm {
    c.main_vm(Instant::now())
}

/// The vault section of the sidebar: vaults, their folders and "No folder".
fn vault_rows(vm: &MainVm) -> Vec<SidebarRow> {
    vm.sidebar
        .iter()
        .filter(|r| !matches!(r.key, RowKey::Kind(_)))
        .cloned()
        .collect()
}

/// The "Kinds" section: kind, label and count.
fn kind_rows(vm: &MainVm) -> Vec<(Kind, String, usize)> {
    vm.sidebar
        .iter()
        .filter_map(|r| match r.key {
            RowKey::Kind(k) => Some((k, r.label.clone(), r.count)),
            _ => None,
        })
        .collect()
}

fn titles(vm: &MainVm) -> Vec<String> {
    vm.rows.iter().map(|r| r.title.clone()).collect()
}

fn sidebar_row(key: RowKey, label: &str, count: usize, depth: u8) -> SidebarRow {
    SidebarRow {
        key,
        label: label.into(),
        count,
        depth,
        leaving: false,
    }
}

fn login(title: &str, username: &str) -> Entry {
    Entry::new(EntryBody::Login(Login {
        title: title.into(),
        username: username.into(),
        password: "pw".into(),
        urls: Vec::new(),
        totp_secret: None,
        notes: String::new(),
    }))
}

fn card(title: &str) -> Entry {
    Entry::new(EntryBody::Card(Card {
        title: title.into(),
        holder: "A".into(),
        number: "4111111111111111".into(),
        expiry: "12/30".into(),
        cvv: "123".into(),
        notes: String::new(),
    }))
}

fn folder(name: &str) -> Entry {
    Entry::new(EntryBody::Folder(Folder { name: name.into() }))
}

fn in_folder(mut entry: Entry, folder: &Entry) -> Entry {
    entry.folder = Some(folder.entry_id);
    entry
}

/// The first 8 hex characters of `peer`: how the window names a device that has no name.
fn short(peer: PeerId) -> String {
    peer.to_hex()[..8].to_owned()
}

/// A record stamp of now, for a device on the system clock.
fn hlc_now() -> Hlc {
    let wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_millis() as u64;
    Hlc {
        wall_ms,
        counter: 0,
    }
}

/// Selects `key` in the sidebar of device `d`, as a click does.
fn select(rig: &TestRig, d: usize, key: RowKey) {
    AppController::select_row(rig.ctl(d), &rig.handle(), key);
}

#[test]
fn sidebar_lists_vaults_folders_and_no_folder() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let core = rig.core(d).clone();
    let personal = core.vault().create("Personal").expect("create vault");
    let work = core.vault().create("Work").expect("create vault");
    let dev = folder("Dev");
    for entry in [
        dev.clone(),
        in_folder(login("GitHub", "me"), &dev),
        in_folder(card("Visa"), &dev),
        login("Bank", "me2"),
    ] {
        core.entry().save(personal, &entry).expect("save");
    }
    core.entry().save(work, &login("VPN", "ops")).expect("save");

    let expected = vec![
        sidebar_row(RowKey::Vault(personal), "Personal", 3, 0),
        sidebar_row(RowKey::Folder(personal, dev.entry_id), "Dev", 2, 1),
        sidebar_row(RowKey::NoFolder(personal), "No folder", 1, 1),
        sidebar_row(RowKey::Vault(work), "Work", 1, 0),
        sidebar_row(RowKey::NoFolder(work), "No folder", 1, 1),
    ];
    rig.settle(
        |c| vault_rows(&vm(c)) == expected && vm(c).rows.len() == 3,
        WAIT,
    );

    // The first vault is selected, and the list shows all of its items, sorted by title.
    let shown = vm(&rig.guard(d));
    assert_eq!(shown.selected, [RowKey::Vault(personal)]);
    assert_eq!(titles(&shown), ["Bank", "GitHub", "Visa"]);
    assert_eq!(shown.list_title, "Personal");
    // The "Kinds" section counts the items of the list.
    assert_eq!(
        kind_rows(&shown),
        [
            (Kind::Login, "Logins".to_owned(), 2),
            (Kind::Passkey, "Passkeys".to_owned(), 0),
            (Kind::Card, "Cards".to_owned(), 1),
            (Kind::Identity, "Identities".to_owned(), 0),
            (Kind::SshKey, "SSH keys".to_owned(), 0),
            (Kind::Secret, "Secrets".to_owned(), 0),
        ]
    );

    // An entry saved into the other vault changes its count, not the list.
    core.entry()
        .save(work, &login("Mail", "ops"))
        .expect("save");
    rig.settle(
        |c| vault_rows(&vm(c))[3] == sidebar_row(RowKey::Vault(work), "Work", 2, 0),
        WAIT,
    );
    assert_eq!(titles(&vm(&rig.guard(d))), ["Bank", "GitHub", "Visa"]);
}

#[test]
fn fork_banner_names_device() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    for name in ["Work", "Home"] {
        rig.core(d).vault().create(name).expect("create vault");
    }
    rig.settle(|c| c.ui.vaults.len() == 2, WAIT);
    let named = PeerId([0x11; 32]);
    let unnamed = PeerId([0xab; 32]);

    let mut c = rig.guard(d);
    assert_eq!(vm(&c).banners, []);
    let forked = vec![
        MemberInfo {
            peer: named,
            name: Some("Mac B".into()),
            is_self: false,
        },
        MemberInfo {
            peer: unnamed,
            name: None,
            is_self: false,
        },
    ];
    // The vault list is sorted by name: Home, then Work.
    let devices = format!("Mac B, {}", short(unnamed));
    c.ui.vaults[0].summary.forked = forked.clone();
    assert_eq!(vm(&c).banners, [fork_banner("Home", devices.clone())]);
    // The same devices forked in a second vault: a banner for each vault, each naming its vault
    // (R40).
    c.ui.vaults[1].summary.forked = forked;
    assert_eq!(
        vm(&c).banners,
        [
            fork_banner("Home", devices.clone()),
            fork_banner("Work", devices)
        ]
    );
    // Two devices with one name are two devices: no merge by name, only by `PeerId`.
    let twin = MemberInfo {
        peer: PeerId([0x22; 32]),
        name: Some("Mac B".into()),
        is_self: false,
    };
    c.ui.vaults[0].summary.forked = vec![
        MemberInfo {
            peer: named,
            name: Some("Mac B".into()),
            is_self: false,
        },
        twin.clone(),
        twin,
    ];
    assert_eq!(
        vm(&c).banners[0],
        fork_banner("Home", "Mac B, Mac B".into())
    );
}

/// A rig device whose LAN banner grace is `grace`; the grace timer starts now.
fn lan_device(rig: &mut TestRig, grace: Duration) -> usize {
    let d = rig.add_unlocked("Mac A");
    rig.guard(d).set_timing(Timing {
        lan_banner_grace: grace,
        ..Timing::DEFAULT
    });
    AppController::start_lan_grace(rig.ctl(d), &rig.handle());
    d
}

fn has_lan_banner(rig: &TestRig, d: usize) -> bool {
    vm(&rig.guard(d)).banners.contains(&lan_banner())
}

/// The real timer path: with a short grace the timer's completion arrives and the banner shows.
#[test]
fn lan_blocked_banner_shows_settings_path() {
    let mut rig = TestRig::new();
    let d = lan_device(&mut rig, Duration::from_millis(300));
    let me = rig.core(d).peer_id();
    assert_eq!(
        LOCAL_NETWORK_SETTINGS_URL,
        "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork"
    );
    assert!(!has_lan_banner(&rig, d));

    // `CoreEvent::LanBlocked { blocked: true }`.
    rig.net.set_lan_blocked(me, true);
    rig.settle(|c| c.ui.lan_blocked, WAIT);
    // The timer's completion ends the grace; the banner shows.
    rig.settle(|c| vm(c).banners.contains(&lan_banner()), WAIT);

    // `node.lan_blocked()`, read again when events may be lost (start, R14).
    rig.guard(d).ui.lan_blocked = false;
    AppController::run_followups(rig.ctl(d), &rig.handle(), vec![Followup::ReloadStatus]);
    rig.settle(|c| vm(c).banners.contains(&lan_banner()), WAIT);

    // Restored: the banner goes.
    rig.net.set_lan_blocked(me, false);
    rig.settle(|c| !vm(c).banners.contains(&lan_banner()), WAIT);
}

/// During the grace no banner shows, whatever the state; when the grace ends the banner shows
/// at once if the block is still there, and then follows the state.
#[test]
fn lan_banner_waits_for_the_end_of_the_grace() {
    let mut rig = TestRig::new();
    let d = lan_device(&mut rig, Duration::from_secs(60));
    let me = rig.core(d).peer_id();
    rig.net.set_lan_blocked(me, true);
    rig.settle(|c| c.ui.lan_blocked, WAIT);
    assert!(!has_lan_banner(&rig, d), "no banner during the grace");

    AppController::end_lan_grace_now(rig.ctl(d));
    assert!(
        has_lan_banner(&rig, d),
        "the banner shows when the grace ends"
    );

    rig.net.set_lan_blocked(me, false);
    rig.settle(|c| !vm(c).banners.contains(&lan_banner()), WAIT);
}

/// A block that ends during the grace shows no banner, ever.
#[test]
fn lan_banner_never_shows_when_the_block_ends_in_the_grace() {
    let mut rig = TestRig::new();
    let d = lan_device(&mut rig, Duration::from_secs(60));
    let me = rig.core(d).peer_id();
    rig.net.set_lan_blocked(me, true);
    rig.settle(|c| c.ui.lan_blocked, WAIT);
    assert!(!has_lan_banner(&rig, d));
    rig.net.set_lan_blocked(me, false);
    rig.settle(|c| !c.ui.lan_blocked, WAIT);
    AppController::end_lan_grace_now(rig.ctl(d));
    assert!(!has_lan_banner(&rig, d));
}

/// A lock (a new session) during the grace neither ends nor restarts it; after the grace a lock
/// keeps it over.
#[test]
fn lan_banner_grace_survives_a_lock() {
    let mut rig = TestRig::new();
    let d = lan_device(&mut rig, Duration::from_secs(60));
    let me = rig.core(d).peer_id();
    assert_eq!(rig.guard(d).lan_grace_starts(), 1);
    rig.net.set_lan_blocked(me, true);
    rig.settle(|c| c.ui.lan_blocked, WAIT);

    rig.guard(d).lock();
    assert!(
        !rig.guard(d).ui.lan_grace_over,
        "the lock did not end the grace"
    );
    assert_eq!(
        rig.guard(d).lan_grace_starts(),
        1,
        "the lock started no timer"
    );
    assert!(!has_lan_banner(&rig, d), "still no banner after the lock");

    AppController::end_lan_grace_now(rig.ctl(d));
    assert!(has_lan_banner(&rig, d), "the banner follows the state");
    rig.net.set_lan_blocked(me, false);
    rig.settle(|c| !vm(c).banners.contains(&lan_banner()), WAIT);
    rig.net.set_lan_blocked(me, true);
    rig.settle(|c| vm(c).banners.contains(&lan_banner()), WAIT);

    // A lock after the grace keeps the flag.
    rig.guard(d).lock();
    assert!(
        rig.guard(d).ui.lan_grace_over,
        "a lock does not restart the grace"
    );
    assert_eq!(rig.guard(d).lan_grace_starts(), 1);
    assert!(has_lan_banner(&rig, d));
}

#[test]
fn kind_filter_and_folder_filter_combine() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let core = rig.core(d).clone();
    let work = core.vault().create("Work").expect("create vault");
    let dev = folder("Dev");
    for entry in [
        dev.clone(),
        in_folder(login("GitHub", "me"), &dev),
        in_folder(card("Visa"), &dev),
        login("Bank", "me"),
    ] {
        core.entry().save(work, &entry).expect("save");
    }
    rig.settle(|c| vm(c).rows.len() == 3, WAIT);

    select(&rig, d, RowKey::Folder(work, dev.entry_id));
    rig.settle(|c| titles(&vm(c)) == ["GitHub", "Visa"], WAIT);

    // The kind filter applies to the loaded list at once: no core call.
    select(&rig, d, RowKey::Kind(Kind::Login));
    let shown = vm(&rig.guard(d));
    assert_eq!(titles(&shown), ["GitHub"]);
    assert_eq!(
        shown.selected,
        [
            RowKey::Folder(work, dev.entry_id),
            RowKey::Kind(Kind::Login)
        ]
    );

    // A folder change keeps the kind filter.
    select(&rig, d, RowKey::NoFolder(work));
    rig.settle(|c| titles(&vm(c)) == ["Bank"], WAIT);
    assert_eq!(
        vm(&rig.guard(d)).selected,
        [RowKey::NoFolder(work), RowKey::Kind(Kind::Login)]
    );
    select(&rig, d, RowKey::Kind(Kind::Card));
    assert_eq!(titles(&vm(&rig.guard(d))), Vec::<String>::new());
    // The selected kind again: the filter goes.
    select(&rig, d, RowKey::Kind(Kind::Card));
    assert_eq!(titles(&vm(&rig.guard(d))), ["Bank"]);
    assert_eq!(rig.guard(d).ui.selected_kind, None);

    select(&rig, d, RowKey::Vault(work));
    rig.settle(
        |c| titles(&vm(c)) == ["Bank", "GitHub", "Visa"] && c.reads().idle,
        WAIT,
    );

    // R42: the row of the list already shown starts no read (a read in flight would show as
    // not idle: its end runs on this thread, which has not run since).
    select(&rig, d, RowKey::Vault(work));
    assert!(
        rig.guard(d).reads().idle,
        "no list read for the same selection"
    );
}

#[test]
fn search_spans_vaults_and_clears_selection() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let core = rig.core(d).clone();
    let personal = core.vault().create("Personal").expect("create vault");
    let work = core.vault().create("Work").expect("create vault");
    let dev = folder("Dev");
    let bank = in_folder(login("Bank of A", "me"), &dev);
    core.entry().save(personal, &dev).expect("save");
    core.entry().save(personal, &bank).expect("save");
    core.entry()
        .save(personal, &login("Other", "x"))
        .expect("save");
    core.entry()
        .save(work, &login("bank card", "ops"))
        .expect("save");
    rig.settle(|c| vm(c).rows.len() == 2, WAIT);
    // An item is open in the detail pane (Task 6 selects it).
    rig.guard(d).ui.selected_entry = Some(bank.entry_id);

    AppController::set_query(rig.ctl(d), &rig.handle(), "bank".into());
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.selected_entry, None, "a search clears the selection");
        let shown = vm(&c);
        assert!(shown.searching);
        assert_eq!(shown.selected, [], "no sidebar row is highlighted");
        assert_eq!(shown.status, None);
    }
    // Every vault and folder: core.search.
    rig.settle(|c| vm(c).rows.len() == 2, WAIT);
    let shown = vm(&rig.guard(d));
    let found: Vec<(VaultId, String, String)> = shown
        .rows
        .iter()
        .map(|r| (r.vault, r.title.clone(), r.subtitle.clone()))
        .collect();
    // Sorted by title, ignoring case (core).
    assert_eq!(
        found,
        [
            (work, "bank card".to_owned(), "ops".to_owned()),
            (personal, "Bank of A".to_owned(), "me".to_owned()),
        ]
    );

    // Each edit searches again; a slower result of an older query never shows. Both searches
    // end (the second runs after the first, R41), then the result is the newer query's.
    let before = rig.guard(d).reads();
    AppController::set_query(rig.ctl(d), &rig.handle(), "ban".into());
    AppController::set_query(rig.ctl(d), &rig.handle(), "oth".into());
    rig.settle(
        |c| c.reads().searches >= before.searches + 2 && c.reads().idle,
        WAIT,
    );
    assert_eq!(titles(&vm(&rig.guard(d))), ["Other"]);

    // An empty query shows the list of the selection again.
    AppController::set_query(rig.ctl(d), &rig.handle(), String::new());
    let shown = vm(&rig.guard(d));
    assert!(!shown.searching);
    assert_eq!(titles(&shown), ["Bank of A", "Other"]);
    assert_eq!(shown.selected, [RowKey::Vault(personal)]);

    // A click in the sidebar ends a search.
    AppController::set_query(rig.ctl(d), &rig.handle(), "bank".into());
    select(&rig, d, RowKey::Vault(work));
    assert_eq!(rig.guard(d).ui.query, "");
    rig.settle(|c| titles(&vm(c)) == ["bank card"], WAIT);
}

#[test]
fn paused_status_names_device_and_shows_toggle() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    rig.settle(|c| c.ui.selected_vault == Some(work), WAIT);
    let unnamed = PeerId([0xab; 32]);

    // As the dialing side sees it (only that side shows `Paused`, 1C notes 4 and 5).
    let followups = rig.guard(d).handle_event(CoreEvent::SyncStatus {
        vault: work,
        status: SyncStatus::Paused {
            relay_only: vec![
                MemberInfo {
                    peer: PeerId([0x11; 32]),
                    name: Some("Mac B".into()),
                    is_self: false,
                },
                MemberInfo {
                    peer: unnamed,
                    name: None,
                    is_self: false,
                },
            ],
        },
    });
    assert_eq!(followups, []);
    assert_eq!(
        vm(&rig.guard(d)).status,
        Some(VaultStatusVm {
            devices: Some(format!("Mac B, {}", short(unnamed))),
            text: PAUSED.into(),
            detail: None,
            warning: true,
            in_sync: false,
            show_relay_toggle: true,
            allow_relay: false,
        })
    );

    // The toggle: `set_allow_relay` off the UI thread, then the `VaultsChanged` reload.
    AppController::set_allow_relay(rig.ctl(d), &rig.handle(), true);
    rig.settle(
        |c| {
            vm(c)
                .status
                .is_some_and(|s| s.allow_relay && s.show_relay_toggle)
        },
        WAIT,
    );
    assert!(rig.core(d).vault().allow_relay(work).expect("allow relay"));

    // In sync over the relay: the toggle stays, so it can be turned off again.
    let _ = rig.guard(d).handle_event(CoreEvent::SyncStatus {
        vault: work,
        status: SyncStatus::InSync,
    });
    assert_eq!(
        vm(&rig.guard(d)).status,
        Some(VaultStatusVm {
            devices: None,
            text: IN_SYNC.into(),
            detail: None,
            warning: false,
            in_sync: true,
            show_relay_toggle: true,
            allow_relay: true,
        })
    );
}

#[test]
fn quarantine_banner_appears() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let core = rig.core(d).clone();
    let work = core.vault().create("Work").expect("create vault");
    rig.settle(|c| c.ui.selected_vault == Some(work), WAIT);
    assert_eq!(vm(&rig.guard(d)).banners, []);

    // A record of another member that does not open under the vault key: quarantine.
    let member = second_member(&core, work);
    let record = foreign_record(
        &member,
        work,
        &login("x", "y"),
        hlc_now(),
        1,
        None,
        &VaultKey::generate(),
    );
    insert_foreign_record(&core, work, &record);
    assert_eq!(core.vault().quarantine_count(work).expect("count"), 1);

    rig.settle(
        |c| vm(c).banners == [vault_banner("Work", quarantine_text("Work"))],
        WAIT,
    );
}

#[test]
fn no_relay_reason_shown_for_no_peers() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let core = rig.core(d).clone();
    let work = core.vault().create("Work").expect("create vault");
    rig.settle(|c| c.ui.selected_vault == Some(work), WAIT);
    let status = |c: &Ctl| vm(c).status.expect("the status of the selected vault");
    assert_eq!(status(&rig.guard(d)).text, NO_PEERS);
    assert_eq!(status(&rig.guard(d)).detail, None, "no other member");

    // The relay check failed (`OnlineCheck`, R33): the reason shows.
    rig.guard(d).set_relay_online(false);
    assert_eq!(status(&rig.guard(d)).detail.as_deref(), Some(RELAY_DETAIL));
    rig.guard(d).set_relay_online(true);
    assert_eq!(status(&rig.guard(d)).detail, None);

    // With another member, `NoPeers` may hide a relay-only path (1C final M3).
    let _member = second_member(&core, work);
    rig.settle(
        |c| status(c).detail.as_deref() == Some(SLOW_PATH_DETAIL),
        WAIT,
    );
    // The relay reason comes first.
    rig.guard(d).set_relay_online(false);
    assert_eq!(status(&rig.guard(d)).detail.as_deref(), Some(RELAY_DETAIL));
}

/// Two devices on one `MemNetwork`, the main window loaded on A. During a partition a third
/// member's identity has seq 2 on A only (A's mark stays 0: seq 1 is missing), and seq 1 and an
/// other seq 2 on B. After the heal B backfills A from seq 1, A's ingest finds two records under
/// seq 2 (`ForkDetected`, with no `VaultsChanged`), and A's fork banner names the device.
#[test]
fn fork_detected_after_window_populated_shows_banner() {
    let mut rig = TestRig::new();
    let (dir_a, dir_b) = (
        tempfile::tempdir().expect("temp dir"),
        tempfile::tempdir().expect("temp dir"),
    );
    let (a, b, vault) = paired_cores(dir_a.path(), dir_b.path());
    // Known to A now, to B after the first sync.
    let member = second_member(&a, vault);
    let (pa, pb) = (a.peer_id(), b.peer_id());
    let da = rig.add_core(a, dir_a);
    let db = rig.add_core(b, dir_b);
    rig.settle_on(
        da,
        |c| c.ui.selected_vault == Some(vault) && vm(c).status.is_some(),
        WAIT,
    );
    assert_eq!(vm(&rig.guard(da)).banners, []);

    let deadline = Instant::now() + Duration::from_secs(20);
    while !rig
        .core(db)
        .vault()
        .members(vault)
        .expect("members")
        .iter()
        .any(|m| m.peer == member.peer_id())
    {
        assert!(Instant::now() < deadline, "B did not learn the member");
        rig.drain();
        thread::sleep(Duration::from_millis(20));
    }

    rig.net.set_reachable(pa, pb, false);
    let vk = vault_key(rig.core(da), vault);
    let stamp = Hlc {
        wall_ms: TEST_NOW_MS,
        counter: 1,
    };
    for (d, seq, title) in [(da, 2, "from A"), (db, 1, "first"), (db, 2, "from B")] {
        let record = foreign_record(&member, vault, &login(title, "m"), stamp, seq, None, &vk);
        insert_foreign_record(rig.core(d), vault, &record);
    }
    rig.settle_on(da, |c| titles(&vm(c)) == ["from A"], WAIT);
    assert_eq!(vm(&rig.guard(da)).banners, []);

    rig.net.set_reachable(pa, pb, true);
    rig.node(da).sync_now();
    rig.node(db).sync_now();
    let expected = fork_banner("paired vault", short(member.peer_id()));
    rig.settle_on(
        da,
        |c| vm(c).banners == std::slice::from_ref(&expected),
        Duration::from_secs(20),
    );
}

#[test]
fn damage_and_missing_sync_key_warnings() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    rig.settle(
        |c| c.ui.selected_vault == Some(work) && c.ui.diagnostics.is_some(),
        WAIT,
    );
    assert_eq!(vm(&rig.guard(d)).banners, []);

    // The topic-key item is gone from the key store; the next unlock reads the diagnostics.
    rig.core(d).lock();
    rig.settle(|c| c.ui.page == Page::Lock, WAIT);
    KeyStore::Memory(rig.keystore(d).clone())
        .delete(&format!("topic-key/{}", work.to_hex()))
        .expect("delete the topic key");
    rig.core(d).unlock(PASSWORD).expect("unlock");
    rig.settle(
        |c| vm(c).banners == [vault_banner("Work", missing_key_text("Work"))],
        WAIT,
    );

    // Each kind of damage gives the window warning.
    let mut c = rig.guard(d);
    let damaged = [
        Diagnostics {
            unreadable_vaults: vec![VaultId::random()],
            ..Diagnostics::default()
        },
        Diagnostics {
            damaged_vaults: vec![work],
            ..Diagnostics::default()
        },
        Diagnostics {
            damaged_entries: 2,
            ..Diagnostics::default()
        },
        Diagnostics {
            skipped_rows: 1,
            ..Diagnostics::default()
        },
    ];
    for diagnostics in damaged {
        c.ui.diagnostics = Some(diagnostics.clone());
        assert_eq!(
            vm(&c).banners,
            [window_banner(DAMAGE_TEXT)],
            "{diagnostics:?}"
        );
    }
    c.ui.diagnostics = Some(Diagnostics::default());
    assert_eq!(vm(&c).banners, []);
}

/// An `OnlineCheck` that records each call (its timeout and when it came) and answers `false`
/// after `delay`.
fn recording_check(delay: Duration) -> (OnlineCheck, mpsc::Receiver<(Duration, Instant)>) {
    let (calls_tx, calls) = mpsc::channel();
    let calls_tx = Mutex::new(calls_tx);
    let online: OnlineCheck = Arc::new(
        move |timeout: Duration| -> Pin<Box<dyn Future<Output = bool> + Send>> {
            let _ = calls_tx.lock().unwrap().send((timeout, Instant::now()));
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                false
            })
        },
    );
    (online, calls)
}

/// R33: the relay poll asks the `OnlineCheck` with 5 s first, then with 2 s, one period after the
/// check before ended (a short period through `Timing`); each result reaches `relay_online`.
#[test]
fn relay_poll_asks_5s_then_2s_each_period() {
    let mut rig = TestRig::new();
    let (online, calls) = recording_check(Duration::ZERO);
    let d = rig.add_device_with("Mac A", KdfParams::TEST, online, false);
    let period = Duration::from_millis(150);
    rig.guard(d).set_timing(Timing {
        relay_period: period,
        ..Timing::DEFAULT
    });

    AppController::start_relay_poll(rig.ctl(d), &rig.handle());
    let seen: Vec<(Duration, Instant)> = (0..3)
        .map(|_| calls.recv_timeout(WAIT).expect("a relay check"))
        .collect();
    let timeouts: Vec<Duration> = seen.iter().map(|(timeout, _)| *timeout).collect();
    assert_eq!(
        timeouts,
        [
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(2)
        ]
    );
    for pair in seen.windows(2) {
        let gap = pair[1].1.duration_since(pair[0].1);
        assert!(
            gap >= period,
            "two checks {gap:?} apart, the period is {period:?}"
        );
    }
    rig.settle(|c| c.ui.relay_online == Some(false), WAIT);
}

/// R33: a relay result applies also after a new session (relay status is not session state).
#[test]
fn relay_poll_result_survives_a_new_session() {
    let mut rig = TestRig::new();
    let (online, calls) = recording_check(Duration::from_millis(300));
    let d = rig.add_device_with("Mac A", KdfParams::TEST, online, true);
    rig.core(d).setup(PASSWORD).expect("setup");
    rig.settle(|c| c.ui.page == Page::Main, WAIT);

    AppController::start_relay_poll(rig.ctl(d), &rig.handle());
    calls.recv_timeout(WAIT).expect("the first check");
    // A lock while the check runs.
    let before = rig.guard(d).epoch();
    rig.guard(d).lock();
    assert_ne!(rig.guard(d).epoch(), before, "a new session");
    rig.settle(|c| c.ui.relay_online == Some(false), WAIT);
}

/// R34: `Syncing` for longer than the limit shows the slow-sync line; the timer of that
/// `Syncing` re-renders when the limit is reached. The device has no event pump (R41), so no
/// real `SyncStatus` can end the `Syncing` inside the test's window.
#[test]
fn long_syncing_shows_detail_after_its_timer() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    let after = Duration::from_millis(300);
    rig.guard(d).set_timing(Timing {
        slow_sync_after: after,
        ..Timing::DEFAULT
    });
    load_main(&rig, d);
    let renders = Arc::new(Mutex::new(Vec::<Instant>::new()));
    {
        let renders = Arc::clone(&renders);
        rig.guard(d)
            .set_on_change(move || renders.lock().unwrap().push(Instant::now()));
    }

    let since = Instant::now();
    let followups = rig.guard(d).handle_event(CoreEvent::SyncStatus {
        vault: work,
        status: SyncStatus::Syncing,
    });
    assert!(
        matches!(followups[..], [Followup::SlowSyncCheck { vault, .. }] if vault == work),
        "{followups:?}"
    );
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    let status = |c: &Ctl| vm(c).status.expect("the status");
    assert_eq!(status(&rig.guard(d)).text, "Syncing…");
    assert_eq!(status(&rig.guard(d)).detail, None);

    rig.settle(
        |_| renders.lock().unwrap().iter().any(|t| *t >= since + after),
        WAIT,
    );
    assert_eq!(
        status(&rig.guard(d)).detail.as_deref(),
        Some(SLOW_SYNC_DETAIL)
    );

    // Any other status ends it.
    let followups = rig.guard(d).handle_event(CoreEvent::SyncStatus {
        vault: work,
        status: SyncStatus::InSync,
    });
    assert_eq!(followups, []);
    assert_eq!(status(&rig.guard(d)).detail, None);
}

#[test]
fn create_vault_checks_name_and_selects_it() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    rig.guard(d).open_create_vault();
    let error = |c: &Ctl| c.ui.create_vault.as_ref().and_then(|f| f.error.clone());

    for (name, message) in [
        (String::new(), "Enter a vault name.".to_owned()),
        (
            "x".repeat(513),
            "This name is too long (513 of 512 bytes).".to_owned(),
        ),
    ] {
        AppController::create_vault(rig.ctl(d), &rig.handle(), name);
        assert_eq!(error(&rig.guard(d)), Some(message));
    }
    assert!(
        rig.core(d).vault().list().expect("list").is_empty(),
        "a refused name calls no core"
    );

    // 512 bytes is the limit; the new vault is selected.
    let name = "é".repeat(256);
    AppController::create_vault(rig.ctl(d), &rig.handle(), name.clone());
    assert!(
        rig.guard(d)
            .ui
            .create_vault
            .as_ref()
            .is_some_and(|f| f.busy)
    );
    rig.settle(
        |c| c.ui.create_vault.is_none() && vm(c).list_title == name,
        WAIT,
    );
    let id = rig.core(d).vault().list().expect("list")[0].id;
    assert_eq!(rig.guard(d).ui.selected_vault, Some(id));
}

/// R186 (Claude final review M5; the R58 shape): Cancel (and Escape) of "New vault" does nothing
/// while the create runs: the dialog stays, busy, and the create's result shows as usual (the
/// dialog closes and the new vault is selected). Before, the dialog closed, and the cancelled
/// vault still appeared and was selected.
#[test]
fn cancel_of_new_vault_waits_for_the_create() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    rig.guard(d).open_create_vault();
    AppController::create_vault(rig.ctl(d), &rig.handle(), "Work".into());
    let busy = |c: &Ctl| c.ui.create_vault.as_ref().map(|f| f.busy);
    assert_eq!(busy(&rig.guard(d)), Some(true));
    // The create's completion waits on this thread: the cancel comes first.
    rig.guard(d).cancel_create_vault();
    assert_eq!(busy(&rig.guard(d)), Some(true), "the dialog stays");
    rig.settle(
        |c| c.ui.create_vault.is_none() && vm(c).list_title == "Work",
        WAIT,
    );
    let id = rig.core(d).vault().list().expect("list")[0].id;
    assert_eq!(rig.guard(d).ui.selected_vault, Some(id));

    // Idle, Cancel closes the dialog.
    rig.guard(d).open_create_vault();
    rig.guard(d).cancel_create_vault();
    assert!(rig.guard(d).ui.create_vault.is_none());
}

/// Task 3 m9 and R35: a reload that a lock raced ends with `Err(Locked)`; it changes nothing
/// and shows no toast. This device has no event pump, so its `Locked` event never starts a new
/// session and the completions apply in the session they started in. The test waits until every
/// read has ended (R41) before it checks that nothing changed.
#[test]
fn reloads_that_race_a_lock_change_nothing() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    rig.core(d)
        .entry()
        .save(work, &login("Bank", "me"))
        .expect("save");
    load_main(&rig, d);
    AppController::set_query(rig.ctl(d), &rig.handle(), "ban".into());
    rig.settle(|c| vm(c).rows.len() == 1 && c.reads().idle, WAIT);
    let before = vm(&rig.guard(d));
    let started = rig.guard(d).reads();

    rig.core(d).lock();
    AppController::run_followups(
        rig.ctl(d),
        &rig.handle(),
        vec![
            Followup::ReloadAll,
            Followup::ReloadVaults,
            Followup::ReloadRows(work),
            Followup::ReloadSummary(work),
            Followup::Diagnostics,
        ],
    );
    // Every kind of read ran (and ended) after the lock.
    rig.settle(
        |c| {
            let now = c.reads();
            now.vaults > started.vaults
                && now.statuses > started.statuses
                && now.lists > started.lists
                && now.searches > started.searches
                && now.diagnostics > started.diagnostics
                && now.idle
        },
        WAIT,
    );
    let c = rig.guard(d);
    assert_eq!(c.ui.toast, None, "no toast");
    assert!(c.ui.diagnostics.is_some(), "the diagnostics stay");
    assert_eq!(vm(&c), before, "nothing changed");
}

/// R41: the guard of a search result itself (the one-search-at-a-time rule hides it in the
/// flow): a result read for an older query is dropped; `Err(Locked)` shows nothing.
#[test]
fn search_result_of_an_older_query_is_dropped() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    rig.core(d)
        .entry()
        .save(work, &login("Bank", "me"))
        .expect("save");
    load_main(&rig, d);
    let found = rig.core(d).search("bank").expect("search");
    assert_eq!(found.len(), 1);

    let mut c = rig.guard(d);
    c.ui.query = "other".into();
    assert_eq!(c.apply_search("bank", Ok(found.clone())), []);
    assert!(
        c.ui.results.is_empty(),
        "the older query's result is dropped"
    );
    c.ui.query = "bank".into();
    c.apply_search("bank", Ok(found));
    assert_eq!(c.ui.results.len(), 1, "the current query's result applies");
    c.apply_search("bank", Err(Error::Locked));
    assert_eq!(c.ui.toast, None);
    assert_eq!(c.ui.results.len(), 1);
    // R184 (R85): a failed search says so in a fixed text; core's reason goes to stderr only.
    c.apply_search("bank", Err(Error::Storage("disk I/O error".into())));
    assert_eq!(c.ui.toast.as_deref(), Some("Could not search. Try again."));
}

/// `EntryRow` (Task 5 interface): the subtitle is the username of a Login (its first URL when
/// it has none), the `rp_id` of a Passkey, the field names of a Secret; `lost_version` comes
/// from the summary (R41).
#[test]
fn entry_rows_carry_kind_and_subtitle() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    let bank = login("Bank", "me");
    let mut web = login("Web", "");
    if let EntryBody::Login(l) = &mut web.body {
        l.urls = vec!["https://web.example".into(), "https://two.example".into()];
    }
    let passkey = Entry::new(EntryBody::Passkey(Passkey {
        rp_id: "example.org".into(),
        rp_name: "Example".into(),
        user_handle: vec![1, 2, 3],
        user_name: "ala".into(),
        credential_id: vec![9; 16],
        private_key: vec![7; 48],
        created_at: 1,
    }));
    let secret = Entry::new(EntryBody::Secret(Secret {
        title: "Deploy".into(),
        fields: vec![
            SecretField {
                name: "env file".into(),
                value: SecretValue::Text("A=1".into()),
                concealed: true,
            },
            SecretField {
                name: "keystore".into(),
                value: SecretValue::Bytes(vec![1, 2]),
                concealed: true,
            },
        ],
        notes: String::new(),
        confirm_on_use: false,
    }));
    for entry in [&bank, &web, &passkey, &secret] {
        rig.core(d).entry().save(work, entry).expect("save");
    }
    rig.settle(|c| vm(c).rows.len() == 4, WAIT);
    let row = |id: EntryId| {
        vm(&rig.guard(d))
            .rows
            .into_iter()
            .find(|r| r.id == id)
            .expect("the row")
    };
    assert_eq!(
        row(bank.entry_id),
        EntryRow {
            vault: work,
            id: bank.entry_id,
            kind: Kind::Login,
            title: "Bank".into(),
            subtitle: "me".into(),
            lost_version: false,
        }
    );
    assert_eq!(row(web.entry_id).subtitle, "https://web.example");
    assert_eq!(row(passkey.entry_id).kind, Kind::Passkey);
    assert_eq!(row(passkey.entry_id).subtitle, "example.org");
    assert_eq!(row(secret.entry_id).kind, Kind::Secret);
    assert_eq!(row(secret.entry_id).subtitle, "env file, keystore");

    // A lost version (a parallel edit, Task 6) marks its row.
    let mut c = rig.guard(d);
    let lost =
        c.ui.rows
            .iter_mut()
            .find(|r| r.id == bank.entry_id)
            .expect("the summary");
    lost.lost_version = true;
    let rows = vm(&c).rows;
    assert!(rows.iter().any(|r| r.id == bank.entry_id && r.lost_version));
    assert!(!rows.iter().any(|r| r.id != bank.entry_id && r.lost_version));
}

/// A device with no event pump, unlocked, on page Main with its vault list loaded: the test
/// plays every core event itself.
fn add_quiet_unlocked(rig: &mut TestRig, name: &str) -> usize {
    let d = rig.add_device_with(name, KdfParams::TEST, always_online(), false);
    rig.core(d).setup(PASSWORD).expect("setup");
    rig.guard(d).ui.page = Page::Main;
    d
}

/// Loads what the main window shows on device `d` (as `Unlocked` would) and waits until the
/// reads have ended.
fn load_main(rig: &TestRig, d: usize) {
    AppController::run_followups(
        rig.ctl(d),
        &rig.handle(),
        vec![Followup::ReloadAll, Followup::Diagnostics],
    );
    rig.settle_on(
        d,
        |c| c.reads().vaults > 0 && c.reads().diagnostics > 0 && c.reads().idle,
        WAIT,
    );
}

/// R37: the "No folder" count is `entry_count - Σ folder counts`, equal to the length of
/// `list(vault, NoFolder)`, and the vault list reads no list: an entry change in a vault that
/// the list does not show calls no `entry().list`.
#[test]
fn no_folder_count_comes_without_a_list_read() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let core = rig.core(d).clone();
    let home = core.vault().create("Home").expect("create vault");
    let work = core.vault().create("Work").expect("create vault");
    let filed = folder("Filed");
    let gone = folder("Gone");
    let deleted = login("Deleted", "x");
    for entry in [
        filed.clone(),
        gone.clone(),
        in_folder(login("In filed", "a"), &filed),
        in_folder(login("In gone", "b"), &gone),
        login("Loose", "c"),
        deleted.clone(),
    ] {
        core.entry().save(work, &entry).expect("save");
    }
    core.entry()
        .delete(work, deleted.entry_id)
        .expect("delete an item");
    core.entry()
        .delete(work, gone.entry_id)
        .expect("delete a folder");
    let unfiled = core
        .entry()
        .list(work, FolderFilter::NoFolder)
        .expect("list")
        .len();
    assert_eq!(unfiled, 2, "Loose, and the item of the deleted folder");
    let no_folder = |n: usize| sidebar_row(RowKey::NoFolder(work), "No folder", n, 1);
    rig.settle(
        |c| {
            c.ui.selected_vault == Some(home)
                && vault_rows(&vm(c)).contains(&no_folder(unfiled))
                && c.reads().idle
        },
        WAIT,
    );

    let before = rig.guard(d).reads();
    core.entry().save(work, &login("More", "d")).expect("save");
    rig.settle(
        |c| {
            c.reads().vaults > before.vaults
                && c.reads().idle
                && vault_rows(&vm(c)).contains(&no_folder(unfiled + 1))
        },
        WAIT,
    );
    assert_eq!(
        rig.guard(d).reads().entry_list_calls,
        before.entry_list_calls,
        "the vault list read no list"
    );
}

/// R38: one slow-sync timer per vault. A new status ends the timer of the last `Syncing`, so
/// only the timer of the newest `Syncing` renders.
#[test]
fn only_the_last_syncing_timer_renders() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    let after = Duration::from_millis(300);
    rig.guard(d).set_timing(Timing {
        slow_sync_after: after,
        ..Timing::DEFAULT
    });
    load_main(&rig, d);
    let renders = Arc::new(Mutex::new(Vec::<Instant>::new()));
    {
        let renders = Arc::clone(&renders);
        rig.guard(d)
            .set_on_change(move || renders.lock().unwrap().push(Instant::now()));
    }
    let play = |status: SyncStatus| {
        let followups = rig.guard(d).handle_event(CoreEvent::SyncStatus {
            vault: work,
            status,
        });
        AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    };

    play(SyncStatus::Syncing);
    thread::sleep(Duration::from_millis(100));
    play(SyncStatus::InSync);
    thread::sleep(Duration::from_millis(100));
    let last = Instant::now();
    play(SyncStatus::Syncing);
    rig.settle(
        |_| renders.lock().unwrap().iter().any(|t| *t >= last + after),
        WAIT,
    );
    let early: Vec<Duration> = renders
        .lock()
        .unwrap()
        .iter()
        .filter(|t| **t < last + after)
        .map(|t| t.duration_since(last))
        .collect();
    assert_eq!(
        early,
        Vec::<Duration>::new(),
        "only the newest Syncing renders"
    );
}

/// R42: a vault-list reload drops the status of a vault it does not list (a left vault), but
/// keeps a status that came after the reload was asked for (a vault created or joined meanwhile,
/// which that read could not see yet).
#[test]
fn vault_reload_keeps_a_newer_status_of_an_unlisted_vault() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    rig.core(d).vault().create("Work").expect("create vault");
    load_main(&rig, d);
    let (old, new) = (VaultId([1; 32]), VaultId([2; 32]));
    let status = |vault: VaultId| CoreEvent::SyncStatus {
        vault,
        status: SyncStatus::InSync,
    };

    let _ = rig.guard(d).handle_event(status(old));
    let before = rig.guard(d).reads();
    AppController::run_followups(rig.ctl(d), &rig.handle(), vec![Followup::ReloadVaults]);
    let _ = rig.guard(d).handle_event(status(new));
    rig.settle(|c| c.reads().vaults > before.vaults && c.reads().idle, WAIT);
    let c = rig.guard(d);
    assert!(
        !c.ui.sync.contains_key(&old),
        "an unlisted vault's older status goes"
    );
    assert!(
        c.ui.sync.contains_key(&new),
        "a status newer than the read stays"
    );
}

/// R44: a new session aborts the slow-sync timers (R38) but keeps the status and its start. The
/// next status apply that still says `Syncing` arms the timer again for the time left, so the
/// slow-sync line renders at the original deadline, with no other render. The device has no event
/// pump; the test plays the status apply (in the app, the status read after the unlock).
#[test]
fn slow_sync_timer_rearms_after_a_new_session() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    let after = Duration::from_millis(800);
    rig.guard(d).set_timing(Timing {
        slow_sync_after: after,
        ..Timing::DEFAULT
    });
    load_main(&rig, d);
    let syncing = || CoreEvent::SyncStatus {
        vault: work,
        status: SyncStatus::Syncing,
    };

    let since = Instant::now();
    let followups = rig.guard(d).handle_event(syncing());
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    thread::sleep(Duration::from_millis(300));

    // Lock (a new session), then unlock; the vault list loads again.
    rig.guard(d).lock();
    rig.core(d).unlock(PASSWORD).expect("unlock");
    rig.guard(d).ui.page = Page::Main;
    let before = rig.guard(d).reads();
    AppController::run_followups(rig.ctl(d), &rig.handle(), vec![Followup::ReloadVaults]);
    rig.settle(
        |c| c.reads().vaults > before.vaults && c.reads().idle && c.ui.selected_vault.is_some(),
        WAIT,
    );

    // From here, only a timer renders.
    let renders = Arc::new(Mutex::new(Vec::<Instant>::new()));
    {
        let renders = Arc::clone(&renders);
        rig.guard(d)
            .set_on_change(move || renders.lock().unwrap().push(Instant::now()));
    }
    // The status apply after the unlock still says `Syncing`.
    let followups = rig.guard(d).handle_event(syncing());
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    rig.settle(|_| !renders.lock().unwrap().is_empty(), WAIT);

    let first = renders.lock().unwrap()[0];
    assert!(
        first >= since + after,
        "rendered {:?} after the start, before the deadline {after:?}",
        first.duration_since(since)
    );
    assert!(
        first < since + after + Duration::from_millis(200),
        "rendered {:?} after the start: a new full timer, not the original deadline",
        first.duration_since(since)
    );
    assert_eq!(
        vm(&rig.guard(d)).status.and_then(|s| s.detail).as_deref(),
        Some(SLOW_SYNC_DETAIL)
    );
}

/// Waits until the timer task behind `probe` has ended; the test fails after 2 s, long before the
/// 60 s deadline of the timers of `earlier_slow_sync_timers_are_aborted`.
fn assert_ends_soon(probe: &SlowTimerProbe, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !probe.is_finished() {
        assert!(
            Instant::now() < deadline,
            "{what}: the timer task still runs"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// R46: an earlier slow-sync timer is aborted, not only ignored: with a 60 s deadline its task
/// ends right after a new status of its vault, a vault reload that no longer lists the vault, and
/// a new session. After the new session no timer runs until a status apply says `Syncing` (R44).
#[test]
fn earlier_slow_sync_timers_are_aborted() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    rig.guard(d).set_timing(Timing {
        slow_sync_after: Duration::from_secs(60),
        ..Timing::DEFAULT
    });
    load_main(&rig, d);
    let play = |vault: VaultId, status: SyncStatus| {
        let followups = rig
            .guard(d)
            .handle_event(CoreEvent::SyncStatus { vault, status });
        AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    };
    let probe = |vault: VaultId| rig.guard(d).slow_timer_probe(vault);

    // A new status of the vault.
    play(work, SyncStatus::Syncing);
    let first = probe(work).expect("a timer runs");
    assert!(!first.is_finished());
    play(work, SyncStatus::InSync);
    assert_ends_soon(&first, "after a new status");
    assert!(probe(work).is_none());

    // A vault that the vault list no longer shows (left).
    let gone = VaultId([9; 32]);
    play(gone, SyncStatus::Syncing);
    let second = probe(gone).expect("a timer runs");
    let before = rig.guard(d).reads();
    AppController::run_followups(rig.ctl(d), &rig.handle(), vec![Followup::ReloadVaults]);
    rig.settle(|c| c.reads().vaults > before.vaults && c.reads().idle, WAIT);
    assert_ends_soon(&second, "after the vault left the list");
    assert!(probe(gone).is_none());

    // A new session.
    play(work, SyncStatus::Syncing);
    let third = probe(work).expect("a timer runs");
    rig.guard(d).lock();
    assert_ends_soon(&third, "after a new session");
    assert!(probe(work).is_none(), "no timer until a status apply");
    rig.core(d).unlock(PASSWORD).expect("unlock");
    play(work, SyncStatus::Syncing);
    let fourth = probe(work).expect("the status apply arms a timer again");
    assert!(!fourth.is_finished());
}

// ------------------------------------------------------------------------------------ Task 6

/// A base32 TOTP secret: the RFC 6238 SHA-1 key "12345678901234567890".
const TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
/// A concealed value as the detail shows it.
const MASK: &str = "••••••";
/// The texts of the detail and the edit form (plan 1D Task 6, verbatim).
const UNREADABLE: &str = "This item could not be read on this device.";
const LOST_TEXT: &str = "Another version of this item was saved on another device at the same \
                         time. It is stored but not shown.";
const OWN_FORK_TEXT: &str =
    "Changes saved on this Mac do not sync while its device identity is in use on two computers.";
/// A private key with line breaks (they must survive the form).
const PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n\
                   QUJDREVGR0hJSktMTU5PUFFS\n-----END OPENSSH PRIVATE KEY-----\n";

/// The detail pane now, if an item shows (loaded or failed).
fn detail(c: &Ctl) -> Option<DetailVm> {
    vm(c).detail
}

fn detail_title(c: &Ctl) -> Option<String> {
    detail(c).map(|d| d.title)
}

/// The label and value of each detail row.
fn rows_of(d: &DetailVm) -> Vec<(String, String)> {
    d.rows
        .iter()
        .map(|r| (r.label.clone(), r.value.clone()))
        .collect()
}

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

fn field_row(d: &DetailVm, field: &str) -> FieldRow {
    d.rows
        .iter()
        .find(|r| r.field == field)
        .cloned()
        .unwrap_or_else(|| panic!("no detail row {field:?}"))
}

/// Selects `entry` of `vault` on device `d`, as a click on its list row does, and waits until its
/// detail shows.
fn open_entry(rig: &TestRig, d: usize, vault: VaultId, entry: EntryId) {
    AppController::select_entry(rig.ctl(d), &rig.handle(), vault, entry);
    rig.settle_on(
        d,
        |c| c.ui.selected_entry == Some(entry) && detail(c).is_some(),
        WAIT,
    );
}

/// The value that `UiState.revealed` holds, with its entry and field.
fn revealed(c: &Ctl) -> Option<(EntryId, String, String)> {
    c.ui.revealed
        .as_ref()
        .map(|(e, f, v)| (*e, f.clone(), v.as_str().to_owned()))
}

fn copies(c: &Ctl) -> u64 {
    c.entry_stats().copies
}

fn login_form(title: &str, username: &str, password: &str, urls: &str, totp: &str) -> KindForm {
    KindForm::Login(LoginForm {
        title: title.into(),
        username: username.into(),
        password: secret(password),
        urls: urls.into(),
        totp_secret: secret(totp),
        notes: String::new(),
    })
}

fn set_form_title(form: &mut KindForm, title: &str) {
    match form {
        KindForm::Login(f) => f.title = title.into(),
        KindForm::SshKey(f) => f.title = title.into(),
        KindForm::Card(f) => f.title = title.into(),
        KindForm::Identity(f) => f.title = title.into(),
        _ => panic!("no title in this form"),
    }
}

fn set_login_title(entry: &mut Entry, title: &str) {
    match &mut entry.body {
        EntryBody::Login(l) => l.title = title.into(),
        _ => panic!("not a login"),
    }
}

fn login_with(title: &str, username: &str, password: &str) -> Entry {
    let mut e = login(title, username);
    if let EntryBody::Login(l) = &mut e.body {
        l.password = password.into();
    }
    e
}

/// A passkey made by a browser (phase 2): binary fields and a creation time.
fn passkey_entry() -> Entry {
    Entry::new(EntryBody::Passkey(Passkey {
        rp_id: "example.org".into(),
        rp_name: "Example".into(),
        user_handle: vec![1, 2, 3, 4],
        user_name: "ala".into(),
        credential_id: vec![9; 16],
        private_key: vec![7; 48],
        // 2023-11-14 22:13:20 UTC.
        created_at: 1_700_000_000_000,
    }))
}

/// A device on page Main with the vault "Work" selected.
fn add_with_vault(rig: &mut TestRig) -> (usize, VaultId) {
    let d = rig.add_unlocked("Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    rig.settle(|c| c.ui.selected_vault == Some(work), WAIT);
    (d, work)
}

/// SQ12 aside, every kind of Task 6: a new form, the save, the filled edit form, an edit that
/// keeps the id and creation time, and a delete that asks first (R12).
#[test]
fn crud_login_card_identity_sshkey() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let cases = [
        (
            login_form("Bank", "me", "pw-1", "https://bank.example", ""),
            EntryBody::Login(Login {
                title: "Bank".into(),
                username: "me".into(),
                password: "pw-1".into(),
                urls: vec!["https://bank.example".into()],
                totp_secret: None,
                notes: String::new(),
            }),
        ),
        (
            KindForm::Card(CardForm {
                title: "Visa".into(),
                holder: "Ada Lovelace".into(),
                number: secret("4111111111111111"),
                expiry: "12/30".into(),
                cvv: secret("123"),
                notes: "travel".into(),
            }),
            EntryBody::Card(Card {
                title: "Visa".into(),
                holder: "Ada Lovelace".into(),
                number: "4111111111111111".into(),
                expiry: "12/30".into(),
                cvv: "123".into(),
                notes: "travel".into(),
            }),
        ),
        (
            KindForm::Identity(IdentityForm {
                title: "Me".into(),
                first_name: "Ada".into(),
                last_name: "Lovelace".into(),
                city: "London".into(),
                email: "ada@example.com".into(),
                ..IdentityForm::default()
            }),
            EntryBody::Identity(Identity {
                title: "Me".into(),
                first_name: "Ada".into(),
                middle_name: String::new(),
                last_name: "Lovelace".into(),
                company: String::new(),
                address_line1: String::new(),
                address_line2: String::new(),
                city: "London".into(),
                region: String::new(),
                postal_code: String::new(),
                country: String::new(),
                phone: String::new(),
                email: "ada@example.com".into(),
                notes: String::new(),
            }),
        ),
        (
            KindForm::SshKey(SshKeyForm {
                title: "Deploy key".into(),
                private_key_pem: secret(PEM),
                public_key: "ssh-ed25519 AAAAC3Nza deploy".into(),
                comment: "ci".into(),
                confirm_on_use: true,
            }),
            EntryBody::SshKey(SshKey {
                title: "Deploy key".into(),
                private_key_pem: PEM.into(),
                public_key: "ssh-ed25519 AAAAC3Nza deploy".into(),
                comment: "ci".into(),
                confirm_on_use: true,
            }),
        ),
    ];
    for (form, body) in cases {
        let kind = body.kind();
        let title = body.title().to_owned();
        // Create: a new form in the selected vault; the saved item is selected.
        rig.guard(d).new_entry(kind);
        assert!(
            rig.guard(d)
                .ui
                .edit
                .as_ref()
                .is_some_and(|f| f.entry.is_none() && f.vault == work && f.kind.kind() == kind),
            "{kind:?}: a new form"
        );
        AppController::save_edit(rig.ctl(d), &rig.handle(), form.clone());
        rig.settle(
            |c| c.ui.edit.is_none() && detail_title(c).as_deref() == Some(title.as_str()),
            WAIT,
        );
        let id = rig
            .guard(d)
            .ui
            .selected_entry
            .expect("the new item is selected");
        let saved = rig.core(d).entry().get(work, id).expect("saved");
        assert_eq!(saved.body, body, "{kind:?}: the form's fields are saved");
        rig.settle(|c| vm(c).rows.iter().any(|r| r.id == id), WAIT);

        // Edit: the form holds the stored fields; a save keeps the id and the creation time.
        AppController::edit_entry(rig.ctl(d), &rig.handle());
        rig.settle(
            |c| c.ui.edit.as_ref().is_some_and(|f| f.entry == Some(id)),
            WAIT,
        );
        let mut filled = rig.guard(d).ui.edit.as_ref().expect("form").kind.clone();
        assert!(
            filled == form,
            "{kind:?}: the edit form holds the saved fields"
        );
        let renamed = format!("{title} 2");
        set_form_title(&mut filled, &renamed);
        AppController::save_edit(rig.ctl(d), &rig.handle(), filled);
        rig.settle(
            |c| c.ui.edit.is_none() && detail_title(c).as_deref() == Some(renamed.as_str()),
            WAIT,
        );
        let edited = rig.core(d).entry().get(work, id).expect("edited");
        assert_eq!(edited.body.title(), renamed);
        assert_eq!(
            (edited.entry_id, edited.created_at, edited.folder),
            (saved.entry_id, saved.created_at, saved.folder)
        );

        // Delete: a confirmation first, then the item is gone.
        rig.guard(d).delete_entry();
        let modal = rig.guard(d).ui.modals.front().cloned();
        match modal {
            Some(Modal::Confirm {
                text,
                action: ConfirmAction::DeleteEntry { vault, entry },
            }) => {
                assert_eq!((vault, entry), (work, id));
                assert!(text.starts_with(&format!("Delete “{renamed}”?")), "{text}");
            }
            other => panic!("{kind:?}: no delete confirmation: {other:?}"),
        }
        assert!(
            rig.core(d).entry().get(work, id).is_ok(),
            "nothing deleted yet"
        );
        AppController::confirm_modal(rig.ctl(d), &rig.handle());
        rig.settle(
            |c| {
                c.ui.modals.is_empty()
                    && c.ui.selected_entry.is_none()
                    && !vm(c).rows.iter().any(|r| r.id == id)
            },
            WAIT,
        );
        assert!(matches!(
            rig.core(d).entry().get(work, id),
            Err(Error::NotFound)
        ));
    }
}

/// SQ12: a passkey shows its site, names and creation date; its edit form has only the two
/// names; the new-item menu has no passkey.
#[test]
fn passkey_edit_limited_and_no_new_passkey() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    assert_eq!(
        NEW_ITEM_KINDS,
        [
            Kind::Login,
            Kind::Card,
            Kind::Identity,
            Kind::SshKey,
            Kind::Secret
        ]
    );
    rig.guard(d).new_entry(Kind::Passkey);
    assert!(rig.guard(d).ui.edit.is_none(), "no passkey form");

    let passkey = passkey_entry();
    rig.core(d).entry().save(work, &passkey).expect("save");
    open_entry(&rig, d, work, passkey.entry_id);
    let shown = detail(&rig.guard(d)).expect("the detail");
    assert_eq!(
        (shown.kind, shown.title.as_str()),
        (Kind::Passkey, "example.org")
    );
    assert_eq!(
        rows_of(&shown),
        pairs(&[
            ("Website", "example.org"),
            ("Name", "Example"),
            ("User name", "ala"),
            ("Created", "2023-11-14"),
        ])
    );
    assert!(shown.can_edit);

    AppController::edit_entry(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_some(), WAIT);
    let form = rig.guard(d).ui.edit.as_ref().expect("form").kind.clone();
    assert!(
        form == KindForm::Passkey(PasskeyForm {
            rp_name: "Example".into(),
            user_name: "ala".into(),
        }),
        "only the two names"
    );
    AppController::save_edit(
        rig.ctl(d),
        &rig.handle(),
        KindForm::Passkey(PasskeyForm {
            rp_name: "Example Inc".into(),
            user_name: "ala@example.org".into(),
        }),
    );
    rig.settle(
        |c| {
            c.ui.edit.is_none()
                && detail(c).is_some_and(|x| field_row(&x, "rp_name").value == "Example Inc")
        },
        WAIT,
    );

    rig.guard(d).delete_entry();
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.selected_entry.is_none(), WAIT);
    assert!(matches!(
        rig.core(d).entry().get(work, passkey.entry_id),
        Err(Error::NotFound)
    ));
}

/// A passkey save gets the stored passkey again and changes only `rp_name` and `user_name`.
#[test]
fn passkey_save_keeps_binary_fields_and_created_at() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let passkey = passkey_entry();
    rig.core(d).entry().save(work, &passkey).expect("save");
    let stored = rig
        .core(d)
        .entry()
        .get(work, passkey.entry_id)
        .expect("get");
    open_entry(&rig, d, work, passkey.entry_id);
    AppController::edit_entry(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_some(), WAIT);
    AppController::save_edit(
        rig.ctl(d),
        &rig.handle(),
        KindForm::Passkey(PasskeyForm {
            rp_name: "Renamed".into(),
            user_name: "new-user".into(),
        }),
    );
    rig.settle(
        |c| {
            c.ui.edit.is_none()
                && detail(c).is_some_and(|x| field_row(&x, "user_name").value == "new-user")
        },
        WAIT,
    );
    let after = rig
        .core(d)
        .entry()
        .get(work, passkey.entry_id)
        .expect("get");
    let (EntryBody::Passkey(before), EntryBody::Passkey(now)) = (&stored.body, &after.body) else {
        panic!("not a passkey");
    };
    assert_eq!(
        (now.rp_name.as_str(), now.user_name.as_str()),
        ("Renamed", "new-user")
    );
    assert_eq!(
        (
            &now.rp_id,
            &now.user_handle,
            &now.credential_id,
            &now.private_key,
            now.created_at
        ),
        (
            &before.rp_id,
            &before.user_handle,
            &before.credential_id,
            &before.private_key,
            before.created_at
        )
    );
    assert_eq!(
        (after.entry_id, after.created_at),
        (stored.entry_id, stored.created_at)
    );
}

/// A Login form takes one URL per line (trimmed, empty lines dropped) and an empty one-time code
/// secret as none; the edit form joins the URLs with line breaks. The detail shows the code.
#[test]
fn login_urls_one_per_line_and_empty_totp_is_none() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    rig.guard(d).new_entry(Kind::Login);
    AppController::save_edit(
        rig.ctl(d),
        &rig.handle(),
        login_form(
            "Shop",
            "me",
            "pw",
            " https://a.example \n\nhttps://b.example\n   \n",
            "",
        ),
    );
    rig.settle(
        |c| c.ui.edit.is_none() && c.ui.selected_entry.is_some(),
        WAIT,
    );
    let id = rig.guard(d).ui.selected_entry.expect("selected");
    let EntryBody::Login(saved) = rig.core(d).entry().get(work, id).expect("get").body else {
        panic!("not a login");
    };
    assert_eq!(saved.urls, ["https://a.example", "https://b.example"]);
    assert_eq!(saved.totp_secret, None);

    rig.settle(|c| detail(c).is_some(), WAIT);
    let shown = detail(&rig.guard(d)).expect("detail");
    assert_eq!(
        rows_of(&shown),
        pairs(&[
            ("Username", "me"),
            ("Password", MASK),
            ("Website", "https://a.example"),
            ("Website", "https://b.example"),
        ])
    );
    assert!(shown.totp.is_none(), "no one-time code");

    AppController::edit_entry(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_some(), WAIT);
    let form = rig.guard(d).ui.edit.as_ref().expect("form").kind.clone();
    assert!(
        form == login_form(
            "Shop",
            "me",
            "pw",
            "https://a.example\nhttps://b.example",
            ""
        ),
        "the URLs one per line, no secret"
    );
    AppController::save_edit(
        rig.ctl(d),
        &rig.handle(),
        login_form("Shop", "me", "pw", "https://a.example", TOTP_SECRET),
    );
    rig.settle(
        |c| c.ui.edit.is_none() && detail(c).is_some_and(|x| x.totp.is_some()),
        WAIT,
    );
    let EntryBody::Login(saved) = rig.core(d).entry().get(work, id).expect("get").body else {
        panic!("not a login");
    };
    assert_eq!(saved.totp_secret.as_deref(), Some(TOTP_SECRET));
    // RFC 6238, SHA-1, T = 59 s: 94287082, of which the 6-digit code is the last six digits.
    let at_59 = rig
        .guard(d)
        .detail_vm(59)
        .expect("detail")
        .totp
        .expect("a code");
    assert_eq!((at_59.code.as_str(), at_59.seconds_left), ("287082", 1));
    assert_eq!(
        code(TOTP_SECRET, 59).expect("code"),
        ("287082".to_owned(), 1)
    );
    let shown = detail(&rig.guard(d)).expect("detail");
    assert!(
        field_row(&shown, "totp").concealed,
        "the secret is concealed"
    );
}

/// §8, §7: a concealed value shows only after a click, from a new `get` each time, and only in
/// `UiState.revealed`: one value at a time; hide and a selection change drop it.
#[test]
fn reveal_is_one_shot_and_cleared_on_selection_change() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login_with("Bank", "me", "hunter2");
    let visa = card("Visa");
    for e in [&bank, &visa] {
        rig.core(d).entry().save(work, e).expect("save");
    }
    open_entry(&rig, d, work, bank.entry_id);
    let shown = detail(&rig.guard(d)).expect("detail");
    let password = field_row(&shown, "password");
    assert_eq!(
        (
            password.value.as_str(),
            password.concealed,
            password.copyable
        ),
        (MASK, true, true)
    );
    assert!(revealed(&rig.guard(d)).is_none());

    AppController::reveal(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| c.ui.revealed.is_some(), WAIT);
    assert_eq!(
        revealed(&rig.guard(d)),
        Some((bank.entry_id, "password".into(), "hunter2".into()))
    );
    let shown = detail(&rig.guard(d)).expect("detail");
    assert_eq!(
        field_row(&shown, "password").value,
        MASK,
        "the value is not in the view model"
    );
    rig.guard(d).hide();
    assert!(revealed(&rig.guard(d)).is_none(), "hide drops it");

    // Nothing is cached: the next reveal reads the item again.
    let mut changed = rig.core(d).entry().get(work, bank.entry_id).expect("get");
    if let EntryBody::Login(l) = &mut changed.body {
        l.password = "hunter3".into();
    }
    rig.core(d).entry().save(work, &changed).expect("save");
    AppController::reveal(rig.ctl(d), &rig.handle(), "password");
    rig.settle(
        |c| revealed(c).is_some_and(|(_, _, v)| v == "hunter3"),
        WAIT,
    );

    // A selection change drops it at once.
    AppController::select_entry(rig.ctl(d), &rig.handle(), work, visa.entry_id);
    assert!(
        revealed(&rig.guard(d)).is_none(),
        "a new selection drops it"
    );
    rig.settle(|c| detail_title(c).as_deref() == Some("Visa"), WAIT);
    // One value at a time.
    AppController::reveal(rig.ctl(d), &rig.handle(), "number");
    rig.settle(|c| revealed(c).is_some_and(|(_, f, _)| f == "number"), WAIT);
    AppController::reveal(rig.ctl(d), &rig.handle(), "cvv");
    rig.settle(
        |c| revealed(c) == Some((visa.entry_id, "cvv".into(), "123".into())),
        WAIT,
    );
    // A vault row click (a list change) drops it too.
    select(&rig, d, RowKey::NoFolder(work));
    assert!(revealed(&rig.guard(d)).is_none());
    assert!(rig.guard(d).ui.selected_entry.is_none());
}

/// SQ15, R17, R48: a copy clears after `Timing::clipboard_clear_after` (90 s; 300 ms here), and
/// at once on a lock, but only while the clipboard still holds the copied value. A copy that a
/// lock raced writes nothing (R13).
#[test]
fn clipboard_cleared_after_90s_and_on_lock_if_unchanged() {
    assert_eq!(
        Timing::DEFAULT.clipboard_clear_after,
        Duration::from_secs(90)
    );
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    rig.guard(d).set_timing(Timing {
        clipboard_clear_after: Duration::from_millis(300),
        ..Timing::DEFAULT
    });
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    let clip = rig.clipboard(d).clone();
    let reopen = |rig: &TestRig| {
        rig.settle(|c| c.ui.selected_vault == Some(work), WAIT);
        open_entry(rig, d, work, bank.entry_id);
    };
    reopen(&rig);

    // The timer.
    let started = Instant::now();
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 1, WAIT);
    assert_eq!(clip.text().as_deref(), Some("hunter2"));
    rig.settle(|_| clip.text().is_none(), WAIT);
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "cleared after {:?}",
        started.elapsed()
    );

    // A lock clears at once.
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 2, WAIT);
    assert_eq!(clip.text().as_deref(), Some("hunter2"));
    rig.guard(d).lock();
    assert_eq!(clip.text(), None, "the lock cleared it");

    // A clipboard that the user changed stays: after the timer, and on a lock.
    ui_unlock(&rig, d, PASSWORD);
    reopen(&rig);
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 3, WAIT);
    clip.set_text("mine");
    rig.settle(|c| c.entry_stats().clear_timers == 3, WAIT);
    assert_eq!(clip.text().as_deref(), Some("mine"), "the timer left it");
    AppController::copy(rig.ctl(d), &rig.handle(), "username");
    rig.settle(|c| copies(c) == 4, WAIT);
    assert_eq!(clip.text().as_deref(), Some("me"));
    clip.set_text("mine too");
    rig.guard(d).lock();
    assert_eq!(clip.text().as_deref(), Some("mine too"), "the lock left it");

    // R13: a copy whose read a lock raced writes nothing.
    ui_unlock(&rig, d, PASSWORD);
    reopen(&rig);
    let gets = rig.guard(d).entry_stats().gets;
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.guard(d).lock();
    rig.settle(|c| c.entry_stats().gets > gets, WAIT);
    assert_eq!(clip.text().as_deref(), Some("mine too"));
    assert_eq!(copies(&rig.guard(d)), 4);
}

/// R17: an event lag while unlocked starts a new session (no lock): it clears the clipboard at
/// once. The timers of the copies, which no epoch change cancels, run later without harm; a
/// clipboard the user changed before the lag stays.
#[test]
fn clipboard_cleared_after_lag_while_unlocked() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    rig.guard(d).set_timing(Timing {
        clipboard_clear_after: Duration::from_millis(300),
        ..Timing::DEFAULT
    });
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    let clip = rig.clipboard(d).clone();
    let lag = |rig: &TestRig| {
        let followups = rig.guard(d).on_events_lagged();
        assert_eq!(rig.guard(d).ui.page, Page::Main, "the lag locks nothing");
        AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    };
    let reopen = |rig: &TestRig| {
        rig.settle(|c| c.ui.selected_vault == Some(work), WAIT);
        open_entry(rig, d, work, bank.entry_id);
    };

    reopen(&rig);
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 1, WAIT);
    assert_eq!(clip.text().as_deref(), Some("hunter2"));
    lag(&rig);
    assert_eq!(clip.text(), None, "the new session cleared it");

    reopen(&rig);
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 2, WAIT);
    lag(&rig);
    assert_eq!(clip.text(), None);
    rig.settle(|c| c.entry_stats().clear_timers == 2, WAIT);
    assert_eq!(clip.text(), None, "both timers ran");

    reopen(&rig);
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 3, WAIT);
    clip.set_text("mine");
    lag(&rig);
    assert_eq!(clip.text().as_deref(), Some("mine"), "the lag left it");
    rig.settle(|c| c.entry_stats().clear_timers == 3, WAIT);
    assert_eq!(clip.text().as_deref(), Some("mine"), "the timer left it");
}

/// The copy counter: the timer of copy A does not clear the newer copy B.
#[test]
fn clipboard_timer_of_older_copy_does_not_clear_newer_copy() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    // R60 (m7): about 1 s between each event and the next (copy B, A's timer, B's timer).
    rig.guard(d).set_timing(Timing {
        clipboard_clear_after: Duration::from_secs(3),
        ..Timing::DEFAULT
    });
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    let clip = rig.clipboard(d).clone();
    open_entry(&rig, d, work, bank.entry_id);

    // Copy A (its timer fires about 3 s after it): the write and the timer start in the
    // completion.
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 1, WAIT);
    thread::sleep(Duration::from_secs(1));
    // Copy B, about 2 s before A's timer (B's fires about 1 s after A's).
    AppController::copy(rig.ctl(d), &rig.handle(), "username");
    rig.settle(|c| copies(c) == 2, WAIT);
    assert_eq!(
        rig.guard(d).entry_stats().clear_timers,
        0,
        "B came before A's timer"
    );
    assert_eq!(clip.text().as_deref(), Some("me"));
    // As soon as A's timer has run: B's has not.
    rig.settle(|c| c.entry_stats().clear_timers >= 1, WAIT);
    assert_eq!(rig.guard(d).entry_stats().clear_timers, 1);
    assert_eq!(clip.text().as_deref(), Some("me"), "A's timer left B");
    rig.settle(|_| clip.text().is_none(), WAIT);
    assert_eq!(rig.guard(d).entry_stats().clear_timers, 2);
}

/// The generator options map to `generator::Mode`; the panel of the Login form shows what core
/// generates, or core's refusal.
#[test]
fn generator_options_map_to_core_mode() {
    let defaults = GeneratorOptions::default();
    assert_eq!(
        defaults.mode(),
        Mode::Chars {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
        }
    );
    let chars = GeneratorOptions {
        length: 32,
        upper: false,
        symbols: false,
        ..GeneratorOptions::default()
    };
    assert_eq!(
        chars.mode(),
        Mode::Chars {
            length: 32,
            lower: true,
            upper: false,
            digits: true,
            symbols: false,
        }
    );
    let words = GeneratorOptions {
        passphrase: true,
        words: 4,
        separator: ".".into(),
        capitalize: true,
        ..GeneratorOptions::default()
    };
    assert_eq!(
        words.mode(),
        Mode::Passphrase {
            words: 4,
            separator: ".".into(),
            capitalize: true,
        }
    );

    let mut rig = TestRig::new();
    let (d, _) = add_with_vault(&mut rig);
    let mut c = rig.guard(d);
    c.new_entry(Kind::Login);
    c.open_generator();
    let value = |c: &Ctl| {
        let generator = c.ui.edit.as_ref()?.generator.as_ref()?;
        generator.value.as_ref().map(|v| v.as_str().to_owned())
    };
    let error = |c: &Ctl| {
        c.ui.edit
            .as_ref()
            .and_then(|f| f.generator.as_ref())
            .and_then(|g| g.error.clone())
    };
    assert_eq!(value(&c).expect("a first value").chars().count(), 20);
    c.generate(chars);
    let v = value(&c).expect("a value");
    assert_eq!(v.len(), 32);
    assert!(
        v.chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
    );
    c.generate(words);
    let v = value(&c).expect("a value");
    let parts: Vec<&str> = v.split('.').collect();
    assert_eq!(parts.len(), 4, "{v}");
    assert!(
        parts
            .iter()
            .all(|w| w.starts_with(|ch: char| ch.is_uppercase()))
    );
    assert_eq!(error(&c), None);
    // Core refuses a bad length, a bad word count and no character set.
    for bad in [
        GeneratorOptions {
            length: 3,
            ..GeneratorOptions::default()
        },
        GeneratorOptions {
            length: 129,
            ..GeneratorOptions::default()
        },
        GeneratorOptions {
            lower: false,
            upper: false,
            digits: false,
            symbols: false,
            ..GeneratorOptions::default()
        },
        GeneratorOptions {
            passphrase: true,
            words: 21,
            ..GeneratorOptions::default()
        },
    ] {
        c.generate(bad);
        assert_eq!(value(&c), None);
        assert!(error(&c).is_some());
    }
    c.close_generator();
    assert!(c.ui.edit.as_ref().is_some_and(|f| f.generator.is_none()));
}

/// §4.3: a title over 512 bytes is refused in the form, before any core call.
#[test]
fn title_over_512_bytes_refused_in_form() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    rig.guard(d).new_entry(Kind::Login);
    AppController::save_edit(
        rig.ctl(d),
        &rig.handle(),
        login_form(&"x".repeat(513), "me", "pw", "", ""),
    );
    {
        let c = rig.guard(d);
        let form = c.ui.edit.as_ref().expect("the form stays");
        assert_eq!(
            form.title_error.as_deref(),
            Some("This title is too long (513 of 512 bytes).")
        );
        assert!(!form.busy, "no core call");
    }
    AppController::cancel_edit(rig.ctl(d), &rig.handle());
    rig.guard(d).new_entry(Kind::Card);
    AppController::save_edit(
        rig.ctl(d),
        &rig.handle(),
        KindForm::Card(CardForm {
            title: "y".repeat(600),
            ..CardForm::default()
        }),
    );
    assert_eq!(
        rig.guard(d)
            .ui
            .edit
            .as_ref()
            .and_then(|f| f.title_error.clone())
            .as_deref(),
        Some("This title is too long (600 of 512 bytes).")
    );
    // 512 bytes fit.
    let fits = "é".repeat(256);
    AppController::cancel_edit(rig.ctl(d), &rig.handle());
    rig.guard(d).new_entry(Kind::Login);
    AppController::save_edit(
        rig.ctl(d),
        &rig.handle(),
        login_form(&fits, "me", "pw", "", ""),
    );
    rig.settle(|c| c.ui.edit.is_none(), WAIT);
    let listed = rig
        .core(d)
        .entry()
        .list(work, FolderFilter::All)
        .expect("list");
    assert_eq!(
        listed.iter().map(|s| s.title.clone()).collect::<Vec<_>>(),
        [fits]
    );
}

/// 1B carry-forward, SQ40: the edit form warns when this device's own identity is forked.
#[test]
fn own_forked_identity_warns_in_edit_form() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let mut c = rig.guard(d);
    c.new_entry(Kind::Login);
    assert_eq!(c.own_fork_warning(), None);
    let me =
        c.ui.vaults
            .iter_mut()
            .find(|v| v.summary.id == work)
            .expect("the vault");
    me.summary.forked = vec![MemberInfo {
        peer: PeerId([3; 32]),
        name: Some("Mac B".into()),
        is_self: false,
    }];
    assert_eq!(c.own_fork_warning(), None, "another device's fork");
    let me =
        c.ui.vaults
            .iter_mut()
            .find(|v| v.summary.id == work)
            .expect("the vault");
    me.summary.forked.push(MemberInfo {
        peer: rig.core(d).peer_id(),
        name: None,
        is_self: true,
    });
    assert_eq!(c.own_fork_warning(), Some(OWN_FORK_TEXT));
}

/// R11: a read of a listed item that fails shows "This item could not be read on this device.";
/// a `NotFound` also reloads the list. An item that is gone (deleted elsewhere) is deselected.
#[test]
fn unreadable_listed_item_shows_text_and_reloads() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login("Bank", "me");
    rig.core(d).entry().save(work, &bank).expect("save");
    rig.settle(|c| vm(c).rows.len() == 1, WAIT);
    open_entry(&rig, d, work, bank.entry_id);

    let followups = rig
        .guard(d)
        .apply_detail(work, bank.entry_id, Err(Error::NotFound));
    assert_eq!(followups, [Followup::LoadList]);
    let shown = detail(&rig.guard(d)).expect("the detail");
    assert_eq!(
        (shown.title.as_str(), shown.error.as_deref()),
        ("Bank", Some(UNREADABLE))
    );
    assert!(shown.rows.is_empty() && !shown.can_edit);
    for e in [
        Error::Schema("bad row".into()),
        Error::Storage("disk".into()),
    ] {
        let followups = rig.guard(d).apply_detail(work, bank.entry_id, Err(e));
        assert_eq!(followups, []);
        assert_eq!(
            detail(&rig.guard(d)).and_then(|x| x.error).as_deref(),
            Some(UNREADABLE)
        );
    }

    // An item that is not there: the selection goes.
    let gets = rig.guard(d).entry_stats().gets;
    AppController::select_entry(rig.ctl(d), &rig.handle(), work, EntryId::random());
    rig.settle(
        |c| c.entry_stats().gets > gets && c.ui.selected_entry.is_none(),
        WAIT,
    );
    // An item deleted elsewhere while it shows: the selection goes.
    open_entry(&rig, d, work, bank.entry_id);
    rig.core(d)
        .entry()
        .delete(work, bank.entry_id)
        .expect("delete");
    rig.settle(
        |c| c.ui.selected_entry.is_none() && c.ui.detail.is_none() && vm(c).rows.is_empty(),
        WAIT,
    );
}

/// §4.4, SQ27: two devices edit one Login while apart; after the heal the detail shows the
/// lost-version notice. "Dismiss" hides it, a new parallel edit shows it again, a save hides it.
#[test]
fn lost_version_notice_dismiss_and_save() {
    let mut rig = TestRig::new();
    let (dir_a, dir_b) = (
        tempfile::tempdir().expect("temp dir"),
        tempfile::tempdir().expect("temp dir"),
    );
    let (a, b, vault) = paired_cores(dir_a.path(), dir_b.path());
    let (pa, pb) = (a.peer_id(), b.peer_id());
    let da = rig.add_core(a, dir_a);
    let db = rig.add_core(b, dir_b);
    rig.settle_on(da, |c| c.ui.selected_vault == Some(vault), WAIT);
    let bank = login("Bank", "me");
    rig.core(da).entry().save(vault, &bank).expect("save");
    let deadline = Instant::now() + Duration::from_secs(20);
    while rig.core(db).entry().get(vault, bank.entry_id).is_err() {
        assert!(Instant::now() < deadline, "B did not get the item");
        rig.drain();
        thread::sleep(Duration::from_millis(20));
    }
    open_entry(&rig, da, vault, bank.entry_id);
    assert_eq!(detail(&rig.guard(da)).expect("detail").lost_version, None);

    let parallel = |rig: &TestRig, round: u32| {
        rig.net.set_reachable(pa, pb, false);
        for (d, who) in [(da, "A"), (db, "B")] {
            let mut e = rig.core(d).entry().get(vault, bank.entry_id).expect("get");
            set_login_title(&mut e, &format!("Bank {who} {round}"));
            rig.core(d).entry().save(vault, &e).expect("save");
        }
        rig.net.set_reachable(pa, pb, true);
        rig.node(da).sync_now();
        rig.node(db).sync_now();
    };
    let lost = |c: &Ctl| detail(c).and_then(|x| x.lost_version);
    parallel(&rig, 1);
    rig.settle_on(
        da,
        |c| lost(c).as_deref() == Some(LOST_TEXT),
        Duration::from_secs(20),
    );

    AppController::dismiss_lost_version(rig.ctl(da), &rig.handle());
    rig.settle_on(da, |c| detail(c).is_some() && lost(c).is_none(), WAIT);

    parallel(&rig, 2);
    rig.settle_on(da, |c| lost(c).is_some(), Duration::from_secs(20));

    AppController::edit_entry(rig.ctl(da), &rig.handle());
    rig.settle_on(da, |c| c.ui.edit.is_some(), WAIT);
    let mut form = rig.guard(da).ui.edit.as_ref().expect("form").kind.clone();
    set_form_title(&mut form, "Bank saved");
    AppController::save_edit(rig.ctl(da), &rig.handle(), form);
    rig.settle_on(
        da,
        |c| detail_title(c).as_deref() == Some("Bank saved") && lost(c).is_none(),
        Duration::from_secs(20),
    );
}

/// §7, R54: a form shows instead of the detail, so the detail and its one-time code secret go
/// when a form opens (a new item or an edit); Cancel shows the detail of the selected item again.
#[test]
fn open_form_drops_the_detail_and_cancel_reloads_it() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let mut bank = login_with("Bank", "me", "hunter2");
    if let EntryBody::Login(l) = &mut bank.body {
        l.totp_secret = Some(TOTP_SECRET.into());
    }
    rig.core(d).entry().save(work, &bank).expect("save");
    open_entry(&rig, d, work, bank.entry_id);
    assert!(rig.guard(d).totp_vm(59).is_some(), "the code shows");

    let gone = |c: &Ctl| c.ui.detail.is_none() && c.totp_vm(59).is_none() && vm(c).detail.is_none();
    rig.guard(d).new_entry(Kind::Card);
    assert!(gone(&rig.guard(d)), "a new form drops the detail");
    AppController::cancel_edit(rig.ctl(d), &rig.handle());
    rig.settle(
        |c| c.ui.edit.is_none() && detail_title(c).as_deref() == Some("Bank"),
        WAIT,
    );
    assert!(rig.guard(d).totp_vm(59).is_some(), "the code shows again");

    AppController::edit_entry(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_some(), WAIT);
    assert!(gone(&rig.guard(d)), "an edit form drops the detail");
    AppController::cancel_edit(rig.ctl(d), &rig.handle());
    rig.settle(
        |c| c.ui.edit.is_none() && detail_title(c).as_deref() == Some("Bank"),
        WAIT,
    );
}

/// R53: a result of Show, Copy or Edit applies only while the action generation it started with
/// is current. Hide, a selection change (A → B → A) and a form bump it, so a late result reveals
/// nothing, writes no clipboard and opens no form. Tested at the apply level (no real reorder).
#[test]
fn late_show_copy_and_edit_results_are_dropped() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login_with("Bank", "me", "hunter2");
    let visa = card("Visa");
    for e in [&bank, &visa] {
        rig.core(d).entry().save(work, e).expect("save");
    }
    let stored = rig.core(d).entry().get(work, bank.entry_id).expect("get");
    let read = || Ok(stored.clone());
    let clip = rig.clipboard(d).clone();
    open_entry(&rig, d, work, bank.entry_id);
    let generation = |rig: &TestRig| rig.guard(d).ui.action_generation;

    // Show → Hide → the late Show result.
    let before = generation(&rig);
    rig.guard(d).hide();
    rig.guard(d)
        .apply_reveal(before, work, bank.entry_id, "password", read());
    assert!(revealed(&rig.guard(d)).is_none(), "a late Show after Hide");
    let now = generation(&rig);
    rig.guard(d)
        .apply_reveal(now, work, bank.entry_id, "password", read());
    assert_eq!(
        revealed(&rig.guard(d)),
        Some((bank.entry_id, "password".into(), "hunter2".into()))
    );

    // A → B → A: a result started before the two selections.
    let before = generation(&rig);
    open_entry(&rig, d, work, visa.entry_id);
    open_entry(&rig, d, work, bank.entry_id);
    rig.guard(d)
        .apply_reveal(before, work, bank.entry_id, "password", read());
    assert!(
        revealed(&rig.guard(d)).is_none(),
        "an A result after A → B → A"
    );
    let followups = rig
        .guard(d)
        .apply_copy(before, work, bank.entry_id, "password", read());
    assert_eq!(followups, []);
    assert_eq!(
        (clip.text(), copies(&rig.guard(d))),
        (None, 0),
        "no clipboard write"
    );
    rig.guard(d).apply_edit(before, work, bank.entry_id, read());
    assert!(rig.guard(d).ui.edit.is_none(), "no form");

    // The current generation applies.
    let now = generation(&rig);
    rig.guard(d)
        .apply_copy(now, work, bank.entry_id, "password", read());
    assert_eq!(clip.text().as_deref(), Some("hunter2"));
    rig.guard(d).apply_edit(now, work, bank.entry_id, read());
    assert!(
        rig.guard(d)
            .ui
            .edit
            .as_ref()
            .is_some_and(|f| f.entry == Some(bank.entry_id)),
        "the edit form opens"
    );
}

/// Timing of the clipboard tests of R55: a quick clear, a quick retry.
fn quick_clipboard(rig: &TestRig, d: usize, clear_after_ms: u64, retry_ms: u64) {
    rig.guard(d).set_timing(Timing {
        clipboard_clear_after: Duration::from_millis(clear_after_ms),
        clipboard_retry: Duration::from_millis(retry_ms),
        ..Timing::DEFAULT
    });
}

/// R55: a clipboard read that fails is not "other content": the copy stays tracked, and the timer
/// tries again after `Timing::clipboard_retry`, which clears it.
#[test]
fn clipboard_read_error_keeps_tracking_and_the_retry_clears() {
    assert_eq!(Timing::DEFAULT.clipboard_retry, Duration::from_secs(5));
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    quick_clipboard(&rig, d, 200, 200);
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    let clip = rig.clipboard(d).clone();
    open_entry(&rig, d, work, bank.entry_id);
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 1, WAIT);
    clip.fail_reads(1);
    rig.settle(|_| clip.text().is_none(), WAIT);
    assert_eq!(
        rig.guard(d).entry_stats().clear_timers,
        2,
        "the retry cleared it"
    );
}

/// R55: a lock whose clear fails keeps the copy tracked, so its timer still clears it.
#[test]
fn lock_with_a_failed_clear_leaves_the_timer_able_to_clear() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    quick_clipboard(&rig, d, 500, 200);
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    let clip = rig.clipboard(d).clone();
    open_entry(&rig, d, work, bank.entry_id);
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 1, WAIT);
    clip.fail_clears(1);
    rig.guard(d).lock();
    assert_eq!(
        clip.text().as_deref(),
        Some("hunter2"),
        "the lock's clear failed"
    );
    rig.settle(|_| clip.text().is_none(), WAIT);
}

/// R55: content that another app put there is never cleared, also after a failed read; and the
/// timer tries at most 3 times.
#[test]
fn changed_content_is_never_cleared_and_retries_stop() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    quick_clipboard(&rig, d, 200, 100);
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    let clip = rig.clipboard(d).clone();
    open_entry(&rig, d, work, bank.entry_id);
    let timers = |rig: &TestRig| rig.guard(d).entry_stats().clear_timers;

    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 1, WAIT);
    clip.fail_reads(1);
    clip.set_text("mine");
    rig.settle(|c| c.entry_stats().clear_timers == 2, WAIT);
    assert_eq!(
        clip.text().as_deref(),
        Some("mine"),
        "another app's content stays"
    );

    // A clipboard that never reads: 3 tries, then the timer stops.
    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 2, WAIT);
    clip.fail_reads(100);
    rig.settle(|c| c.entry_stats().clear_timers == 5, WAIT);
    // R182: a fourth try would come `clipboard_retry` (100 ms) after the third. A timer of three
    // times that, started now, ends after it, and the runtime posts both to this thread in the
    // order of their deadlines: once its completion has run, so has any fourth try.
    AppController::dispatch(
        rig.ctl(d),
        &rig.handle(),
        async { tokio::time::sleep(Duration::from_millis(300)).await },
        |c: &mut Ctl, ()| {
            c.ui.toast = Some("after the retry time".into());
            Vec::new()
        },
    );
    rig.settle(
        |c| c.ui.toast.as_deref() == Some("after the retry time"),
        WAIT,
    );
    assert_eq!(timers(&rig), 5, "no fourth try");
    assert_eq!(clip.text().as_deref(), Some("hunter2"));
}

/// R56: quit clears the copy that is still on the clipboard; a clipboard that another app changed
/// stays. (No real quit here: `Quit::run` calls this before it stops the runtime.)
#[test]
fn prepare_quit_clears_our_copy_only() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    let clip = rig.clipboard(d).clone();
    open_entry(&rig, d, work, bank.entry_id);

    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 1, WAIT);
    rig.guard(d).prepare_quit();
    assert_eq!(clip.text(), None, "our copy is cleared");

    AppController::copy(rig.ctl(d), &rig.handle(), "password");
    rig.settle(|c| copies(c) == 2, WAIT);
    clip.set_text("mine");
    rig.guard(d).prepare_quit();
    assert_eq!(
        clip.text().as_deref(),
        Some("mine"),
        "another app's content stays"
    );
}

const CHANGED_TEXT: &str = "This item changed on another device. Cancel, then edit it again.";
const DELETED_TEXT: &str = "This item was deleted on another device.";

/// Waits until the save of the open form on device `d` has ended (the form closed, or not busy).
fn settle_save(rig: &TestRig, d: usize) {
    rig.settle_on(d, |c| c.ui.edit.as_ref().is_none_or(|f| !f.busy), WAIT);
}

/// R57: an edit form remembers the version it was filled from. A save after another device
/// changed the item is refused (no silent revert of the newer version); a save after a delete
/// says so; the form stays open with the typed values. An unchanged item saves.
#[test]
fn stale_form_is_refused_and_keeps_the_newer_item() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login_with("Bank", "me", "hunter2");
    let visa = card("Visa");
    for e in [&bank, &visa] {
        rig.core(d).entry().save(work, e).expect("save");
    }
    let open_form = |rig: &TestRig, id: EntryId| {
        open_entry(rig, d, work, id);
        AppController::edit_entry(rig.ctl(d), &rig.handle());
        rig.settle(|c| c.ui.edit.is_some(), WAIT);
        let mut form = rig.guard(d).ui.edit.as_ref().expect("form").kind.clone();
        set_form_title(&mut form, "Mine");
        form
    };
    let form_state = |rig: &TestRig| {
        let c = rig.guard(d);
        let form = c.ui.edit.as_ref().expect("the form stays open");
        let title = match &form.kind {
            KindForm::Login(f) => f.title.clone(),
            KindForm::Card(f) => f.title.clone(),
            _ => String::new(),
        };
        (form.error.clone(), title)
    };

    // Another device saved a newer version after the fill.
    let form = open_form(&rig, bank.entry_id);
    let mut newer = rig.core(d).entry().get(work, bank.entry_id).expect("get");
    if let EntryBody::Login(l) = &mut newer.body {
        l.password = "newer".into();
    }
    rig.core(d).entry().save(work, &newer).expect("save");
    AppController::save_edit(rig.ctl(d), &rig.handle(), form);
    settle_save(&rig, d);
    assert_eq!(form_state(&rig), (Some(CHANGED_TEXT.into()), "Mine".into()));
    let EntryBody::Login(kept) = rig
        .core(d)
        .entry()
        .get(work, bank.entry_id)
        .expect("get")
        .body
    else {
        panic!("not a login");
    };
    assert_eq!(
        (kept.title.as_str(), kept.password.as_str()),
        ("Bank", "newer")
    );

    // Deleted after the fill.
    AppController::cancel_edit(rig.ctl(d), &rig.handle());
    let form = open_form(&rig, bank.entry_id);
    rig.core(d)
        .entry()
        .delete(work, bank.entry_id)
        .expect("delete");
    AppController::save_edit(rig.ctl(d), &rig.handle(), form);
    settle_save(&rig, d);
    assert_eq!(form_state(&rig), (Some(DELETED_TEXT.into()), "Mine".into()));
    assert!(matches!(
        rig.core(d).entry().get(work, bank.entry_id),
        Err(Error::NotFound)
    ));

    // Unchanged since the fill: saved.
    AppController::cancel_edit(rig.ctl(d), &rig.handle());
    let form = open_form(&rig, visa.entry_id);
    AppController::save_edit(rig.ctl(d), &rig.handle(), form);
    settle_save(&rig, d);
    assert!(rig.guard(d).ui.edit.is_none(), "saved");
    let saved = rig.core(d).entry().get(work, visa.entry_id).expect("get");
    assert_eq!(saved.body.title(), "Mine");
}

/// R58: Cancel does nothing while a save runs (it could not stop the write). A navigation can
/// still close the form during the save; then a save error shows as a toast, so it is not lost.
/// `Locked` shows nothing (its `Locked` event shows the lock screen).
#[test]
fn cancel_waits_for_a_save_and_a_lost_form_error_shows_a_toast() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login_with("Bank", "me", "hunter2");
    let visa = card("Visa");
    for e in [&bank, &visa] {
        rig.core(d).entry().save(work, e).expect("save");
    }
    let edit_bank = |rig: &TestRig| {
        open_entry(rig, d, work, bank.entry_id);
        AppController::edit_entry(rig.ctl(d), &rig.handle());
        rig.settle(|c| c.ui.edit.is_some(), WAIT);
        rig.guard(d).ui.edit.as_ref().expect("form").kind.clone()
    };

    // Cancel while busy: the form stays, and the save ends as usual.
    let form = edit_bank(&rig);
    AppController::save_edit(rig.ctl(d), &rig.handle(), form);
    assert!(rig.guard(d).ui.edit.as_ref().is_some_and(|f| f.busy));
    AppController::cancel_edit(rig.ctl(d), &rig.handle());
    assert!(rig.guard(d).ui.edit.is_some(), "Cancel waits for the save");
    rig.settle(|c| c.ui.edit.is_none() && c.entry_stats().saves == 1, WAIT);

    // A navigation closes the form during a save that fails: the toast says why.
    let form = edit_bank(&rig);
    let mut newer = rig.core(d).entry().get(work, bank.entry_id).expect("get");
    if let EntryBody::Login(l) = &mut newer.body {
        l.password = "newer".into();
    }
    rig.core(d).entry().save(work, &newer).expect("save");
    AppController::save_edit(rig.ctl(d), &rig.handle(), form);
    AppController::select_entry(rig.ctl(d), &rig.handle(), work, visa.entry_id);
    assert!(
        rig.guard(d).ui.edit.is_none(),
        "the navigation closed the form"
    );
    rig.settle(|c| c.entry_stats().saves == 2, WAIT);
    assert_eq!(rig.guard(d).ui.toast.as_deref(), Some(CHANGED_TEXT));
}

/// R58: a save that a lock raced (`Locked`) shows no toast, also when its form is gone.
#[test]
fn locked_save_shows_no_toast() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    load_main(&rig, d);
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    open_entry(&rig, d, work, bank.entry_id);
    AppController::edit_entry(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_some(), WAIT);
    let form = rig.guard(d).ui.edit.as_ref().expect("form").kind.clone();
    // No event pump: the core lock starts no new session, so the result applies.
    rig.core(d).lock();
    AppController::save_edit(rig.ctl(d), &rig.handle(), form);
    rig.guard(d).ui.deselect_entry();
    rig.settle(|c| c.entry_stats().saves == 1, WAIT);
    assert_eq!(rig.guard(d).ui.toast, None);
}

/// R59: the end of a save frees its form, also when the write panicked (then only the `finish`
/// of the dispatch runs, not `apply_save`). Tested at that level: core has no panic to inject.
#[test]
fn a_save_that_ends_without_a_result_frees_its_form() {
    let mut rig = TestRig::new();
    let (d, _) = add_with_vault(&mut rig);
    let mut c = rig.guard(d);
    c.new_entry(Kind::Login);
    let form = c.ui.edit.as_mut().expect("form");
    form.busy = true;
    let generation = form.generation;
    assert_eq!(c.save_ended(generation + 1), []);
    assert!(
        c.ui.edit.as_ref().is_some_and(|f| f.busy),
        "another form's save"
    );
    assert_eq!(c.save_ended(generation), []);
    assert!(
        c.ui.edit.as_ref().is_some_and(|f| !f.busy),
        "its form is free again"
    );
}

/// R60 (m5), R68: Delete shows on a detail whose read failed, and the confirmation names its list
/// row. Here the failure is injected over an item that core can still read, so core's delete
/// removes it (the refused case: `delete_that_core_refuses_shows_the_text`).
#[test]
fn delete_from_an_error_detail_removes_a_readable_item() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login("Bank", "me");
    rig.core(d).entry().save(work, &bank).expect("save");
    rig.settle(|c| vm(c).rows.len() == 1, WAIT);
    open_entry(&rig, d, work, bank.entry_id);
    rig.guard(d)
        .apply_detail(work, bank.entry_id, Err(Error::NotFound));
    assert_eq!(
        detail(&rig.guard(d)).and_then(|x| x.error).as_deref(),
        Some(UNREADABLE)
    );
    rig.guard(d).delete_entry();
    match rig.guard(d).ui.modals.front() {
        Some(Modal::Confirm {
            text,
            action: ConfirmAction::DeleteEntry { vault, entry },
        }) => {
            assert_eq!((*vault, *entry), (work, bank.entry_id));
            assert!(text.starts_with("Delete “Bank”?"), "{text}");
        }
        other => panic!("no delete confirmation: {other:?}"),
    }
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    rig.settle(
        |c| c.ui.selected_entry.is_none() && vm(c).rows.is_empty(),
        WAIT,
    );
    assert!(matches!(
        rig.core(d).entry().get(work, bank.entry_id),
        Err(Error::NotFound)
    ));
}

/// R60 (m6): core refuses an item over 65,536 bytes; the form says how large it is.
#[test]
fn too_large_item_shows_its_size() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    rig.guard(d).new_entry(Kind::Login);
    AppController::save_edit(
        rig.ctl(d),
        &rig.handle(),
        KindForm::Login(LoginForm {
            title: "Big".into(),
            notes: "x".repeat(70_000),
            ..LoginForm::default()
        }),
    );
    settle_save(&rig, d);
    let error = rig
        .guard(d)
        .ui
        .edit
        .as_ref()
        .and_then(|f| f.error.clone())
        .expect("the form stays with its message");
    let size: usize = error
        .strip_prefix("This item is too large (")
        .and_then(|rest| rest.strip_suffix(" of 65,536 bytes)."))
        .map(|n| n.replace(',', ""))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{error}"));
    assert!(size > 70_000, "{error}");
    assert!(
        rig.core(d)
            .entry()
            .list(work, FolderFilter::All)
            .expect("list")
            .is_empty()
    );
}

/// R60 (m6): a reveal that a lock raced shows nothing, also after the unlock.
#[test]
fn reveal_raced_by_a_lock_shows_nothing() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    open_entry(&rig, d, work, bank.entry_id);
    let gets = rig.guard(d).entry_stats().gets;
    AppController::reveal(rig.ctl(d), &rig.handle(), "password");
    rig.guard(d).lock();
    rig.settle(|c| c.entry_stats().gets > gets, WAIT);
    assert!(revealed(&rig.guard(d)).is_none());
    ui_unlock(&rig, d, PASSWORD);
    rig.settle(|c| c.ui.page == Page::Main && c.reads().idle, WAIT);
    assert!(
        revealed(&rig.guard(d)).is_none(),
        "nothing after the unlock"
    );
}

/// R60 (m6), ADR 0022: a folder id that is no folder of the vault means "No folder": the detail
/// names no folder, as for an item in no folder. A real folder is named.
#[test]
fn unknown_folder_id_names_no_folder() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let dev = folder("Dev");
    let filed = in_folder(login("Filed", "me"), &dev);
    let mut stray = login("Stray", "me");
    stray.folder = Some(EntryId::random());
    let loose = login("Loose", "me");
    for e in [&dev, &filed, &stray, &loose] {
        rig.core(d).entry().save(work, e).expect("save");
    }
    rig.settle(
        |c| {
            c.ui.vaults
                .iter()
                .any(|v| v.folders.iter().any(|f| f.name == "Dev"))
        },
        WAIT,
    );
    let folder_of = |rig: &TestRig, entry: &Entry| {
        open_entry(rig, d, work, entry.entry_id);
        detail(&rig.guard(d)).expect("detail").folder_name
    };
    assert_eq!(folder_of(&rig, &filed).as_deref(), Some("Dev"));
    assert_eq!(folder_of(&rig, &stray), None, "an unknown folder id");
    assert_eq!(folder_of(&rig, &loose), None, "no folder");
}

/// R67: a form that replaces another form keeps the item that showed before the first form, so
/// Cancel shows it again: Select A → New Card → New Login → Cancel, and Edit A → New Card →
/// Cancel.
#[test]
fn cancel_after_a_form_replaced_a_form_shows_the_detail_again() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    open_entry(&rig, d, work, bank.entry_id);
    let back = |rig: &TestRig, how: &str| {
        AppController::cancel_edit(rig.ctl(d), &rig.handle());
        assert!(
            rig.guard(d)
                .ui
                .detail
                .as_ref()
                .is_some_and(|x| x.vault == work && x.entry == bank.entry_id),
            "{how}: Cancel shows A's detail again"
        );
        rig.settle(
            |c| c.ui.edit.is_none() && detail_title(c).as_deref() == Some("Bank"),
            WAIT,
        );
    };

    rig.guard(d).new_entry(Kind::Card);
    rig.guard(d).new_entry(Kind::Login);
    back(&rig, "New Card, then New Login");

    AppController::edit_entry(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_some(), WAIT);
    rig.guard(d).new_entry(Kind::Card);
    back(&rig, "Edit, then New Card");
}

const DELETE_REFUSED: &str = "This item could not be deleted on this device.";

/// Removes every record of `entry` through a second connection to the store of device `d`, as
/// disk damage after ingest would: the index keeps the entry, so it is listed, but core can
/// neither read it (`NotFound`, R11) nor delete it (`delete` needs a readable current record).
fn damage_records(rig: &TestRig, d: usize, vault: VaultId, entry: EntryId) {
    let mut store = Store::open(&rig.db_path(d)).expect("open the store");
    let records = store.records_for_entry(vault, entry).expect("records");
    assert!(!records.is_empty(), "the entry has records");
    store
        .tx(|tx| {
            for r in &records {
                Store::delete_record(tx, vault, r.header.author, r.header.seq)?;
            }
            Ok(())
        })
        .expect("delete the records");
}

/// R68: a delete that core refuses (`NotFound` for an entry that the list still holds) is not a
/// success: "This item could not be deleted on this device." shows in the detail, which stays;
/// when the detail is gone meanwhile, as a toast. The entry stays listed.
#[test]
fn delete_that_core_refuses_shows_the_text() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login("Bank", "me");
    let visa = card("Visa");
    for e in [&bank, &visa] {
        rig.core(d).entry().save(work, e).expect("save");
    }
    rig.settle(|c| vm(c).rows.len() == 2, WAIT);
    damage_records(&rig, d, work, bank.entry_id);
    assert!(matches!(
        rig.core(d).entry().get(work, bank.entry_id),
        Err(Error::NotFound)
    ));
    let listed = |rig: &TestRig| {
        rig.core(d)
            .entry()
            .list(work, FolderFilter::All)
            .expect("list")
            .iter()
            .any(|s| s.id == bank.entry_id)
    };
    assert!(listed(&rig), "the index still lists it");

    // The detail shows: the text goes there, and the detail stays.
    open_entry(&rig, d, work, bank.entry_id);
    assert_eq!(
        detail(&rig.guard(d)).and_then(|x| x.error).as_deref(),
        Some(UNREADABLE)
    );
    rig.guard(d).delete_entry();
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    rig.settle(
        |c| detail(c).and_then(|x| x.error).as_deref() != Some(UNREADABLE),
        WAIT,
    );
    let c = rig.guard(d);
    assert_eq!(c.ui.selected_entry, Some(bank.entry_id), "the detail stays");
    assert_eq!(
        detail(&c).and_then(|x| x.error).as_deref(),
        Some(DELETE_REFUSED)
    );
    assert_eq!(c.ui.toast, None);
    drop(c);
    assert!(listed(&rig));

    // The detail is gone when the refusal comes: a toast.
    rig.guard(d).delete_entry();
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    AppController::select_entry(rig.ctl(d), &rig.handle(), work, visa.entry_id);
    rig.settle(|c| c.ui.toast.is_some(), WAIT);
    assert_eq!(rig.guard(d).ui.toast.as_deref(), Some(DELETE_REFUSED));
    assert!(rig.guard(d).ui.modals.is_empty());
}

// ------------------------------------------------------------------------- Task 7: Secret

/// The texts of the Secret form and detail (R62, R64, verbatim).
const EMPTY_NAME: &str = "Each field needs a name.";
const DUPLICATE_NAME: &str = "Two fields have the same name.";
const LONG_NAME: &str = "A field name can have at most 128 bytes.";
const FILE_TOO_LARGE: &str = "This file is too large for one item (at most 65,536 bytes).";
const CONFIRM_LINE: &str = "Ask before a connected app uses this item";
/// A sops age identity: one line of a multiline text value.
const AGE_KEY: &str =
    "# created: 2026-10-31\nAGE-SECRET-KEY-1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQS";

/// `65536` as "65,536".
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// A `&mut self` change of the controller on device `d`, then its followups, as the bridge runs
/// them.
fn change(rig: &TestRig, d: usize, f: impl FnOnce(&mut Ctl) -> Vec<Followup>) {
    let followups = f(&mut rig.guard(d));
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
}

/// The open Secret form.
fn secret_form(c: &Ctl) -> SecretForm {
    match c.ui.edit.as_ref().map(|f| &f.kind) {
        Some(KindForm::Secret(form)) => form.clone(),
        _ => panic!("no Secret form is open"),
    }
}

fn field_names(form: &SecretForm) -> Vec<&str> {
    form.fields.iter().map(|f| f.name.as_str()).collect()
}

/// The text of a text field; `None` for bytes.
fn text_of(field: &SecretFieldForm) -> Option<&str> {
    match &field.value {
        FieldValueForm::Text(text) => Some(text.as_str()),
        FieldValueForm::Bytes { .. } => None,
    }
}

/// The measure of a Secret form waits `ms` after the last change (R63; 300 ms in the app).
fn quick_measure(rig: &TestRig, d: usize, ms: u64) {
    rig.guard(d).set_timing(Timing {
        measure_debounce: Duration::from_millis(ms),
        ..Timing::DEFAULT
    });
}

fn text_field(name: &str, text: &str, concealed: bool) -> SecretField {
    SecretField {
        name: name.into(),
        value: SecretValue::Text(text.into()),
        concealed,
    }
}

fn bytes_field(name: &str, data: &[u8]) -> SecretField {
    SecretField {
        name: name.into(),
        value: SecretValue::Bytes(data.to_vec()),
        concealed: false,
    }
}

fn secret_entry(title: &str, fields: Vec<SecretField>, notes: &str, confirm: bool) -> Entry {
    Entry::new(EntryBody::Secret(Secret {
        title: title.into(),
        fields,
        notes: notes.into(),
        confirm_on_use: confirm,
    }))
}

/// The stored Secret of `entry`.
fn stored_secret(rig: &TestRig, d: usize, vault: VaultId, entry: EntryId) -> Secret {
    match rig.core(d).entry().get(vault, entry).expect("stored").body {
        EntryBody::Secret(s) => s,
        _ => panic!("not a Secret"),
    }
}

/// 20 KiB that are not UTF-8: every byte value, in a pattern.
fn binary_content() -> Vec<u8> {
    (0..20_480u32).map(|i| (i * 7 + i / 256) as u8).collect()
}

fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

/// ADR 0023 (§8): a Secret with a concealed multiline text and a 20 KiB file field. The file goes
/// into the form (`secret_load_file`), the save stores it, the detail shows its size with "Save
/// to file", and the saved file (`secret_save_file`, mode 0600, also over an existing file) has
/// the same bytes. A concealed text reveals and copies like a password; an edit that changes
/// nothing keeps both values.
#[test]
fn secret_text_and_bytes_roundtrip_via_files() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    quick_measure(&rig, d, 10);
    let dir = tempfile::tempdir().expect("temp dir");
    let content = binary_content();
    let input = dir.path().join("keystore.p12");
    std::fs::write(&input, &content).expect("write the input file");

    change(&rig, d, |c| c.new_entry(Kind::Secret));
    change(&rig, d, |c| c.secret_set_title("Deploy".into()));
    change(&rig, d, |c| c.secret_add_field(false));
    change(&rig, d, |c| c.secret_rename_field(0, "AGE_KEY".into()));
    change(&rig, d, |c| c.secret_set_text(0, secret(AGE_KEY)));
    change(&rig, d, |c| c.secret_toggle_concealed(0));
    change(&rig, d, |c| c.secret_add_field(true));
    change(&rig, d, |c| c.secret_rename_field(1, "keystore.p12".into()));
    change(&rig, d, |c| c.secret_set_notes("Rotate yearly.".into()));
    let target = rig.guard(d).file_target(1).expect("field 1");
    AppController::secret_load_file(rig.ctl(d), &rig.handle(), target, input.clone());
    rig.settle(
        |c| {
            matches!(
                &secret_form(c).fields[1].value,
                FieldValueForm::Bytes { len: 20_480, .. }
            )
        },
        WAIT,
    );
    let form = secret_form(&rig.guard(d));
    match &form.fields[1].value {
        FieldValueForm::Bytes { len, data } => {
            assert_eq!(*len, content.len());
            assert!(data.as_slice() == content.as_slice(), "the file's bytes");
        }
        FieldValueForm::Text(_) => panic!("field 1 holds text"),
    }
    assert!(form.errors.is_empty(), "{:?}", form.errors);
    assert_eq!(
        rig.guard(d).ui.edit.as_ref().and_then(|f| f.error.clone()),
        None
    );

    // Save: the record holds both values as the form had them.
    AppController::save_secret(rig.ctl(d), &rig.handle());
    rig.settle(
        |c| c.ui.edit.is_none() && detail_title(c).as_deref() == Some("Deploy"),
        WAIT,
    );
    let id = rig
        .guard(d)
        .ui
        .selected_entry
        .expect("the new item is selected");
    let saved = stored_secret(&rig, d, work, id);
    assert!(
        saved
            == Secret {
                title: "Deploy".into(),
                fields: vec![
                    text_field("AGE_KEY", AGE_KEY, true),
                    bytes_field("keystore.p12", &content),
                ],
                notes: "Rotate yearly.".into(),
                confirm_on_use: false,
            },
        "the saved Secret"
    );

    // The detail: the concealed text masked, the bytes as their size with "Save to file".
    let shown = detail(&rig.guard(d)).expect("the detail");
    assert!(shown.can_edit);
    assert_eq!(shown.confirm_on_use, None, "the flag is off");
    let age = field_row(&shown, "field:AGE_KEY");
    assert_eq!((age.label.as_str(), age.value.as_str()), ("AGE_KEY", MASK));
    assert!(age.concealed && age.copyable && age.multiline && !age.file);
    let file = field_row(&shown, "field:keystore.p12");
    assert_eq!(
        (file.label.as_str(), file.value.as_str()),
        ("keystore.p12", "20,480 bytes")
    );
    assert!(!file.concealed && !file.copyable && file.file);
    assert_eq!(
        rows_of(&shown).last().cloned(),
        Some(("Notes".to_owned(), "Rotate yearly.".to_owned()))
    );

    // Show and Copy of the concealed text.
    AppController::reveal(rig.ctl(d), &rig.handle(), "field:AGE_KEY");
    rig.settle(|c| revealed(c).is_some(), WAIT);
    assert_eq!(
        revealed(&rig.guard(d)),
        Some((id, "field:AGE_KEY".to_owned(), AGE_KEY.to_owned()))
    );
    AppController::copy(rig.ctl(d), &rig.handle(), "field:AGE_KEY");
    rig.settle(|c| copies(c) == 1, WAIT);
    assert_eq!(rig.clipboard(d).text().as_deref(), Some(AGE_KEY));

    // Save to file: over an existing file of mode 0644, and to a new file.
    let over = dir.path().join("over.p12");
    std::fs::write(&over, vec![b'x'; 30_000]).expect("an older, larger file");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&over, std::fs::Permissions::from_mode(0o644)).expect("mode 0644");
    }
    let fresh = dir.path().join("fresh.p12");
    for path in [&over, &fresh] {
        let files = rig.guard(d).entry_stats().files;
        AppController::secret_save_file(
            rig.ctl(d),
            &rig.handle(),
            "field:keystore.p12",
            path.clone(),
        );
        rig.settle(|c| c.entry_stats().files > files, WAIT);
        assert_eq!(rig.guard(d).ui.toast, None);
        assert!(
            std::fs::read(path).expect("the saved file") == content,
            "{path:?} holds the same bytes"
        );
        assert_eq!(
            mode_of(path),
            0o600,
            "{path:?} is readable by its owner only"
        );
    }

    // Edit: the form holds both stored values; a save that changes nothing keeps them.
    AppController::edit_entry(rig.ctl(d), &rig.handle());
    rig.settle(
        |c| c.ui.edit.as_ref().is_some_and(|f| f.entry == Some(id)),
        WAIT,
    );
    let filled = secret_form(&rig.guard(d));
    assert_eq!(filled.title, "Deploy");
    assert_eq!(field_names(&filled), ["AGE_KEY", "keystore.p12"]);
    assert_eq!(text_of(&filled.fields[0]), Some(AGE_KEY));
    assert!(filled.fields[0].concealed);
    assert!(matches!(
        &filled.fields[1].value,
        FieldValueForm::Bytes { len: 20_480, data } if data.as_slice() == content.as_slice()
    ));
    assert_eq!(filled.limit, 65_536);
    AppController::save_secret(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_none() && detail(c).is_some(), WAIT);
    assert!(
        stored_secret(&rig, d, work, id) == saved,
        "the edit keeps both values"
    );
}

/// R62: a file over the record limit is refused before it is read; an error names the file, not
/// the folders above it; a failed save to a file says so in a toast.
#[test]
fn secret_file_errors_name_only_the_file() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let dir = tempfile::tempdir().expect("temp dir");
    let secret_dir = dir.path().join("private-folder");
    std::fs::create_dir(&secret_dir).expect("a folder");
    let big = secret_dir.join("big.bin");
    std::fs::write(&big, vec![7u8; 65_537]).expect("a file one byte over");
    let limit = secret_dir.join("limit.bin");
    std::fs::write(&limit, vec![7u8; 65_536]).expect("a file at the limit");

    change(&rig, d, |c| c.new_entry(Kind::Secret));
    change(&rig, d, |c| c.secret_add_field(true));
    change(&rig, d, |c| c.secret_rename_field(0, "blob".into()));
    let load = |path: std::path::PathBuf| {
        let files = rig.guard(d).entry_stats().files;
        let target = rig.guard(d).file_target(0).expect("field 0");
        AppController::secret_load_file(rig.ctl(d), &rig.handle(), target, path);
        rig.settle(|c| c.entry_stats().files > files, WAIT);
    };
    let form_error = |rig: &TestRig| rig.guard(d).ui.edit.as_ref().and_then(|f| f.error.clone());

    load(big.clone());
    assert_eq!(form_error(&rig).as_deref(), Some(FILE_TOO_LARGE));
    assert!(matches!(
        secret_form(&rig.guard(d)).fields[0].value,
        FieldValueForm::Bytes { len: 0, .. }
    ));

    load(secret_dir.join("missing.bin"));
    let missing = form_error(&rig).expect("a message");
    // R184: the file's name, and no OS reason (it goes to stderr).
    assert_eq!(missing, "Could not read “missing.bin”.");

    // A file of exactly 65,536 bytes loads (the record is then too large: the meter says so).
    load(limit);
    assert_eq!(form_error(&rig), None);
    assert!(matches!(
        secret_form(&rig.guard(d)).fields[0].value,
        FieldValueForm::Bytes { len: 65_536, .. }
    ));

    // Save to a folder that does not exist: a toast that names the file only.
    let item = secret_entry("Blob", vec![bytes_field("blob", b"abc")], "", false);
    rig.core(d).entry().save(work, &item).expect("save");
    open_entry(&rig, d, work, item.entry_id);
    let files = rig.guard(d).entry_stats().files;
    AppController::secret_save_file(
        rig.ctl(d),
        &rig.handle(),
        "field:blob",
        secret_dir.join("gone").join("out.bin"),
    );
    rig.settle(|c| c.entry_stats().files > files, WAIT);
    let toast = rig.guard(d).ui.toast.clone().expect("a toast");
    // R184: the file's name, and no OS reason (it goes to stderr).
    assert_eq!(toast, "Could not save “out.bin”.");
}

/// ADR 0023, R64: an empty, a duplicate (exact strings) or a too long field name shows its
/// message and blocks Save; the controller refuses such a form also when it comes from the
/// window; a fixed form saves.
#[test]
fn duplicate_empty_and_long_field_names_block_save() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let errors = |rig: &TestRig| secret_form(&rig.guard(d)).errors;

    change(&rig, d, |c| c.new_entry(Kind::Secret));
    change(&rig, d, |c| c.secret_set_title("Names".into()));
    assert!(errors(&rig).is_empty(), "a Secret with no field is valid");
    change(&rig, d, |c| c.secret_add_field(false));
    assert_eq!(errors(&rig), [EMPTY_NAME]);
    change(&rig, d, |c| c.secret_rename_field(0, "token".into()));
    assert!(errors(&rig).is_empty());
    change(&rig, d, |c| c.secret_add_field(true));
    change(&rig, d, |c| c.secret_rename_field(1, "token".into()));
    assert_eq!(errors(&rig), [DUPLICATE_NAME]);
    change(&rig, d, |c| c.secret_rename_field(1, "Token".into()));
    assert!(errors(&rig).is_empty(), "names compare as exact strings");
    // 65 × "é" is 130 bytes; 128 ASCII letters are allowed.
    change(&rig, d, |c| c.secret_rename_field(1, "é".repeat(65)));
    assert_eq!(errors(&rig), [LONG_NAME]);
    change(&rig, d, |c| c.secret_rename_field(1, "x".repeat(128)));
    assert!(errors(&rig).is_empty());
    // Two empty names: one message, not also a duplicate.
    change(&rig, d, |c| c.secret_rename_field(0, String::new()));
    change(&rig, d, |c| c.secret_rename_field(1, String::new()));
    assert_eq!(errors(&rig), [EMPTY_NAME]);
    change(&rig, d, |c| c.secret_add_field(false));
    change(&rig, d, |c| c.secret_rename_field(2, "é".repeat(65)));
    change(&rig, d, |c| c.secret_rename_field(1, "a".into()));
    change(&rig, d, |c| c.secret_add_field(false));
    change(&rig, d, |c| c.secret_rename_field(3, "a".into()));
    assert_eq!(errors(&rig), [EMPTY_NAME, DUPLICATE_NAME, LONG_NAME]);

    // Save is refused with no core call: the form is not busy, nothing is stored.
    let saves = rig.guard(d).entry_stats().saves;
    AppController::save_secret(rig.ctl(d), &rig.handle());
    {
        let c = rig.guard(d);
        let open = c.ui.edit.as_ref().expect("the form stays");
        assert!(!open.busy, "no save runs");
        assert_eq!(open.error, None);
    }
    // R79: the window hands over no Secret form; `save_edit` with one does nothing.
    AppController::save_edit(
        rig.ctl(d),
        &rig.handle(),
        KindForm::Secret(SecretForm::default()),
    );
    assert_eq!(errors(&rig), [EMPTY_NAME, DUPLICATE_NAME, LONG_NAME]);
    // Save checks the form again: fields with a duplicate and no message yet are refused.
    {
        let mut c = rig.guard(d);
        let Some(KindForm::Secret(form)) = c.ui.edit.as_mut().map(|f| &mut f.kind) else {
            panic!("no Secret form");
        };
        form.fields = vec![
            SecretFieldForm {
                name: "a".into(),
                value: FieldValueForm::Text(secret("1")),
                concealed: false,
            },
            SecretFieldForm {
                name: "a".into(),
                value: FieldValueForm::Text(secret("2")),
                concealed: true,
            },
        ];
        form.errors.clear();
    }
    AppController::save_secret(rig.ctl(d), &rig.handle());
    assert!(rig.guard(d).ui.edit.as_ref().is_some_and(|f| !f.busy));
    assert_eq!(errors(&rig), [DUPLICATE_NAME]);
    assert_eq!(rig.guard(d).entry_stats().saves, saves);
    assert!(
        rig.core(d)
            .entry()
            .list(work, FolderFilter::All)
            .expect("list")
            .is_empty(),
        "nothing is stored"
    );

    // Fixed: it saves.
    change(&rig, d, |c| c.secret_rename_field(1, "b".into()));
    assert!(errors(&rig).is_empty());
    AppController::save_secret(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_none() && detail(c).is_some(), WAIT);
    let id = rig.guard(d).ui.selected_entry.expect("saved");
    let names: Vec<String> = stored_secret(&rig, d, work, id)
        .fields
        .iter()
        .map(|f| f.name.clone())
        .collect();
    assert_eq!(names, ["a", "b"]);
}

/// R63: the form's size is core's `entry().measure()` of the item the save would write (an edit:
/// the stored id, folder and creation time), measured once after a burst of changes; above
/// 65,536 bytes it shows the global message and Save is refused; below again, it saves.
#[test]
fn size_meter_matches_core_measure_and_blocks_over_limit() {
    assert_eq!(Timing::DEFAULT.measure_debounce, Duration::from_millis(300));
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    quick_measure(&rig, d, 40);

    // A new form: an empty Secret.
    change(&rig, d, |c| c.new_entry(Kind::Secret));
    rig.settle(|c| secret_form(c).size > 0, WAIT);
    let empty = Entry::new(EntryBody::Secret(Secret {
        title: String::new(),
        fields: Vec::new(),
        notes: String::new(),
        confirm_on_use: false,
    }));
    let expected = rig.core(d).entry().measure(work, &empty).expect("measure");
    assert_eq!(secret_form(&rig.guard(d)).size, expected);
    rig.guard(d).ui.edit = None;

    // An edit of a stored Secret.
    let item = secret_entry(
        "AWS",
        vec![
            text_field("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE", false),
            text_field(
                "AWS_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                true,
            ),
        ],
        "",
        false,
    );
    rig.core(d).entry().save(work, &item).expect("save");
    open_entry(&rig, d, work, item.entry_id);
    AppController::edit_entry(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_some() && secret_form(c).size > 0, WAIT);
    let stored = rig
        .core(d)
        .entry()
        .get(work, item.entry_id)
        .expect("stored");
    let expected = rig.core(d).entry().measure(work, &stored).expect("measure");
    let form = secret_form(&rig.guard(d));
    assert_eq!(form.size, expected);
    assert_eq!(
        form.size_text(),
        format!("{} of 65,536 bytes", grouped(expected))
    );
    assert!(form.errors.is_empty());

    // A burst of three changes: one measure, of the last one.
    let big = "x".repeat(70_000);
    let measures = rig.guard(d).entry_stats().measures;
    change(&rig, d, |c| c.secret_set_text(1, secret("a")));
    change(&rig, d, |c| c.secret_set_text(1, secret("ab")));
    change(&rig, d, |c| c.secret_set_text(1, secret(&big)));
    rig.settle(|c| secret_form(c).size > 65_536, WAIT);
    assert_eq!(rig.guard(d).entry_stats().measures, measures + 1);
    let mut over = stored.clone();
    if let EntryBody::Secret(s) = &mut over.body {
        s.fields[1].value = SecretValue::Text(big.clone());
    }
    let expected = rig.core(d).entry().measure(work, &over).expect("measure");
    let form = secret_form(&rig.guard(d));
    assert_eq!(form.size, expected);
    assert_eq!(
        form.errors,
        [format!(
            "This item is too large ({} of 65,536 bytes).",
            grouped(expected)
        )]
    );

    // Save is refused: no core call.
    let saves = rig.guard(d).entry_stats().saves;
    AppController::save_secret(rig.ctl(d), &rig.handle());
    assert!(rig.guard(d).ui.edit.as_ref().is_some_and(|f| !f.busy));
    assert_eq!(rig.guard(d).entry_stats().saves, saves);

    // Below the limit again: the message goes and the save runs.
    change(&rig, d, |c| c.secret_set_text(1, secret("short")));
    rig.settle(|c| secret_form(c).size < 65_536, WAIT);
    assert!(secret_form(&rig.guard(d)).errors.is_empty());
    AppController::save_secret(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_none() && detail(c).is_some(), WAIT);
    let saved = stored_secret(&rig, d, work, item.entry_id);
    assert!(saved.fields[1].value == SecretValue::Text("short".into()));
}

/// §8: the Up and Down buttons (`secret_move_field`) and Remove change the order the save keeps;
/// an index out of range does nothing. The concealed and confirm toggles are saved too, and the
/// detail shows the confirm line only while the flag is on (R64).
#[test]
fn reorder_and_remove_fields() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    change(&rig, d, |c| c.new_entry(Kind::Secret));
    change(&rig, d, |c| c.secret_set_title("Order".into()));
    for (i, (name, text)) in [("a", "1"), ("b", "2"), ("c", "3")].into_iter().enumerate() {
        change(&rig, d, |c| c.secret_add_field(false));
        change(&rig, d, |c| c.secret_rename_field(i, name.into()));
        change(&rig, d, |c| c.secret_set_text(i, secret(text)));
    }
    let names = |rig: &TestRig| -> Vec<String> {
        field_names(&secret_form(&rig.guard(d)))
            .into_iter()
            .map(str::to_owned)
            .collect()
    };
    change(&rig, d, |c| c.secret_move_field(0, 2));
    assert_eq!(names(&rig), ["b", "c", "a"]);
    change(&rig, d, |c| c.secret_move_field(2, 1));
    assert_eq!(names(&rig), ["b", "a", "c"]);
    let form = secret_form(&rig.guard(d));
    let texts: Vec<Option<&str>> = form.fields.iter().map(text_of).collect();
    assert_eq!(
        texts,
        [Some("2"), Some("1"), Some("3")],
        "values move with names"
    );
    change(&rig, d, |c| c.secret_move_field(0, 3));
    change(&rig, d, |c| c.secret_move_field(5, 0));
    assert_eq!(names(&rig), ["b", "a", "c"], "out of range: nothing");
    change(&rig, d, |c| c.secret_remove_field(1));
    assert_eq!(names(&rig), ["b", "c"]);
    change(&rig, d, |c| c.secret_remove_field(9));
    assert_eq!(names(&rig), ["b", "c"]);

    // The toggles (R62: no reorder; `file_load_lands_only_in_the_chosen_field`).
    change(&rig, d, |c| c.secret_toggle_concealed(1));
    change(&rig, d, |c| c.secret_toggle_confirm());
    let form = secret_form(&rig.guard(d));
    assert!(!form.fields[0].concealed && form.fields[1].concealed && form.confirm_on_use);

    AppController::save_secret(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_none() && detail(c).is_some(), WAIT);
    let id = rig.guard(d).ui.selected_entry.expect("saved");
    let saved = stored_secret(&rig, d, work, id);
    assert!(saved.fields == [text_field("b", "2", false), text_field("c", "3", true)]);
    assert!(saved.confirm_on_use);
    let shown = detail(&rig.guard(d)).expect("the detail");
    assert_eq!(shown.confirm_on_use.as_deref(), Some(CONFIRM_LINE));
    assert_eq!(
        rows_of(&shown),
        pairs(&[("b", "2"), ("c", MASK)]),
        "the fields in their order"
    );

    // The flag off again: no line.
    AppController::edit_entry(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_some(), WAIT);
    change(&rig, d, |c| c.secret_toggle_confirm());
    AppController::save_secret(rig.ctl(d), &rig.handle());
    rig.settle(
        |c| c.ui.edit.is_none() && detail(c).is_some_and(|x| x.confirm_on_use.is_none()),
        WAIT,
    );
    assert!(!stored_secret(&rig, d, work, id).confirm_on_use);
}

/// ADR 0023, R65: a bytes value shows only its size ("20,480 bytes"), never its content: not in
/// the detail rows (nor their `Debug`), and Show and Copy do nothing for it. The edit form keeps
/// the bytes and shows the same size.
#[test]
fn bytes_value_never_rendered_as_text() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let marker = b"QXZJ-MARKER-7781";
    let content: Vec<u8> = marker.iter().copied().cycle().take(20_480).collect();
    let item = secret_entry(
        "Blob",
        vec![
            bytes_field("blob", &content),
            text_field("label", "visible", false),
        ],
        "",
        true,
    );
    rig.core(d).entry().save(work, &item).expect("save");
    open_entry(&rig, d, work, item.entry_id);
    let shown = detail(&rig.guard(d)).expect("the detail");
    let blob = field_row(&shown, "field:blob");
    assert_eq!(blob.value, "20,480 bytes");
    assert_eq!(blob.label, "blob");
    assert!(blob.file && !blob.concealed && !blob.copyable && !blob.multiline);
    assert_eq!(shown.confirm_on_use.as_deref(), Some(CONFIRM_LINE));
    let text = format!("{shown:?} {:?}", shown.rows);
    for row in &shown.rows {
        assert!(!row.value.contains("MARKER") && !row.label.contains("MARKER"));
    }
    assert!(!text.contains("MARKER"), "Debug leaves the content out");

    // Show and Copy have no row to act on: no read, no reveal, no copy.
    let gets = rig.guard(d).entry_stats().gets;
    AppController::reveal(rig.ctl(d), &rig.handle(), "field:blob");
    AppController::copy(rig.ctl(d), &rig.handle(), "field:blob");
    rig.drain();
    assert_eq!(rig.guard(d).entry_stats().gets, gets);
    assert!(revealed(&rig.guard(d)).is_none());
    assert_eq!(copies(&rig.guard(d)), 0);

    // The edit form: the bytes, shown by their size.
    AppController::edit_entry(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_some(), WAIT);
    let form = secret_form(&rig.guard(d));
    let value = &form.fields[0].value;
    assert!(
        matches!(value, FieldValueForm::Bytes { len: 20_480, data } if data.as_slice() == content.as_slice())
    );
    assert_eq!(value.size_label().as_deref(), Some("20,480 bytes"));
    assert_eq!(form.fields[1].value.size_label(), None);
}

/// R62 (apply level): a file's bytes land only in the field the user chose: a reorder, an added
/// or removed field, or another form makes the result stale, and it is dropped; a toggle is not a
/// reorder. A stale error shows nothing.
#[test]
fn file_load_lands_only_in_the_chosen_field() {
    let mut rig = TestRig::new();
    let (d, _work) = add_with_vault(&mut rig);
    let data = |b: u8| Zeroizing::new(vec![b; 3]);
    let bytes_of = |c: &Ctl, i: usize| match &secret_form(c).fields[i].value {
        FieldValueForm::Bytes { data, .. } => data.to_vec(),
        FieldValueForm::Text(_) => panic!("text"),
    };
    let mut c = rig.guard(d);
    c.new_entry(Kind::Secret);
    c.secret_add_field(true);
    c.secret_rename_field(0, "a".into());
    c.secret_add_field(true);
    c.secret_rename_field(1, "b".into());

    // Current: it lands, also after a toggle.
    let target = start_load(&mut c, 1);
    c.secret_toggle_concealed(0);
    c.secret_toggle_confirm();
    c.apply_secret_load(target, Ok(data(1)));
    assert_eq!(bytes_of(&c, 1), [1, 1, 1]);

    // A reorder, an added field, a removed field: dropped.
    let target = start_load(&mut c, 0);
    c.secret_move_field(1, 0);
    c.apply_secret_load(target, Ok(data(2)));
    let target = start_load(&mut c, 0);
    c.secret_add_field(true);
    c.apply_secret_load(target, Ok(data(3)));
    let target = start_load(&mut c, 2);
    c.secret_remove_field(2);
    c.apply_secret_load(target, Ok(data(4)));
    assert_eq!(field_names(&secret_form(&c)), ["b", "a"]);
    assert_eq!(
        (bytes_of(&c, 0), bytes_of(&c, 1)),
        (vec![1, 1, 1], Vec::new())
    );

    // A stale error shows nothing; a current one shows in the form.
    let target = start_load(&mut c, 1);
    c.secret_move_field(0, 1);
    c.apply_secret_load(target, Err("Could not read “a.bin”.".into()));
    assert_eq!(c.ui.edit.as_ref().and_then(|f| f.error.clone()), None);
    let target = start_load(&mut c, 1);
    c.apply_secret_load(target, Err("Could not read “a.bin”.".into()));
    assert_eq!(
        c.ui.edit.as_ref().and_then(|f| f.error.as_deref()),
        Some("Could not read “a.bin”.")
    );

    // Another form: the target of the old one is dropped.
    let target = start_load(&mut c, 0);
    c.ui.edit = None;
    c.new_entry(Kind::Secret);
    c.secret_add_field(true);
    c.apply_secret_load(target, Ok(data(5)));
    assert_eq!(bytes_of(&c, 0), Vec::<u8>::new());
    // An older action generation (R53): dropped.
    let mut target = start_load(&mut c, 0);
    target.generation -= 1;
    c.apply_secret_load(target, Ok(data(6)));
    assert_eq!(bytes_of(&c, 0), Vec::<u8>::new());
}

/// The target of field `field` (as before an open panel), and its load started (as
/// `secret_load_file` does once the panel gave a file).
fn start_load(c: &mut Ctl, field: usize) -> FileTarget {
    let target = c.file_target(field).expect("a file field");
    assert!(c.begin_secret_load(target), "the load starts");
    target
}

/// R77: the bytes of the file chosen last for a field win, whatever load ends last; a panel that
/// the user cancelled (a target with no load) changes nothing. While a load runs, the meter
/// says "Loading the file…" and Save is refused; after it, Save runs. A text field takes no file.
#[test]
fn the_last_chosen_file_wins_and_save_waits_for_a_load() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let data = |b: u8| Zeroizing::new(vec![b; 3]);
    let bytes_of = |c: &Ctl| match &secret_form(c).fields[0].value {
        FieldValueForm::Bytes { data, .. } => data.to_vec(),
        FieldValueForm::Text(_) => panic!("text"),
    };
    {
        let mut c = rig.guard(d);
        c.new_entry(Kind::Secret);
        c.secret_set_title("Load".into());
        c.secret_add_field(true);
        c.secret_rename_field(0, "blob".into());
        c.secret_add_field(false);
        c.secret_rename_field(1, "note".into());
        assert!(c.file_target(1).is_none(), "a text field takes no file");
        for b_ends_first in [true, false] {
            let a = start_load(&mut c, 0);
            let b = start_load(&mut c, 0);
            let order = if b_ends_first {
                [(b, 2), (a, 1)]
            } else {
                [(a, 1), (b, 2)]
            };
            // As a completion: the end of the load, then its result.
            for (target, byte) in order {
                c.end_secret_load(target.serial);
                c.apply_secret_load(target, Ok(data(byte)));
            }
            assert_eq!(
                bytes_of(&c),
                [2, 2, 2],
                "B chosen last; B ends first: {b_ends_first}"
            );
        }
        // A cancelled panel: its target starts no load; the load that runs still lands.
        let started = start_load(&mut c, 0);
        let _cancelled = c.file_target(0).expect("field 0");
        c.end_secret_load(started.serial);
        c.apply_secret_load(started, Ok(data(7)));
        assert_eq!(bytes_of(&c), [7, 7, 7]);
        assert!(!c.secret_loading());
    }

    // Save while a load runs: refused, and the meter says so.
    let pending = start_load(&mut rig.guard(d), 0);
    {
        let c = rig.guard(d);
        assert!(c.secret_loading());
        assert_eq!(
            secret_form(&c).meter_text(c.secret_loading()),
            "Loading the file…"
        );
    }
    let saves = rig.guard(d).entry_stats().saves;
    AppController::save_secret(rig.ctl(d), &rig.handle());
    assert!(
        rig.guard(d).ui.edit.as_ref().is_some_and(|f| !f.busy),
        "no save runs while a load runs"
    );
    assert_eq!(rig.guard(d).entry_stats().saves, saves);

    // The load ends: Save runs, with its bytes.
    {
        let mut c = rig.guard(d);
        c.end_secret_load(pending.serial);
        c.apply_secret_load(pending, Ok(data(9)));
        assert!(!c.secret_loading());
        assert_eq!(secret_form(&c).meter_text(false), "");
    }
    AppController::save_secret(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.edit.is_none() && detail(c).is_some(), WAIT);
    let id = rig.guard(d).ui.selected_entry.expect("saved");
    assert!(
        stored_secret(&rig, d, work, id).fields[0].value == SecretValue::Bytes(vec![9; 3]),
        "the loaded bytes are saved"
    );
}

/// R63 (apply level): a measure of an older state of the form (any change since: a text, a name,
/// the title) or of another form is dropped; the current one sets the size and its message.
#[test]
fn stale_measure_result_is_dropped() {
    let mut rig = TestRig::new();
    let (d, _work) = add_with_vault(&mut rig);
    let mut c = rig.guard(d);
    c.new_entry(Kind::Secret);
    let target = c.measure_target().expect("a Secret form");
    c.apply_measure(target, Ok(1_234));
    assert_eq!(secret_form(&c).size, 1_234);
    assert_eq!(secret_form(&c).size_text(), "1,234 of 65,536 bytes");

    for (what, step) in [
        ("a title", 0),
        ("a new field", 1),
        ("a name", 2),
        ("a text", 3),
        ("the notes", 4),
    ] {
        let target = c.measure_target().expect("a Secret form");
        match step {
            0 => c.secret_set_title("t".into()),
            1 => c.secret_add_field(false),
            2 => c.secret_rename_field(0, "n".into()),
            3 => c.secret_set_text(0, secret("v")),
            _ => c.secret_set_notes("n".into()),
        };
        c.apply_measure(target, Ok(99_999));
        let form = secret_form(&c);
        assert_eq!(form.size, 1_234, "after {what}");
        assert!(
            !form.errors.iter().any(|e| e.contains("too large")),
            "after {what}: {:?}",
            form.errors
        );
    }
    let target = c.measure_target().expect("a Secret form");
    c.apply_measure(target, Ok(70_123));
    assert_eq!(
        secret_form(&c).errors,
        ["This item is too large (70,123 of 65,536 bytes)."]
    );

    // Another form.
    let target = c.measure_target().expect("a Secret form");
    c.ui.edit = None;
    c.new_entry(Kind::Secret);
    c.apply_measure(target, Ok(2_000));
    assert_eq!(secret_form(&c).size, 0, "not measured yet");
    assert_eq!(secret_form(&c).size_text(), "");
}

/// R75 (amends R62): "Save to file" writes a new temporary file next to the chosen path and
/// renames it over the path. A symlink at the path is replaced, not followed (its target stays
/// as it was); a write that fails (a folder that is not writable) leaves the old file as it was
/// and no temporary file; an existing file of mode 0644 is replaced by one of mode 0600.
#[test]
fn save_to_file_replaces_a_link_and_keeps_the_old_file_on_failure() {
    use std::os::unix::fs::PermissionsExt;
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let dir = tempfile::tempdir().expect("temp dir");
    let content = binary_content();
    let item = secret_entry("Blob", vec![bytes_field("blob", &content)], "", false);
    rig.core(d).entry().save(work, &item).expect("save");
    open_entry(&rig, d, work, item.entry_id);
    let save_to = |path: &std::path::Path| {
        let files = rig.guard(d).entry_stats().files;
        AppController::secret_save_file(rig.ctl(d), &rig.handle(), "field:blob", path.into());
        rig.settle(|c| c.entry_stats().files > files, WAIT);
    };
    let names = |folder: &std::path::Path| -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(folder)
            .expect("read the folder")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };

    // A symlink at the chosen path: replaced by the file; its target unchanged.
    let target = dir.path().join("target.txt");
    std::fs::write(&target, "the link's target").expect("the target");
    let link = dir.path().join("link.p12");
    std::os::unix::fs::symlink(&target, &link).expect("a symlink");
    save_to(&link);
    assert_eq!(rig.guard(d).ui.toast, None);
    let meta = std::fs::symlink_metadata(&link).expect("metadata");
    assert!(meta.file_type().is_file(), "the path is a regular file now");
    assert!(std::fs::read(&link).expect("the saved file") == content);
    assert_eq!(mode_of(&link), 0o600);
    assert_eq!(
        std::fs::read_to_string(&target).expect("the target"),
        "the link's target"
    );

    // An existing file of mode 0644: the result has mode 0600.
    let open = dir.path().join("open.p12");
    std::fs::write(&open, "older").expect("an older file");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).expect("0644");
    save_to(&open);
    assert!(std::fs::read(&open).expect("the saved file") == content);
    assert_eq!(mode_of(&open), 0o600);
    assert_eq!(names(dir.path()), ["link.p12", "open.p12", "target.txt"]);

    // A folder that is not writable: the old file stays as it was, no temporary file stays.
    let locked = dir.path().join("locked");
    std::fs::create_dir(&locked).expect("a folder");
    let old = locked.join("old.p12");
    std::fs::write(&old, "old content").expect("the old file");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).expect("0500");
    save_to(&old);
    let toast = rig.guard(d).ui.toast.clone();
    let kept = std::fs::read_to_string(&old).expect("the old file");
    let left = names(&locked);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("0700");
    let toast = toast.expect("a toast");
    assert_eq!(toast, "Could not save “old.p12”.", "R184: no OS reason");
    assert_eq!(kept, "old content", "the old file is unchanged");
    assert_eq!(left, ["old.p12"], "no temporary file stays");
}

/// R76: a load of a FIFO (no writer) ends at once with "This file cannot be loaded: it is not a
/// regular file.": the path is checked before the open, and the open cannot block. If it hangs,
/// the test opens the FIFO for writing, so that the blocked open ends and the runtime can stop.
#[test]
fn loading_a_fifo_is_refused_without_blocking() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    let mut rig = TestRig::new();
    let (d, _work) = add_with_vault(&mut rig);
    let dir = tempfile::tempdir().expect("temp dir");
    let fifo = dir.path().join("pipe");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("a C path");
    // SAFETY: `name` is a valid, NUL-terminated path for the call.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0, "mkfifo");
    change(&rig, d, |c| c.new_entry(Kind::Secret));
    change(&rig, d, |c| c.secret_add_field(true));
    let files = rig.guard(d).entry_stats().files;
    let target = rig.guard(d).file_target(0).expect("field 0");
    AppController::secret_load_file(rig.ctl(d), &rig.handle(), target, fifo.clone());
    if !rig.try_settle_on(d, |c| c.entry_stats().files > files, WAIT) {
        let _writer = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo);
        panic!("the load of a FIFO did not end within {WAIT:?}");
    }
    assert_eq!(
        rig.guard(d)
            .ui
            .edit
            .as_ref()
            .and_then(|f| f.error.clone())
            .as_deref(),
        Some("This file cannot be loaded: it is not a regular file.")
    );
}

/// R80: the panel of "Add file field…" was cancelled: the empty field that the click added goes
/// again. Not a field that a newer change moved, and not a field that holds bytes.
#[test]
fn a_cancelled_add_file_field_removes_its_field() {
    let mut rig = TestRig::new();
    let (d, _work) = add_with_vault(&mut rig);
    let mut c = rig.guard(d);
    c.new_entry(Kind::Secret);
    c.secret_add_field(false);
    c.secret_rename_field(0, "note".into());

    // Added, then the panel cancelled: gone.
    c.secret_add_field(true);
    let target = c.file_target(1).expect("the new field");
    c.secret_cancel_added_field(target);
    assert_eq!(field_names(&secret_form(&c)), ["note"]);

    // A newer change (another field added) makes the target stale: nothing goes.
    c.secret_add_field(true);
    let target = c.file_target(1).expect("the new field");
    c.secret_add_field(false);
    c.secret_cancel_added_field(target);
    assert_eq!(secret_form(&c).fields.len(), 3);

    // A field with bytes stays.
    let target = start_load(&mut c, 1);
    c.end_secret_load(target.serial);
    c.apply_secret_load(target, Ok(Zeroizing::new(vec![1])));
    let target = c.file_target(1).expect("field 1");
    c.secret_cancel_added_field(target);
    assert_eq!(secret_form(&c).fields.len(), 3);
    assert_eq!(
        secret_form(&c).fields[1].value.size_label().as_deref(),
        Some("1 byte")
    );
}

/// R63, R80: one measure timer at most. A newer change aborts the pending timer (with a 60 s
/// deadline its task ends at once, so it was aborted, not fired); a lock aborts the last one;
/// no measure starts, and a result for the form that the lock closed applies nothing.
#[test]
fn a_newer_change_replaces_the_measure_timer() {
    let mut rig = TestRig::new();
    let (d, _work) = add_with_vault(&mut rig);
    rig.guard(d).set_timing(Timing {
        measure_debounce: Duration::from_secs(60),
        ..Timing::DEFAULT
    });
    change(&rig, d, |c| c.new_entry(Kind::Secret));
    let first = rig
        .guard(d)
        .measure_timer_probe()
        .expect("the timer of the new form");
    change(&rig, d, |c| c.secret_set_title("a".into()));
    let last = rig
        .guard(d)
        .measure_timer_probe()
        .expect("the timer of the change");
    assert_ends_soon(&first, "the timer of the first change");
    assert!(!last.is_finished(), "the timer of the last change waits");
    rig.drain();
    assert_eq!(
        rig.guard(d).entry_stats().measures,
        0,
        "no measure before a deadline"
    );

    let target = rig.guard(d).measure_target().expect("a Secret form");
    rig.guard(d).lock();
    assert_ends_soon(&last, "the timer at the lock");
    assert!(rig.guard(d).measure_timer_probe().is_none());
    rig.drain();
    let mut c = rig.guard(d);
    c.apply_measure(target, Ok(1_234));
    assert!(c.ui.edit.is_none(), "the lock closed the form");
    assert_eq!(c.entry_stats().measures, 0, "no measure started");
}

/// R63, R80: the measure of a burst of changes starts only after the debounce of the last
/// change (300 ms here, as in the app), once.
#[test]
fn no_measure_starts_before_the_last_deadline() {
    let mut rig = TestRig::new();
    let (d, _work) = add_with_vault(&mut rig);
    let debounce = Timing::DEFAULT.measure_debounce;
    change(&rig, d, |c| c.new_entry(Kind::Secret));
    change(&rig, d, |c| c.secret_set_title("a".into()));
    change(&rig, d, |c| c.secret_set_title("ab".into()));
    let last_change = Instant::now();
    rig.settle(|c| c.entry_stats().measures == 1, WAIT);
    let waited = last_change.elapsed();
    assert!(
        waited >= debounce,
        "a measure started {waited:?} after the last change, before its {debounce:?}"
    );
    rig.settle(|c| secret_form(c).size > 0, WAIT);
    assert_eq!(rig.guard(d).entry_stats().measures, 1, "one measure");
    assert!(rig.guard(d).measure_timer_probe().is_none());
}

/// R53, R80: the result of a "Save to file" applies only while its item shows with the same
/// action generation: a failure after Hide, or after another item was selected, shows no toast;
/// a current one does.
#[test]
fn a_stale_save_to_file_result_is_dropped() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let dir = tempfile::tempdir().expect("temp dir");
    let item = secret_entry("Blob", vec![bytes_field("blob", b"abc")], "", false);
    let other = login("Bank", "me");
    for e in [&item, &other] {
        rig.core(d).entry().save(work, e).expect("save");
    }
    rig.settle(|c| vm(c).rows.len() == 2, WAIT);
    let nowhere = dir.path().join("missing").join("out.bin");
    let save_failing = |rig: &TestRig, between: &dyn Fn(&TestRig)| {
        let files = rig.guard(d).entry_stats().files;
        AppController::secret_save_file(rig.ctl(d), &rig.handle(), "field:blob", nowhere.clone());
        // On the UI thread before the completion runs.
        between(rig);
        rig.settle(|c| c.entry_stats().files > files, WAIT);
        rig.guard(d).ui.toast.take()
    };

    open_entry(&rig, d, work, item.entry_id);
    let toast = save_failing(&rig, &|rig| rig.guard(d).hide());
    assert_eq!(toast, None, "after Hide: dropped");
    let toast = save_failing(&rig, &|rig| {
        AppController::select_entry(rig.ctl(d), &rig.handle(), work, other.entry_id);
    });
    assert_eq!(toast, None, "after another item was selected: dropped");

    open_entry(&rig, d, work, item.entry_id);
    let toast = save_failing(&rig, &|_| {}).expect("a current failure shows");
    assert_eq!(toast, "Could not save “out.bin”.", "R184: no OS reason");
}

// ------------------------------------------------------------- Task 8: folders, move to vault

const FOLDER_EMPTY: &str = "Enter a folder name.";
const FOLDER_LONG: &str = "A folder name can have at most 512 bytes.";
const FOLDER_DELETED: &str = "This folder was deleted on another device.";

/// The folder rows of `vault` in the sidebar: label and count.
fn folder_rows(vm: &MainVm, vault: VaultId) -> Vec<(String, usize)> {
    vm.sidebar
        .iter()
        .filter(|r| matches!(r.key, RowKey::Folder(v, _) if v == vault))
        .map(|r| (r.label.clone(), r.count))
        .collect()
}

/// The count of the "No folder" row of `vault`.
fn no_folder_count(vm: &MainVm, vault: VaultId) -> Option<usize> {
    vm.sidebar
        .iter()
        .find(|r| r.key == RowKey::NoFolder(vault))
        .map(|r| r.count)
}

/// The names of the live folders of `vault` in core.
fn folder_names(rig: &TestRig, d: usize, vault: VaultId) -> Vec<String> {
    rig.core(d)
        .entry()
        .folders(vault)
        .expect("folders")
        .into_iter()
        .map(|f| f.name)
        .collect()
}

fn choice(folder: Option<&Entry>, label: &str) -> FolderChoice {
    FolderChoice {
        folder: folder.map(|f| f.entry_id),
        label: label.into(),
    }
}

/// Waits until the vault list of device `d` shows `vault` with `n` folders.
fn settle_folders(rig: &TestRig, d: usize, vault: VaultId, n: usize) {
    rig.settle_on(
        d,
        |c| {
            c.ui.vaults
                .iter()
                .any(|v| v.summary.id == vault && v.folders.len() == n)
        },
        WAIT,
    );
}

/// ADR 0022, R12, R73: "Delete folder" asks first with the brief's text; the confirm deletes the
/// folder only (one tombstone): its items are not rewritten and show under "No folder". The
/// deleted folder was the selected row, so the vault's "All items" shows.
#[test]
fn delete_folder_moves_items_to_no_folder() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let core = rig.core(d).clone();
    let dev = folder("Dev");
    let github = in_folder(login("GitHub", "me"), &dev);
    let visa = in_folder(card("Visa"), &dev);
    let bank = login("Bank", "me");
    for e in [&dev, &github, &visa, &bank] {
        core.entry().save(work, e).expect("save");
    }
    let stored = |id: EntryId| core.entry().get(work, id).expect("get");
    let before = [stored(github.entry_id), stored(visa.entry_id)];
    rig.settle(
        |c| folder_rows(&vm(c), work) == [("Dev".to_owned(), 2)],
        WAIT,
    );
    select(&rig, d, RowKey::Folder(work, dev.entry_id));
    rig.settle(|c| titles(&vm(c)) == ["GitHub", "Visa"], WAIT);

    rig.guard(d).delete_folder(work, dev.entry_id);
    assert_eq!(
        rig.guard(d).ui.modals.front(),
        Some(&Modal::Confirm {
            text: "Delete folder “Dev”? Its items move to No folder.".into(),
            action: ConfirmAction::DeleteFolder {
                vault: work,
                folder: dev.entry_id
            },
        })
    );
    let confirm = vm(&rig.guard(d)).confirm.expect("the confirmation shows");
    assert_eq!(
        (confirm.title.as_str(), confirm.confirm.as_str()),
        ("Delete folder", "Delete")
    );
    assert!(core.entry().get(work, dev.entry_id).is_ok(), "nothing yet");

    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    rig.settle(
        |c| {
            c.ui.modals.is_empty()
                && vm(c).selected == [RowKey::Vault(work)]
                && titles(&vm(c)) == ["Bank", "GitHub", "Visa"]
                && folder_rows(&vm(c), work).is_empty()
                && no_folder_count(&vm(c), work) == Some(3)
        },
        WAIT,
    );
    assert!(matches!(
        core.entry().get(work, dev.entry_id),
        Err(Error::NotFound)
    ));
    for old in &before {
        let now = stored(old.entry_id);
        assert_eq!(
            (now.folder, now.updated_at),
            (old.folder, old.updated_at),
            "{}: not rewritten",
            old.body.title()
        );
    }
    let unfiled = core
        .entry()
        .list(work, FolderFilter::NoFolder)
        .expect("list");
    assert_eq!(unfiled.len(), 3, "every item shows under No folder");
}

/// R70: the Folder picker of an edit form lists "No folder" and the folders of the item's vault
/// from the loaded vault list, never a folder of another vault. A pick moves the item on Save;
/// an unknown folder id shows as "No folder", and a save without a pick keeps it as stored; a
/// pick of "No folder" clears it. A new item in a selected folder starts in that folder.
#[test]
fn folder_picker_lists_only_same_vault_folders() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let core = rig.core(d).clone();
    let home = core.vault().create("Home").expect("create vault");
    let (dev, ops, family) = (folder("Dev"), folder("Ops"), folder("Family"));
    let github = in_folder(login("GitHub", "me"), &dev);
    let mut stray = login("Stray", "me");
    let unknown = EntryId::random();
    stray.folder = Some(unknown);
    for e in [&ops, &dev, &github, &stray] {
        core.entry().save(work, e).expect("save");
    }
    core.entry().save(home, &family).expect("save");
    settle_folders(&rig, d, work, 2);
    settle_folders(&rig, d, home, 1);
    let edit = |rig: &TestRig, entry: &Entry| {
        open_entry(rig, d, work, entry.entry_id);
        AppController::edit_entry(rig.ctl(d), &rig.handle());
        rig.settle(|c| c.ui.edit.is_some(), WAIT);
    };
    let save = |rig: &TestRig| {
        let kind = rig.guard(d).ui.edit.as_ref().expect("form").kind.clone();
        AppController::save_edit(rig.ctl(d), &rig.handle(), kind);
        rig.settle(|c| c.ui.edit.is_none(), WAIT);
    };
    let folder_of = |id: EntryId| core.entry().get(work, id).expect("get").folder;

    edit(&rig, &github);
    let (choices, current) = rig.guard(d).form_folders();
    assert_eq!(
        choices,
        [
            choice(None, "No folder"),
            choice(Some(&dev), "Dev"),
            choice(Some(&ops), "Ops")
        ]
    );
    assert_eq!(current, 1, "the item's folder");
    assert_eq!(
        rig.guard(d).set_form_folder(Some(family.entry_id)),
        [],
        "a folder of another vault"
    );
    assert_eq!(rig.guard(d).form_folders().1, 1, "refused");
    rig.guard(d).set_form_folder(Some(ops.entry_id));
    assert_eq!(rig.guard(d).form_folders().1, 2);
    save(&rig);
    assert_eq!(
        folder_of(github.entry_id),
        Some(ops.entry_id),
        "moved on Save"
    );

    // An unknown folder id: "No folder" shows, and a save without a pick keeps the id.
    edit(&rig, &stray);
    assert_eq!(rig.guard(d).form_folders().1, 0);
    save(&rig);
    assert_eq!(folder_of(stray.entry_id), Some(unknown), "kept as stored");
    // A pick of "No folder" clears it.
    edit(&rig, &stray);
    rig.guard(d).set_form_folder(None);
    save(&rig);
    assert_eq!(folder_of(stray.entry_id), None);

    // A new item in the selected folder starts there.
    select(&rig, d, RowKey::Folder(work, dev.entry_id));
    rig.guard(d).new_entry(Kind::Card);
    assert_eq!(rig.guard(d).form_folders().1, 1, "Dev");
    AppController::save_edit(
        rig.ctl(d),
        &rig.handle(),
        KindForm::Card(CardForm {
            title: "Visa".into(),
            ..CardForm::default()
        }),
    );
    rig.settle(|c| c.ui.edit.is_none(), WAIT);
    let id = rig.guard(d).ui.selected_entry.expect("the new item");
    assert_eq!(folder_of(id), Some(dev.entry_id));
}

/// R71: a drop of an item on a folder row or the "No folder" row of its own vault files it there
/// (one get, one save); a row of another vault, a vault row, a kind row and the folder it is in
/// now take no drop. A drop on its current folder writes nothing.
#[test]
fn drop_on_folder_moves_entry() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let core = rig.core(d).clone();
    let home = core.vault().create("Home").expect("create vault");
    let (dev, family) = (folder("Dev"), folder("Family"));
    let bank = login("Bank", "me");
    for e in [&dev, &bank] {
        core.entry().save(work, e).expect("save");
    }
    core.entry().save(home, &family).expect("save");
    settle_folders(&rig, d, home, 1);
    rig.settle(
        |c| folder_rows(&vm(c), work) == [("Dev".to_owned(), 0)] && vm(c).rows.len() == 1,
        WAIT,
    );
    let id = bank.entry_id;
    {
        let c = rig.guard(d);
        let drop_on = |row: RowKey| c.drop_folder(work, id, row);
        assert_eq!(
            drop_on(RowKey::Folder(work, dev.entry_id)),
            Some(Some(dev.entry_id))
        );
        for (row, why) in [
            (
                RowKey::Folder(home, family.entry_id),
                "another vault's folder",
            ),
            (RowKey::NoFolder(home), "another vault's No folder"),
            (RowKey::Vault(work), "a vault row"),
            (RowKey::Kind(Kind::Login), "a kind row"),
            (RowKey::NoFolder(work), "the folder it is in now"),
            (
                RowKey::Folder(work, EntryId::random()),
                "a folder the sidebar does not show",
            ),
        ] {
            assert_eq!(drop_on(row), None, "{why}");
        }
        assert_eq!(
            c.drop_folder(home, id, RowKey::Folder(home, family.entry_id)),
            None,
            "an item that is not in that vault's list"
        );
    }

    AppController::set_entry_folder(rig.ctl(d), &rig.handle(), work, id, Some(dev.entry_id));
    rig.settle(
        |c| {
            folder_rows(&vm(c), work) == [("Dev".to_owned(), 1)]
                && no_folder_count(&vm(c), work) == Some(0)
        },
        WAIT,
    );
    assert_eq!(
        core.entry().get(work, id).expect("get").folder,
        Some(dev.entry_id)
    );

    // Back to "No folder".
    rig.settle(
        |c| {
            c.ui.rows
                .iter()
                .any(|r| r.id == id && r.folder == Some(dev.entry_id))
        },
        WAIT,
    );
    assert_eq!(
        rig.guard(d).drop_folder(work, id, RowKey::NoFolder(work)),
        Some(None)
    );
    AppController::set_entry_folder(rig.ctl(d), &rig.handle(), work, id, None);
    rig.settle(|c| no_folder_count(&vm(c), work) == Some(1), WAIT);
    let stored = core.entry().get(work, id).expect("get");
    assert_eq!(stored.folder, None);

    // On its current folder: nothing is written.
    rig.settle(
        |c| c.ui.rows.iter().any(|r| r.id == id && r.folder.is_none()) && c.reads().idle,
        WAIT,
    );
    let saves = rig.guard(d).entry_stats().saves;
    AppController::set_entry_folder(rig.ctl(d), &rig.handle(), work, id, None);
    rig.drain();
    assert_eq!(rig.guard(d).entry_stats().saves, saves, "no save");
    assert_eq!(
        core.entry().get(work, id).expect("get").updated_at,
        stored.updated_at
    );
}

/// R72, R12: "Move to vault…" shows only with another vault open. Its picker lists the other
/// vaults; a target gives the confirmation with the brief's text; only the confirm moves the
/// item (a new id in the target, no folder), and then the target vault and the new item show.
#[test]
fn move_to_vault_needs_confirm_and_selects_new_entry() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let core = rig.core(d).clone();
    let dev = folder("Dev");
    let bank = in_folder(login_with("Bank", "me", "hunter2"), &dev);
    for e in [&dev, &bank] {
        core.entry().save(work, e).expect("save");
    }
    open_entry(&rig, d, work, bank.entry_id);
    assert!(
        !detail(&rig.guard(d)).expect("detail").can_move,
        "one vault"
    );
    rig.guard(d).move_to_vault_prompt(work, bank.entry_id);
    assert_eq!(vm(&rig.guard(d)).move_sheet, None, "no other vault");

    let home = core.vault().create("Home").expect("create vault");
    rig.settle(|c| c.ui.vaults.len() == 2, WAIT);
    assert!(detail(&rig.guard(d)).expect("detail").can_move);
    rig.guard(d).move_to_vault_prompt(work, bank.entry_id);
    assert_eq!(
        vm(&rig.guard(d)).move_sheet,
        Some(MoveSheetVm {
            text: "Move “Bank” to:".into(),
            targets: vec![MoveTarget {
                vault: home,
                label: "Home".into()
            }],
        })
    );
    rig.guard(d).move_to_vault_confirm(work);
    assert!(rig.guard(d).ui.modals.is_empty(), "not to its own vault");
    rig.guard(d).move_to_vault_confirm(home);
    {
        let c = rig.guard(d);
        assert_eq!(vm(&c).move_sheet, None, "the picker closed");
        assert_eq!(
            c.ui.modals.front(),
            Some(&Modal::Confirm {
                text: "Move “Bank” to Home? This re-encrypts the item under the other vault's \
                       key and changes which devices hold it. After sync, devices that hold \
                       only Work normally no longer show the item. Earlier versions stay in \
                       Work's history."
                    .into(),
                action: ConfirmAction::MoveToVault {
                    from: work,
                    entry: bank.entry_id,
                    to: home
                },
            })
        );
        let confirm = vm(&c).confirm.expect("the confirmation shows");
        assert_eq!(
            (confirm.title.as_str(), confirm.confirm.as_str()),
            ("Move to vault", "Move")
        );
    }
    assert!(
        core.entry().get(work, bank.entry_id).is_ok(),
        "not moved yet"
    );

    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    rig.settle(
        |c| {
            c.ui.selected_vault == Some(home)
                && c.ui.selected_entry.is_some_and(|e| e != bank.entry_id)
                && detail_title(c).as_deref() == Some("Bank")
        },
        WAIT,
    );
    let c = rig.guard(d);
    assert_eq!(vm(&c).selected, [RowKey::Vault(home)]);
    assert_eq!(c.ui.selected_folder, FolderFilter::All);
    let new_id = c.ui.selected_entry.expect("the new item");
    drop(c);
    assert!(matches!(
        core.entry().get(work, bank.entry_id),
        Err(Error::NotFound)
    ));
    let moved = core.entry().get(home, new_id).expect("in the target");
    assert_eq!(moved.folder, None, "folders do not cross vaults");
    assert_eq!(moved.body, bank.body);
}

/// R69: a folder name is refused before any core call when it is empty, only whitespace or over
/// 512 bytes; else it is stored as typed. R58: Cancel waits for a save that runs.
#[test]
fn folder_names_are_checked_before_core() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    rig.guard(d).open_new_folder(work);
    assert_eq!(
        vm(&rig.guard(d)).folder_sheet,
        Some(FolderSheetVm {
            title: "New folder".into(),
            name: String::new(),
            error: None,
            busy: false,
        })
    );
    for (name, error) in [
        (String::new(), FOLDER_EMPTY),
        (" \t ".to_owned(), FOLDER_EMPTY),
        ("x".repeat(513), FOLDER_LONG),
        ("é".repeat(257), FOLDER_LONG),
    ] {
        AppController::create_folder(rig.ctl(d), &rig.handle(), work, name.clone());
        let sheet = vm(&rig.guard(d)).folder_sheet.expect("the sheet stays");
        assert_eq!(
            (sheet.error.as_deref(), sheet.busy),
            (Some(error), false),
            "{} bytes",
            name.len()
        );
    }
    rig.drain();
    assert_eq!(rig.guard(d).entry_stats().saves, 0, "no core call");
    assert!(folder_names(&rig, d, work).is_empty());

    // As typed, spaces too; 512 bytes fit.
    for name in [" Dev ".to_owned(), "x".repeat(512)] {
        AppController::create_folder(rig.ctl(d), &rig.handle(), work, name);
        rig.settle(|c| c.ui.folder_sheet.is_none(), WAIT);
        rig.guard(d).open_new_folder(work);
    }
    let mut names = folder_names(&rig, d, work);
    names.sort();
    assert_eq!(names, [" Dev ".to_owned(), "x".repeat(512)]);

    // R58: Cancel does nothing while the save runs.
    AppController::create_folder(rig.ctl(d), &rig.handle(), work, "Ops".into());
    assert!(
        rig.guard(d)
            .ui
            .folder_sheet
            .as_ref()
            .is_some_and(|s| s.busy)
    );
    rig.guard(d).cancel_folder_sheet();
    assert!(rig.guard(d).ui.folder_sheet.is_some(), "Cancel waits");
    rig.settle(|c| c.ui.folder_sheet.is_none(), WAIT);
    rig.guard(d).open_new_folder(work);
    rig.guard(d).cancel_folder_sheet();
    assert!(rig.guard(d).ui.folder_sheet.is_none(), "Cancel closes");
    settle_folders(&rig, d, work, 3);
}

/// R69: Rename starts with the folder's name and saves the new one; a rename of a folder that
/// was deleted meanwhile says so, and the sheet stays open.
#[test]
fn rename_of_a_deleted_folder_says_so() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let core = rig.core(d).clone();
    let dev = folder("Dev");
    core.entry().save(work, &dev).expect("save");
    settle_folders(&rig, d, work, 1);

    rig.guard(d).open_rename_folder(work, dev.entry_id);
    assert_eq!(
        vm(&rig.guard(d)).folder_sheet,
        Some(FolderSheetVm {
            title: "Rename folder".into(),
            name: "Dev".into(),
            error: None,
            busy: false,
        })
    );
    AppController::rename_folder(rig.ctl(d), &rig.handle(), work, dev.entry_id, " ".into());
    assert_eq!(
        vm(&rig.guard(d))
            .folder_sheet
            .and_then(|s| s.error)
            .as_deref(),
        Some(FOLDER_EMPTY)
    );
    AppController::rename_folder(
        rig.ctl(d),
        &rig.handle(),
        work,
        dev.entry_id,
        "Development".into(),
    );
    rig.settle(
        |c| {
            c.ui.folder_sheet.is_none()
                && folder_rows(&vm(c), work) == [("Development".to_owned(), 0)]
        },
        WAIT,
    );
    assert_eq!(folder_names(&rig, d, work), ["Development"]);

    rig.guard(d).open_rename_folder(work, dev.entry_id);
    core.entry().delete(work, dev.entry_id).expect("delete");
    AppController::rename_folder(rig.ctl(d), &rig.handle(), work, dev.entry_id, "Gone".into());
    rig.settle(
        |c| c.ui.folder_sheet.as_ref().is_some_and(|s| !s.busy),
        WAIT,
    );
    assert_eq!(
        rig.guard(d)
            .ui
            .folder_sheet
            .as_ref()
            .and_then(|s| s.error.as_deref()),
        Some(FOLDER_DELETED)
    );
    assert!(folder_names(&rig, d, work).is_empty(), "nothing written");
}

/// R72, R53: a move result applies its selection only while the action generation it started
/// with is current: after another item was selected, a late success leaves the selection as it
/// is. Tested at the apply level (no real reorder).
#[test]
fn stale_move_result_is_dropped() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let core = rig.core(d).clone();
    let home = core.vault().create("Home").expect("create vault");
    let (bank, visa) = (login("Bank", "me"), card("Visa"));
    for e in [&bank, &visa] {
        core.entry().save(work, e).expect("save");
    }
    rig.settle(|c| c.ui.vaults.len() == 2 && vm(c).rows.len() == 2, WAIT);
    open_entry(&rig, d, work, bank.entry_id);
    let started = rig.guard(d).ui.action_generation;
    open_entry(&rig, d, work, visa.entry_id);

    let new_id = EntryId::random();
    let followups = rig
        .guard(d)
        .apply_move(started, bank.entry_id, home, Ok(new_id));
    assert_eq!(followups, []);
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.selected_vault, Some(work), "the sidebar stays");
        assert_eq!(c.ui.selected_entry, Some(visa.entry_id), "the item stays");
    }

    // R81 (Claude m1): Hide, a user action that keeps the item selected, also makes it stale.
    let started = rig.guard(d).ui.action_generation;
    rig.guard(d).hide();
    let followups = rig
        .guard(d)
        .apply_move(started, visa.entry_id, home, Ok(new_id));
    assert_eq!(followups, [], "after Hide");
    {
        let c = rig.guard(d);
        assert_eq!(
            c.ui.selected_vault,
            Some(work),
            "the sidebar stays after Hide"
        );
        assert_eq!(c.ui.selected_entry, Some(visa.entry_id));
    }

    let now = rig.guard(d).ui.action_generation;
    let followups = rig
        .guard(d)
        .apply_move(now, visa.entry_id, home, Ok(new_id));
    assert!(followups.contains(&Followup::LoadDetail), "{followups:?}");
    let c = rig.guard(d);
    assert_eq!(c.ui.selected_vault, Some(home));
    assert_eq!(c.ui.selected_folder, FolderFilter::All);
    assert_eq!(c.ui.selected_entry, Some(new_id));
}

/// R81: core sends both `EntriesChanged` events before `move_to_vault` returns. Reloads of the
/// source vault that apply before the move result (the detail read says `NotFound`, the list no
/// longer has the row) do not make the result stale: the target vault and the new id show. While
/// the move runs, the item's actions show disabled, and Edit, Delete, "Move to vault…" and a drop
/// of it are refused. Deterministic: a device with no event pump, the move's completion held
/// until the reloads have applied.
#[test]
fn reloads_before_the_move_result_keep_its_selection() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let core = rig.core(d).clone();
    let work = core.vault().create("Work").expect("create vault");
    let home = core.vault().create("Home").expect("create vault");
    let dev = folder("Dev");
    let bank = login_with("Bank", "me", "hunter2");
    for e in [&dev, &bank] {
        core.entry().save(work, e).expect("save");
    }
    load_main(&rig, d);
    select(&rig, d, RowKey::Vault(work));
    rig.settle_on(d, |c| vm(c).rows.len() == 1 && c.reads().idle, WAIT);
    open_entry(&rig, d, work, bank.entry_id);
    {
        let mut c = rig.guard(d);
        c.move_to_vault_prompt(work, bank.entry_id);
        c.move_to_vault_confirm(home);
    }
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    let held = rig.jobs.recv_timeout(WAIT).expect("the move's completion");
    assert!(
        matches!(core.entry().get(work, bank.entry_id), Err(Error::NotFound)),
        "moved in core"
    );

    // While it runs.
    let (gets, saves) = {
        let mut c = rig.guard(d);
        assert!(
            detail(&c).expect("the detail").moving,
            "the actions show disabled"
        );
        c.delete_entry();
        assert!(c.ui.modals.is_empty(), "no delete");
        c.move_to_vault_prompt(work, bank.entry_id);
        assert!(c.ui.move_sheet.is_none(), "no second move");
        assert_eq!(
            c.drop_folder(work, bank.entry_id, RowKey::Folder(work, dev.entry_id)),
            None,
            "no drop"
        );
        (c.entry_stats().gets, c.entry_stats().saves)
    };
    AppController::edit_entry(rig.ctl(d), &rig.handle());
    AppController::set_entry_folder(
        rig.ctl(d),
        &rig.handle(),
        work,
        bank.entry_id,
        Some(dev.entry_id),
    );
    rig.drain();
    let stats = rig.guard(d).entry_stats();
    assert_eq!(
        (stats.gets, stats.saves),
        (gets, saves),
        "no read for Edit, no write for the drop"
    );

    // The reloads of both vaults, as their `EntriesChanged` events ask for them, apply first.
    AppController::run_followups(
        rig.ctl(d),
        &rig.handle(),
        vec![Followup::ReloadRows(work), Followup::ReloadRows(home)],
    );
    rig.settle_on(
        d,
        |c| c.reads().idle && c.ui.rows.is_empty() && c.entry_stats().gets > gets,
        WAIT,
    );
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.selected_entry, Some(bank.entry_id), "still selected");
        assert!(c.ui.edit.is_none(), "no form");
    }

    held();
    rig.settle_on(
        d,
        |c| {
            c.ui.selected_vault == Some(home)
                && c.ui.selected_entry.is_some_and(|e| e != bank.entry_id)
                && detail_title(c).as_deref() == Some("Bank")
        },
        WAIT,
    );
    let c = rig.guard(d);
    assert_eq!(vm(&c).selected, [RowKey::Vault(home)]);
    assert!(
        !detail(&c).expect("the new item").moving,
        "the move has ended"
    );
}

/// R84 (the R68 analog for folders): a folder delete that core refuses (`NotFound` for a folder
/// that is still listed but has no readable record) is not a success: "This folder could not be
/// deleted on this device." shows as a toast, and the folder and the selection stay.
#[test]
fn folder_delete_that_core_refuses_shows_the_text() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let core = rig.core(d).clone();
    let dev = folder("Dev");
    let github = in_folder(login("GitHub", "me"), &dev);
    for e in [&dev, &github] {
        core.entry().save(work, e).expect("save");
    }
    rig.settle(
        |c| folder_rows(&vm(c), work) == [("Dev".to_owned(), 1)],
        WAIT,
    );
    select(&rig, d, RowKey::Folder(work, dev.entry_id));
    rig.settle(|c| titles(&vm(c)) == ["GitHub"], WAIT);
    damage_records(&rig, d, work, dev.entry_id);
    assert_eq!(
        folder_names(&rig, d, work),
        ["Dev"],
        "the index still lists it"
    );

    rig.guard(d).delete_folder(work, dev.entry_id);
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    rig.settle(|c| c.ui.toast.is_some(), WAIT);
    let c = rig.guard(d);
    assert_eq!(
        c.ui.toast.as_deref(),
        Some("This folder could not be deleted on this device.")
    );
    assert_eq!(vm(&c).selected, [RowKey::Folder(work, dev.entry_id)]);
    assert_eq!(c.ui.selected_folder, FolderFilter::Folder(dev.entry_id));
    drop(c);
    assert_eq!(folder_names(&rig, d, work), ["Dev"], "still listed");
}

/// R85 (Claude m2): Save of the folder sheet goes through `save_folder`: a new folder from "New
/// folder…", the new name from "Rename folder…"; with no sheet open it does nothing.
#[test]
fn save_folder_creates_and_renames_by_its_sheet() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    rig.guard(d).open_new_folder(work);
    AppController::save_folder(rig.ctl(d), &rig.handle(), "Dev".into());
    rig.settle(|c| c.ui.folder_sheet.is_none(), WAIT);
    assert_eq!(folder_names(&rig, d, work), ["Dev"]);
    settle_folders(&rig, d, work, 1);
    let dev = rig.core(d).entry().folders(work).expect("folders")[0].id;

    rig.guard(d).open_rename_folder(work, dev);
    AppController::save_folder(rig.ctl(d), &rig.handle(), "Development".into());
    rig.settle(|c| c.ui.folder_sheet.is_none(), WAIT);
    assert_eq!(folder_names(&rig, d, work), ["Development"]);

    let saves = rig.guard(d).entry_stats().saves;
    AppController::save_folder(rig.ctl(d), &rig.handle(), "Ops".into());
    rig.drain();
    assert_eq!(rig.guard(d).entry_stats().saves, saves, "no sheet, no save");
    assert_eq!(folder_names(&rig, d, work), ["Development"]);
}

/// R85 (Claude m4): a move that core refuses shows a text with no core reason in it: the item
/// deleted elsewhere, the global texts of `OwnHistoryBehind` and `TooLarge`, else "Could not move
/// the item. Try again."; `Locked` shows nothing. Tested at the apply level.
#[test]
fn move_errors_name_no_core_reason() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let home = rig.core(d).vault().create("Home").expect("create vault");
    let bank = login("Bank", "me");
    rig.core(d).entry().save(work, &bank).expect("save");
    open_entry(&rig, d, work, bank.entry_id);
    let toast = |result: Result<EntryId, Error>| {
        let mut c = rig.guard(d);
        let generation = c.ui.action_generation;
        c.ui.toast = None;
        c.apply_move(generation, bank.entry_id, home, result);
        c.ui.toast.take()
    };
    assert_eq!(toast(Err(Error::NotFound)).as_deref(), Some(DELETED_TEXT));
    assert_eq!(
        toast(Err(Error::OwnHistoryBehind)).as_deref(),
        Some("Catching up with your other devices — try again in a moment.")
    );
    assert_eq!(
        toast(Err(Error::TooLarge {
            size: 70_000,
            limit: 65_536
        }))
        .as_deref(),
        Some("This item is too large (70,000 of 65,536 bytes).")
    );
    assert_eq!(
        toast(Err(Error::Schema("a core reason".into()))).as_deref(),
        Some("Could not move the item. Try again.")
    );
    assert_eq!(toast(Err(Error::Locked)), None);
}

/// R86 (amends R81): one move at a time. While the move of A runs (its completion held), B has
/// no "Move to vault…", its picker, its confirmation and a confirmed move of it are refused, and A
/// stays protected (Delete, a drop and a folder change of A are refused). After A's result, B can
/// move.
#[test]
fn one_move_runs_at_a_time() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let core = rig.core(d).clone();
    let work = core.vault().create("Work").expect("create vault");
    let home = core.vault().create("Home").expect("create vault");
    let dev = folder("Dev");
    let (a, b) = (login("A", "me"), card("B"));
    for e in [&dev, &a, &b] {
        core.entry().save(work, e).expect("save");
    }
    load_main(&rig, d);
    select(&rig, d, RowKey::Vault(work));
    rig.settle_on(d, |c| vm(c).rows.len() == 2 && c.reads().idle, WAIT);
    open_entry(&rig, d, work, a.entry_id);
    {
        let mut c = rig.guard(d);
        c.move_to_vault_prompt(work, a.entry_id);
        c.move_to_vault_confirm(home);
    }
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    let held = rig.jobs.recv_timeout(WAIT).expect("the move's completion");

    open_entry(&rig, d, work, b.entry_id);
    {
        let mut c = rig.guard(d);
        assert!(!detail(&c).expect("B").can_move, "no Move to vault… for B");
        c.move_to_vault_prompt(work, b.entry_id);
        assert!(c.ui.move_sheet.is_none(), "no picker for B");
        c.ui.move_sheet = Some(MoveSheet {
            from: work,
            entry: b.entry_id,
            title: "B".into(),
        });
        c.move_to_vault_confirm(home);
        assert!(c.ui.modals.is_empty(), "no confirmation for B");
        c.ui.move_sheet = None;
        c.ui.modals.push_front(Modal::Confirm {
            text: "Move B".into(),
            action: ConfirmAction::MoveToVault {
                from: work,
                entry: b.entry_id,
                to: home,
            },
        });
    }
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    rig.drain();
    assert!(
        core.entry().get(work, b.entry_id).is_ok(),
        "no second move started"
    );
    assert_eq!(
        rig.guard(d).ui.moving.map(|m| m.entry),
        Some(a.entry_id),
        "A's move is the pending one"
    );

    // A stays protected.
    AppController::select_entry(rig.ctl(d), &rig.handle(), work, a.entry_id);
    rig.drain();
    let saves = {
        let mut c = rig.guard(d);
        c.delete_entry();
        assert!(c.ui.modals.is_empty(), "no delete of A");
        assert_eq!(
            c.drop_folder(work, a.entry_id, RowKey::Folder(work, dev.entry_id)),
            None,
            "no drop of A"
        );
        c.entry_stats().saves
    };
    AppController::set_entry_folder(
        rig.ctl(d),
        &rig.handle(),
        work,
        a.entry_id,
        Some(dev.entry_id),
    );
    rig.drain();
    assert_eq!(rig.guard(d).entry_stats().saves, saves, "no write to A");

    held();
    rig.settle_on(d, |c| c.ui.moving.is_none(), WAIT);
    open_entry(&rig, d, work, b.entry_id);
    let mut c = rig.guard(d);
    assert!(detail(&c).expect("B").can_move, "B can move now");
    c.move_to_vault_prompt(work, b.entry_id);
    assert!(c.ui.move_sheet.is_some());
}

/// R86 (amends R81): the end of a move clears only its own pending move. The completion of a
/// session that has ended (held across a new session) finds a newer move of the same item
/// pending: that move stays pending, and no detail read is asked for; the newer completion then
/// clears it. Both moves fail in core (a target vault this session cannot read), so the item
/// stays where it is.
#[test]
fn an_old_move_completion_keeps_a_newer_move() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let core = rig.core(d).clone();
    let work = core.vault().create("Work").expect("create vault");
    let bank = login("Bank", "me");
    core.entry().save(work, &bank).expect("save");
    load_main(&rig, d);
    rig.settle_on(d, |c| vm(c).rows.len() == 1 && c.reads().idle, WAIT);
    open_entry(&rig, d, work, bank.entry_id);
    let nowhere = VaultId([0x77; 32]);
    let start_move = |rig: &TestRig| {
        rig.guard(d).ui.modals.push_front(Modal::Confirm {
            text: "Move Bank".into(),
            action: ConfirmAction::MoveToVault {
                from: work,
                entry: bank.entry_id,
                to: nowhere,
            },
        });
        AppController::confirm_modal(rig.ctl(d), &rig.handle());
        rig.jobs.recv_timeout(WAIT).expect("the move's completion")
    };
    let old = start_move(&rig);

    // A new session (an event lag, R14); the page stays the main window.
    let followups = rig.guard(d).on_events_lagged();
    assert!(rig.guard(d).ui.moving.is_none(), "a new session ends it");
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    rig.settle_on(d, |c| vm(c).rows.len() == 1 && c.reads().idle, WAIT);
    open_entry(&rig, d, work, bank.entry_id);
    let new = start_move(&rig);
    let (serial, gets) = {
        let c = rig.guard(d);
        (
            c.ui.moving.expect("the new move").serial,
            c.entry_stats().gets,
        )
    };

    old();
    rig.drain();
    {
        let c = rig.guard(d);
        assert_eq!(
            c.ui.moving.map(|m| m.serial),
            Some(serial),
            "the new move stays pending"
        );
        assert_eq!(c.entry_stats().gets, gets, "no detail read");
    }
    new();
    rig.settle_on(d, |c| c.ui.moving.is_none(), WAIT);
    assert!(core.entry().get(work, bank.entry_id).is_ok(), "not moved");
}

// ---------------------------------------------------- Task 9: invite, join, leave, devices

const PREPARING: &str = "Preparing the invite…";
const NOT_SHAREABLE: &str = "This vault cannot be shared from this Mac.";
const EXPIRED: &str = "This invite expired. Close this window and create a new invite.";
const NOT_INVITE: &str = "This is not a p2pass invite code.";
const REJECTED: &str = "Join was rejected";
/// F5: a join whose path moved to a relay (design §4.8 step 1: the inviter may have burned the
/// invite; a new invite can go through the relay with consent).
const RELAY_MOVED: &str = "The connection moved to a relay. Create a new invite and try again.";
const UNREACHABLE: &str = "Could not reach the other Mac. Keep its invite open and try again.";
const LOST: &str = "The connection to the other Mac was lost. Create a new invite and try again.";
const JOIN_FAILED: &str = "Join failed. Try again with a new invite.";
const WAITING: &str = "Waiting for the other Mac…";
const NO_ACK_TEXT: &str = "Mac B was added to Work but may not have received the key. If it \
                           doesn't appear in sync, create a new invite.";

/// The time now in unix milliseconds (an invite's `expires_at`).
fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// The code of the invite sheet of `c`, once it shows one.
fn shown_code(c: &Ctl) -> Option<String> {
    c.invite_vm(now_ms())
        .and_then(|vm| vm.code.map(str::to_owned))
}

/// The message of the invite sheet of `c` (empty while it shows a code).
fn invite_message(c: &Ctl) -> Option<String> {
    c.invite_vm(now_ms()).map(|vm| vm.message)
}

/// Opens the invite sheet of `vault` on device `d` and waits for its code.
fn ready_invite(rig: &TestRig, d: usize, vault: VaultId) -> String {
    AppController::open_invite(rig.ctl(d), &rig.handle(), vault);
    rig.settle_on(d, |c| shown_code(c).is_some(), WAIT);
    shown_code(&rig.guard(d)).expect("the invite code")
}

fn stage(c: &Ctl) -> Option<JoinStage> {
    c.ui.join.as_ref().map(|j| j.stage.clone())
}

/// Device `d` opens the join sheet and joins with `code`.
fn start_join(rig: &TestRig, d: usize, code: &str) {
    rig.guard(d).open_join();
    AppController::join_with_code(rig.ctl(d), &rig.handle(), secret(code));
}

/// The code that the joiner `d` shows, once it waits for the other Mac.
fn waiting_code(rig: &TestRig, d: usize) -> Sas {
    rig.settle_on(d, |c| matches!(stage(c), Some(JoinStage::Waiting(_))), WAIT);
    match stage(&rig.guard(d)) {
        Some(JoinStage::Waiting(sas)) => sas,
        other => panic!("the join waits: {other:?}"),
    }
}

/// The error text of the join sheet of `c`, once a join has ended with one.
fn join_error(c: &Ctl) -> Option<&'static str> {
    match c.ui.join.as_ref().map(|j| &j.stage) {
        Some(JoinStage::Edit { error }) => *error,
        _ => None,
    }
}

/// The join requests that device `d` shows, front first.
fn requests(c: &Ctl) -> Vec<(JoinRequestId, String, String)> {
    c.ui.modals
        .iter()
        .filter_map(|m| match m {
            Modal::JoinConfirm {
                request,
                device_name,
                vault_name,
                ..
            } => Some((*request, device_name.clone(), vault_name.clone())),
            Modal::Confirm { .. } | Modal::Pairing { .. } => None,
        })
        .collect()
}

/// Counts the attention hook calls of device `d` (R91; no AppKit call in tests).
fn count_attention(rig: &TestRig, d: usize) -> Arc<AtomicUsize> {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    rig.guard(d).set_on_attention(move || {
        seen.fetch_add(1, Ordering::SeqCst);
    });
    calls
}

/// "Allow" on device `d`'s dialog of `request`, as a click a second after it showed (R98: an
/// Allow within `Timing::allow_delay` of a new front request is refused).
fn allow(rig: &TestRig, d: usize, request: JoinRequestId) {
    let shown = rig
        .guard(d)
        .join_front_since()
        .expect("a join request shows");
    AppController::allow_join_at(
        rig.ctl(d),
        &rig.handle(),
        request,
        shown + Duration::from_secs(1),
    );
}

fn vault_ids(c: &Ctl) -> Vec<VaultId> {
    c.ui.vaults.iter().map(|v| v.summary.id).collect()
}

/// §6, R88, R89, R90: Mac A invites, Mac B joins with the code (outer white space and a line
/// break around it, as a paste gives it): both show one code, A allows, B lists the vault and
/// says so, A's invite sheet closes, and A's Settings → Devices shows Mac B.
#[test]
fn invite_and_join_by_string_end_to_end() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let b = rig.add_unlocked("Mac B");
    let attention = count_attention(&rig, a);
    let code = ready_invite(&rig, a, work);
    assert!(code.starts_with("P2PASS1:"), "an invite code");
    {
        let c = rig.guard(a);
        let vm = c.invite_vm(now_ms()).expect("the invite sheet");
        assert_eq!(vm.vault, "Work");
        assert!(vm.countdown.starts_with("Expires in "), "{}", vm.countdown);
        assert_eq!(vm.message, "");
    }

    start_join(&rig, b, &format!("  {code}\n"));
    let sas = waiting_code(&rig, b);
    let shown = rig.guard(b).join_vm().expect("the join sheet");
    assert_eq!(
        shown.code_line,
        format!("Code: {sas} — check that the other Mac shows the same code")
    );
    assert_eq!(shown.status, WAITING);
    assert!(shown.busy && !shown.can_join && !shown.done);

    rig.settle_on(a, |c| c.join_confirm_vm().is_some(), WAIT);
    let confirm = rig.guard(a).join_confirm_vm().expect("the join request");
    assert_eq!(confirm.code, sas.to_string(), "both Macs show one code");
    assert_eq!(
        (confirm.device.as_str(), confirm.vault.as_str()),
        ("Mac B", "Work")
    );
    assert_eq!(
        confirm.label,
        format!(
            "Join request. Code: {sas}. Mac B wants to join Work. Code: {sas} — does the joining \
             device show the same code? Allow?"
        )
    );
    assert_eq!(
        attention.load(Ordering::SeqCst),
        1,
        "one request, one signal"
    );

    allow(&rig, a, confirm.request);
    {
        let c = rig.guard(a);
        assert!(requests(&c).is_empty(), "the dialog leaves at once");
        assert!(
            c.ui.invite.is_none(),
            "R88: the claimed invite's sheet closes"
        );
    }
    // Task 11 (R123): Settings opens only when no other sheet shows, so now.
    AppController::open_settings(rig.ctl(a), &rig.handle());
    assert!(rig.guard(a).ui.settings.is_some());
    rig.settle_on(
        b,
        |c| stage(c) == Some(JoinStage::Joined("Work".into())),
        WAIT,
    );
    let done = rig.guard(b).join_vm().expect("the join sheet");
    // R102: the fixed word and the vault's name apart (the name elides).
    assert_eq!((done.status.as_str(), done.joined.as_str()), ("", "Work"));
    assert!(done.done && !done.busy);
    rig.settle_on(
        b,
        |c| vault_ids(c) == [work] && c.ui.selected_vault == Some(work),
        WAIT,
    );
    // A's Settings → Devices (opened after Allow: R123 refuses it under the invite sheet) lists the
    // new member. The reload on `VaultsChanged` while the sheet is open is the subject of
    // `devices_reload_only_while_open`.
    let member = |text: &str, detail: &str| DeviceRowVm {
        text: text.into(),
        detail: detail.into(),
        heading: false,
    };
    rig.settle_on(
        a,
        |c| {
            c.settings_vm()
                .is_some_and(|vm| vm.rows.contains(&member("Mac B", "")))
        },
        WAIT,
    );
    let rows = rig.guard(a).settings_vm().expect("Settings").rows;
    assert!(rows.contains(&member("Mac A", "This Mac")), "{rows:?}");
}

/// Review Focus 4: while Mac A edits an item, two join requests come (Mac B for Work, Mac C for
/// Home): both go in front of the queued confirmation, in their order, the form stays as it was,
/// and each asks for attention once. Declining the first shows the second.
#[test]
fn join_confirm_preempts_and_queues() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let home = rig.core(a).vault().create("Home").expect("create vault");
    rig.settle_on(a, |c| c.ui.vaults.len() == 2, WAIT);
    let (b, c3) = (rig.add_unlocked("Mac B"), rig.add_unlocked("Mac C"));
    let attention = count_attention(&rig, a);

    // A edits a new item, and a delete confirmation waits.
    let followups = rig.guard(a).new_entry(Kind::Login);
    AppController::run_followups(rig.ctl(a), &rig.handle(), followups);
    let form = rig.guard(a).ui.edit.as_ref().map(|f| f.generation);
    assert!(form.is_some(), "a form is open");
    rig.guard(a).ui.modals.push_back(Modal::Confirm {
        text: "Delete?".into(),
        action: ConfirmAction::DeleteEntry {
            vault: work,
            entry: EntryId::random(),
        },
    });
    let code_work = ready_invite(&rig, a, work);
    // The sheet is one at a time: Home's invite comes from the node.
    let code_home = rig.node(a).invite().create(home).expect("an invite").code;

    start_join(&rig, b, &code_work);
    rig.settle_on(a, |c| requests(c).len() == 1, WAIT);
    start_join(&rig, c3, &code_home);
    rig.settle_on(a, |c| requests(c).len() == 2, WAIT);
    {
        let c = rig.guard(a);
        let shown: Vec<(String, String)> = requests(&c)
            .into_iter()
            .map(|(_, device, vault)| (device, vault))
            .collect();
        assert_eq!(
            shown,
            [
                ("Mac B".to_owned(), "Work".to_owned()),
                ("Mac C".to_owned(), "Home".to_owned())
            ]
        );
        assert_eq!(c.ui.modals.len(), 3);
        assert!(matches!(c.ui.modals.back(), Some(Modal::Confirm { .. })));
        assert_eq!(
            c.ui.edit.as_ref().map(|f| f.generation),
            form,
            "the form stays"
        );
        assert_eq!(
            c.join_confirm_vm().map(|vm| vm.device),
            Some("Mac B".into())
        );
    }
    assert_eq!(attention.load(Ordering::SeqCst), 2);

    // R98: an answer to the queued request (not the one that shows) does nothing: no confirm
    // goes out (else Mac C would be rejected below), and the queue stays.
    let (first, queued) = {
        let c = rig.guard(a);
        (requests(&c)[0].0, requests(&c)[1].0)
    };
    AppController::decline_join(rig.ctl(a), &rig.handle(), queued);
    allow(&rig, a, queued);
    assert_eq!(requests(&rig.guard(a)).len(), 2, "the queue stays");
    AppController::decline_join(rig.ctl(a), &rig.handle(), first);
    {
        let c = rig.guard(a);
        let vm = c.join_confirm_vm().expect("the second request");
        assert_eq!((vm.device.as_str(), vm.vault.as_str()), ("Mac C", "Home"));
        assert_eq!(c.ui.edit.as_ref().map(|f| f.generation), form);
    }
    rig.settle_on(b, |c| join_error(c) == Some(REJECTED), WAIT);
    let second = requests(&rig.guard(a))[0].0;
    allow(&rig, a, second);
    rig.settle_on(c3, |c| vault_ids(c) == [home], WAIT);
    assert_eq!(
        attention.load(Ordering::SeqCst),
        2,
        "no signal without a new request"
    );
}

/// §6: Decline → the joiner says "Join was rejected" and holds no vault; the inviter's sheet
/// closes (the invite was claimed and is burned).
#[test]
fn decline_shows_rejected_on_joiner() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let b = rig.add_unlocked("Mac B");
    let code = ready_invite(&rig, a, work);
    start_join(&rig, b, &code);
    waiting_code(&rig, b);
    rig.settle_on(a, |c| c.join_confirm_vm().is_some(), WAIT);
    let request = rig.guard(a).join_confirm_vm().expect("the request").request;
    AppController::decline_join(rig.ctl(a), &rig.handle(), request);
    assert!(rig.guard(a).ui.invite.is_none(), "R88: the sheet closes");
    rig.settle_on(b, |c| join_error(c) == Some(REJECTED), WAIT);
    let c = rig.guard(b);
    assert!(rig.core(b).vault().list().expect("list").is_empty());
    let vm = c.join_vm().expect("the join sheet");
    assert!(vm.error && vm.can_join && !vm.busy, "the field is back");
    assert_eq!(vm.status, REJECTED);
}

/// R88: Close cancels the invite: a join with its code is rejected, and no request shows.
#[test]
fn closing_invite_sheet_cancels_invite() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let b = rig.add_unlocked("Mac B");
    let code = ready_invite(&rig, a, work);
    AppController::close_invite(rig.ctl(a), &rig.handle());
    assert!(rig.guard(a).ui.invite.is_none());
    rig.settle_on(a, |c| c.invite_cancels() == 1, WAIT);
    start_join(&rig, b, &code);
    rig.settle_on(b, |c| join_error(c) == Some(REJECTED), WAIT);
    assert!(
        requests(&rig.guard(a)).is_empty(),
        "no request reached the dialog"
    );
}

/// §6 step 6, R95: the join stream breaks after Allow, inside `JoinAccepted` (a byte cut of the
/// in-memory network): Mac A shows the spec's message, Mac B the lost-connection text.
#[test]
fn no_ack_shows_spec_message() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let b = rig.add_unlocked("Mac B");
    let code = ready_invite(&rig, a, work);
    // The next stream between A and B is the join's (they share no vault). Its `JoinRequest` is
    // about 160 bytes; `JoinAccepted` (two member records, the vault meta record and the sealed
    // keys) is several hundred: the cut falls inside `JoinAccepted`.
    rig.net
        .cut_after_bytes(rig.core(a).peer_id(), rig.core(b).peer_id(), 400);
    start_join(&rig, b, &code);
    rig.settle_on(a, |c| c.join_confirm_vm().is_some(), WAIT);
    let request = rig.guard(a).join_confirm_vm().expect("the request").request;
    assert!(rig.guard(a).notice_vm().is_none());
    allow(&rig, a, request);
    rig.settle_on(a, |c| c.notice_vm().is_some(), WAIT);
    let notice = rig.guard(a).notice_vm().expect("the message");
    assert_eq!(
        (notice.device.as_str(), notice.vault.as_str()),
        ("Mac B", "Work")
    );
    assert_eq!(notice.label, NO_ACK_TEXT);
    rig.settle_on(b, |c| join_error(c) == Some(LOST), WAIT);
    rig.guard(a).dismiss_notice();
    assert!(rig.guard(a).notice_vm().is_none());
}

/// R93: "Leave vault…" asks first (the brief's text); its confirm runs `node.leave`, the vault's
/// actions are refused while it runs, and then the vault and its open form are gone and the
/// first remaining vault's "All items" shows.
#[test]
fn leave_vault_removes_it_from_sidebar() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let home = rig.core(a).vault().create("Home").expect("create vault");
    rig.settle_on(a, |c| c.ui.vaults.len() == 2, WAIT);
    assert_eq!(rig.guard(a).ui.selected_vault, Some(work));
    // A form of the vault is open.
    let followups = rig.guard(a).new_entry(Kind::Login);
    AppController::run_followups(rig.ctl(a), &rig.handle(), followups);
    assert!(rig.guard(a).ui.edit.is_some());

    rig.guard(a).leave_vault_prompt(work);
    assert_eq!(
        rig.guard(a).confirm_vm(),
        Some(ConfirmVm {
            title: "Leave vault".into(),
            text: "Leave Work? This Mac deletes its copy. Other devices keep the vault.".into(),
            confirm: "Leave".into(),
            cancel: "Cancel".into(),
        })
    );
    AppController::confirm_modal(rig.ctl(a), &rig.handle());
    {
        let mut c = rig.guard(a);
        assert!(c.is_leaving(work));
        assert!(
            vault_rows(&vm(&c))
                .iter()
                .any(|r| r.key == RowKey::Vault(work) && r.leaving),
            "the row shows the leave"
        );
        // A second leave and an invite are refused while it runs.
        c.leave_vault_prompt(work);
        assert!(c.ui.modals.is_empty(), "no second confirmation");
    }
    AppController::open_invite(rig.ctl(a), &rig.handle(), work);
    assert!(
        rig.guard(a).ui.invite.is_none(),
        "no invite of a vault that leaves"
    );

    rig.settle_on(
        a,
        |c| !c.is_leaving(work) && vault_ids(c) == [home] && c.reads().idle,
        WAIT,
    );
    let c = rig.guard(a);
    assert_eq!(c.ui.selected_vault, Some(home));
    assert_eq!(c.ui.selected_folder, FolderFilter::All);
    assert!(c.ui.edit.is_none(), "the form of the left vault closed");
    assert_eq!(
        vault_rows(&vm(&c)),
        [
            sidebar_row(RowKey::Vault(home), "Home", 0, 0),
            sidebar_row(RowKey::NoFolder(home), "No folder", 0, 1),
        ]
    );
    let left: Vec<VaultId> = rig
        .core(a)
        .vault()
        .list()
        .expect("list")
        .iter()
        .map(|v| v.id)
        .collect();
    assert_eq!(left, [home]);
}

/// R93: the leave results that a real store cannot make on demand.
#[test]
fn leave_errors_have_their_texts() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let mut c = rig.guard(a);
    let toast = |c: &mut Ctl, result: Result<(), Error>| {
        c.ui.toast = None;
        let followups = c.apply_leave(work, "Work", result);
        (followups, c.ui.toast.clone())
    };
    assert_eq!(
        toast(&mut c, Err(Error::Transport(TransportError::Timeout))),
        (
            Vec::new(),
            Some("Could not leave Work now. Try again in a moment.".into())
        )
    );
    assert_eq!(
        toast(&mut c, Err(Error::NotFound)),
        (vec![Followup::ReloadVaults], None)
    );
    assert_eq!(toast(&mut c, Err(Error::Locked)), (Vec::new(), None));
    assert_eq!(
        toast(&mut c, Err(Error::Storage("a core reason".into()))),
        (Vec::new(), Some("Could not leave Work. Try again.".into()))
    );
    assert_eq!(vault_ids(&c), [work], "no error removes the vault");
}

/// R88: `create` errors: `NotFound` says so in the sheet; `Locked` closes it.
#[test]
fn invite_create_errors() {
    let mut rig = TestRig::new();
    let (a, _work) = add_with_vault(&mut rig);
    AppController::open_invite(rig.ctl(a), &rig.handle(), VaultId::random());
    rig.settle_on(
        a,
        |c| invite_message(c).as_deref() == Some(NOT_SHAREABLE),
        WAIT,
    );
    assert!(shown_code(&rig.guard(a)).is_none());
    AppController::close_invite(rig.ctl(a), &rig.handle());

    // A lock between the online wait and `create` (no event pump: the session stays).
    let (online, calls) = recording_check(Duration::from_millis(200));
    let d = rig.add_device_with("Mac D", KdfParams::TEST, online, false);
    rig.core(d).setup(PASSWORD).expect("setup");
    rig.guard(d).ui.page = Page::Main;
    let vault = rig.core(d).vault().create("Work").expect("create vault");
    AppController::open_invite(rig.ctl(d), &rig.handle(), vault);
    calls.recv_timeout(WAIT).expect("the online wait");
    rig.core(d).lock();
    rig.settle_on(d, |c| c.ui.invite.is_none(), WAIT);
}

/// R88: the online wait comes first, once, with 2 s; `create` follows its end (the result of the
/// check does not matter: this one answers false).
#[test]
fn invite_waits_for_online_once_with_2s() {
    let mut rig = TestRig::new();
    let delay = Duration::from_millis(300);
    let (online, calls) = recording_check(delay);
    let d = rig.add_device_with("Mac A", KdfParams::TEST, online, true);
    rig.core(d).setup(PASSWORD).expect("setup");
    rig.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
    let vault = rig.core(d).vault().create("Work").expect("create vault");
    rig.settle_on(d, |c| c.ui.vaults.len() == 1, WAIT);

    AppController::open_invite(rig.ctl(d), &rig.handle(), vault);
    assert_eq!(invite_message(&rig.guard(d)).as_deref(), Some(PREPARING));
    let (timeout, asked) = calls.recv_timeout(WAIT).expect("the online wait");
    assert_eq!(timeout, Duration::from_secs(2));
    rig.settle_on(d, |c| shown_code(c).is_some(), WAIT);
    assert!(asked.elapsed() >= delay, "create came after the wait");
    assert!(calls.try_recv().is_err(), "one wait");
}

/// R88: a ticket that comes for a sheet that is no longer open (a closed one, an older one) is
/// cancelled at once: a join with its code is rejected.
#[test]
fn late_ticket_is_cancelled() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let home = rig.core(a).vault().create("Home").expect("create vault");
    rig.settle_on(a, |c| c.ui.vaults.len() == 2, WAIT);
    let b = rig.add_unlocked("Mac B");
    // No sheet is open (and no `create` runs that could burn the invite): only the cancel can.
    assert!(rig.guard(a).ui.invite.is_none());
    let ticket = rig.node(a).invite().create(work).expect("an invite");
    let code = ticket.code.clone();
    let followups = rig.guard(a).invite_created(99, Ok(ticket));
    assert_eq!(followups, [Followup::CancelInvites]);
    AppController::run_followups(rig.ctl(a), &rig.handle(), followups);
    rig.settle_on(a, |c| c.invite_cancels() == 1, WAIT);
    start_join(&rig, b, &code);
    rig.settle_on(b, |c| join_error(c) == Some(REJECTED), WAIT);

    // An open sheet (of another vault) with another number keeps its state.
    let home_code = ready_invite(&rig, a, home);
    let open = rig.guard(a).ui.invite.as_ref().map(|s| s.serial);
    let late = rig.node(a).invite().create(work).expect("an invite");
    let followups = rig
        .guard(a)
        .invite_created(open.expect("a sheet") + 100, Ok(late));
    assert_eq!(followups, [Followup::CancelInvites]);
    assert_eq!(rig.guard(a).ui.invite.as_ref().map(|s| s.serial), open);
    assert_eq!(
        shown_code(&rig.guard(a)),
        Some(home_code),
        "the open sheet stays"
    );
}

/// R88: "Expires in m:ss" from `expires_at` against the clock; at 0:00 the code goes, the sheet
/// says so, and the invite is cancelled (a join with its code is rejected). Copy goes through the
/// copy path (its clear timer).
#[test]
fn invite_countdown_expiry_and_copy() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let b = rig.add_unlocked("Mac B");
    let code = ready_invite(&rig, a, work);
    let expires_at = match rig.guard(a).ui.invite.as_ref().map(|s| &s.state) {
        Some(InviteState::Ready { expires_at, .. }) => *expires_at,
        _ => panic!("a ready invite"),
    };
    {
        let mut c = rig.guard(a);
        let at = |c: &Ctl, ms_left: u64| {
            let vm = c.invite_vm(expires_at - ms_left).expect("the sheet");
            (vm.countdown, vm.code.is_some())
        };
        assert_eq!(at(&c, 600_000), ("Expires in 10:00".into(), true));
        assert_eq!(at(&c, 599_001), ("Expires in 10:00".into(), true));
        assert_eq!(at(&c, 599_000), ("Expires in 9:59".into(), true));
        assert_eq!(at(&c, 61_000), ("Expires in 1:01".into(), true));
        assert_eq!(at(&c, 1), ("Expires in 0:01".into(), true));
        let gone = c.invite_vm(expires_at + 5).expect("the sheet");
        assert!(
            gone.counting,
            "the timer runs on until its tick drops the code"
        );
        assert_eq!(
            (gone.code, gone.countdown, gone.message),
            (None, String::new(), EXPIRED.into())
        );

        assert_eq!(
            c.copy_invite(),
            [Followup::ClipboardTimer { copy: 1 }],
            "the copy path"
        );
        assert_eq!(rig.clipboard(a).text().as_deref(), Some(code.as_str()));
    }
    AppController::invite_tick(rig.ctl(a), &rig.handle(), expires_at - 2_000);
    assert!(shown_code(&rig.guard(a)).is_some(), "not yet");
    AppController::invite_tick(rig.ctl(a), &rig.handle(), expires_at);
    {
        let c = rig.guard(a);
        assert!(matches!(
            c.ui.invite.as_ref().map(|s| &s.state),
            Some(InviteState::Expired)
        ));
        assert_eq!(invite_message(&c).as_deref(), Some(EXPIRED));
        assert!(
            !c.invite_vm(expires_at).expect("the sheet").counting,
            "the timer stops"
        );
    }
    rig.settle_on(a, |c| c.invite_cancels() == 1, WAIT);
    start_join(&rig, b, &code);
    rig.settle_on(b, |c| join_error(c) == Some(REJECTED), WAIT);
}

/// R89: each core result of a join to exactly one text of the brief (`join_text`, and the sheet
/// through `apply_join`); `Locked` none. A success names the vault as the sidebar does.
#[test]
fn join_outcome_table() {
    use TransportError::{Closed, Other, RelayOnly, Timeout, Unreachable};
    let accept = |e: Error| JoinEnd::Accept(e);
    let finish = |e: Error| JoinEnd::Finish(Err(e));
    let t = |e: TransportError| Error::Transport(e);
    let rows: Vec<(JoinEnd, Option<&str>)> = vec![
        (
            accept(Error::Schema("not a p2pass invite".into())),
            Some(NOT_INVITE),
        ),
        (accept(Error::JoinRejected), Some(REJECTED)),
        (finish(Error::JoinRejected), Some(REJECTED)),
        (accept(t(RelayOnly)), Some(RELAY_MOVED)),
        (finish(t(RelayOnly)), Some(RELAY_MOVED)),
        (accept(t(Unreachable)), Some(UNREACHABLE)),
        (accept(t(Timeout)), Some(UNREACHABLE)),
        (accept(t(Closed)), Some(UNREACHABLE)),
        (accept(t(Other("x".into()))), Some(UNREACHABLE)),
        (finish(t(Unreachable)), Some(LOST)),
        (finish(t(Timeout)), Some(LOST)),
        (finish(t(Closed)), Some(LOST)),
        (finish(t(Other("x".into()))), Some(LOST)),
        (accept(Error::Locked), None),
        (finish(Error::Locked), None),
        (accept(Error::NotFound), Some(JOIN_FAILED)),
        (accept(Error::Storage("x".into())), Some(JOIN_FAILED)),
        (finish(Error::Protocol("x".into())), Some(JOIN_FAILED)),
        (finish(Error::Storage("x".into())), Some(JOIN_FAILED)),
    ];
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    let mut c = rig.guard(d);
    for (end, text) in rows {
        assert_eq!(join_text(&end), text, "{end:?}");
        c.cancel_join();
        c.open_join();
        let serial = {
            let sheet = c.ui.join.as_mut().expect("the sheet");
            sheet.stage = JoinStage::Waiting(Sas(123_456));
            sheet.serial
        };
        let followups = c.apply_join(serial, end);
        assert_eq!(followups, []);
        let expected = match text {
            Some(text) => JoinStage::Edit { error: Some(text) },
            // A lock: the sheet goes with its `Locked` event, so the result changes nothing.
            None => JoinStage::Waiting(Sas(123_456)),
        };
        assert_eq!(stage(&c), Some(expected));
    }

    // A success: the vault's name from `vault().list()`, as the sidebar shows it.
    let vault = VaultId::random();
    let summary = |name: &str| VaultSummary {
        id: vault,
        name: name.into(),
        entry_count: 0,
        quarantined: 0,
        allow_relay: false,
        forked: Vec::new(),
    };
    for (name, text) in [("Work", "Work"), ("", "Unnamed vault")] {
        c.cancel_join();
        c.open_join();
        let serial = c.ui.join.as_ref().expect("the sheet").serial;
        assert_eq!(
            c.apply_join(serial, JoinEnd::Finish(Ok(vault))),
            [Followup::JoinedName { serial, vault }]
        );
        c.apply_joined_name(serial, vault, Ok(vec![summary(name)]));
        assert_eq!(stage(&c), Some(JoinStage::Joined(text.into())));
    }
    // A result of an older join changes nothing.
    c.cancel_join();
    c.open_join();
    let serial = c.ui.join.as_ref().expect("the sheet").serial;
    c.apply_join(serial - 1, JoinEnd::Accept(Error::JoinRejected));
    assert_eq!(stage(&c), Some(JoinStage::Edit { error: None }));
}

/// R89: "Join" needs a code; a blank one starts nothing.
#[test]
fn join_needs_a_code() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    rig.guard(d).open_join();
    assert!(!rig.guard(d).join_vm().expect("the sheet").can_join);
    rig.guard(d).set_join_code(secret(" \n "));
    assert!(!rig.guard(d).join_vm().expect("the sheet").can_join);
    AppController::join_with_code(rig.ctl(d), &rig.handle(), secret(" \n "));
    assert_eq!(stage(&rig.guard(d)), Some(JoinStage::Edit { error: None }));
    rig.guard(d).set_join_code(secret("P2PASS1:X"));
    assert!(rig.guard(d).join_vm().expect("the sheet").can_join);
}

const RELAY_CONSENT: &str = "Only a relayed path to the other Mac is available. Continue through a relay? The data stays end-to-end encrypted; the relay sees the IP addresses and the time. This also turns on relayed sync for this vault on this Mac.";
const RELAY_LINE: &str = "This join goes through a relay (end-to-end encrypted). Allow also turns on relayed sync for this vault on this Mac.";

/// The sheet of device `d` after `accept` found only a relayed path (no join request was sent).
fn consent_stage(rig: &TestRig, d: usize, code: &str) -> u64 {
    let mut c = rig.guard(d);
    c.open_join();
    c.set_join_code(secret(code));
    let serial = {
        let sheet = c.ui.join.as_mut().expect("the sheet");
        sheet.stage = JoinStage::Connecting;
        sheet.serial
    };
    assert_eq!(
        c.apply_join(serial, JoinEnd::Accept(Error::RelayConsentRequired)),
        []
    );
    serial
}

/// A relayed-only path leads to the consent view, not to an error; the code stays.
#[test]
fn join_on_relay_only_path_asks_consent_and_keeps_the_code() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    consent_stage(&rig, d, "P2PASS1:X");
    let c = rig.guard(d);
    assert_eq!(stage(&c), Some(JoinStage::RelayConsent));
    assert_eq!(
        c.ui.join.as_ref().map(|s| s.code.as_str()),
        Some("P2PASS1:X")
    );
    let vm = c.join_vm().expect("the sheet");
    assert!(vm.relay_consent && !vm.error && !vm.busy && !vm.can_join);
    assert_eq!(vm.status, RELAY_CONSENT);
}

/// Continue joins through `accept_relayed`: the other Mac asks, and the vault gets "Allow relayed
/// sync" on this Mac.
#[test]
fn continue_relayed_uses_accept_relayed_and_waits_with_the_code() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let b = rig.add_unlocked("Mac B");
    let code = ready_invite(&rig, a, work);
    consent_stage(&rig, b, &code);
    AppController::continue_relayed(rig.ctl(b), &rig.handle());
    assert_eq!(stage(&rig.guard(b)), Some(JoinStage::Connecting));
    let sas = waiting_code(&rig, b);
    rig.settle_on(a, |c| c.join_confirm_vm().is_some(), WAIT);
    let confirm = rig.guard(a).join_confirm_vm().expect("the join request");
    assert_eq!(confirm.code, sas.to_string());
    allow(&rig, a, confirm.request);
    rig.settle_on(
        b,
        |c| stage(c) == Some(JoinStage::Joined("Work".into())),
        WAIT,
    );
    let vaults = rig.core(b).vault().list().expect("the vaults");
    assert!(
        vaults.iter().any(|v| v.id == work && v.allow_relay),
        "relayed sync is on for the joined vault"
    );
}

/// Cancel on the consent view goes back to the field with the code; no join ran.
#[test]
fn cancel_relay_returns_to_the_field_with_the_code() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    consent_stage(&rig, d, "P2PASS1:X");
    rig.guard(d).cancel_relay();
    let c = rig.guard(d);
    assert_eq!(stage(&c), Some(JoinStage::Edit { error: None }));
    assert_eq!(
        c.ui.join.as_ref().map(|s| s.code.as_str()),
        Some("P2PASS1:X")
    );
    let vm = c.join_vm().expect("the sheet");
    assert!(!vm.relay_consent && vm.can_join);
}

/// "Continue" and "Cancel" do nothing outside the consent view, and a consent result of an older
/// join is dropped.
#[test]
fn relay_actions_outside_the_consent_stage_do_nothing() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    rig.guard(d).open_join();
    rig.guard(d).set_join_code(secret("P2PASS1:X"));
    // The field's stage: Continue starts no join, Cancel changes nothing.
    AppController::continue_relayed(rig.ctl(d), &rig.handle());
    rig.guard(d).cancel_relay();
    assert_eq!(stage(&rig.guard(d)), Some(JoinStage::Edit { error: None }));
    // A join that runs: the same.
    let serial = {
        let mut c = rig.guard(d);
        let sheet = c.ui.join.as_mut().expect("the sheet");
        sheet.stage = JoinStage::Connecting;
        sheet.serial
    };
    AppController::continue_relayed(rig.ctl(d), &rig.handle());
    rig.guard(d).cancel_relay();
    {
        let c = rig.guard(d);
        assert_eq!(stage(&c), Some(JoinStage::Connecting));
        assert_eq!(c.ui.join.as_ref().map(|s| s.serial), Some(serial));
    }
    // A consent result of an older join changes nothing.
    let followups = rig
        .guard(d)
        .apply_join(serial - 1, JoinEnd::Accept(Error::RelayConsentRequired));
    assert_eq!(followups, []);
    assert_eq!(stage(&rig.guard(d)), Some(JoinStage::Connecting));
}

/// A lock closes the sheet in the consent view, as in every other stage.
#[test]
fn a_lock_during_relay_consent_closes_the_sheet() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    rig.guard(d).ui.page = Page::Main;
    consent_stage(&rig, d, "P2PASS1:X");
    rig.guard(d).lock();
    assert!(rig.guard(d).ui.join.is_none());
}

/// The relay line shows in the confirm dialog only for a relayed join.
#[test]
fn join_confirm_vm_has_the_relay_line_only_when_relayed() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    for relayed in [false, true] {
        let followups = rig.guard(d).handle_event(CoreEvent::JoinConfirm {
            request: JoinRequestId(9),
            device_name: "Mac B".into(),
            vault_name: "Work".into(),
            sas: Sas(123_456),
            relayed,
            vault: VaultId([7; 32]),
            peer: PeerId([8; 32]),
        });
        drop(followups);
        let vm = rig.guard(d).join_confirm_vm().expect("the dialog");
        assert_eq!(vm.relay_line, if relayed { RELAY_LINE } else { "" });
        assert_eq!(vm.label.ends_with(RELAY_LINE), relayed);
        rig.guard(d).ui.modals.clear();
    }
}

/// R89: Cancel while the join waits aborts it: the sheet closes with no text, and the inviter's
/// dialog closes (the joiner's stream went with its `JoinSession`).
#[test]
fn cancel_aborts_a_waiting_join() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let b = rig.add_unlocked("Mac B");
    let code = ready_invite(&rig, a, work);
    start_join(&rig, b, &code);
    waiting_code(&rig, b);
    rig.settle_on(a, |c| c.join_confirm_vm().is_some(), WAIT);
    rig.guard(b).cancel_join();
    assert!(rig.guard(b).ui.join.is_none());
    rig.settle_on(a, |c| c.join_confirm_vm().is_none(), WAIT);
    assert!(
        rig.guard(a).ui.invite.is_none(),
        "R88: the claimed invite's sheet closes"
    );
    rig.drain();
    let c = rig.guard(b);
    assert!(c.ui.join.is_none() && c.ui.toast.is_none(), "no text");
}

/// R13, R89: the result of a join that a lock overtook (or an event lag: any new session) does
/// not reach the sheet of the next session.
#[test]
fn join_result_after_a_lock_is_dropped() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    for lock in [true, false] {
        if !lock {
            rig.core(d).unlock(PASSWORD).expect("unlock");
            rig.guard(d).ui.page = Page::Main;
        }
        start_join(&rig, d, "not an invite");
        let serial = rig.guard(d).ui.join.as_ref().expect("the sheet").serial;
        // The completion is posted (an undecodable code ends at once); the new session comes
        // first.
        let completion = rig.jobs.recv_timeout(WAIT).expect("the join's completion");
        if lock {
            rig.guard(d).lock();
            assert_eq!(rig.guard(d).ui.page, Page::Lock);
        } else {
            let followups = rig.guard(d).on_events_lagged();
            drop(followups);
        }
        assert!(
            rig.guard(d).ui.join.is_none(),
            "the sheet went with the session"
        );
        // The next session's sheet, with the old join's number (R106 m5): only the epoch can
        // drop the result.
        rig.guard(d).open_join();
        if let Some(sheet) = rig.guard(d).ui.join.as_mut() {
            sheet.serial = serial;
        }
        completion();
        let c = rig.guard(d);
        assert_eq!(
            stage(&c),
            Some(JoinStage::Edit { error: None }),
            "lock {lock}"
        );
        assert_eq!(c.ui.toast, None);
        drop(c);
        rig.guard(d).cancel_join();
    }
}

/// R94: Settings → Devices lists each vault's members, loads when it opens, and reloads on
/// `VaultsChanged` only while it is open.
#[test]
fn devices_reload_only_while_open() {
    let mut rig = TestRig::new();
    let (a, _work) = add_with_vault(&mut rig);
    assert_eq!(
        rig.guard(a).handle_event(CoreEvent::VaultsChanged),
        [Followup::ReloadVaults, Followup::Diagnostics]
    );
    AppController::open_settings(rig.ctl(a), &rig.handle());
    let row = |text: &str, detail: &str, heading: bool| DeviceRowVm {
        text: text.into(),
        detail: detail.into(),
        heading,
    };
    rig.settle_on(
        a,
        |c| {
            c.settings_vm().is_some_and(|vm| {
                vm.rows == [row("Work", "", true), row("Mac A", "This Mac", false)]
            })
        },
        WAIT,
    );
    // Task 11: "General" first, and the sheet opens on it; the member lists load all the same.
    // Browser extension Task 10: "Connected apps" last.
    let vm = rig.guard(a).settings_vm().expect("Settings");
    assert_eq!(
        (vm.sections, vm.section),
        (
            vec![
                "General".to_owned(),
                "Devices".to_owned(),
                "Connected apps".to_owned()
            ],
            0
        )
    );
    assert_eq!(
        rig.guard(a).handle_event(CoreEvent::VaultsChanged),
        [
            Followup::ReloadVaults,
            Followup::Diagnostics,
            Followup::Devices
        ]
    );
    rig.core(a).vault().create("Home").expect("create vault");
    rig.settle_on(
        a,
        |c| {
            c.settings_vm()
                .is_some_and(|vm| vm.rows.first() == Some(&row("Home", "", true)))
        },
        WAIT,
    );
    rig.guard(a).close_settings();
    let reads = rig.guard(a).devices_reads();
    assert_eq!(
        rig.guard(a).handle_event(CoreEvent::VaultsChanged),
        [Followup::ReloadVaults, Followup::Diagnostics]
    );
    rig.core(a).vault().create("Lab").expect("create vault");
    rig.settle_on(a, |c| c.ui.vaults.len() == 3 && c.reads().idle, WAIT);
    assert_eq!(rig.guard(a).devices_reads(), reads, "no read while closed");
}

/// R95: the no-ack message that comes while locked waits; the lock screen does not show it, the
/// main window does after the unlock.
#[test]
fn no_ack_message_waits_for_the_unlock() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    rig.guard(d).lock();
    rig.settle_on(d, |c| c.ui.page == Page::Lock, WAIT);
    let followups = rig.guard(d).handle_event(CoreEvent::JoinAdmittedNoAck {
        device_name: "Mac B".into(),
        vault_name: "Work".into(),
    });
    assert_eq!(followups, []);
    assert!(rig.guard(d).notice_vm().is_none(), "not on the lock screen");
    ui_unlock(&rig, d, PASSWORD);
    let notice = rig
        .guard(d)
        .notice_vm()
        .expect("the message after the unlock");
    assert_eq!(notice.label, NO_ACK_TEXT);
}

/// R92: the quit step drops every join request (no answer is sent) and keeps the rest.
#[test]
fn quit_drops_join_requests() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let mut c = rig.guard(d);
    let join = |n: u64| CoreEvent::JoinConfirm {
        request: JoinRequestId(n),
        device_name: format!("Mac {n}"),
        vault_name: "Work".into(),
        sas: Sas(111_222),
        relayed: false,
        vault: VaultId([7; 32]),
        peer: PeerId([8; 32]),
    };
    let vault = VaultId::random();
    c.ui.modals.push_back(Modal::Confirm {
        text: "Delete?".into(),
        action: ConfirmAction::DeleteEntry {
            vault,
            entry: EntryId::random(),
        },
    });
    c.handle_event(join(1));
    c.handle_event(join(2));
    assert_eq!(c.ui.modals.len(), 3);
    c.drop_join_confirms();
    assert!(requests(&c).is_empty());
    assert_eq!(c.ui.modals.len(), 1);
    assert!(c.join_confirm_vm().is_none());
}

/// R91: one attention signal per new request, through the hook (no AppKit in tests); a closed
/// request and other events give none.
#[test]
fn attention_once_per_new_request() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let attention = count_attention(&rig, d);
    for (n, ev) in [
        CoreEvent::JoinConfirm {
            request: JoinRequestId(1),
            device_name: "Mac B".into(),
            vault_name: "Work".into(),
            sas: Sas(1),
            relayed: false,
            vault: VaultId([7; 32]),
            peer: PeerId([8; 32]),
        },
        CoreEvent::JoinConfirmClosed {
            request: JoinRequestId(1),
        },
        CoreEvent::JoinConfirm {
            request: JoinRequestId(2),
            device_name: "Mac C".into(),
            vault_name: "Work".into(),
            sas: Sas(2),
            relayed: false,
            vault: VaultId([7; 32]),
            peer: PeerId([8; 32]),
        },
        CoreEvent::VaultsChanged,
    ]
    .into_iter()
    .enumerate()
    {
        let followups = rig.guard(d).handle_event(ev);
        AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
        let expected = if n < 2 { 1 } else { 2 };
        assert_eq!(
            attention.load(Ordering::SeqCst),
            expected,
            "after event {n}"
        );
    }
}

/// R98: Allow is refused for `Timing::allow_delay` after a request becomes the front one (the
/// first, and the next one after an answer); Decline is not. The clock is the test's (the
/// `allow_join_at` seam): no sleep.
#[test]
fn allow_waits_after_a_new_front_request() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let join = |n: u64| CoreEvent::JoinConfirm {
        request: JoinRequestId(n),
        device_name: format!("Mac {n}"),
        vault_name: "Work".into(),
        sas: Sas(111_222),
        relayed: false,
        vault: VaultId([7; 32]),
        peer: PeerId([8; 32]),
    };
    let ms = Duration::from_millis;
    for n in 1..=3 {
        let followups = rig.guard(d).handle_event(join(n));
        drop(followups);
    }
    let front = |rig: &TestRig| requests(&rig.guard(d)).first().map(|r| r.0.0);
    let since = rig.guard(d).join_front_since().expect("the first shows");
    AppController::allow_join_at(rig.ctl(d), &rig.handle(), JoinRequestId(1), since + ms(499));
    assert_eq!(
        front(&rig),
        Some(1),
        "an Allow 499 ms after it showed is refused"
    );
    AppController::allow_join_at(rig.ctl(d), &rig.handle(), JoinRequestId(1), since + ms(500));
    assert_eq!(front(&rig), Some(2), "at 500 ms it is taken");

    // The next request is new on screen: its own delay.
    let next = rig.guard(d).join_front_since().expect("the second shows");
    assert!(next >= since);
    AppController::allow_join_at(rig.ctl(d), &rig.handle(), JoinRequestId(2), next + ms(100));
    assert_eq!(front(&rig), Some(2), "the second waits too");
    // Decline is at once.
    AppController::decline_join(rig.ctl(d), &rig.handle(), JoinRequestId(2));
    assert_eq!(front(&rig), Some(3));

    // The dialog shows Allow disabled during the delay.
    rig.guard(d).set_timing(Timing {
        allow_delay: Duration::from_secs(3600),
        ..Timing::DEFAULT
    });
    assert!(
        !rig.guard(d)
            .join_confirm_vm()
            .expect("the dialog")
            .allow_ready
    );
    rig.guard(d).set_timing(Timing {
        allow_delay: Duration::ZERO,
        ..Timing::DEFAULT
    });
    assert!(
        rig.guard(d)
            .join_confirm_vm()
            .expect("the dialog")
            .allow_ready
    );
}

/// R99: a join request names its vault only by name. It closes (and cancels) the invite sheet
/// only when that sheet was open, for a vault of that name, when the request came; a request of
/// another vault, or one whose sheet was replaced by another vault's, leaves the open sheet and
/// its code alone.
#[test]
fn a_request_closes_only_its_own_invite_sheet() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    let home = rig.core(d).vault().create("Home").expect("create vault");
    load_main(&rig, d);
    let event = |c: &mut Ctl, ev: CoreEvent| {
        let followups = c.handle_event(ev);
        followups.contains(&Followup::CancelInvites)
    };
    let request = |n: u64, vault: &str| CoreEvent::JoinConfirm {
        request: JoinRequestId(n),
        device_name: "Mac B".into(),
        vault_name: vault.into(),
        sas: Sas(111_222),
        relayed: false,
        vault: VaultId([7; 32]),
        peer: PeerId([8; 32]),
    };
    let closed = |n: u64| CoreEvent::JoinConfirmClosed {
        request: JoinRequestId(n),
    };
    let decline = |n: u64| AppController::decline_join(rig.ctl(d), &rig.handle(), JoinRequestId(n));

    // Home's sheet; requests for Work (no sheet of theirs): an answer and a close.
    let code = ready_invite(&rig, d, home);
    event(&mut rig.guard(d), request(1, "Work"));
    decline(1);
    assert!(!event(&mut rig.guard(d), request(2, "Work")));
    assert!(!event(&mut rig.guard(d), closed(2)));
    assert_eq!(
        shown_code(&rig.guard(d)),
        Some(code.clone()),
        "Home's sheet stays"
    );

    // A request that came while Work's sheet showed, whose sheet Home's replaced.
    AppController::close_invite(rig.ctl(d), &rig.handle());
    ready_invite(&rig, d, work);
    event(&mut rig.guard(d), request(3, "Work"));
    event(&mut rig.guard(d), request(4, "Work"));
    AppController::close_invite(rig.ctl(d), &rig.handle());
    let home_code = ready_invite(&rig, d, home);
    decline(3);
    assert!(!event(&mut rig.guard(d), closed(4)));
    assert_eq!(
        shown_code(&rig.guard(d)),
        Some(home_code),
        "the new sheet stays"
    );

    // Its own sheet: the close, and the answer, close it.
    event(&mut rig.guard(d), request(5, "Home"));
    let opened = rig.guard(d).ui.invite.as_ref().map(|s| s.serial);
    assert!(opened.is_some());
    assert!(event(&mut rig.guard(d), closed(5)));
    assert!(
        rig.guard(d).ui.invite.is_none(),
        "a close of its request closes it"
    );
    ready_invite(&rig, d, home);
    event(&mut rig.guard(d), request(6, "Home"));
    decline(6);
    assert!(
        rig.guard(d).ui.invite.is_none(),
        "an answer to its request closes it"
    );
}

/// R104: a prompt (a leave, a delete, a folder delete, a move) goes in front of the other modals
/// but behind the join requests: a request that shows stays in front.
#[test]
fn prompts_go_behind_join_requests() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    let dev = folder("Dev");
    rig.core(d).entry().save(work, &dev).expect("save");
    load_main(&rig, d);
    let mut c = rig.guard(d);
    let followups = c.handle_event(CoreEvent::JoinConfirm {
        request: JoinRequestId(1),
        device_name: "Mac B".into(),
        vault_name: "Work".into(),
        sas: Sas(111_222),
        relayed: false,
        vault: VaultId([7; 32]),
        peer: PeerId([8; 32]),
    });
    drop(followups);
    c.leave_vault_prompt(work);
    c.delete_folder(work, dev.entry_id);
    let kinds: Vec<&str> =
        c.ui.modals
            .iter()
            .map(|m| match m {
                Modal::JoinConfirm { .. } => "request",
                Modal::Confirm {
                    action: ConfirmAction::LeaveVault(_),
                    ..
                } => "leave",
                Modal::Confirm { .. } => "delete folder",
                Modal::Pairing { .. } => "pairing",
            })
            .collect();
    assert_eq!(kinds, ["request", "delete folder", "leave"]);
    assert!(c.join_confirm_vm().is_some(), "the request shows");
    assert_eq!(c.confirm_vm(), None);
}

/// R100: a successful leave makes every vault-list read and every search that started before it
/// stale: delivered after the leave, neither brings the left vault, its sidebar row or its search
/// rows back; fresh reads follow.
#[test]
fn a_leave_fences_older_reads() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    let home = rig.core(d).vault().create("Home").expect("create vault");
    rig.core(d)
        .entry()
        .save(work, &login("Bank", "me"))
        .expect("save");
    rig.core(d)
        .entry()
        .save(home, &login("Bank card", "me"))
        .expect("save");
    load_main(&rig, d);
    assert_eq!(vault_ids(&rig.guard(d)).len(), 2);

    // A search and a vault-list read, read before the leave; their completions wait.
    AppController::set_query(rig.ctl(d), &rig.handle(), "bank".into());
    let search = rig
        .jobs
        .recv_timeout(WAIT)
        .expect("the search's completion");
    AppController::run_followups(rig.ctl(d), &rig.handle(), vec![Followup::ReloadVaults]);
    let vaults = rig
        .jobs
        .recv_timeout(WAIT)
        .expect("the vault read's completion");

    AppController::leave_vault(rig.ctl(d), &rig.handle(), work);
    let left = rig.jobs.recv_timeout(WAIT).expect("the leave's completion");
    left();
    assert_eq!(
        vault_ids(&rig.guard(d)),
        [home],
        "the leave took the vault out"
    );
    search();
    vaults();
    {
        let c = rig.guard(d);
        assert_eq!(
            vault_ids(&c),
            [home],
            "an older vault read does not bring it back"
        );
        assert!(
            c.ui.results.iter().all(|r| r.vault != work),
            "an older search does not bring its rows back"
        );
    }
    // The fresh reads.
    rig.settle_on(
        d,
        |c| c.reads().idle && c.ui.results.len() == 1 && vault_ids(c) == [home],
        WAIT,
    );
    assert!(rig.guard(d).ui.results.iter().all(|r| r.vault == home));
}

/// R106 (m9): a read of Settings → Devices that ends with no result (a panic: only the `finish`
/// of its dispatch runs) says so, instead of "Loading…"; the end of an older read changes
/// nothing. Tested at that level: core has no panic to inject.
#[test]
fn a_devices_read_with_no_result_says_so() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let mut c = rig.guard(d);
    c.ui.settings = Some(SettingsSheet {
        section: SettingsSection::Devices,
        devices: None,
        error: None,
        read: 5,
        general: GeneralState::default(),
        apps: Default::default(),
    });
    assert_eq!(c.settings_vm().expect("Settings").message, "Loading…");
    assert_eq!(c.devices_read_ended(4), []);
    assert_eq!(
        c.settings_vm().expect("Settings").message,
        "Loading…",
        "an older read"
    );
    assert_eq!(c.devices_read_ended(5), []);
    assert_eq!(
        c.settings_vm().expect("Settings").message,
        "Could not load the devices."
    );
}

// ------------------------------------------------------------------ Task 10: "Scan QR"

const CAMERA_OFF: &str = "Camera access is off. Allow it in System Settings → Privacy & Security \
                          → Camera, or paste the code.";
const NO_CAMERA: &str = "No camera found. Paste the code.";
const CAMERA_FAILED: &str = "The camera could not start. Paste the code.";
const CAMERA_ASKING: &str = "Waiting for camera access…";
const CAMERA_RUNNING: &str = "Hold the invite QR code in front of the camera.";

type OnCode = Box<dyn FnOnce(Zeroizing<String>) + Send>;
/// The answer of a macOS camera prompt.
type OnAnswer = Box<dyn FnOnce(bool) + Send>;
/// The end of a capture that stopped without a stop (R115).
type OnEnd = Box<dyn FnOnce() + Send>;

/// R107: the camera of the tests; it never opens a real camera. `start` records the scan and its
/// `on_code` (a test sends a code with it); each handle counts its stop.
#[derive(Default)]
struct FakeCamera {
    /// `None`: authorized.
    access: Mutex<Option<CameraAccess>>,
    start_error: Mutex<Option<StartError>>,
    /// `start` panics.
    panics: AtomicBool,
    /// A code that `start` sends before it returns (it reaches the UI thread before the start's
    /// completion).
    code_at_start: Mutex<Option<String>>,
    starts: Mutex<Vec<(u64, Option<OnCode>)>>,
    ends: Mutex<Vec<(u64, OnEnd)>>,
    asks: Mutex<Vec<OnAnswer>>,
    stops: Arc<AtomicUsize>,
}

impl FakeCamera {
    fn set_access(&self, access: CameraAccess) {
        *self.access.lock().unwrap() = Some(access);
    }

    fn stops(&self) -> usize {
        self.stops.load(Ordering::SeqCst)
    }

    /// The scan numbers that `start` got, in order.
    fn started(&self) -> Vec<u64> {
        self.starts
            .lock()
            .unwrap()
            .iter()
            .map(|(n, _)| *n)
            .collect()
    }

    /// Scan `scan` sees `code` (on the test thread; the controller gets it on its UI thread).
    fn send_code(&self, scan: u64, code: &str) {
        let on_code = self
            .starts
            .lock()
            .unwrap()
            .iter_mut()
            .find(|(n, _)| *n == scan)
            .and_then(|(_, on_code)| on_code.take())
            .expect("a started scan that has sent no code");
        on_code(secret(code));
    }

    /// The capture of scan `scan` ends without a stop (R115: an error, an interruption, a stall).
    fn end(&self, scan: u64) {
        let mut ends = self.ends.lock().unwrap();
        let at = ends
            .iter()
            .position(|(n, _)| *n == scan)
            .expect("a started scan");
        let (_, on_end) = ends.remove(at);
        drop(ends);
        on_end();
    }

    /// The answer of the user to the oldest macOS camera prompt.
    fn answer(&self, granted: bool) {
        let done = self.asks.lock().unwrap().remove(0);
        done(granted);
    }
}

impl ScanCamera for FakeCamera {
    fn access(&self) -> CameraAccess {
        self.access
            .lock()
            .unwrap()
            .unwrap_or(CameraAccess::Authorized)
    }

    fn request_access(&self, done: Box<dyn FnOnce(bool) + Send>) {
        self.asks.lock().unwrap().push(done);
    }

    fn start(&self, scan: u64, on_code: OnCode, on_end: OnEnd) -> Result<ScanHandle, StartError> {
        self.ends.lock().unwrap().push((scan, on_end));
        assert!(
            !self.panics.load(Ordering::SeqCst),
            "the fake camera panics"
        );
        if let Some(e) = *self.start_error.lock().unwrap() {
            return Err(e);
        }
        let on_code = match self.code_at_start.lock().unwrap().take() {
            Some(code) => {
                on_code(secret(&code));
                None
            }
            None => Some(on_code),
        };
        self.starts.lock().unwrap().push((scan, on_code));
        let stops = Arc::clone(&self.stops);
        Ok(ScanHandle::new(move || {
            stops.fetch_add(1, Ordering::SeqCst);
        }))
    }
}

/// Device `d`'s controller gets a fake camera.
fn fake_camera(rig: &TestRig, d: usize) -> Arc<FakeCamera> {
    let camera = Arc::new(FakeCamera::default());
    rig.guard(d)
        .set_camera(Arc::clone(&camera) as Arc<dyn ScanCamera>);
    camera
}

/// Where the scan of `c`'s join sheet is.
fn scan_state(c: &Ctl) -> &'static str {
    match c.ui.join.as_ref().map(|s| &s.scan) {
        None => "no sheet",
        Some(ScanState::Off(None)) => "off",
        Some(ScanState::Off(Some(_))) => "off, with a text",
        Some(ScanState::Asking) => "asking",
        Some(ScanState::Starting(_)) => "starting",
        Some(ScanState::Running(_)) => "running",
    }
}

/// The scan number of `c`'s join sheet (0: none runs).
fn scan_serial(c: &Ctl) -> u64 {
    c.ui.join.as_ref().map_or(0, |s| s.scan_serial)
}

/// Device `d` opens the join sheet and chooses "Scan QR code"; returns the scan's number once
/// its camera runs.
fn start_scan(rig: &TestRig, d: usize) -> u64 {
    rig.guard(d).open_join();
    AppController::scan_join(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| scan_state(c) == "running", WAIT);
    scan_serial(&rig.guard(d))
}

/// R108, R109, R111 (§6, §8: join by scanning the QR code): Mac B scans Mac A's invite. The
/// camera shows (no field, no "Join"); its first code stops the camera, goes into the field (the
/// same `Zeroizing` code as a paste, R97) and starts the join, which reaches Mac A as one request.
/// A second code does nothing. The code is in no `Debug` of the sheet.
#[test]
fn scan_fills_the_field_and_starts_one_join() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let b = rig.add_unlocked("Mac B");
    let camera = fake_camera(&rig, b);
    let code = ready_invite(&rig, a, work);

    let scan = start_scan(&rig, b);
    assert_eq!(camera.started(), [scan]);
    {
        let c = rig.guard(b);
        let vm = c.join_vm().expect("the join sheet");
        assert!(vm.scanning && !vm.can_join && !vm.busy, "{vm:?}");
        assert_eq!(vm.scan_text, CAMERA_RUNNING);
        assert!(c.scan_shows(scan), "its preview frames show");
    }

    camera.send_code(scan, &code);
    let sas = waiting_code(&rig, b);
    let join = {
        let c = rig.guard(b);
        let sheet = c.ui.join.as_ref().expect("the join sheet");
        assert_eq!(
            sheet.code.as_str(),
            code,
            "the scanned code is the field's code"
        );
        assert_eq!(
            sheet.filled, scan,
            "R97: the window writes it into the field"
        );
        assert_eq!(scan_state(&c), "off");
        assert!(
            !c.scan_shows(scan),
            "R109: no frame of the scan shows any more"
        );
        let vm = c.join_vm().expect("the join sheet");
        assert!(!vm.scanning && vm.busy && vm.filled == scan, "{vm:?}");
        assert!(
            !format!("{vm:?}").contains(&code[8..]),
            "R111: no code in a Debug"
        );
        sheet.serial
    };
    assert_eq!(camera.stops(), 1, "R109: the first code stops the camera");

    // A second code of the scan (or a late one) changes nothing: no second join.
    AppController::scan_found(
        rig.ctl(b),
        &rig.handle(),
        scan,
        secret("P2PASS1:SECONDCODE"),
    );
    rig.drain();
    {
        let c = rig.guard(b);
        let sheet = c.ui.join.as_ref().expect("the join sheet");
        assert_eq!((sheet.serial, sheet.code.as_str()), (join, code.as_str()));
        assert_eq!(sheet.stage, JoinStage::Waiting(sas));
    }
    rig.settle_on(a, |c| c.join_confirm_vm().is_some(), WAIT);
    let confirm = rig.guard(a).join_confirm_vm().expect("the join request");
    assert_eq!(confirm.code, sas.to_string(), "both Macs show one code");
    assert_eq!(requests(&rig.guard(a)).len(), 1, "one join");
    assert_eq!(camera.started(), [scan], "one camera start");

    rig.guard(b).cancel_join();
    rig.settle_on(a, |c| c.join_confirm_vm().is_none(), WAIT);
}

/// R109: the camera stops on "Paste code", on Cancel (and Escape and Done: the same close), on a
/// lock and on an event lag (a new session takes the sheet), and at quit (`stop_scan`, as
/// "Paste code"). No frame of the scan shows after it, and a code that its camera still sends
/// does nothing.
#[test]
fn scan_stops_the_camera_on_every_way_out() {
    for way in ["paste", "cancel", "lock", "lag"] {
        let mut rig = TestRig::new();
        let d = add_quiet_unlocked(&mut rig, "Mac B");
        let camera = fake_camera(&rig, d);
        let scan = start_scan(&rig, d);
        match way {
            "paste" => rig.guard(d).stop_scan(),
            "cancel" => rig.guard(d).cancel_join(),
            "lock" => rig.guard(d).lock(),
            _ => drop(rig.guard(d).on_events_lagged()),
        }
        assert_eq!(camera.stops(), 1, "{way}: the camera stops");
        {
            let c = rig.guard(d);
            assert!(!c.scan_shows(scan), "{way}: its frames do not show");
            let sheet = if way == "paste" { "off" } else { "no sheet" };
            assert_eq!(scan_state(&c), sheet, "{way}");
            if way == "paste" {
                let vm = c.join_vm().expect("the sheet");
                assert!(!vm.scanning && vm.scan_text.is_empty(), "{vm:?}");
            }
        }
        camera.send_code(scan, "P2PASS1:LATECODE");
        rig.drain();
        let c = rig.guard(d);
        let joined =
            c.ui.join
                .as_ref()
                .map(|s| (s.stage.clone(), s.code.is_empty()));
        assert!(
            matches!(joined, None | Some((JoinStage::Edit { error: None }, true))),
            "{way}: the late code started nothing"
        );
        assert_eq!(camera.started(), [scan], "{way}");
    }
}

/// R109: a camera that starts after its scan stopped (Paste, Cancel) stops at once; the start of
/// an older scan does not show in a newer one, and its code does nothing there.
#[test]
fn a_late_camera_start_stops_at_once() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    let camera = fake_camera(&rig, d);
    // Cancel before the start's completion runs (the test thread runs it in `settle`).
    rig.guard(d).open_join();
    AppController::scan_join(rig.ctl(d), &rig.handle());
    rig.guard(d).cancel_join();
    rig.settle_on(d, |_| camera.stops() == 1, WAIT);
    assert_eq!(scan_state(&rig.guard(d)), "no sheet");

    // "Paste code", then "Scan QR code" again, before either start's completion runs.
    rig.guard(d).open_join();
    AppController::scan_join(rig.ctl(d), &rig.handle());
    let first = scan_serial(&rig.guard(d));
    rig.guard(d).stop_scan();
    AppController::scan_join(rig.ctl(d), &rig.handle());
    let second = scan_serial(&rig.guard(d));
    rig.settle_on(d, |c| scan_state(c) == "running", WAIT);
    rig.settle_on(d, |_| camera.stops() == 2, WAIT);
    {
        let c = rig.guard(d);
        assert_eq!(scan_serial(&c), second);
        assert!(c.scan_shows(second) && !c.scan_shows(first));
    }
    camera.send_code(first, "P2PASS1:OLDERSCAN");
    rig.drain();
    let c = rig.guard(d);
    assert_eq!(scan_state(&c), "running", "the newer scan goes on");
    let sheet = c.ui.join.as_ref().expect("the join sheet");
    assert!(
        sheet.code.is_empty() && sheet.filled == 0,
        "no join from the older scan"
    );
    assert_eq!(sheet.stage, JoinStage::Edit { error: None });
}

/// R110: the permission before the camera, and the texts (verbatim, no OS text). Denied or
/// restricted: no prompt, no start, the text, and the field stays usable. Not determined: the
/// macOS prompt; a refusal shows the text, a grant starts the camera; an answer for a scan that
/// has gone does nothing. A camera that cannot start: its text. No camera at all: its text.
#[test]
fn scan_permission_and_camera_texts() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    let vm = |rig: &TestRig| rig.guard(d).join_vm().expect("the join sheet");
    let scan = |rig: &TestRig| AppController::scan_join(rig.ctl(d), &rig.handle());

    // No camera set: the app's bridge sets one; without it, there is none.
    rig.guard(d).open_join();
    scan(&rig);
    assert_eq!(
        (vm(&rig).scanning, vm(&rig).scan_text.as_str()),
        (false, NO_CAMERA)
    );
    rig.guard(d).cancel_join();

    let camera = fake_camera(&rig, d);
    for access in [CameraAccess::Denied, CameraAccess::Restricted] {
        camera.set_access(access);
        rig.guard(d).open_join();
        scan(&rig);
        rig.drain();
        let shown = vm(&rig);
        assert!(!shown.scanning && !shown.can_join, "{access:?}: {shown:?}");
        assert_eq!(shown.scan_text, CAMERA_OFF, "{access:?}");
        rig.guard(d).set_join_code(secret("P2PASS1:PASTED"));
        assert!(
            vm(&rig).can_join,
            "{access:?}: the paste field stays usable"
        );
        rig.guard(d).cancel_join();
    }
    assert!(camera.asks.lock().unwrap().is_empty() && camera.started().is_empty());

    camera.set_access(CameraAccess::NotDetermined);
    rig.guard(d).open_join();
    scan(&rig);
    assert_eq!(
        (vm(&rig).scanning, vm(&rig).scan_text.as_str()),
        (true, CAMERA_ASKING)
    );
    camera.answer(false);
    rig.drain();
    assert_eq!(
        (vm(&rig).scanning, vm(&rig).scan_text.as_str()),
        (false, CAMERA_OFF)
    );
    scan(&rig);
    camera.answer(true);
    rig.settle_on(d, |c| scan_state(c) == "running", WAIT);
    rig.guard(d).stop_scan();
    // An answer that comes after "Paste code" starts nothing.
    scan(&rig);
    rig.guard(d).stop_scan();
    camera.answer(true);
    rig.drain();
    assert_eq!(scan_state(&rig.guard(d)), "off");
    assert_eq!(camera.started().len(), 1);
    rig.guard(d).cancel_join();

    camera.set_access(CameraAccess::Authorized);
    for (error, text) in [
        (StartError::NoCamera, NO_CAMERA),
        (StartError::Failed, CAMERA_FAILED),
        (StartError::Denied, CAMERA_OFF),
    ] {
        *camera.start_error.lock().unwrap() = Some(error);
        rig.guard(d).open_join();
        scan(&rig);
        rig.settle_on(d, |c| scan_state(c) == "off, with a text", WAIT);
        let shown = vm(&rig);
        assert_eq!((shown.scanning, shown.scan_text.as_str()), (false, text));
        rig.guard(d).cancel_join();
    }
}

/// R108: the camera can see a code before its start's completion reaches the UI thread: the code
/// still counts (it fills the field and starts the join), and the camera then stops at once.
#[test]
fn a_code_before_the_start_completion_counts() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    let camera = fake_camera(&rig, d);
    *camera.code_at_start.lock().unwrap() = Some("P2PASS1:EARLYCODE".into());
    rig.guard(d).open_join();
    AppController::scan_join(rig.ctl(d), &rig.handle());
    let scan = scan_serial(&rig.guard(d));
    // Not an invite core can read: the join ends with its text.
    rig.settle_on(d, |c| join_error(c) == Some(NOT_INVITE), WAIT);
    rig.settle_on(d, |_| camera.stops() == 1, WAIT);
    let c = rig.guard(d);
    let sheet = c.ui.join.as_ref().expect("the join sheet");
    assert_eq!(
        (sheet.code.as_str(), sheet.filled),
        ("P2PASS1:EARLYCODE", scan)
    );
    assert_eq!(scan_state(&c), "off");
}

/// R22 shape: a camera start that panics leaves no "Starting the camera…": the start failure
/// shows, with the toast of a panic.
#[test]
fn a_panicking_camera_start_shows_the_failure() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    let camera = fake_camera(&rig, d);
    camera.panics.store(true, Ordering::SeqCst);
    rig.guard(d).open_join();
    AppController::scan_join(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| c.ui.toast.is_some(), WAIT);
    let c = rig.guard(d);
    assert_eq!(c.ui.toast.as_deref(), Some(PANIC_TOAST));
    let vm = c.join_vm().expect("the join sheet");
    assert_eq!((vm.scanning, vm.scan_text.as_str()), (false, CAMERA_FAILED));
}

/// R115: a capture that ends without a stop (a runtime error, an interruption, a stall, a panic in
/// the delegate) shows "The camera could not start. Paste the code.", stops the camera and drops
/// the scan's later frames; an end of a scan that already stopped does nothing. A camera that sends
/// no first frame is a start failure (the platform scanner's `Failed`), with the same text.
#[test]
fn a_capture_end_shows_the_failure_text() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac B");
    let camera = fake_camera(&rig, d);
    let scan = start_scan(&rig, d);
    camera.end(scan);
    rig.drain();
    {
        let c = rig.guard(d);
        let vm = c.join_vm().expect("the join sheet");
        assert_eq!((vm.scanning, vm.scan_text.as_str()), (false, CAMERA_FAILED));
        assert!(!c.scan_shows(scan), "the scan's later frames are dropped");
    }
    assert_eq!(camera.stops(), 1, "the camera stops");

    // An end after "Paste code" changes nothing.
    AppController::scan_join(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| scan_state(c) == "running", WAIT);
    let second = scan_serial(&rig.guard(d));
    rig.guard(d).stop_scan();
    camera.end(second);
    rig.drain();
    assert_eq!(scan_state(&rig.guard(d)), "off");

    // No first frame: the platform scanner's start fails.
    *camera.start_error.lock().unwrap() = Some(StartError::Failed);
    AppController::scan_join(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| scan_state(c) == "off, with a text", WAIT);
    let vm = rig.guard(d).join_vm().expect("the join sheet");
    assert_eq!((vm.scanning, vm.scan_text.as_str()), (false, CAMERA_FAILED));
}

/// R119: a camera start that succeeded, whose UI completion is queued but has not run, stops when
/// the scan leaves "Starting" (a new session, an event lag, "Paste code", Cancel): the stop does
/// not wait for that completion, which then finds nothing to do. A code its camera sends after
/// that changes nothing.
#[test]
fn a_started_camera_in_a_queued_completion_stops() {
    for way in ["lock", "lag", "paste", "cancel"] {
        let mut rig = TestRig::new();
        let d = add_quiet_unlocked(&mut rig, "Mac B");
        let camera = fake_camera(&rig, d);
        rig.guard(d).open_join();
        AppController::scan_join(rig.ctl(d), &rig.handle());
        let scan = scan_serial(&rig.guard(d));
        // The start's completion, posted once the camera started: held, not run.
        let completion = rig.jobs.recv_timeout(WAIT).expect("the start's completion");
        assert_eq!(camera.started(), [scan], "{way}");
        assert_eq!(scan_state(&rig.guard(d)), "starting", "{way}");
        match way {
            "lock" => rig.guard(d).lock(),
            "lag" => drop(rig.guard(d).on_events_lagged()),
            "paste" => rig.guard(d).stop_scan(),
            _ => rig.guard(d).cancel_join(),
        }
        assert_eq!(
            camera.stops(),
            1,
            "{way}: the started camera stops without its queued completion"
        );
        completion();
        camera.send_code(scan, "P2PASS1:LATECODE");
        rig.drain();
        let c = rig.guard(d);
        assert!(!c.scan_shows(scan), "{way}");
        assert!(
            c.ui.join
                .as_ref()
                .is_none_or(|s| s.code.is_empty() && !matches!(s.scan, ScanState::Running(_))),
            "{way}: the late completion and code change nothing"
        );
        assert_eq!(camera.stops(), 1, "{way}: one stop");
    }
}

// ------------------------------------------------- Task 11: auto-lock, sleep, Settings → General

/// The texts of Settings → General (R124, R125).
const SAVE_FAILED: &str = "Could not save the setting. Try again.";
const CHANGE_FAILED: &str = "Could not change the master password. Try again.";
const CHANGED: &str = "The master password was changed.";
const NEW_PASSWORD: &str = "a new master password";

/// Settings → General as the window shows it.
fn general(c: &Ctl) -> GeneralVm {
    c.settings_vm().expect("Settings").general
}

/// The labels of the auto-lock picker and the one it shows.
fn picker(c: &Ctl) -> (Vec<String>, Option<String>) {
    let g = general(c);
    let shown = g.chosen.map(|i| g.choices[i].label.clone());
    (g.choices.into_iter().map(|c| c.label).collect(), shown)
}

/// A new device, set up with `PASSWORD`, settled on the main window.
fn add_settled_unlocked(rig: &mut TestRig, name: &str) -> usize {
    rig.add_unlocked(name)
}

/// The idle check of device `d` with `idle_secs` of idle time (the 15 s tick, R121): it decides at
/// once with the cached minutes. True when it locked.
fn tick(rig: &TestRig, d: usize, idle_secs: u64) -> bool {
    AppController::on_idle_tick(rig.ctl(d), idle_secs)
}

/// Sets `minutes` on device `d` through the picker of Settings → General (the sheet opens and
/// closes again): a set writes the store, and its completion the cache.
fn set_minutes(rig: &TestRig, d: usize, minutes: u32) {
    open_general(rig, d);
    AppController::set_auto_lock(rig.ctl(d), &rig.handle(), minutes);
    rig.settle_on(d, |c| !c.auto_lock_saving(), WAIT);
    assert_eq!(
        rig.core(d).settings().auto_lock_minutes().unwrap(),
        minutes,
        "the store"
    );
    assert_eq!(rig.guard(d).auto_lock_minutes(), minutes, "the cache");
    rig.guard(d).close_settings();
}

/// Settings opened on device `d`, on its "General" section, with the picker's read ended (R130:
/// the sheet reads the stored minutes when it opens).
fn open_general(rig: &TestRig, d: usize) {
    AppController::open_settings(rig.ctl(d), &rig.handle());
    let vm = rig.guard(d).settings_vm().expect("Settings opens");
    assert_eq!(vm.sections[vm.section], "General");
    rig.settle_on(d, |c| general(c).chosen.is_some(), WAIT);
}

/// The change of the master password of device `d`, from its three fields.
fn change_master(rig: &TestRig, d: usize, old: &str, new: &str, confirm: &str) {
    AppController::change_password(
        rig.ctl(d),
        &rig.handle(),
        secret(old),
        secret(new),
        secret(confirm),
    );
}

/// Locks device `d`, waits for the lock screen, and unlocks it with `password`.
fn relock_and_unlock(rig: &TestRig, d: usize, password: &str) {
    rig.guard(d).lock();
    let locked = rig.guard(d).epoch();
    rig.settle_on(d, |c| c.epoch() != locked, WAIT);
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(password));
    rig.settle_on(d, |c| !c.ui.busy, SLOW);
}

/// Unlocks device `d` through its lock screen, with `password`, and waits for page Main (R135: an
/// unlock that the window did not start meets the lock fence after a lock of the window).
fn ui_unlock(rig: &TestRig, d: usize, password: &str) {
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(password));
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
}

#[test]
fn should_lock_table() {
    assert!(!should_lock(899, 15));
    assert!(should_lock(900, 15));
    assert!(!should_lock(u64::MAX, 0));
    assert!(!should_lock(59, 1));
    assert!(should_lock(60, 1));
    assert!(!should_lock(86_399, 1440));
    assert!(should_lock(u64::MAX, 1440));
}

/// C6: the footer line of the main window says the default auto-lock.
#[test]
fn auto_lock_line_shows_the_default() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    assert_eq!(vm(&rig.guard(d)).auto_lock_line, "Auto-lock after 15 min");
}

/// C6: the footer line follows a set of the auto-lock minutes.
#[test]
fn auto_lock_line_follows_a_set() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    set_minutes(&rig, d, 1);
    assert_eq!(vm(&rig.guard(d)).auto_lock_line, "Auto-lock after 1 min");
    set_minutes(&rig, d, 60);
    assert_eq!(vm(&rig.guard(d)).auto_lock_line, "Auto-lock after 60 min");
}

/// C6: Never says the auto-lock is off.
#[test]
fn auto_lock_line_says_off_for_never() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    set_minutes(&rig, d, 0);
    assert_eq!(vm(&rig.guard(d)).auto_lock_line, "Auto-lock off");
}

/// R124, R130: a pick goes to the store, and the picker shows what is stored; it is still there
/// after a lock and an unlock; one set runs at a time; the check uses the cached minutes (a set
/// writes them); Never turns the idle lock off.
#[test]
fn auto_lock_setting_persists() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    open_general(&rig, d);
    let labels = |extra: &[&str]| -> Vec<String> {
        let mut out: Vec<String> = ["1 minute", "5 minutes"]
            .iter()
            .chain(extra)
            .chain(&["15 minutes", "30 minutes", "60 minutes", "Never"])
            .map(|l| (*l).to_owned())
            .collect();
        out.dedup();
        out
    };
    assert_eq!(
        picker(&rig.guard(d)),
        (labels(&[]), Some("15 minutes".into())),
        "the core default"
    );

    AppController::set_auto_lock(rig.ctl(d), &rig.handle(), 5);
    assert!(rig.guard(d).auto_lock_saving(), "the set runs");
    assert!(general(&rig.guard(d)).saving, "the picker is disabled");
    // One set at a time: a pick while it runs is refused.
    AppController::set_auto_lock(rig.ctl(d), &rig.handle(), 30);
    rig.settle_on(d, |c| !c.auto_lock_saving(), WAIT);
    rig.drain();
    assert_eq!(rig.core(d).settings().auto_lock_minutes().unwrap(), 5);
    assert_eq!(
        picker(&rig.guard(d)),
        (labels(&[]), Some("5 minutes".into()))
    );

    // After a lock and an unlock the sheet reads the stored value again.
    relock_and_unlock(&rig, d, PASSWORD);
    rig.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
    open_general(&rig, d);
    assert_eq!(picker(&rig.guard(d)).1.as_deref(), Some("5 minutes"));
    rig.guard(d).close_settings();
    assert!(!tick(&rig, d, 299));
    assert_eq!(rig.guard(d).ui.page, Page::Main);
    let before = rig.guard(d).epoch();
    assert!(tick(&rig, d, 300));
    assert_eq!(rig.guard(d).ui.page, Page::Lock, "5 minutes idle locks");
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);

    // Never: no idle lock at all. (The lock's session, then its `Locked` event's.)
    rig.settle_on(d, |c| c.epoch() == Epoch(before.0 + 2), WAIT);
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
    open_general(&rig, d);
    AppController::set_auto_lock(rig.ctl(d), &rig.handle(), 0);
    rig.settle_on(d, |c| !c.auto_lock_saving(), WAIT);
    rig.drain();
    assert_eq!(rig.core(d).settings().auto_lock_minutes().unwrap(), 0);
    assert_eq!(picker(&rig.guard(d)).1.as_deref(), Some("Never"));
    assert!(!tick(&rig, d, u64::MAX));
    assert_eq!(rig.guard(d).ui.page, Page::Main, "Never");
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
}

/// R124: a stored value outside the list is one more choice, so the picker shows what is stored;
/// a failed set says so and the picker keeps the stored value; the next set clears the message.
#[test]
fn auto_lock_picker_shows_the_stored_value() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    rig.core(d).settings().set_auto_lock_minutes(10).unwrap();
    open_general(&rig, d);
    let ten: Vec<String> = [
        "1 minute",
        "5 minutes",
        "10 minutes",
        "15 minutes",
        "30 minutes",
        "60 minutes",
        "Never",
    ]
    .map(String::from)
    .to_vec();
    assert_eq!(
        picker(&rig.guard(d)),
        (ten.clone(), Some("10 minutes".into()))
    );
    assert_eq!(general(&rig.guard(d)).choices[2].minutes, 10);

    // Core refuses more than a day: the message, and the stored value stays chosen.
    AppController::set_auto_lock(rig.ctl(d), &rig.handle(), 1441);
    rig.settle_on(d, |c| !c.auto_lock_saving(), WAIT);
    rig.drain();
    assert_eq!(general(&rig.guard(d)).save_error, SAVE_FAILED);
    assert_eq!(picker(&rig.guard(d)), (ten, Some("10 minutes".into())));
    assert_eq!(rig.core(d).settings().auto_lock_minutes().unwrap(), 10);
    assert_eq!(
        rig.guard(d).auto_lock_minutes(),
        10,
        "the cache: the stored value, not the pick"
    );

    AppController::set_auto_lock(rig.ctl(d), &rig.handle(), 60);
    assert_eq!(
        general(&rig.guard(d)).save_error,
        "",
        "a new pick clears it"
    );
    rig.settle_on(d, |c| !c.auto_lock_saving(), WAIT);
    rig.drain();
    assert_eq!(picker(&rig.guard(d)).1.as_deref(), Some("60 minutes"));
    assert_eq!(
        picker(&rig.guard(d)).0.len(),
        6,
        "10 is no longer stored: no extra choice"
    );
}

/// R130: a stored value that does not read (`Err(Storage)`) gives the core default, 15 minutes: in
/// the cache of the idle check (the start read) and in the picker (the sheet's read). The cache
/// starts at 1 minute, so the 15 is the default and not a value that stayed. The sheet's read does
/// not write the cache (fix round 4). No event pump: the start read's completion is the next one.
#[test]
fn auto_lock_read_error_gives_15_minutes() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    rig.core(d).settings().set_auto_lock_minutes(1).unwrap();
    read_keep_running(&rig, d);
    assert_eq!(rig.guard(d).auto_lock_minutes(), 1, "not the default");
    let mut store = Store::open(&rig.db_path(d)).expect("open the store");
    store
        .tx(|tx| Store::set_setting(tx, "auto_lock_minutes", "soon"))
        .expect("write a malformed value");
    assert!(rig.core(d).settings().auto_lock_minutes().is_err());
    // The start read (at the next start of p2pass), held back until the sheet's read has ended.
    AppController::start_settings_read(rig.ctl(d), &rig.handle());
    let start = hold_next_completion(&rig);
    open_general(&rig, d);
    assert_eq!(picker(&rig.guard(d)).1.as_deref(), Some("15 minutes"));
    rig.guard(d).close_settings();
    assert_eq!(
        rig.guard(d).auto_lock_minutes(),
        1,
        "the sheet's read does not write the cache"
    );
    start();
    assert_eq!(rig.guard(d).auto_lock_minutes(), 15, "the default");
    assert!(!tick(&rig, d, 899));
    assert_eq!(rig.guard(d).ui.page, Page::Main);
    assert!(tick(&rig, d, 900));
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
}

/// The idle check's clock of device `d` moves on by `secs` (no check runs meanwhile).
fn wait_secs(rig: &TestRig, d: usize, secs: u64) {
    rig.guard(d).advance_clock(Duration::from_secs(secs));
}

/// A device unlocked through its `Unlocked` event (the observation record is seeded then) with an
/// auto-lock of 5 minutes in its cache.
fn five_minute_device(rig: &mut TestRig) -> usize {
    let d = add_settled_unlocked(rig, "Mac A");
    set_minutes(rig, d, 5);
    d
}

/// The same with an auto-lock of 1 minute.
fn one_minute_device(rig: &mut TestRig) -> usize {
    let d = add_settled_unlocked(rig, "Mac A");
    set_minutes(rig, d, 1);
    d
}

fn page(rig: &TestRig, d: usize) -> Page {
    rig.guard(d).ui.page
}

/// The cache of the auto-lock minutes: 15 (the default) before the start read, then the stored
/// value; a store write that no read saw does not count; a lock keeps it. Only the start read and
/// a set write it (fix round 4): the Settings sheet's read fills only the picker (the store changes
/// only through a set; this test writes it directly).
#[test]
fn the_idle_check_uses_the_cached_minutes() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    rig.core(d).settings().set_auto_lock_minutes(1).unwrap();
    assert_eq!(rig.guard(d).auto_lock_minutes(), 15, "the default");
    assert!(!tick(&rig, d, 60), "15 minutes until the start read");

    AppController::start_settings_read(rig.ctl(d), &rig.handle());
    rig.settle_on(d, AppController::keep_running_known, WAIT);
    assert_eq!(rig.guard(d).auto_lock_minutes(), 1, "the start read");
    assert!(!tick(&rig, d, 59));
    let epoch = rig.guard(d).epoch();
    assert!(tick(&rig, d, 60), "1 minute");

    // A lock keeps the cache; a store write that no read saw does not count. (The lock's session,
    // then its `Locked` event's.)
    rig.settle_on(d, |c| c.epoch() == Epoch(epoch.0 + 2), WAIT);
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).auto_lock_minutes(), 1);
    rig.core(d).settings().set_auto_lock_minutes(0).unwrap();
    let epoch = rig.guard(d).epoch();
    assert!(tick(&rig, d, 60), "the cache still says 1 minute");

    // The sheet's read fills only the picker; then a set of the picker.
    rig.settle_on(d, |c| c.epoch() == Epoch(epoch.0 + 2), WAIT);
    ui_unlock(&rig, d, PASSWORD);
    open_general(&rig, d);
    assert_eq!(picker(&rig.guard(d)).1.as_deref(), Some("Never"));
    assert_eq!(
        rig.guard(d).auto_lock_minutes(),
        1,
        "the sheet's read does not write the cache"
    );
    AppController::set_auto_lock(rig.ctl(d), &rig.handle(), 5);
    rig.settle_on(d, |c| !c.auto_lock_saving(), WAIT);
    assert_eq!(rig.guard(d).auto_lock_minutes(), 5, "the set");
    rig.guard(d).close_settings();
    assert!(!tick(&rig, d, 299));
    assert!(tick(&rig, d, 300));
}

/// `minutes` in the store of device `d`, and its start read, settled: the cache has them.
fn start_read_of(rig: &TestRig, d: usize, minutes: u32) {
    rig.core(d)
        .settings()
        .set_auto_lock_minutes(minutes)
        .unwrap();
    read_keep_running(rig, d);
    assert_eq!(rig.guard(d).auto_lock_minutes(), minutes, "the start read");
}

/// Codex Important 1 (fix round 4): an old read of the Settings sheet (it read Never) that ends
/// after a newer set of 1 minute leaves the cache at 1 minute; the idle check locks at 60 s. The
/// sheet's first opening is held back (its three reads: the devices, the auto-lock, Touch ID), the
/// sheet closes and opens again, its read ends, a set of 1 minute ends, and then the held
/// completions run (in any order). No event pump: only the controller's completions are posted.
#[test]
fn an_old_sheet_read_that_ends_after_a_set_leaves_the_cache() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    start_read_of(&rig, d, 0);
    AppController::open_settings(rig.ctl(d), &rig.handle());
    let old: Vec<Job> = (0..3).map(|_| hold_next_completion(&rig)).collect();
    rig.guard(d).close_settings();
    open_general(&rig, d);
    assert_eq!(picker(&rig.guard(d)).1.as_deref(), Some("Never"));
    AppController::set_auto_lock(rig.ctl(d), &rig.handle(), 1);
    rig.settle_on(d, |c| !c.auto_lock_saving(), WAIT);
    assert_eq!(rig.guard(d).auto_lock_minutes(), 1, "the set");

    for job in old {
        job();
    }
    assert_eq!(
        rig.guard(d).auto_lock_minutes(),
        1,
        "the old read of Never does not write the cache"
    );
    assert_eq!(picker(&rig.guard(d)).1.as_deref(), Some("1 minute"));
    rig.guard(d).close_settings();
    assert!(!tick(&rig, d, 59));
    assert!(tick(&rig, d, 60), "1 minute");
    assert_eq!(page(&rig, d), Page::Lock);
}

/// Fix round 4: the start read writes the cache only while no set has started since the app
/// start. A start read that read Never and ends after a set of 1 minute is ignored.
#[test]
fn a_start_read_that_ends_after_a_set_is_ignored() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    rig.core(d).settings().set_auto_lock_minutes(0).unwrap();
    AppController::start_settings_read(rig.ctl(d), &rig.handle());
    let start = hold_next_completion(&rig);
    open_general(&rig, d);
    AppController::set_auto_lock(rig.ctl(d), &rig.handle(), 1);
    rig.settle_on(d, |c| !c.auto_lock_saving(), WAIT);
    assert_eq!(rig.guard(d).auto_lock_minutes(), 1, "the set");

    start();
    assert!(rig.guard(d).keep_running_known(), "the start read ended");
    assert_eq!(
        rig.guard(d).auto_lock_minutes(),
        1,
        "the start read of Never is ignored"
    );
    rig.guard(d).close_settings();
    assert!(!tick(&rig, d, 59));
    assert!(tick(&rig, d, 60), "1 minute");
}

/// Runs `sql` on the store of device `d` (a second connection; triggers, a malformed value).
fn store_sql(rig: &TestRig, d: usize, sql: &str) {
    let mut store = Store::open(&rig.db_path(d)).expect("open the store");
    store
        .tx(|tx| {
            tx.execute_batch(sql)?;
            Ok(())
        })
        .expect("run the SQL");
}

/// The store of device `d` refuses each write of the auto-lock minutes.
fn refuse_auto_lock_writes(rig: &TestRig, d: usize) {
    store_sql(
        rig,
        d,
        "CREATE TRIGGER refuse_auto_lock BEFORE INSERT ON settings \
         WHEN NEW.key = 'auto_lock_minutes' \
         BEGIN SELECT RAISE(ABORT, 'refused by the test'); END;",
    );
}

/// A pick of `minutes` on device `d` (with the event pump) that a lock overtakes: ⌘L runs before
/// the set's completion, so only its `finish` runs (its `apply` is stale). Returns when the set
/// has ended and the lock's `Locked` event has come (the lock's session, then the event's).
fn set_overtaken_by_a_lock(rig: &TestRig, d: usize, minutes: u32) {
    let epoch = rig.guard(d).epoch();
    AppController::set_auto_lock(rig.ctl(d), &rig.handle(), minutes);
    assert!(rig.guard(d).auto_lock_saving(), "the set runs");
    rig.guard(d).lock();
    rig.settle_on(
        d,
        |c| !c.auto_lock_saving() && c.epoch() == Epoch(epoch.0 + 2),
        WAIT,
    );
    assert_eq!(page(rig, d), Page::Lock);
}

/// Codex Important 2 (fix round 4): a set that a lock overtakes, whose write succeeds and whose
/// read-back fails, caches the value written (its `finish`, in any session), not the old Never.
/// After the unlock the idle check locks at 60 s.
#[test]
fn a_set_overtaken_by_a_lock_with_a_read_back_error_caches_the_value_written() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    start_read_of(&rig, d, 0);
    open_general(&rig, d);
    // The write succeeds; the value then reads back as malformed.
    store_sql(
        &rig,
        d,
        "CREATE TRIGGER spoil_auto_lock_insert AFTER INSERT ON settings \
         WHEN NEW.key = 'auto_lock_minutes' AND NEW.value <> 'soon' \
         BEGIN UPDATE settings SET value = 'soon' WHERE key = NEW.key; END; \
         CREATE TRIGGER spoil_auto_lock_update AFTER UPDATE ON settings \
         WHEN NEW.key = 'auto_lock_minutes' AND NEW.value <> 'soon' \
         BEGIN UPDATE settings SET value = 'soon' WHERE key = NEW.key; END;",
    );
    set_overtaken_by_a_lock(&rig, d, 1);
    assert!(
        rig.core(d).settings().auto_lock_minutes().is_err(),
        "the read-back fails"
    );
    assert_eq!(rig.guard(d).auto_lock_minutes(), 1, "the value written");

    ui_unlock(&rig, d, PASSWORD);
    assert!(!tick(&rig, d, 59));
    assert!(tick(&rig, d, 60), "1 minute");
}

/// Fix round 4: a set that a lock overtakes, whose write and read-back both fail, caches the
/// default, 15 minutes (with a stderr line), not the old Never.
#[test]
fn a_set_overtaken_by_a_lock_with_two_errors_caches_15_minutes() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    start_read_of(&rig, d, 0);
    open_general(&rig, d);
    store_sql(
        &rig,
        d,
        "UPDATE settings SET value = 'soon' WHERE key = 'auto_lock_minutes';",
    );
    refuse_auto_lock_writes(&rig, d);
    assert!(rig.core(d).settings().auto_lock_minutes().is_err());
    set_overtaken_by_a_lock(&rig, d, 1);
    assert!(
        rig.core(d).settings().auto_lock_minutes().is_err(),
        "nothing was written"
    );
    assert_eq!(rig.guard(d).auto_lock_minutes(), 15, "the default");

    ui_unlock(&rig, d, PASSWORD);
    assert!(!tick(&rig, d, 899));
    assert!(tick(&rig, d, 900), "15 minutes");
}

/// Fix round 4: a set that a lock overtakes, whose write fails and whose read-back succeeds,
/// caches the stored value (read back), not the pick. The cache starts at the default (no start
/// read), so each of the three possible values differs: 15 (left as it was), 1 (the pick), 10
/// (the stored value).
#[test]
fn a_set_overtaken_by_a_lock_with_a_write_error_caches_the_stored_value() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    rig.core(d).settings().set_auto_lock_minutes(10).unwrap();
    open_general(&rig, d);
    assert_eq!(rig.guard(d).auto_lock_minutes(), 15, "no start read yet");
    refuse_auto_lock_writes(&rig, d);
    set_overtaken_by_a_lock(&rig, d, 1);
    assert_eq!(rig.core(d).settings().auto_lock_minutes().unwrap(), 10);
    assert_eq!(rig.guard(d).auto_lock_minutes(), 10, "the stored value");
}

/// A missed interval (App Nap, a busy main thread): the first check after the unlock comes 310 s
/// late with 3 s of idle time. The unlock seeded the record (its time, idle 0), so the longest idle
/// stretch that can have ended in between is 307 s: it locks.
#[test]
fn a_delayed_first_check_after_the_unlock_locks() {
    let mut rig = TestRig::new();
    let d = five_minute_device(&mut rig);
    wait_secs(&rig, d, 310);
    assert!(tick(&rig, d, 3));
    assert_eq!(page(&rig, d), Page::Lock);
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
}

/// A long locked interval (no check counts while locked; the lock clears the record), then an
/// unlock and a check at once: no lock.
#[test]
fn a_long_locked_interval_then_an_unlock_does_not_lock() {
    let mut rig = TestRig::new();
    let d = five_minute_device(&mut rig);
    assert!(!tick(&rig, d, 0));
    let epoch = rig.guard(d).epoch();
    rig.guard(d).lock();
    // The lock's session, then its `Locked` event's.
    rig.settle_on(d, |c| c.epoch() == Epoch(epoch.0 + 2), WAIT);
    wait_secs(&rig, d, 3_600);
    ui_unlock(&rig, d, PASSWORD);
    assert!(!tick(&rig, d, 0), "no idle stretch since the unlock");
    assert_eq!(page(&rig, d), Page::Main);
}

/// R14: an event lag while unlocked starts a new session but keeps the record. The missed interval
/// ends before the lag; the check after the lag still finds it (a lag that cleared or re-seeded the
/// record would hide it).
#[test]
fn an_event_lag_while_unlocked_keeps_the_record() {
    let mut rig = TestRig::new();
    let d = five_minute_device(&mut rig);
    assert!(!tick(&rig, d, 0));
    wait_secs(&rig, d, 310);
    let epoch = rig.guard(d).epoch();
    let followups = rig.guard(d).on_events_lagged();
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    assert_ne!(rig.guard(d).epoch(), epoch, "a new session");
    assert_eq!(page(&rig, d), Page::Main);
    assert!(tick(&rig, d, 3));
    assert_eq!(page(&rig, d), Page::Lock);
}

/// Slow checks, each gap below 5 minutes: idle 240 s at one check, then input at 470 s and a check
/// at 480 s with idle 10 s. The stretch from 0 to 470 s reached 5 minutes between the checks
/// (240 + 240 - 10 = 470 s): it locks.
#[test]
fn slow_checks_lock_when_the_idle_time_reached_the_limit_between_them() {
    let mut rig = TestRig::new();
    let d = five_minute_device(&mut rig);
    assert!(!tick(&rig, d, 0));
    wait_secs(&rig, d, 240);
    assert!(!tick(&rig, d, 240), "240 s is below 5 minutes");
    wait_secs(&rig, d, 240);
    assert!(tick(&rig, d, 10));
    assert_eq!(page(&rig, d), Page::Lock);
}

/// On-time checks (every 15 s) with real input never lock, however long they run.
#[test]
fn on_time_checks_with_input_never_lock() {
    let mut rig = TestRig::new();
    let d = five_minute_device(&mut rig);
    // Input every 105 s: idle 0, 15, …, 90, then 0 again.
    for n in 0..80u64 {
        assert!(!tick(&rig, d, (n % 7) * 15));
        wait_secs(&rig, d, 15);
    }
    assert_eq!(page(&rig, d), Page::Main);
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
}

/// The limit of an on-time check: idle 46 s at one check, then work, and the next check 15 s
/// later sees 0 s. The checks came on time, so only the idle time counts: no lock (the loose upper
/// bound 46 + 15 - 0 = 61 s must not lock an active user).
#[test]
fn on_time_checks_at_the_limit_do_not_lock_an_active_user() {
    let mut rig = TestRig::new();
    let d = one_minute_device(&mut rig);
    tick(&rig, d, 46);
    wait_secs(&rig, d, 15);
    tick(&rig, d, 0);
    assert_eq!(page(&rig, d), Page::Main);
}

/// A gap of 29 s is still an on-time check (below 2 × 15 s): no missed term.
#[test]
fn a_gap_below_two_checks_uses_no_missed_term() {
    let mut rig = TestRig::new();
    let d = one_minute_device(&mut rig);
    tick(&rig, d, 46);
    wait_secs(&rig, d, 29);
    tick(&rig, d, 0);
    assert_eq!(page(&rig, d), Page::Main);
}

/// A gap of 30 s or more is a missed check: the missed term counts, and 46 + 30 - 0 = 76 s locks.
#[test]
fn a_missed_check_with_the_stretch_at_the_limit_locks() {
    let mut rig = TestRig::new();
    let d = one_minute_device(&mut rig);
    tick(&rig, d, 46);
    wait_secs(&rig, d, 30);
    tick(&rig, d, 0);
    assert_eq!(page(&rig, d), Page::Lock);
}

/// An infinite idle time (`u64::MAX`, `platform::idle`) with Never, then a missed check: the sums
/// saturate, nothing panics, nothing locks.
#[test]
fn an_infinite_idle_time_with_never_does_not_overflow() {
    let mut rig = TestRig::new();
    let d = one_minute_device(&mut rig);
    set_minutes(&rig, d, 0);
    tick(&rig, d, u64::MAX);
    wait_secs(&rig, d, 3_600);
    tick(&rig, d, 0);
    wait_secs(&rig, d, 15);
    tick(&rig, d, u64::MAX);
    assert_eq!(page(&rig, d), Page::Main);
}

/// Never (0 minutes): no gap and no idle time locks.
#[test]
fn auto_lock_off_never_locks_after_a_gap() {
    let mut rig = TestRig::new();
    let d = five_minute_device(&mut rig);
    set_minutes(&rig, d, 0);
    wait_secs(&rig, d, 86_400);
    assert!(!tick(&rig, d, 3));
    wait_secs(&rig, d, 86_400);
    assert!(!tick(&rig, d, 86_400));
    assert_eq!(page(&rig, d), Page::Main);
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
}

/// A modal panel (open, save) holds the checks back while the user works in it: when it closes,
/// the record starts again from now (`modal_panel_closed`), so the panel's time does not lock. A
/// later late check still locks.
#[test]
fn a_modal_panel_does_not_count_as_a_missed_interval() {
    let mut rig = TestRig::new();
    let d = five_minute_device(&mut rig);
    assert!(!tick(&rig, d, 0), "the check before the panel opens");
    wait_secs(&rig, d, 400);
    rig.guard(d).modal_panel_closed(2);
    wait_secs(&rig, d, 15);
    assert!(!tick(&rig, d, 17), "the panel's 400 s do not count");
    wait_secs(&rig, d, 310);
    assert!(tick(&rig, d, 3), "a later missed interval locks");
    assert_eq!(page(&rig, d), Page::Lock);
}

/// An interval that expired before a panel opens: the check before the panel (the bridge runs it
/// first) locks, so no panel opens, and its re-seed cannot hide the interval.
#[test]
fn an_interval_that_expired_before_a_panel_locks_at_its_open() {
    let mut rig = TestRig::new();
    let d = five_minute_device(&mut rig);
    assert!(!tick(&rig, d, 0));
    wait_secs(&rig, d, 310);
    assert!(
        tick(&rig, d, 3),
        "the check before the panel locks: no panel"
    );
    assert_eq!(page(&rig, d), Page::Lock);
    rig.guard(d).modal_panel_closed(3);
    assert_eq!(page(&rig, d), Page::Lock);
}

/// An explicit show of the window (the icon, an activation) runs the idle check first: when it
/// locks, the window shows the lock screen; else the main window.
#[test]
fn an_explicit_show_runs_the_idle_check_first() {
    let mut rig = TestRig::new();
    let d = five_minute_device(&mut rig);
    let shown = |rig: &TestRig, idle_secs: u64| -> Page {
        let seen = Arc::new(Mutex::new(None));
        let ctl = Arc::clone(rig.ctl(d));
        AppController::check_idle_then(rig.ctl(d), idle_secs, || {
            let c = ctl.lock().unwrap_or_else(PoisonError::into_inner);
            *seen.lock().unwrap() = Some(c.ui.page);
        });
        let page = seen.lock().unwrap().take();
        page.expect("the show ran")
    };
    assert_eq!(shown(&rig, 0), Page::Main, "no lock due");
    wait_secs(&rig, d, 310);
    assert_eq!(shown(&rig, 3), Page::Lock, "the lock first, then the show");
}

/// R121, R135: the idle check locks only on the main window while core is unlocked: at the
/// threshold (15 minutes by default), through `lock()` (a new session). On onboarding, on the
/// lock screen, and on a main window whose core is locked (no `Locked` event yet), it does
/// nothing. The system sleep is ⌘L (R135): it locks on every page where core can be locked.
#[test]
fn idle_and_sleep_lock_only_the_unlocked_main_window() {
    let mut rig = TestRig::new();

    // Onboarding, nothing set up: neither does anything.
    let fresh = rig.add_device("Mac B");
    let epoch = rig.guard(fresh).epoch();
    assert!(!tick(&rig, fresh, u64::MAX));
    rig.guard(fresh).on_system_sleep();
    {
        let c = rig.guard(fresh);
        assert_eq!((c.ui.page, c.epoch()), (Page::Onboarding, epoch));
    }
    assert_eq!(rig.core(fresh).lock_state(), LockState::NeedsSetup);

    // The main window: 15 minutes by default.
    let d = add_settled_unlocked(&mut rig, "Mac A");
    let epoch = rig.guard(d).epoch();
    assert!(!tick(&rig, d, 899));
    assert_eq!(rig.guard(d).epoch(), epoch, "below the threshold: nothing");
    assert!(tick(&rig, d, 900));
    {
        // Through lock(): a new session (and the `Locked` event's, which the same wait can
        // already have run).
        let c = rig.guard(d);
        assert_eq!(c.ui.page, Page::Lock);
        assert!(
            [Epoch(epoch.0 + 1), Epoch(epoch.0 + 2)].contains(&c.epoch()),
            "through lock(): a new session ({:?} after {epoch:?})",
            c.epoch()
        );
    }
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);

    // The lock screen: the check does nothing; the sleep is ⌘L (a new session, core stays
    // locked).
    rig.settle_on(d, |c| c.epoch() == Epoch(epoch.0 + 2), WAIT);
    assert!(!tick(&rig, d, u64::MAX));
    rig.guard(d).on_system_sleep();
    {
        let c = rig.guard(d);
        assert_eq!((c.ui.page, c.epoch()), (Page::Lock, Epoch(epoch.0 + 3)));
    }
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);

    // Sleep on the main window locks.
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
    rig.guard(d).on_system_sleep();
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);

    // The main window, but core is locked (its `Locked` event has not come yet): the check does
    // nothing; the sleep shows the lock screen.
    let quiet = add_quiet_unlocked(&mut rig, "Mac C");
    rig.core(quiet).lock();
    assert!(!tick(&rig, quiet, u64::MAX));
    assert_eq!(rig.guard(quiet).ui.page, Page::Main);
    rig.guard(quiet).on_system_sleep();
    assert_eq!(rig.guard(quiet).ui.page, Page::Lock);
}

/// Records whether page Main showed at any point where the window renders: the change hook runs
/// after each applied completion and each core event (as the bridge's `render`).
fn watch_main(rig: &TestRig, d: usize) -> Arc<AtomicBool> {
    let seen = Arc::new(AtomicBool::new(false));
    let ctl = Arc::downgrade(rig.ctl(d));
    let flag = Arc::clone(&seen);
    rig.guard(d).set_on_change(move || {
        if let Some(ctl) = ctl.upgrade()
            && ctl.lock().unwrap_or_else(PoisonError::into_inner).ui.page == Page::Main
        {
            flag.store(true, Ordering::SeqCst);
        }
    });
    seen
}

/// R135 (e), the brief's test. Idle half (R16): the check does not lock while an unlock runs; the
/// unlock ends Ok and the window shows page Main (the unlock goes through the lock screen, so that
/// it is an attempt of the window, R135). Sleep half (R135: the sleep is ⌘L): a sleep during the
/// controller's own unlock locks at once (page Lock, a new session) and cancels that unlock; core
/// stays locked and page Main never shows.
#[test]
fn idle_and_sleep_never_lock_while_locked() {
    let mut rig = TestRig::new();
    // R133: 16 MiB with t = 32 derives in about 3.0 s in this test build (5 runs in a row,
    // 2026-11-06: 2.998 to 3.042 s; t = 2 took about 0.2 s): three times the 1 s that the 300 ms
    // sleep below needs.
    let kdf = KdfParams {
        m_kib: 16_384,
        t: 32,
        p: 1,
    };
    let started = Instant::now();
    p2pass_core::crypto::derive_local_key("probe", &[0; 16], &kdf).expect("the probe derives");
    let derive = started.elapsed();
    assert!(
        derive >= Duration::from_secs(1),
        "the derive takes {derive:?} in this build: raise t"
    );
    // No event pump: the test plays the `Unlocked` event.
    let d = rig.add_device_with("Mac A", kdf, always_online(), false);
    rig.core(d).setup(PASSWORD).expect("setup");
    rig.guard(d).lock();
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);

    // Idle half, through the lock screen (R135: an unlock that the window did not start meets
    // the lock fence after the window's lock).
    let mut events = rig.core(d).events();
    let ends = rig.guard(d).unlock_ends();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    // Accepted limit (brief): this does not prove that the worker reached the derive; the derive
    // takes about 3 s, which keeps the window wide.
    thread::sleep(Duration::from_millis(300));
    assert!(!tick(&rig, d, u64::MAX), "no lock while locked");
    assert!(rig.guard(d).ui.busy, "the unlock runs on");
    rig.settle_on(d, |c| c.unlock_ends() > ends, SLOW);
    assert!(
        std::iter::from_fn(|| events.try_recv().ok()).any(|e| matches!(e, CoreEvent::Unlocked)),
        "the unlock ended Ok: no lock cancelled it"
    );
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
    let _ = rig.guard(d).handle_event(CoreEvent::Unlocked);
    assert_eq!(rig.guard(d).ui.page, Page::Main);

    // Sleep half: the controller's own unlock.
    rig.guard(d).lock();
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
    let main = watch_main(&rig, d);
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    let epoch = rig.guard(d).epoch();
    thread::sleep(Duration::from_millis(300));
    rig.guard(d).on_system_sleep();
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.page, Page::Lock);
        assert_eq!(
            c.epoch(),
            Epoch(epoch.0 + 1),
            "the sleep is a lock: a new session"
        );
        assert!(!c.ui.busy, "the lock screen is idle again");
    }
    let ends = rig.guard(d).unlock_ends();
    rig.settle_on(d, |c| c.unlock_ends() > ends, SLOW);
    // The test plays a late `Unlocked` (core sent none: the unlock was cancelled).
    let _ = rig.guard(d).handle_event(CoreEvent::Unlocked);
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
    assert!(!main.load(Ordering::SeqCst), "page Main never showed");
}

/// R140 test seam: holds each unlock attempt's worker before core reads its lock count, until the
/// test lets it go (`AppController::set_unlock_gate`). A release that is dropped lets the worker go
/// too, so a failed assert does not hang the rig.
struct Gate(mpsc::Receiver<(u64, mpsc::Sender<()>)>);

impl Gate {
    fn install(rig: &TestRig, d: usize) -> Gate {
        let (arrived, rx) = mpsc::channel();
        let arrived = Mutex::new(arrived);
        rig.guard(d).set_unlock_gate(move |stamp| {
            let (go, wait) = mpsc::channel::<()>();
            let sent = arrived
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .send((stamp, go));
            if sent.is_ok() {
                let _ = wait.recv();
            }
        });
        Gate(rx)
    }

    /// The next attempt that reached the gate: its stamp, and its release.
    fn next(&self) -> (u64, mpsc::Sender<()>) {
        self.0
            .recv_timeout(WAIT)
            .expect("an attempt reached the gate")
    }
}

/// Device `d` with no event pump (the test holds and plays the core events), set up, unlocked and
/// then locked by the window (`lock_now`), with the gate installed and a subscription to core's
/// events taken before any attempt.
fn gated_locked(rig: &mut TestRig, name: &str) -> (usize, Gate, broadcast::Receiver<CoreEvent>) {
    let d = add_quiet_unlocked(rig, name);
    rig.guard(d).lock();
    let gate = Gate::install(rig, d);
    let events = rig.core(d).events();
    (d, gate, events)
}

/// Plays the core events that `events` has received so far on device `d` (it has no pump), in
/// order, as the pump would, with their followups. True when page Main showed after any of them.
fn play_events(rig: &TestRig, d: usize, events: &mut broadcast::Receiver<CoreEvent>) -> bool {
    play_events_seen(rig, d, events).0
}

/// `play_events`, and the `Unlocked` events it played (R182: a test checks that the event it
/// is about was there).
fn play_events_seen(
    rig: &TestRig,
    d: usize,
    events: &mut broadcast::Receiver<CoreEvent>,
) -> (bool, usize) {
    let (mut main, mut unlocked) = (false, 0);
    while let Ok(ev) = events.try_recv() {
        unlocked += usize::from(matches!(ev, CoreEvent::Unlocked));
        let followups = rig.guard(d).handle_event(ev);
        main |= rig.guard(d).ui.page == Page::Main;
        AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    }
    (main, unlocked)
}

/// Waits until `events` (a receiver of its own, not the one the test plays) has the `Unlocked`
/// of an attempt, without running any completion. Core sets its state before it broadcasts
/// `Unlocked` (`Core::unlock_with_key`: the install, then the pending work and the check that the
/// unlock is still current), so core's state alone does not show that the event exists (R182).
fn wait_for_unlocked(events: &mut broadcast::Receiver<CoreEvent>) {
    let deadline = Instant::now() + WAIT;
    loop {
        match events.try_recv() {
            Ok(CoreEvent::Unlocked) => return,
            Ok(_) => {}
            Err(broadcast::error::TryRecvError::Empty) => {
                assert!(Instant::now() < deadline, "no Unlocked event");
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("the event receiver failed: {e:?}"),
        }
    }
}

/// After the attempts of device `d` have ended (`ends` of them), plays every held event and runs
/// every completion until none is left, and checks the end state: page Main never showed (`main`:
/// the change hook; the played events), the page is Lock and core is locked. Returns the
/// `Unlocked` events it played.
fn assert_never_main(
    rig: &TestRig,
    d: usize,
    ends: u64,
    events: &mut broadcast::Receiver<CoreEvent>,
    main: &AtomicBool,
) -> usize {
    rig.settle_on(d, |c| c.unlock_ends() >= ends, WAIT);
    let mut unlocked = 0;
    loop {
        let (shown, played) = play_events_seen(rig, d, events);
        unlocked += played;
        assert!(!shown, "page Main showed after a held event");
        rig.drain();
        if events.is_empty() {
            break;
        }
    }
    assert!(!main.load(Ordering::SeqCst), "page Main showed at a render");
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
    unlocked
}

/// R135 (a), Codex ordering 1, exact (R140): controller attempt A starts and is held in its worker;
/// an event lag resets `busy` without cancelling A; attempt B (a wrong password) starts and ends
/// first; the sleep; A runs (it reads core's lock count after the sleep's lock) and ends Ok. Page
/// Main never shows; core ends locked.
#[test]
fn codex_ordering_1_a_sleep_after_another_attempt_ended_never_shows_main() {
    let mut rig = TestRig::new();
    let (d, gate, mut events) = gated_locked(&mut rig, "Mac A");
    let main = watch_main(&rig, d);
    let ends = rig.guard(d).unlock_ends();

    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    let (a, release_a) = gate.next();
    let _ = rig.guard(d).on_events_lagged();
    assert!(!rig.guard(d).ui.busy, "the lag reset busy");
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret("not the password"));
    let (b, release_b) = gate.next();
    assert!(b > a, "B started after A");
    drop(release_b);
    rig.settle_on(d, |c| c.unlock_ends() == ends + 1, WAIT);
    assert_eq!(rig.guard(d).ui.lock_error.as_deref(), Some(WRONG_PASSWORD));
    rig.guard(d).on_system_sleep();
    drop(release_a);
    let unlocked = assert_never_main(&rig, d, ends + 2, &mut events, &main);
    // R182: A ended Ok (core broadcasts `Unlocked` only after a successful unlock; B's password
    // is wrong), so the fence, not a failure of A, kept page Main away.
    assert_eq!(unlocked, 1, "A unlocked core");
}

/// R135 (b), Codex ordering 2, exact (R140): attempt A unlocks core; its `Unlocked` event is held;
/// ⌘L; attempt B starts and is held before it reads core's lock count; the sleep; the stale A event
/// is delivered while B is still held; then B runs and ends Ok. Page Main never shows after the
/// sleep (B started before the sleep's lock); core ends locked.
#[test]
fn codex_ordering_2_a_stale_event_and_a_held_attempt_never_show_main() {
    let mut rig = TestRig::new();
    let (d, gate, mut events) = gated_locked(&mut rig, "Mac A");
    let main = watch_main(&rig, d);
    let ends = rig.guard(d).unlock_ends();

    // R182: a receiver of its own shows A's `Unlocked` before ⌘L (the lock must not come
    // between core's install and its broadcast: then no stale event would exist).
    let mut a_unlocked = rig.core(d).events();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    drop(gate.next().1);
    wait_for_unlocked(&mut a_unlocked);
    rig.guard(d).lock();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    let (_, release_b) = gate.next();
    rig.guard(d).on_system_sleep();
    let (shown, played) = play_events_seen(&rig, d, &mut events);
    assert_eq!(played, 1, "the stale A event was played");
    assert!(!shown, "the stale A event showed page Main");
    rig.drain();
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    drop(release_b);
    assert_never_main(&rig, d, ends + 2, &mut events, &main);
}

/// R135 (c): after a sleep (on the lock screen, nothing in flight), a fresh attempt that succeeds
/// reaches page Main (it is newer than the sleep's lock); after a sleep during an attempt that
/// fails, the next attempt reaches page Main too.
#[test]
fn after_a_sleep_a_new_attempt_reaches_main() {
    let mut rig = TestRig::new();
    let (d, gate, mut events) = gated_locked(&mut rig, "Mac A");
    rig.guard(d).on_system_sleep();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    drop(gate.next().1);
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
    let _ = play_events(&rig, d, &mut events);
    assert_eq!(rig.guard(d).ui.page, Page::Main);
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);

    rig.guard(d).lock();
    let ends = rig.guard(d).unlock_ends();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret("not the password"));
    let (_, release) = gate.next();
    rig.guard(d).on_system_sleep();
    drop(release);
    rig.settle_on(d, |c| c.unlock_ends() > ends, WAIT);
    let _ = play_events(&rig, d, &mut events);
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    drop(gate.next().1);
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
    let _ = play_events(&rig, d, &mut events);
    assert_eq!(rig.guard(d).ui.page, Page::Main);
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
}

/// R135 (d), R24: ⌘L before the attempt's worker reads core's lock count (the worker is held); the
/// worker then succeeds; its end and its `Unlocked` are fenced: page Main never shows, and core
/// ends locked.
#[test]
fn r24_a_lock_before_a_held_worker_reads_the_count_never_shows_main() {
    let mut rig = TestRig::new();
    let (d, gate, mut events) = gated_locked(&mut rig, "Mac A");
    let main = watch_main(&rig, d);
    let ends = rig.guard(d).unlock_ends();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    let (_, release) = gate.next();
    rig.guard(d).lock();
    drop(release);
    assert_never_main(&rig, d, ends + 1, &mut events, &main);
}

/// R135: a sleep while core is unlocked locks on any page (also before the `Unlocked` event
/// reached the page: page Lock, or page Onboarding after a setup); a sleep during a setup locks
/// when the setup ends (R28); a sleep during an unlock (held before it reads core's lock count),
/// then an event lag, then the unlock runs and ends Ok: page Main never shows.
#[test]
fn a_sleep_locks_on_any_page() {
    let mut rig = TestRig::new();
    // Core unlocked, the page still Lock (no pump: its `Unlocked` event never came).
    let quiet = add_quiet_unlocked(&mut rig, "Mac A");
    rig.guard(quiet).ui.page = Page::Lock;
    let epoch = rig.guard(quiet).epoch();
    rig.guard(quiet).on_system_sleep();
    assert_eq!(rig.core(quiet).lock_state(), LockState::Locked);
    {
        let c = rig.guard(quiet);
        assert_eq!((c.ui.page, c.epoch()), (Page::Lock, Epoch(epoch.0 + 1)));
    }

    // A setup just done, the page still Onboarding.
    let fresh = rig.add_device_with("Mac B", KdfParams::TEST, always_online(), false);
    rig.core(fresh).setup(PASSWORD).expect("setup");
    assert_eq!(rig.guard(fresh).ui.page, Page::Onboarding);
    rig.guard(fresh).on_system_sleep();
    assert_eq!(rig.core(fresh).lock_state(), LockState::Locked);
    assert_eq!(rig.guard(fresh).ui.page, Page::Lock);

    // During a setup: kept until it ends (R28).
    let slow = rig.add_device_with_kdf("Mac C", slow_kdf(Duration::from_millis(1500)));
    let before = start_slow_setup(&rig, slow);
    rig.guard(slow).on_system_sleep();
    assert_eq!(rig.guard(slow).epoch(), before, "no lock during the setup");
    rig.settle_on(
        slow,
        |c| c.ui.page == Page::Lock && !c.ui.setup_in_flight,
        SLOW,
    );
    assert_eq!(rig.core(slow).lock_state(), LockState::Locked);

    // During an unlock, then an event lag: never Main.
    let (d, gate, mut events) = gated_locked(&mut rig, "Mac D");
    let main = watch_main(&rig, d);
    let ends = rig.guard(d).unlock_ends();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    let (_, release) = gate.next();
    rig.guard(d).on_system_sleep();
    let _ = rig.guard(d).on_events_lagged();
    drop(release);
    assert_never_main(&rig, d, ends + 1, &mut events, &main);
}

/// R123: the gear button and the menu's "Settings…" open the sheet on "General", only on the main
/// window with no other sheet and no dialog open; the section list switches sections.
#[test]
fn settings_open_on_general_only_when_nothing_covers_the_window() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    open_general(&rig, d);
    rig.guard(d).select_settings_section(1);
    assert_eq!(rig.guard(d).settings_vm().expect("Settings").section, 1);
    rig.guard(d).select_settings_section(7);
    assert_eq!(rig.guard(d).settings_vm().expect("Settings").section, 1);
    rig.guard(d).select_settings_section(0);
    assert_eq!(rig.guard(d).settings_vm().expect("Settings").section, 0);
    rig.guard(d).close_settings();

    let refused = |rig: &TestRig, what: &str| {
        AppController::open_settings(rig.ctl(d), &rig.handle());
        assert!(rig.guard(d).ui.settings.is_none(), "{what}");
    };
    rig.guard(d).open_create_vault();
    refused(&rig, "under the name dialog");
    rig.guard(d).ui.create_vault = None;
    rig.guard(d).ui.modals.push_back(Modal::JoinConfirm {
        request: JoinRequestId(3),
        device_name: "Mac B".into(),
        vault_name: "Work".into(),
        sas: Sas(123_456),
        relayed: false,
        invite: None,
    });
    refused(&rig, "under a join request");
    rig.guard(d).ui.modals.clear();
    rig.guard(d).ui.notices.push_back(NoAckNotice {
        device_name: "Mac B".into(),
        vault_name: "Work".into(),
    });
    refused(&rig, "under the no-ack message");
    rig.guard(d).ui.notices.clear();
    rig.guard(d).open_join();
    refused(&rig, "under the join sheet");
    rig.guard(d).ui.join = None;
    rig.guard(d).lock();
    refused(&rig, "on the lock screen");
}

/// §7, R125: the change; then the old password fails and the new one unlocks. After a success the
/// three fields empty (`cleared`), the section says so, and `after_password_change` runs once.
#[test]
fn change_password_then_old_fails() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    open_general(&rig, d);
    change_master(&rig, d, PASSWORD, NEW_PASSWORD, NEW_PASSWORD);
    assert!(
        general(&rig.guard(d)).busy,
        "busy during the two Argon2id runs"
    );
    rig.settle_on(d, |c| !general(c).busy, SLOW);
    {
        let c = rig.guard(d);
        let g = general(&c);
        assert_eq!(g.done, CHANGED);
        assert_eq!(
            (g.failure, g.current_error, g.new_error, g.confirm_error),
            Default::default()
        );
        assert_eq!(g.cleared, 1, "the window empties its fields");
        assert_eq!(c.password_changes(), 1, "after_password_change runs once");
    }
    // R4: the re-enrol assertion is in Task 12.

    // A second change: one more call of the hook.
    change_master(&rig, d, NEW_PASSWORD, "a third one", "a third one");
    rig.settle_on(d, |c| !general(c).busy, SLOW);
    assert_eq!(general(&rig.guard(d)).cleared, 2);
    assert_eq!(rig.guard(d).password_changes(), 2);
    change_master(&rig, d, "a third one", NEW_PASSWORD, NEW_PASSWORD);
    rig.settle_on(d, |c| !general(c).busy, SLOW);
    assert_eq!(rig.guard(d).password_changes(), 3);

    relock_and_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).ui.lock_error.as_deref(), Some(WRONG_PASSWORD));
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(NEW_PASSWORD));
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, SLOW);
    assert_eq!(rig.guard(d).ui.lock_error, None);
}

/// R125: the texts under the fields. An empty new password, a confirmation that differs and an
/// empty current password are refused before core is called; a wrong current password comes from
/// core. `Err(Locked)` shows no text; any other error the generic text (no core reason, R85).
#[test]
fn change_password_texts() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    open_general(&rig, d);
    let errors = |rig: &TestRig| {
        let g = general(&rig.guard(d));
        (g.current_error, g.new_error, g.confirm_error, g.failure)
    };
    let none = String::new;

    change_master(&rig, d, PASSWORD, "", "");
    assert!(!general(&rig.guard(d)).busy, "no core call");
    assert_eq!(errors(&rig), (none(), SETUP_EMPTY.into(), none(), none()));
    change_master(&rig, d, PASSWORD, NEW_PASSWORD, "another");
    assert!(!general(&rig.guard(d)).busy, "no core call");
    assert_eq!(
        errors(&rig),
        (none(), none(), SETUP_MISMATCH.into(), none())
    );
    change_master(&rig, d, "", NEW_PASSWORD, NEW_PASSWORD);
    assert!(!general(&rig.guard(d)).busy, "no core call");
    assert_eq!(
        errors(&rig),
        (WRONG_PASSWORD.into(), none(), none(), none())
    );

    change_master(&rig, d, "not the password", NEW_PASSWORD, NEW_PASSWORD);
    assert!(general(&rig.guard(d)).busy);
    assert_eq!(errors(&rig), (none(), none(), none(), none()), "cleared");
    rig.settle_on(d, |c| !general(c).busy, SLOW);
    assert_eq!(
        errors(&rig),
        (WRONG_PASSWORD.into(), none(), none(), none())
    );
    assert_eq!(general(&rig.guard(d)).done, "");
    assert_eq!(rig.guard(d).password_changes(), 0);
    rig.core(d)
        .unlock(PASSWORD)
        .expect("the password is unchanged");

    // The results that core does not make on demand.
    let mut c = rig.guard(d);
    for (result, failure) in [
        (Err(Error::Locked), ""),
        (Err(Error::Storage("disk full".into())), CHANGE_FAILED),
    ] {
        c.ui.settings.as_mut().expect("Settings").general.password = PasswordState {
            busy: true,
            serial: 99,
            ..PasswordState::default()
        };
        assert_eq!(c.apply_password_change(99, result), []);
        let g = general(&c);
        assert!(!g.busy);
        assert_eq!(
            (
                g.current_error,
                g.new_error,
                g.confirm_error,
                g.failure,
                g.done
            ),
            (none(), none(), none(), failure.into(), none())
        );
    }
    assert_eq!(c.password_changes(), 0);
}

/// R125, R58, R53, R59: while a change runs, the sheet does not close and a second change does not
/// start; a result or an end of another change number changes nothing; the change's own end frees
/// the section, and with no result (a panic) it says that the change failed.
#[test]
fn change_password_busy_and_generation() {
    let mut rig = TestRig::new();
    let (d, _) = add_slow_device(&mut rig, "Mac A", Duration::from_millis(500));
    rig.settle_on(d, |c| c.ui.page == Page::Main, SLOW);
    open_general(&rig, d);
    change_master(&rig, d, PASSWORD, NEW_PASSWORD, NEW_PASSWORD);
    let serial = {
        let mut c = rig.guard(d);
        let pw =
            c.ui.settings
                .as_ref()
                .expect("Settings")
                .general
                .password
                .clone();
        assert!(pw.busy);
        c.close_settings();
        assert!(c.ui.settings.is_some(), "R58: no close while busy");
        pw.serial
    };
    change_master(&rig, d, PASSWORD, "other", "other");
    {
        let mut c = rig.guard(d);
        let pw = &c.ui.settings.as_ref().expect("Settings").general.password;
        assert_eq!((pw.busy, pw.serial), (true, serial), "no second change");
        // R53: the end and the result of another change number change nothing.
        assert_eq!(c.password_change_ended(serial - 1), []);
        assert_eq!(c.apply_password_change(serial - 1, Ok(())), []);
        let g = general(&c);
        assert!(g.busy);
        assert_eq!((g.done.as_str(), g.failure.as_str()), ("", ""));
        assert_eq!(c.password_changes(), 0);
    }
    rig.settle_on(d, |c| !general(c).busy, SLOW);
    assert_eq!(general(&rig.guard(d)).done, CHANGED);
    assert_eq!(rig.guard(d).password_changes(), 1);
    rig.guard(d).close_settings();
    assert!(rig.guard(d).ui.settings.is_none(), "free again: it closes");

    // R59: the change's end with no result frees the section and says that it failed.
    open_general(&rig, d);
    let mut c = rig.guard(d);
    c.ui.settings.as_mut().expect("Settings").general.password = PasswordState {
        busy: true,
        serial: 42,
        ..PasswordState::default()
    };
    assert_eq!(c.password_change_ended(42), []);
    let g = general(&c);
    assert!(!g.busy);
    assert_eq!(g.failure, CHANGE_FAILED);
}

/// R132 (Codex 3, Claude M1): a change that core has committed keeps its hook when a lock drops
/// its completion (R13): the completion's end records it (no secret), and the next unlock runs
/// `after_password_change` once. The stale result changes nothing else.
#[test]
fn a_committed_password_change_keeps_its_hook_across_a_lock() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    open_general(&rig, d);
    change_master(&rig, d, PASSWORD, NEW_PASSWORD, NEW_PASSWORD);
    // Core's commit, without running the completion (this thread is the UI thread): on an
    // unlocked core `unlock` only checks the password, and the new one passes once committed.
    let deadline = Instant::now() + SLOW;
    while rig.core(d).unlock(NEW_PASSWORD).is_err() {
        assert!(Instant::now() < deadline, "the change did not commit");
        thread::sleep(Duration::from_millis(5));
    }
    rig.guard(d).lock();
    rig.settle_on(d, |c| c.reenrol_pending(), WAIT);
    {
        let c = rig.guard(d);
        assert_eq!(c.password_changes(), 0, "not in the locked session");
        assert!(c.ui.settings.is_none(), "the stale result shows nothing");
    }

    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(NEW_PASSWORD));
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
    rig.settle_on(d, |c| c.password_changes() == 1, WAIT);
    assert!(!rig.guard(d).reenrol_pending());
    relock_and_unlock(&rig, d, NEW_PASSWORD);
    rig.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
    assert_eq!(rig.guard(d).password_changes(), 1, "once");

    // The normal path: once, and nothing left pending.
    open_general(&rig, d);
    change_master(&rig, d, NEW_PASSWORD, PASSWORD, PASSWORD);
    rig.settle_on(d, |c| !general(c).busy, SLOW);
    assert_eq!(rig.guard(d).password_changes(), 2);
    assert!(!rig.guard(d).reenrol_pending());
}

/// A device whose controller gets no core events (the test plays them), set up with `PASSWORD`, on
/// the main window with Settings → General open.
fn quiet_with_general(rig: &mut TestRig, name: &str) -> usize {
    let d = add_quiet_unlocked(rig, name);
    open_general(rig, d);
    d
}

/// Starts a change to `NEW_PASSWORD` on device `d` and waits until core has committed it, without
/// running its completion (this thread is the UI thread): on an unlocked core `unlock` only checks
/// the password.
fn commit_change(rig: &TestRig, d: usize) {
    change_master(rig, d, PASSWORD, NEW_PASSWORD, NEW_PASSWORD);
    let deadline = Instant::now() + SLOW;
    while rig.core(d).unlock(NEW_PASSWORD).is_err() {
        assert!(Instant::now() < deadline, "the change did not commit");
        thread::sleep(Duration::from_millis(5));
    }
}

/// R136: a committed change whose result a lock dropped runs `after_password_change` exactly once
/// in the next unlocked session, in each order: its completion before the unlock; the unlock
/// (page Main) before the completion; and an unlock whose `Unlocked` and completion an event lag
/// replaced (the lag's recovery shows page Main). No event pump: the test runs the completions
/// (the channel keeps them in order) and plays the events.
#[test]
fn the_reenrol_hook_runs_once_in_each_order() {
    let mut rig = TestRig::new();

    // The completion before the unlock.
    let d = quiet_with_general(&mut rig, "Mac A");
    commit_change(&rig, d);
    rig.guard(d).lock();
    rig.settle_on(d, |c| c.reenrol_pending(), WAIT);
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(NEW_PASSWORD));
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
    assert_eq!(
        rig.guard(d).password_changes(),
        1,
        "completion, then unlock"
    );
    let _ = rig.guard(d).handle_event(CoreEvent::Unlocked);
    assert_eq!(rig.guard(d).password_changes(), 1, "once");

    // The unlock before the completion: the window shows page Main before the change's
    // completion runs. (A lock from core itself and its `Locked` event make the completion stale;
    // with no lock of the window since the start, the `Unlocked` event shows page Main at once:
    // through the lock screen, R139 would make it wait for the attempt's own completion, which
    // the channel keeps behind the change's.)
    let d = quiet_with_general(&mut rig, "Mac B");
    commit_change(&rig, d);
    rig.core(d).lock();
    let _ = rig.guard(d).handle_event(CoreEvent::Locked);
    rig.core(d).unlock(NEW_PASSWORD).expect("unlock");
    let _ = rig.guard(d).handle_event(CoreEvent::Unlocked);
    assert_eq!(rig.guard(d).ui.page, Page::Main);
    assert_eq!(
        rig.guard(d).password_changes(),
        0,
        "the completion has not run"
    );
    rig.settle_on(d, |c| c.password_changes() == 1 && !c.ui.busy, WAIT);
    rig.drain();
    assert!(!rig.guard(d).reenrol_pending());
    assert_eq!(
        rig.guard(d).password_changes(),
        1,
        "unlock, then completion"
    );

    // The completion, then an unlock whose `Unlocked` and completion an event lag replaced:
    // through the lock screen, the lag waits for the attempt (R139), whose end shows page Main
    // and runs the hook.
    let d = quiet_with_general(&mut rig, "Mac C");
    commit_change(&rig, d);
    rig.guard(d).lock();
    rig.settle_on(d, |c| c.reenrol_pending(), WAIT);
    let ends = rig.guard(d).unlock_ends();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(NEW_PASSWORD));
    let deadline = Instant::now() + WAIT;
    while rig.core(d).lock_state() != LockState::Unlocked {
        assert!(Instant::now() < deadline, "the unlock did not end");
        thread::sleep(Duration::from_millis(1));
    }
    let _ = rig.guard(d).on_events_lagged();
    assert_eq!(
        rig.guard(d).ui.page,
        Page::Lock,
        "the lag waits for the attempt"
    );
    assert_eq!(rig.guard(d).password_changes(), 0);
    rig.settle_on(d, |c| c.unlock_ends() > ends, WAIT);
    assert_eq!(rig.guard(d).ui.page, Page::Main);
    assert_eq!(
        rig.guard(d).password_changes(),
        1,
        "lag, then the attempt's end"
    );
    assert!(!rig.guard(d).reenrol_pending());

    // The lag's recovery itself shows page Main: an unlock from core itself after a lock from
    // core itself (no lock of the window), its `Unlocked` lost to the lag.
    let d = quiet_with_general(&mut rig, "Mac D");
    commit_change(&rig, d);
    rig.core(d).lock();
    let _ = rig.guard(d).handle_event(CoreEvent::Locked);
    rig.settle_on(d, |c| c.reenrol_pending(), WAIT);
    rig.core(d).unlock(NEW_PASSWORD).expect("unlock");
    let _ = rig.guard(d).on_events_lagged();
    assert_eq!(rig.guard(d).ui.page, Page::Main);
    assert_eq!(rig.guard(d).password_changes(), 1, "lag recovery");
    assert!(!rig.guard(d).reenrol_pending());
}

/// R137: a check that does not lock causes no render; a check that locks renders.
#[test]
fn an_idle_tick_that_does_not_lock_does_not_render() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    rig.settle_on(d, |c| c.reads().idle, WAIT);
    let renders = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&renders);
    rig.guard(d).set_on_change(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    assert!(!tick(&rig, d, 899));
    assert_eq!(renders.load(Ordering::SeqCst), 0, "no lock, no render");
    assert!(tick(&rig, d, 900));
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    assert!(renders.load(Ordering::SeqCst) >= 1, "the lock renders");
}

/// R139 (f), the security ordering: attempt A is held across a ⌘L (its worker reads core's lock
/// count after it, R24); attempt B, a wrong password, starts after the lock and is held; A runs
/// and ends Ok first (the window waits for B); then B runs and ends Err. Page Main never shows (B
/// is newer than the lock but did not end Ok), and core ends locked.
#[test]
fn r139_a_pre_lock_attempt_that_ends_ok_never_shows_main() {
    let mut rig = TestRig::new();
    let (d, gate, mut events) = gated_locked(&mut rig, "Mac A");
    let main = watch_main(&rig, d);
    let ends = rig.guard(d).unlock_ends();

    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    let (_, release_a) = gate.next();
    rig.guard(d).lock();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret("not the password"));
    let (_, release_b) = gate.next();
    drop(release_a);
    rig.settle_on(d, |c| c.unlock_ends() == ends + 1, WAIT);
    let shown = play_events(&rig, d, &mut events);
    assert!(!shown, "A's Unlocked showed page Main");
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.page, Page::Lock, "the window waits for B");
        assert!(c.ui.busy, "B still runs");
    }
    assert_eq!(
        rig.core(d).lock_state(),
        LockState::Unlocked,
        "A unlocked core"
    );
    drop(release_b);
    assert_never_main(&rig, d, ends + 2, &mut events, &main);
}

/// R139 (g), the normal ordering: an unlock after a lock reaches page Main once, with its
/// `Unlocked` event before its completion (the event waits for the attempt's end) and after it
/// (the event changes nothing more). No event pump: the test plays the event.
#[test]
fn r139_an_unlock_reaches_main_once_in_either_order() {
    let mut rig = TestRig::new();
    for event_first in [true, false] {
        let d = add_quiet_unlocked(&mut rig, "Mac A");
        rig.guard(d).lock();
        AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
        let deadline = Instant::now() + WAIT;
        while rig.core(d).lock_state() != LockState::Unlocked {
            assert!(Instant::now() < deadline, "the unlock did not end");
            thread::sleep(Duration::from_millis(1));
        }
        if event_first {
            let followups = rig.guard(d).handle_event(CoreEvent::Unlocked);
            assert_eq!(followups, [], "the event waits for the attempt's end");
            assert_eq!(rig.guard(d).ui.page, Page::Lock);
            rig.settle_on(d, |c| !c.ui.busy, WAIT);
            assert_eq!(rig.guard(d).ui.page, Page::Main, "the attempt ended Ok");
        } else {
            rig.settle_on(d, |c| !c.ui.busy, WAIT);
            assert_eq!(rig.guard(d).ui.page, Page::Main);
            let followups = rig.guard(d).handle_event(CoreEvent::Unlocked);
            assert_eq!(followups, [], "page Main once: no second reload");
            assert_eq!(rig.guard(d).ui.page, Page::Main);
        }
        assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
    }
}

/// R140 (Claude re-review Minor 1): a sleep during the first-run setup keeps its lock for the
/// setup's end (R28); an event lag after the setup has unlocked core (its `Unlocked` lost) does not
/// show page Main: the setup's end locks.
#[test]
fn a_lag_during_a_setup_with_a_kept_lock_does_not_show_main() {
    let mut rig = TestRig::new();
    let d = rig.add_device_with(
        "Mac A",
        slow_kdf(Duration::from_millis(1500)),
        always_online(),
        false,
    );
    let main = watch_main(&rig, d);
    AppController::setup(
        rig.ctl(d),
        &rig.handle(),
        secret(PASSWORD),
        secret(PASSWORD),
    );
    rig.guard(d).on_system_sleep();
    assert_eq!(
        rig.core(d).lock_state(),
        LockState::NeedsSetup,
        "precondition: the setup still derives"
    );
    assert!(rig.guard(d).ui.setup_in_flight);
    let deadline = Instant::now() + SLOW;
    while rig.core(d).lock_state() != LockState::Unlocked {
        assert!(Instant::now() < deadline, "the setup did not unlock core");
        thread::sleep(Duration::from_millis(1));
    }
    let _ = rig.guard(d).on_events_lagged();
    assert_ne!(rig.guard(d).ui.page, Page::Main, "the lag showed page Main");
    rig.settle_on(d, |c| !c.ui.setup_in_flight, SLOW);
    assert_eq!(rig.guard(d).ui.page, Page::Lock, "the setup's end locked");
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
    assert!(!main.load(Ordering::SeqCst), "page Main showed at a render");
}

// ------------------------------------------------------------------------ Task 12: Touch ID

/// The texts of Task 12 (R145, R146) and of the offer.
const TOUCH_ID_RESET: &str = "Touch ID is no longer set up. Unlock with your password.";
const TOUCH_ID_FAILED: &str = "Touch ID could not unlock p2pass. Use your password.";
const TOUCH_ID_UNAVAILABLE: &str = "Touch ID is not available on this Mac.";
const TOUCH_ID_CHANGE_FAILED: &str = "Could not change Touch ID. Try again.";
const SETUP_OFFER: &str = "Unlock p2pass with your fingerprint instead of the master password. \
     After the Mac restarts, p2pass asks for the master password, then offers Touch ID again.";
const RESET_OFFER: &str = "Touch ID was turned off for p2pass, so p2pass asked for the master \
     password. Unlock p2pass with your fingerprint again?";
const REENROL_OFFER: &str = "The master password changed, so Touch ID was turned off for p2pass. \
     Unlock p2pass with your fingerprint again?";

/// The offer of the main window with `text` (R4, R145).
fn offer(text: &str) -> Option<ConfirmVm> {
    Some(ConfirmVm {
        title: "Use Touch ID to unlock".into(),
        text: text.into(),
        confirm: "Use Touch ID".into(),
        cancel: "Not Now".into(),
    })
}

/// Waits until every status read of device `d` that has started has ended.
fn reads_ended(rig: &TestRig, d: usize) {
    rig.settle_on(
        d,
        |c| c.touch_id_reads() == c.touch_id_reads_started(),
        WAIT,
    );
}

/// Reads the Touch ID status of device `d` (as the bridge does at the start) and waits for it.
fn read_touch_id(rig: &TestRig, d: usize) {
    AppController::run_followups(rig.ctl(d), &rig.handle(), vec![Followup::TouchIdStatus]);
    reads_ended(rig, d);
}

/// The app becomes active on device `d` (the bridge's activation observer); waits for the status
/// read that it starts on the lock screen (and for any other read still running).
fn activate(rig: &TestRig, d: usize) {
    let followups = rig.guard(d).on_app_activated();
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    reads_ended(rig, d);
}

/// The window's lock of device `d`, and its `Locked` event.
fn window_lock(rig: &TestRig, d: usize) {
    let unlocked = rig.core(d).lock_state() == LockState::Unlocked;
    rig.guard(d).lock();
    if unlocked {
        let locked = rig.guard(d).epoch();
        rig.settle_on(d, |c| c.epoch() != locked, WAIT);
    }
}

/// Waits until the Touch ID double of device `d` has `n` open prompts (the attempt's future runs
/// on the runtime, not on this thread).
fn prompts_open(rig: &TestRig, d: usize, n: usize) {
    let deadline = Instant::now() + WAIT;
    while rig.keystore(d).open_biometric_prompts() != n {
        assert!(
            Instant::now() < deadline,
            "the Touch ID prompts are not {n}"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

/// A device with Touch ID on its key store, set up with `PASSWORD`, enrolled, then locked by the
/// window, with the status read: the lock screen shows "Unlock with Touch ID".
fn add_touch_id_locked(rig: &mut TestRig, name: &str) -> usize {
    let d = rig.add_device(name);
    rig.keystore(d).set_biometric_available(true);
    rig.core(d).setup(PASSWORD).expect("setup");
    rig.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
    rig.core(d).biometric().enroll().expect("enrol");
    window_lock(rig, d);
    read_touch_id(rig, d);
    assert_eq!(
        rig.guard(d).touch_id_button(),
        (true, false),
        "the button shows"
    );
    d
}

/// The lock screen at rest: page Lock, no attempt shown (the button idle, the field and Unlock
/// enabled: `busy` off and no Touch ID attempt), no text.
fn assert_lock_screen_idle(c: &Ctl, why: &str) {
    assert_eq!(c.ui.page, Page::Lock, "{why}");
    assert_eq!(
        c.touch_id_button(),
        (true, false),
        "{why}: the attempt is not shown"
    );
    assert!(
        !c.ui.busy && c.touch_id_attempt().is_none(),
        "{why}: the field is enabled"
    );
    assert_eq!(
        (c.ui.lock_error.as_deref(), c.ui.toast.as_deref()),
        (None, None),
        "{why}"
    );
}

/// Review N1, R15 (the brief's test): ⌘L during a Touch ID attempt (a lock while locked) resets
/// the lock screen at once, with no `Locked` event: the attempt is no longer shown, the field is
/// enabled, no text. Core cancels the attempt (its prompt closes), and its completion, which the
/// lock made stale, changes nothing. Both with the prompt open and before it opened.
#[test]
fn lock_during_touch_id_attempt_resets_lock_screen() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    let mut events = rig.core(d).events();
    for (round, prompt_first) in [true, false].into_iter().enumerate() {
        let epoch = rig.guard(d).epoch();
        AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
        {
            let c = rig.guard(d);
            assert_eq!(c.touch_id_button(), (true, true), "the attempt shows");
            assert!(c.touch_id_attempt().is_some(), "the field is disabled");
        }
        if prompt_first {
            prompts_open(&rig, d, 1);
        }
        // Before `rig.drain()`.
        rig.guard(d).lock();
        {
            let c = rig.guard(d);
            assert_ne!(c.epoch(), epoch, "a new session");
            assert_lock_screen_idle(&c, "after the lock");
        }
        rig.settle_on(d, |c| c.touch_id_ends() == round as u64 + 1, WAIT);
        rig.drain();
        assert_lock_screen_idle(&rig.guard(d), "the dropped completion changes nothing");
        assert_eq!(
            rig.keystore(d).open_biometric_prompts(),
            0,
            "the prompt closed"
        );
        assert_eq!(rig.core(d).lock_state(), LockState::Locked);
        assert!(
            matches!(
                events.try_recv(),
                Err(broadcast::error::TryRecvError::Empty)
            ),
            "no Locked event"
        );
    }
    // Touch ID still unlocks after it.
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    assert!(rig.keystore(d).answer_biometric_prompt(true));
    rig.settle_on(
        d,
        |c| c.ui.page == Page::Main && c.touch_id_ends() == 3,
        WAIT,
    );
    assert!(rig.guard(d).touch_id_attempt().is_none());
}

/// R4: after a change of the master password, the hook offers Touch ID again for `NotEnrolled`
/// and `Enrolled`, not for `Unavailable`. The change's own call reads the status: on a store
/// without Touch ID no offer shows; with Touch ID (core deleted the item) the offer shows in
/// front of Settings, and "Use Touch ID" enrols.
#[test]
fn change_password_offers_reenrol_when_available() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    open_general(&rig, d);
    change_master(&rig, d, PASSWORD, NEW_PASSWORD, NEW_PASSWORD);
    rig.settle_on(d, |c| !general(c).busy, SLOW);
    {
        let c = rig.guard(d);
        assert_eq!(c.password_changes(), 1);
        assert_eq!(c.touch_id_status(), Some(BiometricStatus::Unavailable));
        assert_eq!(c.confirm_vm(), None, "no Touch ID: no offer");
    }
    for (status, offered) in [
        (BiometricStatus::NotEnrolled, true),
        (BiometricStatus::Enrolled, true),
        (BiometricStatus::Unavailable, false),
    ] {
        let mut c = rig.guard(d);
        c.ui.modals.clear();
        c.after_password_change(status);
        let want = if offered { offer(REENROL_OFFER) } else { None };
        assert_eq!(c.confirm_vm(), want, "{status:?}");
        // One offer at a time.
        c.after_password_change(status);
        assert_eq!(c.ui.modals.len(), usize::from(offered), "{status:?}");
    }
    rig.guard(d).ui.modals.clear();

    // With Touch ID: enrolled before the change; core deletes the item after its commit.
    rig.keystore(d).set_biometric_available(true);
    rig.core(d).biometric().enroll().expect("enrol");
    change_master(&rig, d, NEW_PASSWORD, PASSWORD, PASSWORD);
    rig.settle_on(d, |c| !general(c).busy, SLOW);
    {
        let c = rig.guard(d);
        assert_eq!(c.touch_id_status(), Some(BiometricStatus::NotEnrolled));
        assert_eq!(c.confirm_vm(), offer(REENROL_OFFER));
        assert!(c.ui.settings.is_some(), "in front of Settings");
    }
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    {
        let c = rig.guard(d);
        assert_eq!(c.confirm_vm(), None);
        assert_eq!(c.touch_id_status(), Some(BiometricStatus::Enrolled));
        assert!(general(&c).touch_id_on, "the switch shows it");
    }
    assert_eq!(rig.core(d).biometric().status(), BiometricStatus::Enrolled);
}

/// R145: the lock screen starts the Touch ID attempt by itself once per lock, on the app's
/// activation, when Touch ID is enrolled: not before an activation, not again after a Cancel in
/// the prompt (the prompt closing activates the app again), and again after the next lock. A
/// match unlocks (page Main through the lock fence, R139); an activation on page Main does nothing.
#[test]
fn touch_id_starts_once_per_lock_on_activation() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    assert!(
        rig.guard(d).touch_id_attempt().is_none(),
        "no activation since the lock"
    );

    activate(&rig, d);
    assert!(
        rig.guard(d).touch_id_attempt().is_some(),
        "the activation started it"
    );
    prompts_open(&rig, d, 1);
    // Cancel in the prompt: no text, still locked.
    assert!(rig.keystore(d).answer_biometric_prompt(false));
    rig.settle_on(d, |c| c.touch_id_ends() == 1, WAIT);
    assert_lock_screen_idle(&rig.guard(d), "after Cancel");
    // The prompt closed and the app is active again: no second attempt in this lock.
    activate(&rig, d);
    activate(&rig, d);
    assert!(
        rig.guard(d).touch_id_attempt().is_none(),
        "not again after a Cancel"
    );
    assert_eq!(rig.keystore(d).open_biometric_prompts(), 0);

    // "Unlock with Touch ID" still starts it on demand.
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    assert!(rig.keystore(d).answer_biometric_prompt(false));
    rig.settle_on(d, |c| c.touch_id_ends() == 2, WAIT);

    // A new lock (⌘L on the lock screen) arms it again; the lock itself starts nothing.
    window_lock(&rig, d);
    assert!(rig.guard(d).touch_id_attempt().is_none());
    activate(&rig, d);
    prompts_open(&rig, d, 1);
    assert!(rig.keystore(d).answer_biometric_prompt(true));
    rig.settle_on(
        d,
        |c| c.ui.page == Page::Main && c.touch_id_ends() == 3,
        WAIT,
    );
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);
    activate(&rig, d);
    assert_eq!(
        rig.keystore(d).open_biometric_prompts(),
        0,
        "nothing on page Main"
    );

    // After the lock of the unlocked window (its `Locked` event), the next activation starts it.
    window_lock(&rig, d);
    activate(&rig, d);
    prompts_open(&rig, d, 1);
    rig.guard(d).lock();
    rig.settle_on(d, |c| c.touch_id_ends() == 4, WAIT);
}

/// R145: no automatic attempt while a password unlock runs (the activation is spent; the unlock
/// is held in its worker by the R140 gate), and no attempt when Touch ID is not enrolled: no
/// button, and an activation starts nothing.
#[test]
fn touch_id_waits_for_a_password_unlock_and_needs_an_enrolment() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    let gate = Gate::install(&rig, d);
    let ends = rig.guard(d).unlock_ends();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret("wrong"));
    let (_, release) = gate.next();
    activate(&rig, d);
    {
        let c = rig.guard(d);
        assert!(c.ui.busy, "the password unlock still runs");
        assert!(
            c.touch_id_attempt().is_none(),
            "no Touch ID attempt while it runs"
        );
    }
    // The button does nothing while it runs either.
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    assert!(rig.guard(d).touch_id_attempt().is_none());
    release.send(()).expect("the attempt waits at the gate");
    rig.settle_on(d, |c| c.unlock_ends() > ends, WAIT);
    assert_eq!(rig.guard(d).ui.lock_error.as_deref(), Some(WRONG_PASSWORD));
    assert!(
        rig.guard(d).touch_id_attempt().is_none(),
        "the activation was spent"
    );
    assert_eq!(rig.keystore(d).open_biometric_prompts(), 0);

    // Not enrolled: no button; an activation starts nothing.
    rig.core(d).biometric().disable().expect("disable");
    window_lock(&rig, d);
    activate(&rig, d);
    let c = rig.guard(d);
    assert_eq!(c.touch_id_status(), Some(BiometricStatus::NotEnrolled));
    assert_eq!(c.touch_id_button(), (false, false));
    assert_eq!(c.touch_id_attempt(), None);
}

/// R135, R139: a sleep during a Touch ID attempt (a lock while locked) cancels it: the prompt
/// closes, a finger then finds no prompt, page Main never shows, and core stays locked. A later
/// attempt unlocks. R182: the branch is fixed (the cancel; the prompt has closed before the
/// finger). The other order, a match and then the lock before the key install, is core's
/// `lock_after_prompt_reply_never_unlocks`: its hook (`biometric_after_match`) is `cfg(test)` in
/// core, out of reach here.
#[test]
fn a_sleep_during_a_touch_id_attempt_never_shows_main() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    let main = watch_main(&rig, d);
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    rig.guard(d).on_system_sleep();
    prompts_open(&rig, d, 0);
    assert!(
        !rig.keystore(d).answer_biometric_prompt(true),
        "the sleep closed the prompt: the finger matches nothing"
    );
    rig.settle_on(d, |c| c.touch_id_ends() == 1, WAIT);
    rig.drain();
    assert_lock_screen_idle(&rig.guard(d), "after the sleep");
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
    assert!(!main.load(Ordering::SeqCst), "page Main showed at a render");

    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    assert!(rig.keystore(d).answer_biometric_prompt(true));
    rig.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
}

/// R145, R85: the texts of a Touch ID attempt that does not unlock. Cancel: none. The item gone
/// (`BiometricInvalidated`): "Touch ID is no longer set up. …", the button goes (the status read
/// again says `NotEnrolled`), and Settings → General offers the enrolment again (the switch is off
/// and usable). Any other failure: "Touch ID could not unlock p2pass. …", never the core's or the
/// OS's text. Each text goes with the next attempt.
#[test]
fn touch_id_failures_show_their_texts() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");

    // The item is gone at the match (a reboot or other fingers make core delete it).
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    rig.core(d).biometric().disable().expect("disable");
    assert!(rig.keystore(d).answer_biometric_prompt(true));
    let reads = rig.guard(d).touch_id_reads();
    rig.settle_on(
        d,
        |c| c.touch_id_ends() == 1 && c.touch_id_reads() > reads,
        WAIT,
    );
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.lock_error.as_deref(), Some(TOUCH_ID_RESET));
        assert_eq!(c.touch_id_attempt(), None);
        assert_eq!(c.touch_id_button(), (false, false), "the button goes");
    }
    ui_unlock(&rig, d, PASSWORD);
    // R150: page Main offers Touch ID again; "Not Now", then Settings offers it too.
    assert_eq!(rig.guard(d).confirm_vm(), offer(RESET_OFFER));
    rig.guard(d).dismiss_modal();
    open_general(&rig, d);
    rig.settle_on(d, |c| c.touch_id_reads() > reads + 1, WAIT);
    {
        let g = general(&rig.guard(d));
        assert!(
            !g.touch_id_on && g.touch_id_enabled,
            "Settings offers the enrolment"
        );
    }
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), true);
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    rig.guard(d).close_settings();
    window_lock(&rig, d);

    // Touch ID went away after the status read (another failure): the generic text.
    rig.keystore(d).set_biometric_available(false);
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| c.touch_id_ends() == 2, WAIT);
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.lock_error.as_deref(), Some(TOUCH_ID_FAILED));
        assert_eq!(c.touch_id_attempt(), None);
    }
    rig.settle_on(d, |c| c.touch_id_button() == (false, false), WAIT);

    // An error that core does not make on demand: no OS text (R85); Cancel and a lock: no text.
    let mut c = rig.guard(d);
    for (result, text) in [
        (
            Err(Error::KeyStore(
                "Touch ID keychain item: OSStatus -25308".into(),
            )),
            Some(TOUCH_ID_FAILED),
        ),
        (Err(Error::BiometricUnavailable), Some(TOUCH_ID_FAILED)),
        (Err(Error::BiometricInvalidated), Some(TOUCH_ID_RESET)),
        (Err(Error::BiometricCancelled), None),
        (Err(Error::Locked), None),
        (Ok(()), None),
    ] {
        c.ui.lock_error = None;
        let _ = c.apply_touch_id(result);
        assert_eq!(c.ui.lock_error.as_deref(), text);
    }
}

/// R146: the Touch ID switch of Settings → General. With no Touch ID it is off and disabled, with
/// "Touch ID is not available on this Mac."; on enrols and off disables, one change at a time and
/// disabled while it runs; a failure says "Could not change Touch ID. Try again." and the switch
/// shows the status read back; a lock drops the result (R13) and frees the switch.
#[test]
fn touch_id_switch_paths_and_texts() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    let shown = |rig: &TestRig| {
        let g = general(&rig.guard(d));
        (
            g.touch_id_on,
            g.touch_id_enabled,
            g.touch_id_line,
            g.touch_id_error,
        )
    };
    let reads = rig.guard(d).touch_id_reads();
    open_general(&rig, d);
    rig.settle_on(d, |c| c.touch_id_reads() > reads, WAIT);
    assert_eq!(
        shown(&rig),
        (false, false, TOUCH_ID_UNAVAILABLE.into(), String::new())
    );
    // A disabled switch changes nothing (the window does not call it; core refuses too).
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), true);
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    assert_eq!(
        shown(&rig).3,
        TOUCH_ID_CHANGE_FAILED,
        "Unavailable: the enrolment fails"
    );
    assert_eq!(
        rig.core(d).biometric().status(),
        BiometricStatus::Unavailable
    );

    rig.keystore(d).set_biometric_available(true);
    rig.guard(d).close_settings();
    open_general(&rig, d);
    rig.settle_on(d, |c| general(c).touch_id_enabled, WAIT);
    assert_eq!(shown(&rig), (false, true, String::new(), String::new()));

    // On: enrols; disabled while it runs; a second change does not start.
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), true);
    assert!(!shown(&rig).1, "disabled while it runs");
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), false);
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    assert_eq!(shown(&rig), (true, true, String::new(), String::new()));
    assert_eq!(rig.core(d).biometric().status(), BiometricStatus::Enrolled);
    // Off: disables.
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), false);
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    assert_eq!(shown(&rig), (false, true, String::new(), String::new()));
    assert_eq!(
        rig.core(d).biometric().status(),
        BiometricStatus::NotEnrolled
    );

    // A failure: the text, and the status read back (Touch ID went away).
    rig.keystore(d).set_biometric_available(false);
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), true);
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    assert_eq!(
        shown(&rig),
        (
            false,
            false,
            TOUCH_ID_UNAVAILABLE.into(),
            TOUCH_ID_CHANGE_FAILED.into()
        )
    );
    // The next change starts without the old failure.
    rig.keystore(d).set_biometric_available(true);
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), true);
    assert_eq!(shown(&rig).3, "");
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    assert!(shown(&rig).0);

    // R13: a lock drops the result; the change's end frees the switch in any session.
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), false);
    window_lock(&rig, d);
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    assert!(
        rig.guard(d).ui.settings.is_none(),
        "the lock closed Settings (R50)"
    );
    // On the lock screen the switch's call refuses (page Main only).
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), true);
    assert!(!rig.guard(d).touch_id_setting());
}

/// R145: after the setup, when Touch ID can be set up, the main window offers it once ("Use Touch
/// ID" enrols; "Not Now" closes it); without Touch ID there is no offer.
#[test]
fn setup_offers_touch_id_once() {
    let mut rig = TestRig::new();
    let d = rig.add_device("Mac A");
    rig.keystore(d).set_biometric_available(true);
    AppController::setup(
        rig.ctl(d),
        &rig.handle(),
        secret(PASSWORD),
        secret(PASSWORD),
    );
    rig.settle_on(
        d,
        |c| c.ui.page == Page::Main && !c.ui.setup_in_flight && !c.ui.busy,
        SLOW,
    );
    assert_eq!(rig.guard(d).confirm_vm(), offer(SETUP_OFFER));
    rig.guard(d).dismiss_modal();
    assert_eq!(rig.guard(d).confirm_vm(), None, "Not Now");
    window_lock(&rig, d);
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), None, "once");
    assert_eq!(
        rig.core(d).biometric().status(),
        BiometricStatus::NotEnrolled
    );

    // "Use Touch ID" enrols.
    let e = rig.add_device("Mac B");
    rig.keystore(e).set_biometric_available(true);
    AppController::setup(
        rig.ctl(e),
        &rig.handle(),
        secret(PASSWORD),
        secret(PASSWORD),
    );
    rig.settle_on(
        e,
        |c| c.ui.page == Page::Main && !c.ui.setup_in_flight && !c.ui.busy,
        SLOW,
    );
    assert_eq!(rig.guard(e).confirm_vm(), offer(SETUP_OFFER));
    AppController::confirm_modal(rig.ctl(e), &rig.handle());
    rig.settle_on(e, |c| !c.touch_id_setting(), WAIT);
    assert_eq!(rig.core(e).biometric().status(), BiometricStatus::Enrolled);
    assert_eq!(rig.guard(e).ui.toast, None);

    // No Touch ID on this Mac: no offer.
    let f = rig.add_device("Mac C");
    AppController::setup(
        rig.ctl(f),
        &rig.handle(),
        secret(PASSWORD),
        secret(PASSWORD),
    );
    rig.settle_on(
        f,
        |c| c.ui.page == Page::Main && !c.ui.setup_in_flight && !c.ui.busy,
        SLOW,
    );
    assert_eq!(rig.guard(f).confirm_vm(), None);
    assert_eq!(
        rig.guard(f).touch_id_status(),
        Some(BiometricStatus::Unavailable)
    );
}

/// R146: the offer's enrolment fails with no Settings sheet open: the toast says so.
#[test]
fn a_failed_offer_says_so_in_the_toast() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    rig.guard(d)
        .after_password_change(BiometricStatus::NotEnrolled);
    assert_eq!(rig.guard(d).confirm_vm(), offer(REENROL_OFFER));
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    let c = rig.guard(d);
    assert_eq!(c.ui.toast.as_deref(), Some(TOUCH_ID_CHANGE_FAILED));
    assert_eq!(c.touch_id_status(), Some(BiometricStatus::Unavailable));
}

/// R148 (Codex 1): a Touch ID attempt is `Ok` only after a match in this attempt. A password
/// attempt A, stamped before ⌘L and held in its worker until after it, unlocks core; Touch ID
/// attempt B, stamped after ⌘L, gets no finger. B must not give the lock fence an `Ok`: page Main
/// never shows, and core ends locked (A's unlock started before the lock).
#[test]
fn a_touch_id_attempt_without_a_match_never_shows_main() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    let main = watch_main(&rig, d);
    let gate = Gate::install(&rig, d);
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    let (_, release) = gate.next();
    rig.guard(d).lock();
    release.send(()).expect("A waits at the gate");
    let deadline = Instant::now() + WAIT;
    while rig.core(d).lock_state() != LockState::Unlocked {
        assert!(Instant::now() < deadline, "A did not unlock core");
        thread::sleep(Duration::from_millis(1));
    }
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| c.touch_id_ends() == 1 && c.unlock_ends() == 1, WAIT);
    let deadline = Instant::now() + WAIT;
    while rig.core(d).lock_state() != LockState::Locked {
        assert!(Instant::now() < deadline, "core did not lock again");
        rig.drain();
        thread::sleep(Duration::from_millis(1));
    }
    rig.drain();
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
    assert!(!main.load(Ordering::SeqCst), "page Main showed at a render");
    assert_eq!(
        rig.keystore(d).open_biometric_prompts(),
        0,
        "B showed no prompt"
    );
}

/// R150 (Claude I1, brief T4): an attempt that ends `BiometricInvalidated` (here the item is gone
/// at the match) leaves an obligation that survives the lock screen's sessions; the next page
/// Main after an unlock offers Touch ID again once, with its own text.
#[test]
fn an_invalidated_touch_id_offers_it_again_once() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    rig.core(d).biometric().disable().expect("disable");
    let reads = rig.guard(d).touch_id_reads();
    assert!(rig.keystore(d).answer_biometric_prompt(true));
    rig.settle_on(
        d,
        |c| c.touch_id_ends() == 1 && c.touch_id_reads() > reads,
        WAIT,
    );
    // ⌘L on the lock screen: a new session; the obligation stays.
    window_lock(&rig, d);
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), offer(RESET_OFFER));
    rig.guard(d).dismiss_modal();
    window_lock(&rig, d);
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), None, "once");
}

/// R149, R150, R159: a lockout that a status read sees deletes the item (core) and leaves the
/// obligation; once the OS enables Touch ID again (a read says `NotEnrolled`), the next page Main
/// offers it again. While the newest status is `Unavailable`, there is no offer and the obligation
/// stays.
#[test]
fn a_lockout_offers_touch_id_again_after_the_password() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    rig.keystore(d).set_biometric_lockout(true);
    activate(&rig, d);
    {
        let c = rig.guard(d);
        assert_eq!(c.touch_id_status(), Some(BiometricStatus::LockedOut));
        assert_eq!(c.touch_id_button(), (false, false));
    }
    assert_eq!(
        rig.core(d).biometric().status(),
        BiometricStatus::Unavailable
    );
    rig.keystore(d).set_biometric_lockout(false);
    activate(&rig, d);
    assert_eq!(
        rig.guard(d).touch_id_status(),
        Some(BiometricStatus::NotEnrolled)
    );
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), offer(RESET_OFFER));

    // A lockout seen while the OS still has Touch ID locked out at the unlock: no offer, and the
    // obligation is kept (R159) until Touch ID is back.
    rig.guard(d).dismiss_modal();
    rig.core(d).biometric().enroll().expect("enrol");
    window_lock(&rig, d);
    rig.keystore(d).set_biometric_lockout(true);
    activate(&rig, d);
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), None, "Unavailable: no offer");
    assert!(rig.guard(d).touch_id_offer_pending(), "R159: kept");
    rig.keystore(d).set_biometric_lockout(false);
    window_lock(&rig, d);
    activate(&rig, d);
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(
        rig.guard(d).confirm_vm(),
        offer(RESET_OFFER),
        "offered once available"
    );
    assert!(!rig.guard(d).touch_id_offer_pending());
}

/// R179, R150 (Codex final review 3): a lockout whose delete fails keeps the item, and core's
/// marker keeps Touch ID off. Once the OS ends the lockout, the status stays `Unavailable` (no
/// button, no automatic prompt) while the delete fails; once it works, one read says `LockedOut`
/// (the obligation), and after the password the next page Main offers Touch ID again.
#[test]
fn a_lockout_whose_delete_fails_offers_touch_id_once_the_item_is_gone() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    rig.keystore(d).set_biometric_delete_fails(true);
    rig.keystore(d).set_biometric_lockout(true);
    activate(&rig, d);
    assert_eq!(
        rig.guard(d).touch_id_status(),
        Some(BiometricStatus::Unavailable)
    );
    rig.keystore(d).set_biometric_lockout(false);
    activate(&rig, d);
    {
        let c = rig.guard(d);
        assert_eq!(
            c.touch_id_status(),
            Some(BiometricStatus::Unavailable),
            "the item survives, and Touch ID stays off"
        );
        assert_eq!(c.touch_id_button(), (false, false));
        assert_eq!(c.touch_id_attempt(), None, "no automatic attempt");
    }
    assert_eq!(rig.keystore(d).open_biometric_prompts(), 0);
    rig.keystore(d).set_biometric_delete_fails(false);
    activate(&rig, d);
    assert_eq!(
        rig.guard(d).touch_id_status(),
        Some(BiometricStatus::LockedOut)
    );
    assert!(
        rig.guard(d).touch_id_offer_pending(),
        "R150: the obligation"
    );
    activate(&rig, d);
    assert_eq!(
        rig.guard(d).touch_id_status(),
        Some(BiometricStatus::NotEnrolled)
    );
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), offer(RESET_OFFER));
}

/// R150, R162: a committed password change whose result a lock dropped and an invalidated attempt
/// give one offer at the next page Main (the password change's text); it spends both, so no offer
/// comes at the next unlock.
#[test]
fn both_reenrol_obligations_give_one_offer() {
    let mut rig = TestRig::new();
    let d = rig.add_device("Mac A");
    rig.keystore(d).set_biometric_available(true);
    rig.core(d).setup(PASSWORD).expect("setup");
    rig.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
    rig.core(d).biometric().enroll().expect("enrol");
    open_general(&rig, d);
    commit_change(&rig, d);
    // The lock and its `Locked` event.
    window_lock(&rig, d);
    rig.settle_on(d, |c| c.reenrol_pending(), WAIT);
    // An attempt that ends `BiometricInvalidated`: the change deleted the item.
    let _ = rig.guard(d).show_touch_id_status(BiometricStatus::Enrolled);
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    let reads = rig.guard(d).touch_id_reads();
    assert!(rig.keystore(d).answer_biometric_prompt(true));
    rig.settle_on(
        d,
        |c| c.touch_id_ends() == 1 && c.touch_id_reads() > reads,
        WAIT,
    );
    assert_eq!(rig.guard(d).ui.lock_error.as_deref(), Some(TOUCH_ID_RESET));
    ui_unlock(&rig, d, NEW_PASSWORD);
    {
        let c = rig.guard(d);
        assert_eq!(c.confirm_vm(), offer(REENROL_OFFER));
        assert_eq!(c.ui.modals.len(), 1, "one offer");
    }
    // R162: the one offer shown spends both obligations; its decline brings no second offer.
    assert!(!rig.guard(d).touch_id_offer_pending());
    rig.guard(d).dismiss_modal();
    window_lock(&rig, d);
    ui_unlock(&rig, d, NEW_PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), None, "both spent");
}

/// R152 (Codex 3): a slow `Locked` event of a lock that came before a Touch ID attempt started
/// (the attempt subscribed after that lock, so the lock does not cancel it) does not free the
/// attempt: the button stays busy, a click opens no second prompt, and the prompt's match ends it
/// normally.
#[test]
fn a_delayed_locked_event_keeps_the_touch_id_attempt() {
    let mut rig = TestRig::new();
    let d = rig.add_device("Mac A");
    rig.keystore(d).set_biometric_available(true);
    rig.core(d).setup(PASSWORD).expect("setup");
    rig.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
    rig.core(d).biometric().enroll().expect("enrol");
    read_touch_id(&rig, d);
    // ⌘L: its `Locked` event waits in the channel.
    rig.guard(d).lock();
    let before = rig.guard(d).epoch();
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    // R161: the `Locked` event's new session runs now (the test fails if it does not come).
    rig.settle_on(d, |c| c.epoch() != before, WAIT);
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.page, Page::Lock);
        assert_eq!(c.touch_id_button(), (true, true), "the attempt still shows");
    }
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    assert_eq!(
        rig.keystore(d).open_biometric_prompts(),
        1,
        "no second prompt"
    );
    assert!(rig.keystore(d).answer_biometric_prompt(true));
    rig.settle_on(
        d,
        |c| c.ui.page == Page::Main && c.touch_id_ends() == 1,
        WAIT,
    );
    assert_eq!(rig.guard(d).touch_id_attempt(), None);
}

/// R152 (Codex 3, Claude M1): an event lag (a new session with no lock) keeps the Touch ID
/// attempt: the button stays busy, a click opens no second prompt, the password submit is
/// refused; the prompt's answer ends it normally.
#[test]
fn a_lag_keeps_the_touch_id_attempt() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    let _ = rig.guard(d).on_events_lagged();
    assert_eq!(
        rig.guard(d).touch_id_button(),
        (true, true),
        "busy after the lag"
    );
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    assert_eq!(
        rig.keystore(d).open_biometric_prompts(),
        1,
        "no second prompt"
    );
    let ends = rig.guard(d).unlock_ends();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    assert!(!rig.guard(d).ui.busy, "the password submit is refused");
    assert!(rig.keystore(d).answer_biometric_prompt(true));
    rig.settle_on(
        d,
        |c| c.ui.page == Page::Main && c.touch_id_ends() == 1,
        WAIT,
    );
    assert_eq!(rig.guard(d).unlock_ends(), ends, "no password attempt ran");
}

/// R152 (Codex 7): a Touch ID attempt that ends with no result (a panic: only its `finish` runs)
/// frees the lock screen; the end of another stamp changes nothing. Tested at that level: core
/// has no panic to inject.
#[test]
fn a_touch_id_attempt_with_no_result_frees_the_field() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    let stamp = rig.guard(d).touch_id_attempt().expect("the attempt lives");
    {
        let mut c = rig.guard(d);
        let _ = c.touch_id_attempt_ended(stamp + 1, false, false);
        assert_eq!(c.touch_id_button(), (true, true), "another attempt's end");
        let _ = c.touch_id_attempt_ended(stamp, false, false);
        assert_eq!(c.touch_id_attempt(), None);
        assert_eq!(
            c.touch_id_button(),
            (true, false),
            "the field is enabled again"
        );
    }
    assert!(rig.keystore(d).answer_biometric_prompt(false));
    rig.settle_on(d, |c| c.touch_id_ends() >= 1, WAIT);
    assert_lock_screen_idle(&rig.guard(d), "the late completion");
}

/// The next completion that the rig's runtime posts, held back (not run).
fn hold_next_completion(rig: &TestRig) -> Job {
    rig.jobs.recv_timeout(WAIT).expect("a completion")
}

/// R153 (Codex 5): a status read that started before an enrolment and completes after its
/// read-back does not overwrite `Enrolled` (one newest status, stamped by its read, R160).
#[test]
fn an_older_status_read_does_not_overwrite_a_newer_one() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    rig.keystore(d).set_biometric_available(true);
    open_general(&rig, d);
    rig.settle_on(d, |c| general(c).touch_id_enabled, WAIT);
    rig.drain();
    AppController::run_followups(rig.ctl(d), &rig.handle(), vec![Followup::TouchIdStatus]);
    let older = hold_next_completion(&rig);
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), true);
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    assert_eq!(
        rig.guard(d).touch_id_status(),
        Some(BiometricStatus::Enrolled)
    );
    older();
    let c = rig.guard(d);
    assert_eq!(c.touch_id_status(), Some(BiometricStatus::Enrolled));
    assert!(general(&c).touch_id_on);
}

/// R153 (Claude M3): a switch result that ⌘L dropped still updates the status: the lock screen
/// shows "Unlock with Touch ID" after an enrolment that the lock overtook.
#[test]
fn a_dropped_switch_result_still_updates_the_lock_screen() {
    let mut rig = TestRig::new();
    let d = add_settled_unlocked(&mut rig, "Mac A");
    rig.keystore(d).set_biometric_available(true);
    open_general(&rig, d);
    rig.settle_on(d, |c| general(c).touch_id_enabled, WAIT);
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), true);
    // The enrolment is done in core (its completion not run yet), then ⌘L.
    let deadline = Instant::now() + WAIT;
    while rig.core(d).biometric().status() != BiometricStatus::Enrolled {
        assert!(Instant::now() < deadline, "the enrolment did not happen");
        thread::sleep(Duration::from_millis(1));
    }
    window_lock(&rig, d);
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    let c = rig.guard(d);
    assert_eq!(c.ui.page, Page::Lock);
    assert_eq!(c.touch_id_button(), (true, false));
}

/// R159 (Codex new 2, Claude M2): an attempt that ends `BiometricInvalidated` after an event lag
/// (its `apply` is dropped) still reads the status in its `finish`: the lock screen loses the
/// button, and the next page Main offers Touch ID again.
#[test]
fn an_invalidation_after_a_lag_offers_touch_id_again() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    let _ = rig.guard(d).on_events_lagged();
    rig.core(d).biometric().disable().expect("disable");
    assert!(rig.keystore(d).answer_biometric_prompt(true));
    rig.settle_on(
        d,
        |c| c.touch_id_ends() == 1 && c.touch_id_status() == Some(BiometricStatus::NotEnrolled),
        WAIT,
    );
    assert_eq!(rig.guard(d).touch_id_button(), (false, false));
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), offer(RESET_OFFER));
}

/// R159: the same after a delayed `Locked` event of a lock that came before the attempt started.
#[test]
fn an_invalidation_after_a_delayed_locked_event_offers_touch_id_again() {
    let mut rig = TestRig::new();
    let d = rig.add_device("Mac A");
    rig.keystore(d).set_biometric_available(true);
    rig.core(d).setup(PASSWORD).expect("setup");
    rig.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
    rig.core(d).biometric().enroll().expect("enrol");
    read_touch_id(&rig, d);
    rig.guard(d).lock();
    let before = rig.guard(d).epoch();
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    prompts_open(&rig, d, 1);
    rig.settle_on(d, |c| c.epoch() != before, WAIT);
    rig.core(d).biometric().disable().expect("disable");
    assert!(rig.keystore(d).answer_biometric_prompt(true));
    rig.settle_on(
        d,
        |c| c.touch_id_ends() == 1 && c.touch_id_status() == Some(BiometricStatus::NotEnrolled),
        WAIT,
    );
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), offer(RESET_OFFER));
}

/// R159, T7: an attempt that meets the OS lockout deletes the item; the password unlock while the
/// lockout lasts shows no offer and keeps the obligation; once the lockout ends (a read says
/// `NotEnrolled`), the next unlock offers Touch ID again. R179: the attempt's lockout leaves
/// core's marker, so the status read after the attempt says `LockedOut` (once).
#[test]
fn the_lockout_obligation_waits_for_touch_id() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    rig.keystore(d).set_biometric_lockout(true);
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    rig.settle_on(
        d,
        |c| c.touch_id_ends() == 1 && c.touch_id_status() == Some(BiometricStatus::LockedOut),
        WAIT,
    );
    assert_eq!(
        rig.core(d).biometric().status(),
        BiometricStatus::Unavailable
    );
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(
        rig.guard(d).confirm_vm(),
        None,
        "no offer during the lockout"
    );
    assert!(rig.guard(d).touch_id_offer_pending(), "kept");
    window_lock(&rig, d);
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), None, "still locked out");
    rig.keystore(d).set_biometric_lockout(false);
    window_lock(&rig, d);
    activate(&rig, d);
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), offer(RESET_OFFER));
    assert!(!rig.guard(d).touch_id_offer_pending(), "spent by the offer");
}

/// R159: an enrolment through the Settings switch spends the obligation: no offer later.
#[test]
fn an_enrolment_spends_the_reset_obligation() {
    let mut rig = TestRig::new();
    let d = add_touch_id_locked(&mut rig, "Mac A");
    rig.keystore(d).set_biometric_lockout(true);
    AppController::unlock_touch_id(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| c.touch_id_ends() == 1, WAIT);
    ui_unlock(&rig, d, PASSWORD);
    assert!(rig.guard(d).touch_id_offer_pending());
    rig.keystore(d).set_biometric_lockout(false);
    open_general(&rig, d);
    rig.settle_on(d, |c| general(c).touch_id_enabled, WAIT);
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), true);
    rig.settle_on(d, |c| !c.touch_id_setting(), WAIT);
    assert_eq!(rig.core(d).biometric().status(), BiometricStatus::Enrolled);
    assert!(
        !rig.guard(d).touch_id_offer_pending(),
        "spent by the enrolment"
    );
    rig.guard(d).close_settings();
    window_lock(&rig, d);
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).confirm_vm(), None);
}

/// R160 (Claude M5): statuses are ordered by the read itself, not by the dispatch. During a
/// change of the master password (two slow Argon2id runs), a status read that runs before the
/// change deletes the item reads `Enrolled`; held back, it completes after the change's read-back
/// (`NotEnrolled`) and must not overwrite it.
#[test]
fn a_read_before_a_change_write_does_not_win() {
    let mut rig = TestRig::new();
    let (d, _) = add_slow_device(&mut rig, "Mac A", Duration::from_millis(300));
    rig.keystore(d).set_biometric_available(true);
    rig.settle_on(d, |c| c.ui.page == Page::Main, SLOW);
    rig.core(d).biometric().enroll().expect("enrol");
    open_general(&rig, d);
    rig.settle_on(
        d,
        |c| general(c).touch_id_on && c.ui.settings.as_ref().is_some_and(|s| s.devices.is_some()),
        WAIT,
    );
    rig.drain();
    change_master(&rig, d, PASSWORD, NEW_PASSWORD, NEW_PASSWORD);
    AppController::run_followups(rig.ctl(d), &rig.handle(), vec![Followup::TouchIdStatus]);
    let older = hold_next_completion(&rig);
    rig.settle_on(d, |c| !general(c).busy, SLOW);
    assert_eq!(
        rig.guard(d).touch_id_status(),
        Some(BiometricStatus::NotEnrolled),
        "the change's read-back"
    );
    older();
    assert_eq!(
        rig.guard(d).touch_id_status(),
        Some(BiometricStatus::NotEnrolled),
        "the earlier read does not win"
    );
}

/// R163 (Codex, Claude M1): an enrolment spends only an older reset obligation. Here a lockout
/// read that comes after the enrolment's read-back sets the obligation, and the enrolment's
/// completion, held back behind it, must not spend it: once Touch ID is back (`NotEnrolled`), the
/// next unlock offers it again.
#[test]
fn an_enrolment_keeps_a_newer_reset_obligation() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    rig.keystore(d).set_biometric_available(true);
    open_general(&rig, d);
    rig.settle_on(
        d,
        |c| {
            general(c).touch_id_enabled
                && c.ui.settings.as_ref().is_some_and(|s| s.devices.is_some())
        },
        WAIT,
    );
    rig.drain();
    AppController::set_touch_id(rig.ctl(d), &rig.handle(), true);
    let enrolment = hold_next_completion(&rig);
    assert_eq!(rig.core(d).biometric().status(), BiometricStatus::Enrolled);
    // The lockout: a newer read deletes the item and sets the obligation.
    rig.keystore(d).set_biometric_lockout(true);
    read_touch_id(&rig, d);
    assert_eq!(
        rig.guard(d).touch_id_status(),
        Some(BiometricStatus::LockedOut)
    );
    assert!(rig.guard(d).touch_id_offer_pending());
    enrolment();
    assert!(
        rig.guard(d).touch_id_offer_pending(),
        "the older enrolment keeps it"
    );
    rig.keystore(d).set_biometric_lockout(false);
    read_touch_id(&rig, d);
    rig.guard(d).close_settings();
    rig.guard(d).lock();
    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    rig.settle_on(d, |c| c.ui.page == Page::Main && !c.ui.busy, WAIT);
    assert_eq!(rig.guard(d).confirm_vm(), offer(RESET_OFFER));
}

/// R163 (Claude M1): an enrolment whose own read-back says `LockedOut` (the lockout began
/// between the add and the read-back; core deleted the new item) keeps the obligation; one whose
/// newer read-back says `Enrolled` spends it; an older one does not. Tested at the level of the
/// change's end: core has no lockout to inject between the add and the read-back.
#[test]
fn an_enrolment_spends_the_obligation_only_when_it_is_newer_and_enrolled() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let mut c = rig.guard(d);
    let _ = c.show_touch_id_status(BiometricStatus::LockedOut);
    assert!(c.touch_id_offer_pending());
    let newer = 1_000;
    let _ = c.touch_id_change_ended(Some((true, newer, BiometricStatus::LockedOut)));
    assert!(c.touch_id_offer_pending(), "its read-back says LockedOut");
    let _ = c.touch_id_change_ended(Some((true, 0, BiometricStatus::Enrolled)));
    assert!(c.touch_id_offer_pending(), "an older read-back");
    let _ = c.touch_id_change_ended(Some((false, newer + 1, BiometricStatus::Enrolled)));
    assert!(c.touch_id_offer_pending(), "no enrolment");
    let _ = c.touch_id_change_ended(Some((true, newer + 2, BiometricStatus::Enrolled)));
    assert!(!c.touch_id_offer_pending(), "a newer enrolment spends it");
    assert!(!c.touch_id_setting());
}

// ------------------------------------------------- the menu bar icon and the close button

/// A device whose stored "Keep running in the menu bar when the window closes" is `keep`, with its
/// start read not started.
fn keep_running_device(rig: &mut TestRig, keep: bool) -> usize {
    let d = add_settled_unlocked(rig, "Mac A");
    rig.core(d)
        .settings()
        .set_keep_running_on_close(keep)
        .unwrap();
    d
}

/// The start read of device `d`, settled.
fn read_keep_running(rig: &TestRig, d: usize) {
    AppController::start_settings_read(rig.ctl(d), &rig.handle());
    rig.settle_on(d, AppController::keep_running_known, WAIT);
}

/// Counts the renders of device `d` (the change hook, as the bridge's `render`).
fn count_renders(rig: &TestRig, d: usize) -> Arc<AtomicUsize> {
    let renders = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&renders);
    rig.guard(d).set_on_change(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    renders
}

/// Settings → General's toggle: (shown on, enabled, error line).
fn keep_running_toggle(c: &Ctl) -> (bool, bool, String) {
    let g = general(c);
    (
        g.keep_running_on,
        g.keep_running_enabled,
        g.keep_running_error,
    )
}

/// The cache is the default (on, so the close button hides the window) until the start read
/// ends; the toggle cannot change it before that; then the stored value applies.
#[test]
fn keep_running_is_on_until_the_start_read_ends() {
    let mut rig = TestRig::new();
    let d = keep_running_device(&mut rig, false);
    assert_eq!(rig.guard(d).close_action(), CloseAction::Hide);
    assert!(!rig.guard(d).keep_running_known());
    // Opened first: `open_general` drains the rig.
    open_general(&rig, d);
    assert_eq!(
        keep_running_toggle(&rig.guard(d)),
        (true, false, String::new()),
        "the default, disabled until the read ends"
    );

    AppController::start_settings_read(rig.ctl(d), &rig.handle());
    // The completion runs only when the rig drains: the read has not ended for the controller.
    assert_eq!(rig.guard(d).close_action(), CloseAction::Hide);
    assert!(!keep_running_toggle(&rig.guard(d)).1);
    AppController::set_keep_running(rig.ctl(d), &rig.handle(), false);
    assert!(
        !rig.guard(d).keep_running_saving(),
        "no set before the read"
    );

    rig.settle_on(d, AppController::keep_running_known, WAIT);
    assert_eq!(rig.guard(d).close_action(), CloseAction::Quit);
    assert_eq!(
        keep_running_toggle(&rig.guard(d)),
        (false, true, String::new())
    );
}

/// R13: a device setting, not session state. A lock between the start read and its completion
/// does not drop the read, and locks after it keep the cached value.
#[test]
fn keep_running_start_read_and_cache_survive_a_lock() {
    let mut rig = TestRig::new();
    let d = keep_running_device(&mut rig, false);
    let epoch = rig.guard(d).epoch();
    AppController::start_settings_read(rig.ctl(d), &rig.handle());
    rig.guard(d).lock();
    assert_ne!(rig.guard(d).epoch(), epoch, "a new session");
    rig.settle_on(d, AppController::keep_running_known, WAIT);
    assert_eq!(
        rig.guard(d).close_action(),
        CloseAction::Quit,
        "the read applied after the lock"
    );

    // The `Locked` event's session, an unlock, and a lock again.
    rig.settle_on(d, |c| c.epoch() == Epoch(epoch.0 + 2), WAIT);
    ui_unlock(&rig, d, PASSWORD);
    relock_and_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).close_action(), CloseAction::Quit);
    assert!(rig.guard(d).keep_running_known());
}

/// A stored value that does not read keeps the default (on), as the auto-lock keeps 15 minutes on
/// a read error (R121); the toggle is usable.
#[test]
fn keep_running_read_error_keeps_the_default() {
    let mut rig = TestRig::new();
    let d = keep_running_device(&mut rig, false);
    let mut store = Store::open(&rig.db_path(d)).expect("open the store");
    store
        .tx(|tx| Store::set_setting(tx, "keep_running_on_close", "sometimes"))
        .expect("write a malformed value");
    assert!(rig.core(d).settings().keep_running_on_close().is_err());
    read_keep_running(&rig, d);
    assert_eq!(rig.guard(d).close_action(), CloseAction::Hide);
    open_general(&rig, d);
    assert_eq!(
        keep_running_toggle(&rig.guard(d)),
        (true, true, String::new())
    );
}

/// The toggle writes the store and the cache (one set at a time, the toggle disabled while it
/// runs), the window renders, and the close action follows.
#[test]
fn keep_running_toggle_writes_and_renders() {
    let mut rig = TestRig::new();
    let d = keep_running_device(&mut rig, true);
    read_keep_running(&rig, d);
    open_general(&rig, d);
    assert_eq!(
        keep_running_toggle(&rig.guard(d)),
        (true, true, String::new())
    );
    let renders = count_renders(&rig, d);

    AppController::set_keep_running(rig.ctl(d), &rig.handle(), false);
    assert!(rig.guard(d).keep_running_saving(), "the set runs");
    assert_eq!(
        keep_running_toggle(&rig.guard(d)),
        (true, false, String::new()),
        "disabled, and it shows the stored value until the set ends"
    );
    // One set at a time.
    AppController::set_keep_running(rig.ctl(d), &rig.handle(), true);
    rig.settle_on(d, |c| !c.keep_running_saving(), WAIT);
    rig.drain();
    assert!(renders.load(Ordering::SeqCst) > 0, "the completion renders");
    assert!(!rig.core(d).settings().keep_running_on_close().unwrap());
    assert_eq!(
        keep_running_toggle(&rig.guard(d)),
        (false, true, String::new())
    );
    assert_eq!(rig.guard(d).close_action(), CloseAction::Quit);

    // The same value is a no-op; the other one goes back.
    AppController::set_keep_running(rig.ctl(d), &rig.handle(), false);
    assert!(!rig.guard(d).keep_running_saving());
    AppController::set_keep_running(rig.ctl(d), &rig.handle(), true);
    rig.settle_on(d, |c| !c.keep_running_saving(), WAIT);
    assert!(rig.core(d).settings().keep_running_on_close().unwrap());
    assert_eq!(rig.guard(d).close_action(), CloseAction::Hide);

    // Only from Settings → General.
    rig.guard(d).close_settings();
    AppController::set_keep_running(rig.ctl(d), &rig.handle(), false);
    assert!(!rig.guard(d).keep_running_saving());
}

/// A set that the store refuses says "Could not save the setting. Try again."; the toggle and the
/// close action keep the stored value; the next set clears the message.
#[test]
fn keep_running_failed_write_reverts_with_an_error() {
    let mut rig = TestRig::new();
    let d = keep_running_device(&mut rig, true);
    read_keep_running(&rig, d);
    let mut store = Store::open(&rig.db_path(d)).expect("open the store");
    store
        .tx(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER refuse_keep_running BEFORE INSERT ON settings \
                 WHEN NEW.key = 'keep_running_on_close' \
                 BEGIN SELECT RAISE(ABORT, 'refused by the test'); END;",
            )?;
            Ok(())
        })
        .expect("install the trigger");
    open_general(&rig, d);

    AppController::set_keep_running(rig.ctl(d), &rig.handle(), false);
    rig.settle_on(d, |c| !c.keep_running_saving(), WAIT);
    rig.drain();
    assert!(rig.core(d).settings().keep_running_on_close().unwrap());
    assert_eq!(
        keep_running_toggle(&rig.guard(d)),
        (true, true, SAVE_FAILED.to_owned())
    );
    assert_eq!(rig.guard(d).close_action(), CloseAction::Hide);

    store
        .tx(|tx| {
            tx.execute_batch("DROP TRIGGER refuse_keep_running;")?;
            Ok(())
        })
        .expect("drop the trigger");
    AppController::set_keep_running(rig.ctl(d), &rig.handle(), false);
    assert_eq!(
        keep_running_toggle(&rig.guard(d)).2,
        "",
        "a new set clears it"
    );
    rig.settle_on(d, |c| !c.keep_running_saving(), WAIT);
    assert_eq!(rig.guard(d).close_action(), CloseAction::Quit);
}

/// The icon menu's Lock/Unlock item follows the page: none before the first setup, "Lock" on the
/// main window, "Unlock" on the lock screen; it changes after a lock and an unlock.
#[test]
fn tray_lock_item_follows_the_page() {
    let mut rig = TestRig::new();
    let d = rig.add_device("Mac A");
    assert_eq!(rig.guard(d).ui.page, Page::Onboarding);
    assert_eq!(rig.guard(d).tray_lock_item(), TrayLockItem::None);

    rig.core(d).setup(PASSWORD).expect("setup");
    rig.settle_on(d, |c| c.ui.page == Page::Main, WAIT);
    assert_eq!(rig.guard(d).tray_lock_item(), TrayLockItem::Lock);

    rig.guard(d).lock();
    assert_eq!(rig.guard(d).tray_lock_item(), TrayLockItem::Unlock);
    ui_unlock(&rig, d, PASSWORD);
    assert_eq!(rig.guard(d).tray_lock_item(), TrayLockItem::Lock);
}

/// The icon menu's Lock is the app menu's Lock (⌘L, R28): the main window locks; before the first
/// setup it does nothing.
#[test]
fn tray_lock_locks_like_the_menu_lock() {
    let mut rig = TestRig::new();
    let fresh = rig.add_device("Mac A");
    let epoch = rig.guard(fresh).epoch();
    bridge::menu_lock(rig.ctl(fresh));
    assert_eq!(rig.guard(fresh).ui.page, Page::Onboarding);
    assert_eq!(rig.guard(fresh).epoch(), epoch, "nothing to lock");

    let d = add_settled_unlocked(&mut rig, "Mac B");
    let epoch = rig.guard(d).epoch();
    bridge::menu_lock(rig.ctl(d));
    assert_eq!(rig.guard(d).ui.page, Page::Lock);
    assert_eq!(rig.core(d).lock_state(), LockState::Locked);
    assert_eq!(rig.guard(d).epoch(), Epoch(epoch.0 + 1), "a new session");
    assert_eq!(rig.guard(d).tray_lock_item(), TrayLockItem::Unlock);
}

/// R109 when the close button hides the window ("Keep running…" on): the camera of a running scan
/// stops, as at quit, and the join sheet stays on its paste view; the hide does not lock.
#[test]
fn hiding_the_window_stops_the_scan_and_does_not_lock() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let camera = fake_camera(&rig, d);
    let scan = start_scan(&rig, d);
    assert!(rig.guard(d).scan_shows(scan));
    let epoch = rig.guard(d).epoch();

    rig.guard(d).window_hidden();
    assert_eq!(camera.stops(), 1, "the camera stopped");
    assert_eq!(scan_state(&rig.guard(d)), "off");
    assert!(!rig.guard(d).scan_shows(scan));
    assert!(rig.guard(d).ui.join.is_some(), "the sheet stays");
    assert_eq!(rig.guard(d).ui.page, Page::Main);
    assert_eq!(rig.guard(d).epoch(), epoch, "no lock, no new session");
    assert_eq!(rig.core(d).lock_state(), LockState::Unlocked);

    // With no scan, nothing happens.
    rig.guard(d).window_hidden();
    assert_eq!(camera.stops(), 1);
}

/// R13 for a set of the switch: a lock between its dispatch and its completion does not leave the
/// switch disabled or drop the value; the cache is the stored value.
#[test]
fn keep_running_set_survives_a_lock() {
    let mut rig = TestRig::new();
    let d = keep_running_device(&mut rig, true);
    read_keep_running(&rig, d);
    open_general(&rig, d);
    AppController::set_keep_running(rig.ctl(d), &rig.handle(), false);
    assert!(rig.guard(d).keep_running_saving());
    rig.guard(d).lock();
    rig.settle_on(d, |c| !c.keep_running_saving(), WAIT);
    assert!(!rig.core(d).settings().keep_running_on_close().unwrap());
    assert_eq!(rig.guard(d).close_action(), CloseAction::Quit);

    rig.settle_on(d, |c| c.ui.page == Page::Lock, WAIT);
    ui_unlock(&rig, d, PASSWORD);
    open_general(&rig, d);
    assert_eq!(
        keep_running_toggle(&rig.guard(d)),
        (false, true, String::new()),
        "the stored value, usable again"
    );
}

// ------------------------------------------- sync details Task 6: the saved sync times

/// The two live times of `peer` in `vault` on `node` (`sync_health`): `received_all_at`,
/// `peer_had_all_at`.
fn live_times(node: &Node<MemTransport>, vault: VaultId, peer: PeerId) -> Floor {
    node.sync_health()
        .expect("sync health")
        .iter()
        .filter(|v| v.vault == vault)
        .flat_map(|v| &v.members)
        .find(|m| m.peer == peer)
        .map_or_else(Floor::default, |m| Floor {
            received_all_at: m.received_all_at,
            peer_had_all_at: m.peer_had_all_at,
        })
}

/// Runs the UI closures until `node` of device `d` shows `want` as the live times of `peer`.
fn wait_live_times(rig: &TestRig, d: usize, vault: VaultId, peer: PeerId, want: Floor) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while live_times(rig.node(d), vault, peer) != want {
        assert!(
            Instant::now() < deadline,
            "the live times are {:?}, not {want:?}",
            live_times(rig.node(d), vault, peer)
        );
        rig.drain();
        thread::sleep(Duration::from_millis(20));
    }
}

/// One minute tick of device `d` (the bridge's 60 s timer), settled.
fn sync_minute(rig: &TestRig, d: usize) {
    let before = rig.guard(d).sync_ticks();
    AppController::sync_minute_tick(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| c.sync_ticks() > before, WAIT);
}

/// Both times at `at`.
fn both_at(at: u64) -> Floor {
    Floor {
        received_all_at: Some(at),
        peer_had_all_at: Some(at),
    }
}

/// Design §6: after a sync and a minute tick, `health.json` holds both times of the other
/// device. After a restart of A's node (no session: B is out of reach), the new node has no time,
/// and a new controller on that file has both before any session. Review I2: a device that does
/// not hold the vault drops its times at load.
#[test]
fn sync_times_survive_a_restart() {
    let mut rig = TestRig::new();
    let (dir_a, dir_b) = (
        tempfile::tempdir().expect("temp dir"),
        tempfile::tempdir().expect("temp dir"),
    );
    let (a, b, vault) = paired_cores(dir_a.path(), dir_b.path());
    let (pa, pb) = (a.peer_id(), b.peer_id());
    let da = rig.add_core(a, dir_a);
    let _db = rig.add_core(b, dir_b);
    let path = rig.health_path(da);
    rig.guard(da).open_sync_times(path.clone());
    assert_eq!(rig.guard(da).saved_sync_times(vault, pb), Floor::default());
    // The paired cores have manual clocks at `TEST_NOW_MS`.
    wait_live_times(&rig, da, vault, pb, both_at(TEST_NOW_MS));
    assert!(!path.exists(), "no tick yet, no file");
    sync_minute(&rig, da);
    assert_eq!(
        rig.guard(da).saved_sync_times(vault, pb),
        both_at(TEST_NOW_MS)
    );
    assert!(path.exists(), "the tick saved the file");

    // The restart: A's node stops, and a new node on the same core starts with no time.
    rig.net.set_reachable(pa, pb, false);
    rig.rt.block_on(rig.node(da).shutdown());
    let node = {
        let _rt = rig.rt.tokio().enter();
        Node::start(rig.core(da).clone(), rig.net.transport(pa))
    };
    assert_eq!(
        live_times(&node, vault, pb),
        Floor::default(),
        "the new node has no time of its own"
    );
    let mut restarted = AppController::new(node, always_online());
    assert_eq!(restarted.saved_sync_times(vault, pb), Floor::default());
    restarted.open_sync_times(path.clone());
    assert_eq!(restarted.saved_sync_times(vault, pb), both_at(TEST_NOW_MS));

    // A device that does not hold the vault keeps none of its times.
    let dc = rig.add_unlocked("Mac C");
    rig.guard(dc).open_sync_times(path);
    assert_eq!(rig.guard(dc).saved_sync_times(vault, pb), Floor::default());
}

/// Design §6, Review Focus 3: a successful leave drops the vault's saved times, and the next
/// tick writes the file without them (the node forgot the vault, so no tick adds them again).
#[test]
fn leaving_a_vault_drops_its_saved_times() {
    let mut rig = TestRig::new();
    let (dir_a, dir_b) = (
        tempfile::tempdir().expect("temp dir"),
        tempfile::tempdir().expect("temp dir"),
    );
    let (a, b, vault) = paired_cores(dir_a.path(), dir_b.path());
    let pb = b.peer_id();
    let da = rig.add_core(a, dir_a);
    let _db = rig.add_core(b, dir_b);
    let path = rig.health_path(da);
    rig.guard(da).open_sync_times(path.clone());
    wait_live_times(&rig, da, vault, pb, both_at(TEST_NOW_MS));
    sync_minute(&rig, da);
    assert_eq!(
        rig.guard(da).saved_sync_times(vault, pb),
        both_at(TEST_NOW_MS)
    );

    AppController::leave_vault(rig.ctl(da), &rig.handle(), vault);
    // The leave first ends the vault's sessions (up to 30 s).
    rig.settle_on(da, |c| !c.is_leaving(vault), Duration::from_secs(40));
    assert!(
        rig.core(da).vault().list().expect("list").is_empty(),
        "the leave succeeded"
    );
    assert_eq!(
        rig.guard(da).saved_sync_times(vault, pb),
        Floor::default(),
        "the leave dropped the saved times"
    );
    sync_minute(&rig, da);
    assert_eq!(rig.guard(da).saved_sync_times(vault, pb), Floor::default());
    let saved = health_store::load(&path, TEST_NOW_MS).expect("the file loads");
    assert_eq!(saved.get(vault, pb), Floor::default(), "the file has none");
}

/// Design §6 (Codex 5), Review Focus 2: the times were saved at 14:00, then the clock steps
/// back to 12:00. The 14:00 times prove nothing now: the tick drops them. A fresh confirmation
/// at 12:01 is kept and saved. Both Macs have manual clocks and move together. The vault and
/// the join are from 11:00, so no record is ahead of 12:00 (the core refuses a record more than
/// one hour ahead of its clock, and a session with such a record does not complete).
#[test]
fn a_clock_step_back_does_not_block_a_fresh_time() {
    const HOUR: u64 = 3_600_000;
    let mut rig = TestRig::new();
    // "11:00": the system time, so that the invite and the join see a real time.
    let eleven = now_ms();
    let (two_pm, noon) = (eleven + 3 * HOUR, eleven + HOUR);
    let (clock_a, wall_a) = Clock::manual(eleven);
    let (clock_b, wall_b) = Clock::manual(eleven);
    let set_clocks = |at: u64| {
        wall_a.store(at, Ordering::SeqCst);
        wall_b.store(at, Ordering::SeqCst);
    };
    let a = rig.add_unlocked_at("Mac A", clock_a);
    let work = rig.core(a).vault().create("Work").expect("create vault");
    rig.settle_on(a, |c| vault_ids(c) == [work], WAIT);
    let b = rig.add_unlocked_at("Mac B", clock_b);
    let code = ready_invite(&rig, a, work);
    start_join(&rig, b, &code);
    rig.settle_on(a, |c| c.join_confirm_vm().is_some(), WAIT);
    let request = rig.guard(a).join_confirm_vm().expect("the request").request;
    allow(&rig, a, request);
    rig.settle_on(
        b,
        |c| stage(c) == Some(JoinStage::Joined("Work".into())),
        WAIT,
    );
    let (pa, pb) = (rig.core(a).peer_id(), rig.core(b).peer_id());
    wait_live_times(&rig, a, work, pb, both_at(eleven));
    let path = rig.health_path(a);
    rig.guard(a).open_sync_times(path.clone());
    // A new session (the partition ends every stream) confirms both times at `at`.
    let confirm_at = |at: u64| {
        set_clocks(at);
        rig.net.set_reachable(pa, pb, false);
        rig.net.set_reachable(pa, pb, true);
        rig.node(a).sync_now();
        wait_live_times(&rig, a, work, pb, both_at(at));
    };

    // Saved at 14:00.
    confirm_at(two_pm);
    sync_minute(&rig, a);
    assert_eq!(rig.guard(a).saved_sync_times(work, pb), both_at(two_pm));

    // The clock steps back to 12:00: the saved 14:00 and the live 14:00 are both ahead.
    set_clocks(noon);
    sync_minute(&rig, a);
    assert_eq!(
        rig.guard(a).saved_sync_times(work, pb),
        Floor::default(),
        "a time ahead of the clock is dropped"
    );
    assert_eq!(
        health_store::load(&path, two_pm)
            .expect("the file loads")
            .get(work, pb),
        Floor::default(),
        "and the drop is saved"
    );

    // A fresh confirmation at 12:01.
    let fresh = noon + 60_000;
    confirm_at(fresh);
    sync_minute(&rig, a);
    assert_eq!(rig.guard(a).saved_sync_times(work, pb), both_at(fresh));
    assert_eq!(
        health_store::load(&path, fresh)
            .expect("the file loads")
            .get(work, pb),
        both_at(fresh),
        "the fresh time is saved"
    );
}

/// Design §6 (final review F2): the file holds 14:00 and the Mac starts with the clock at 11:00.
/// The load leaves the time out, and the first tick writes that drop (nothing live changes
/// anything). A later start with the clock past 14:00 then shows no 14:00 time.
#[test]
fn a_time_dropped_at_load_is_dropped_from_the_file_by_the_next_tick() {
    const HOUR: u64 = 3_600_000;
    let mut rig = TestRig::new();
    let eleven = now_ms();
    let two_pm = eleven + 3 * HOUR;
    let (clock, _wall) = Clock::manual(eleven);
    let a = rig.add_unlocked_at("Mac A", clock);
    let work = rig.core(a).vault().create("Work").expect("create vault");
    rig.settle_on(a, |c| vault_ids(c) == [work], WAIT);
    let peer = PeerId([7; 32]);
    let path = rig.health_path(a);
    let file = format!(
        r#"{{"floors":[{{"vault":"{}","peer":"{}","received_all_at":{two_pm},"peer_had_all_at":{two_pm}}}]}}"#,
        work.to_hex(),
        peer.to_hex()
    );
    std::fs::write(&path, file).expect("write the file");

    rig.guard(a).open_sync_times(path.clone());
    assert_eq!(rig.guard(a).saved_sync_times(work, peer), Floor::default());
    sync_minute(&rig, a);
    let later = two_pm + HOUR;
    assert_eq!(
        health_store::load(&path, two_pm)
            .expect("the file loads")
            .get(work, peer),
        Floor::default(),
        "the file no longer holds the time ahead"
    );
    assert_eq!(
        health_store::load(&path, later)
            .expect("the file loads")
            .get(work, peer),
        Floor::default(),
        "a start after 14:00 shows no 14:00 time"
    );
}

/// Review I1: the UI thread never waits for a file write. While a tick's save waits in its write
/// (a test seam), a read of the saved times returns at once, and so does the forget of a leave
/// that ends meanwhile. The blocked save then writes its older snapshot and leaves the newer
/// change unsaved, so the next tick writes the file without the vault.
#[test]
fn a_blocked_save_does_not_block_the_ui_thread() {
    let mut rig = TestRig::new();
    let (dir_a, dir_b) = (
        tempfile::tempdir().expect("temp dir"),
        tempfile::tempdir().expect("temp dir"),
    );
    let (a, b, vault) = paired_cores(dir_a.path(), dir_b.path());
    let pb = b.peer_id();
    let da = rig.add_core(a, dir_a);
    let _db = rig.add_core(b, dir_b);
    let path = rig.health_path(da);
    rig.guard(da).open_sync_times(path.clone());
    wait_live_times(&rig, da, vault, pb, both_at(TEST_NOW_MS));
    let (entered_tx, entered) = mpsc::channel::<()>();
    let (release, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    rig.guard(da).set_sync_save_gate(move || {
        let _ = entered_tx.send(());
        // At most 10 s, so a save that the test does not release cannot hang it.
        let _ = release_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(Duration::from_secs(10));
    });
    let before = rig.guard(da).sync_ticks();
    AppController::sync_minute_tick(rig.ctl(da), &rig.handle());
    entered.recv_timeout(WAIT).expect("the save started");

    let started = Instant::now();
    assert_eq!(
        rig.guard(da).saved_sync_times(vault, pb),
        both_at(TEST_NOW_MS)
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the read waited {:?} for the save",
        started.elapsed()
    );
    AppController::leave_vault(rig.ctl(da), &rig.handle(), vault);
    rig.settle_on(da, |c| !c.is_leaving(vault), Duration::from_secs(8));
    assert_eq!(
        rig.guard(da).saved_sync_times(vault, pb),
        Floor::default(),
        "the forget ran"
    );
    assert_eq!(rig.guard(da).sync_ticks(), before, "the save still waits");

    release.send(()).expect("the save waits");
    drop(release);
    rig.settle_on(da, |c| c.sync_ticks() > before, WAIT);
    let load = || {
        health_store::load(&path, TEST_NOW_MS)
            .expect("the file loads")
            .get(vault, pb)
    };
    assert_eq!(load(), both_at(TEST_NOW_MS), "the snapshot of the save");
    sync_minute(&rig, da);
    assert_eq!(load(), Floor::default(), "the next tick writes the change");
}

/// Review I2: a leave whose UI completion never runs (it ends while the app quits) does not
/// leave the vault's times behind: the quit save drops the floors of every vault the device no
/// longer holds.
#[test]
fn the_quit_save_drops_a_vault_left_without_its_completion() {
    let mut rig = TestRig::new();
    let (dir_a, dir_b) = (
        tempfile::tempdir().expect("temp dir"),
        tempfile::tempdir().expect("temp dir"),
    );
    let (a, b, vault) = paired_cores(dir_a.path(), dir_b.path());
    let pb = b.peer_id();
    let da = rig.add_core(a, dir_a);
    let _db = rig.add_core(b, dir_b);
    let path = rig.health_path(da);
    rig.guard(da).open_sync_times(path.clone());
    wait_live_times(&rig, da, vault, pb, both_at(TEST_NOW_MS));
    sync_minute(&rig, da);

    AppController::leave_vault(rig.ctl(da), &rig.handle(), vault);
    // No drain from here on: the leave's completion stays queued and never runs.
    let deadline = Instant::now() + Duration::from_secs(40);
    while !rig.core(da).vault().ids().expect("ids").is_empty() {
        assert!(Instant::now() < deadline, "the leave did not end");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        rig.guard(da).is_leaving(vault),
        "the completion did not run"
    );
    assert_eq!(
        rig.guard(da).saved_sync_times(vault, pb),
        both_at(TEST_NOW_MS)
    );

    // The quit save (`main.rs` runs it on the blocking pool before the node stops).
    let saver = rig.guard(da).sync_times_saver();
    saver.merge_and_save();
    assert_eq!(rig.guard(da).saved_sync_times(vault, pb), Floor::default());
    let saved = health_store::load(&path, TEST_NOW_MS).expect("the file loads");
    assert_eq!(saved.get(vault, pb), Floor::default(), "the file has none");
}

// --------------------------------------------- sync details Task 7: the "Sync details" sheet

const HAD_ALL: &str = "Last confirmed it had all records of this Mac: ";
const HAS_ALL: &str = "Last confirmed this Mac had all its records: ";
const MIN_MS: u64 = 60_000;

/// `today HH:MM` of `at` in local time, as the sheet shows a time of the clock's own day.
fn today_at(at: u64) -> String {
    let local =
        i64::try_from(at / 1000).expect("a time in range") + i64::from(local_offset_secs(at));
    let secs = local.rem_euclid(86_400);
    format!("today {:02}:{:02}", secs / 3600, secs % 3600 / 60)
}

/// A device row of the sheet with both times at the same text.
fn device_row(name: &str, had_all: &str, has_all: &str) -> SyncDeviceRowVm {
    SyncDeviceRowVm {
        name: name.into(),
        had_all: format!("{HAD_ALL}{had_all}"),
        has_all: format!("{HAS_ALL}{has_all}"),
    }
}

/// The sheet of device `d` as the window shows it.
fn details(rig: &TestRig, d: usize) -> SyncDetailsVm {
    rig.guard(d)
        .sync_details_vm()
        .expect("the Sync details sheet")
}

/// Opens "Sync details…" of `vault` on device `d` and waits until no read of it runs. A sync
/// event can start a read too: the newest one applies, so the sheet then shows a read that
/// started at the open or later.
fn open_details(rig: &TestRig, d: usize, vault: VaultId) {
    AppController::open_sync_details(rig.ctl(d), &rig.handle(), vault);
    rig.settle_on(d, |c| !c.sync_details_reading(), WAIT);
}

/// The sheet of device `d` reads again (as a sync event or the minute tick asks), settled as in
/// `open_details`.
fn refresh_details(rig: &TestRig, d: usize) {
    AppController::refresh_sync_details(rig.ctl(d), &rig.handle());
    rig.settle_on(d, |c| !c.sync_details_reading(), WAIT);
}

/// Mac A and Mac B on manual clocks at `at` (the system time: the invite and the join need a
/// real time), with Mac B joined to A's vault "Work" through an invite, so that A knows B's name.
/// Returns A, B, the vault and the two clock handles.
fn joined_on_manual_clocks(
    rig: &mut TestRig,
    at: u64,
) -> (usize, usize, VaultId, [Arc<AtomicU64>; 2]) {
    let (clock_a, wall_a) = Clock::manual(at);
    let (clock_b, wall_b) = Clock::manual(at);
    let a = rig.add_unlocked_at("Mac A", clock_a);
    let work = rig.core(a).vault().create("Work").expect("create vault");
    rig.settle_on(a, |c| vault_ids(c) == [work], WAIT);
    let b = rig.add_unlocked_at("Mac B", clock_b);
    let code = ready_invite(rig, a, work);
    start_join(rig, b, &code);
    rig.settle_on(a, |c| c.join_confirm_vm().is_some(), WAIT);
    let request = rig.guard(a).join_confirm_vm().expect("the request").request;
    allow(rig, a, request);
    rig.settle_on(
        b,
        |c| stage(c) == Some(JoinStage::Joined("Work".into())),
        WAIT,
    );
    (a, b, work, [wall_a, wall_b])
}

/// Design §5: the sheet shows this Mac's fingerprint as core gives it, and the other member
/// device by its name with both "last confirmed" times. After both times, B keeps the same
/// records: the fingerprints are equal.
#[test]
fn sync_details_shows_the_fingerprint_and_the_devices() {
    let mut rig = TestRig::new();
    let t0 = now_ms();
    let (a, b, work, _clocks) = joined_on_manual_clocks(&mut rig, t0);
    let pb = rig.core(b).peer_id();
    wait_live_times(&rig, a, work, pb, both_at(t0));

    open_details(&rig, a, work);
    let fingerprint = rig.node(a).fingerprint(work).expect("the fingerprint");
    let shown = details(&rig, a);
    assert_eq!(
        shown,
        SyncDetailsVm {
            vault_name: "Work".into(),
            fingerprint: fingerprint.to_string(),
            fingerprint_lead: format!("{} records \u{b7}", fingerprint.records),
            fingerprint_hash: fingerprint.short(),
            devices: vec![device_row("Mac B", &today_at(t0), &today_at(t0))],
            no_devices: false,
        }
    );
    assert_eq!(
        rig.node(b).fingerprint(work).expect("B's fingerprint"),
        fingerprint,
        "both keep the same records"
    );
    rig.guard(a).close_sync_details();
    assert!(rig.guard(a).sync_details_vm().is_none(), "Done closes it");
}

/// Plan call: a vault with no other member says so in place of the device list.
#[test]
fn sync_details_without_other_members() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    open_details(&rig, d, work);
    let shown = details(&rig, d);
    assert!(shown.no_devices);
    assert_eq!(shown.devices, []);
    assert_eq!(
        shown.fingerprint,
        rig.node(d)
            .fingerprint(work)
            .expect("fingerprint")
            .to_string()
    );
}

/// Review Focus 4: a member that has no name shows the first 8 hex digits of its id; a member
/// that no session reported shows `never` for both times. B's name comes from its sessions.
#[test]
fn sync_details_unnamed_member_shows_its_id() {
    let mut rig = TestRig::new();
    let (dir_a, dir_b) = (
        tempfile::tempdir().expect("temp dir"),
        tempfile::tempdir().expect("temp dir"),
    );
    let (a, b, vault) = paired_cores(dir_a.path(), dir_b.path());
    let pb = b.peer_id();
    let da = rig.add_core(a, dir_a);
    let _db = rig.add_core(b, dir_b);
    // The paired cores have manual clocks at `TEST_NOW_MS`.
    wait_live_times(&rig, da, vault, pb, both_at(TEST_NOW_MS));
    // A member that never syncs: A knows no name for it.
    let silent = second_member(rig.core(da), vault).peer_id();

    open_details(&rig, da, vault);
    let mut rows = details(&rig, da).devices;
    rows.sort_by(|x, y| x.name.cmp(&y.name));
    let mut want = vec![
        device_row(
            "test device",
            &today_at(TEST_NOW_MS),
            &today_at(TEST_NOW_MS),
        ),
        device_row(&short(silent), "never", "never"),
    ];
    want.sort_by(|x, y| x.name.cmp(&y.name));
    assert_eq!(rows, want);
}

/// Review Focus 1: a save on this Mac right after a confirmation does not move "it had all
/// records of this Mac" until a new vector of the other device covers the new record. The
/// desktop rig has no session tap, so a partition drops the push of the save. The next session
/// (B's first vector lacks the record; A pushes it, `Done`) moves only "this Mac had all its
/// records"; the session after it (B's first vector covers A's copy) moves both.
#[test]
fn a_local_edit_does_not_move_the_had_all_time() {
    let mut rig = TestRig::new();
    let t0 = now_ms();
    let (a, b, work, clocks) = joined_on_manual_clocks(&mut rig, t0);
    let set_clocks = |at: u64| {
        for clock in &clocks {
            clock.store(at, Ordering::SeqCst);
        }
    };
    let (pa, pb) = (rig.core(a).peer_id(), rig.core(b).peer_id());
    wait_live_times(&rig, a, work, pb, both_at(t0));
    open_details(&rig, a, work);
    assert_eq!(
        details(&rig, a).devices,
        [device_row("Mac B", &today_at(t0), &today_at(t0))]
    );
    // The text of `at` when the clock shows `now` (`t0` at 23:55 is "yesterday" at `t1`).
    let at_now = |at: u64, now: u64| sync_time_text(Some(at), now, local_offset_secs);

    // The save, and its push dropped.
    rig.net.set_reachable(pa, pb, false);
    let t1 = t0 + 10 * MIN_MS;
    set_clocks(t1);
    rig.core(a)
        .entry()
        .save(work, &login("Bank", "me"))
        .expect("save");
    refresh_details(&rig, a);
    assert_eq!(
        details(&rig, a).devices,
        [device_row("Mac B", &at_now(t0, t1), &at_now(t0, t1))],
        "a refresh keeps both old times"
    );

    // The next session completes: A holds all of B's records at t1, but no vector of B covered
    // the new record.
    rig.net.set_reachable(pa, pb, true);
    rig.node(a).sync_now();
    wait_live_times(
        &rig,
        a,
        work,
        pb,
        Floor {
            received_all_at: Some(t1),
            peer_had_all_at: Some(t0),
        },
    );
    refresh_details(&rig, a);
    assert_eq!(
        details(&rig, a).devices,
        [device_row("Mac B", &at_now(t0, t1), &today_at(t1))],
        "only the time of this Mac's copy moves"
    );

    // The session after it: B's first vector covers the record.
    let t2 = t1 + 10 * MIN_MS;
    set_clocks(t2);
    rig.net.set_reachable(pa, pb, false);
    rig.net.set_reachable(pa, pb, true);
    rig.node(a).sync_now();
    wait_live_times(&rig, a, work, pb, both_at(t2));
    refresh_details(&rig, a);
    assert_eq!(
        details(&rig, a).devices,
        [device_row("Mac B", &today_at(t2), &today_at(t2))]
    );
}

/// Design §5: a `SyncStatus` of the sheet's vault and the minute tick read the sheet again (a
/// device with no event pump: nothing else reads it); a status of another vault does not. A
/// lock closes it.
#[test]
fn sync_details_refreshes_on_a_sync_event_and_closes_on_lock() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    let home = rig.core(d).vault().create("Home").expect("create vault");
    load_main(&rig, d);
    open_details(&rig, d, work);
    let fingerprint = || {
        rig.node(d)
            .fingerprint(work)
            .expect("fingerprint")
            .to_string()
    };
    let first = fingerprint();
    assert_eq!(details(&rig, d).fingerprint, first);

    rig.core(d)
        .entry()
        .save(work, &login("Bank", "me"))
        .expect("save");
    let second = fingerprint();
    assert_ne!(second, first);
    rig.drain();
    assert_eq!(
        details(&rig, d).fingerprint,
        first,
        "no read without an event"
    );
    let status = |vault: VaultId| CoreEvent::SyncStatus {
        vault,
        status: SyncStatus::NoPeers,
    };
    let followups = rig.guard(d).handle_event(status(home));
    assert!(
        !followups.contains(&Followup::SyncDetails),
        "a status of another vault: {followups:?}"
    );
    let before = rig.guard(d).sync_details_reads();
    let followups = rig.guard(d).handle_event(status(work));
    assert!(followups.contains(&Followup::SyncDetails), "{followups:?}");
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    rig.settle_on(
        d,
        |c| c.sync_details_reads() > before && !c.sync_details_reading(),
        WAIT,
    );
    assert_eq!(details(&rig, d).fingerprint, second);

    // The minute tick.
    rig.core(d)
        .entry()
        .save(work, &login("Mail", "me"))
        .expect("save");
    let third = fingerprint();
    let before = rig.guard(d).sync_details_reads();
    sync_minute(&rig, d);
    rig.settle_on(
        d,
        |c| c.sync_details_reads() > before && !c.sync_details_reading(),
        WAIT,
    );
    assert_eq!(details(&rig, d).fingerprint, third);

    rig.guard(d).lock();
    assert!(rig.guard(d).sync_details_vm().is_none(), "a lock closes it");
    assert!(rig.guard(d).ui.sync_details.is_none());
}

/// Final review F3: an open sheet reads again on `EntriesChanged` and `QuarantineChanged` of its
/// vault (the fingerprint moves with them), not on those of another vault.
#[test]
fn sync_details_refreshes_on_an_entries_event_of_its_vault() {
    let mut rig = TestRig::new();
    let d = add_quiet_unlocked(&mut rig, "Mac A");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    let home = rig.core(d).vault().create("Home").expect("create vault");
    load_main(&rig, d);
    open_details(&rig, d, work);
    let first = details(&rig, d).fingerprint;
    rig.core(d)
        .entry()
        .save(work, &login("Bank", "me"))
        .expect("save");
    let second = rig
        .node(d)
        .fingerprint(work)
        .expect("fingerprint")
        .to_string();
    assert_ne!(second, first);
    let followups = rig
        .guard(d)
        .handle_event(CoreEvent::EntriesChanged { vault: home });
    assert!(
        !followups.contains(&Followup::SyncDetails),
        "another vault: {followups:?}"
    );
    let before = rig.guard(d).sync_details_reads();
    let followups = rig
        .guard(d)
        .handle_event(CoreEvent::EntriesChanged { vault: work });
    assert!(followups.contains(&Followup::SyncDetails), "{followups:?}");
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    rig.settle_on(
        d,
        |c| c.sync_details_reads() > before && !c.sync_details_reading(),
        WAIT,
    );
    assert_eq!(details(&rig, d).fingerprint, second);
}

/// Review Focus 3: the leave of the shown vault closes the sheet.
#[test]
fn leaving_the_vault_closes_sync_details() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    let home = rig.core(a).vault().create("Home").expect("create vault");
    rig.settle_on(a, |c| c.ui.vaults.len() == 2, WAIT);
    open_details(&rig, a, work);
    assert!(rig.guard(a).sync_details_vm().is_some());

    AppController::leave_vault(rig.ctl(a), &rig.handle(), work);
    rig.settle_on(
        a,
        |c| !c.is_leaving(work) && vault_ids(c) == [home] && c.reads().idle,
        WAIT,
    );
    assert!(rig.guard(a).sync_details_vm().is_none(), "the sheet closed");
    assert!(rig.guard(a).ui.sync_details.is_none());

    // The vault that stays still has its sheet.
    open_details(&rig, a, home);
    let shown = details(&rig, a);
    assert_eq!(shown.vault_name, "Home");
    assert!(shown.no_devices);
}

/// Design §5: "Sync details…" is not available while the vault is being left: the row shows
/// the leave and the controller refuses to open the sheet.
#[test]
fn sync_details_is_disabled_while_leaving() {
    let mut rig = TestRig::new();
    let (a, work) = add_with_vault(&mut rig);
    rig.guard(a).leave_vault_prompt(work);
    AppController::confirm_modal(rig.ctl(a), &rig.handle());
    {
        let c = rig.guard(a);
        assert!(c.is_leaving(work));
        assert!(
            vault_rows(&vm(&c))
                .iter()
                .any(|r| r.key == RowKey::Vault(work) && r.leaving),
            "the row shows the leave (its menu item is disabled)"
        );
    }
    AppController::open_sync_details(rig.ctl(a), &rig.handle(), work);
    assert!(rig.guard(a).ui.sync_details.is_none(), "refused");
    rig.settle_on(a, |c| !c.is_leaving(work), WAIT);
    assert!(rig.guard(a).sync_details_vm().is_none());
}

/// Design §5, §6 (fix round 1, J1): each line shows the higher of the saved time and the live
/// time of its own field. C, a member that is offline (no live time), shows its two saved times,
/// which differ: "it had all" its `peer_had_all_at`, "this Mac had all" its `received_all_at`. B
/// syncs (both live times at the clock, `TEST_NOW_MS`): its saved `peer_had_all_at` is older
/// than the live one, so the live time shows; its saved `received_all_at` is 2 min newer (not
/// ahead of the clock by more than 5 min), so the saved time shows.
#[test]
fn sync_details_shows_the_saved_times() {
    const HOUR_MS: u64 = 3_600_000;
    let mut rig = TestRig::new();
    let (dir_a, dir_b) = (
        tempfile::tempdir().expect("temp dir"),
        tempfile::tempdir().expect("temp dir"),
    );
    let (a, b, vault) = paired_cores(dir_a.path(), dir_b.path());
    let pb = b.peer_id();
    let da = rig.add_core(a, dir_a);
    let _db = rig.add_core(b, dir_b);
    // The paired cores have manual clocks at `TEST_NOW_MS`.
    let now = TEST_NOW_MS;
    wait_live_times(&rig, da, vault, pb, both_at(now));
    let pc = second_member(rig.core(da), vault).peer_id();
    assert_eq!(
        live_times(rig.node(da), vault, pc),
        Floor::default(),
        "C is offline"
    );

    let (c_had_all, c_has_all) = (now - 50 * HOUR_MS, now - 7 * MIN_MS);
    let (b_had_all, b_has_all) = (now - HOUR_MS, now + 2 * MIN_MS);
    let row = |peer: PeerId, received: u64, had: u64| {
        format!(
            r#"{{"vault":"{}","peer":"{}","received_all_at":{received},"peer_had_all_at":{had}}}"#,
            vault.to_hex(),
            peer.to_hex()
        )
    };
    let file = format!(
        r#"{{"floors":[{},{}]}}"#,
        row(pc, c_has_all, c_had_all),
        row(pb, b_has_all, b_had_all)
    );
    let path = rig.health_path(da);
    health_store::write(&path, file.as_bytes()).expect("write the saved times");
    rig.guard(da).open_sync_times(path);
    assert_eq!(
        rig.guard(da).saved_sync_times(vault, pc),
        Floor {
            received_all_at: Some(c_has_all),
            peer_had_all_at: Some(c_had_all),
        }
    );

    open_details(&rig, da, vault);
    let text = |at: u64| sync_time_text(Some(at), now, local_offset_secs);
    let mut rows = details(&rig, da).devices;
    rows.sort_by(|x, y| x.name.cmp(&y.name));
    let mut want = vec![
        device_row(&short(pc), &text(c_had_all), &text(c_has_all)),
        device_row("test device", &text(now), &text(b_has_all)),
    ];
    want.sort_by(|x, y| x.name.cmp(&y.name));
    assert_eq!(rows, want);
    // The four texts differ, so a swap of the two fields or a lost floor changes a line.
    let texts = [text(c_had_all), text(c_has_all), text(now), text(b_has_all)];
    for (i, t) in texts.iter().enumerate() {
        assert!(!texts[i + 1..].contains(t), "{t} twice: {texts:?}");
    }
}

// ------------------------------- browser extension Task 9: the pairing dialog and Open entry

/// A device on page Main with the vaults "Home" and "Work", both listed.
fn add_with_two_vaults(rig: &mut TestRig) -> (usize, VaultId, VaultId) {
    let d = rig.add_unlocked("Mac A");
    let home = rig.core(d).vault().create("Home").expect("create vault");
    let work = rig.core(d).vault().create("Work").expect("create vault");
    rig.settle_on(d, |c| c.ui.vaults.len() == 2, WAIT);
    (d, home, work)
}

/// The vaults of the pairing dialog of device `d`: id, name, ticked.
fn pairing_vaults(rig: &TestRig, d: usize) -> Vec<(VaultId, String, bool)> {
    rig.guard(d).pairing_vm().expect("the dialog shows").vaults
}

/// The text of the pairing dialog of device `d`.
fn pairing_text(rig: &TestRig, d: usize) -> String {
    rig.guard(d).pairing_vm().expect("the dialog shows").text
}

/// Design 2026-11-19 §7.1, §8: the dialog lists every vault, none ticked; Allow sends the
/// ticked vaults, and the dialog goes.
#[test]
fn pairing_modal_allow_sends_ticked_vaults() {
    let mut rig = TestRig::new();
    let (d, home, work) = add_with_two_vaults(&mut rig);
    let (reply, mut answer) = PairingReply::for_test();
    let followups = rig
        .guard(d)
        .open_pairing(PairingId(1), "Work laptop".into(), reply);
    assert_eq!(followups, []);
    assert_eq!(
        pairing_vaults(&rig, d),
        [(home, "Home".into(), false), (work, "Work".into(), false)],
        "none ticked"
    );
    rig.guard(d).toggle_pairing_vault(work);
    rig.guard(d).toggle_pairing_vault(home);
    rig.guard(d).toggle_pairing_vault(home);
    assert_eq!(
        pairing_vaults(&rig, d),
        [(home, "Home".into(), false), (work, "Work".into(), true)]
    );
    // A vault that the window does not list is not ticked.
    rig.guard(d).toggle_pairing_vault(VaultId([9; 32]));
    assert_eq!(
        pairing_vaults(&rig, d),
        [(home, "Home".into(), false), (work, "Work".into(), true)]
    );
    assert_eq!(answer.try_recv(), Err(TryRecvError::Empty), "no answer yet");

    rig.guard(d).answer_pairing(true);
    assert_eq!(answer.try_recv(), Ok(Some(vec![work])));
    let c = rig.guard(d);
    assert_eq!(c.pairing_vm(), None);
    assert!(c.ui.modals.is_empty());
}

/// Don't Allow sends no; a close of the server (its id) takes the dialog away and sends
/// nothing; a close of another id, or an answer with no dialog, changes nothing.
#[test]
fn pairing_deny_and_close() {
    let mut rig = TestRig::new();
    let (d, home, _) = add_with_two_vaults(&mut rig);
    let (reply, mut answer) = PairingReply::for_test();
    let _ = rig
        .guard(d)
        .open_pairing(PairingId(1), "Chrome".into(), reply);
    rig.guard(d).toggle_pairing_vault(home);
    rig.guard(d).answer_pairing(false);
    assert_eq!(answer.try_recv(), Ok(None));
    assert_eq!(rig.guard(d).pairing_vm(), None);
    assert!(rig.guard(d).ui.modals.is_empty());

    let (reply, mut answer) = PairingReply::for_test();
    let _ = rig
        .guard(d)
        .open_pairing(PairingId(2), "Chrome".into(), reply);
    rig.guard(d).close_pairing(PairingId(1));
    assert!(rig.guard(d).pairing_vm().is_some(), "another id");
    assert_eq!(answer.try_recv(), Err(TryRecvError::Empty));
    rig.guard(d).close_pairing(PairingId(2));
    assert_eq!(rig.guard(d).pairing_vm(), None);
    assert!(rig.guard(d).ui.modals.is_empty());
    assert_eq!(
        answer.try_recv(),
        Err(TryRecvError::Closed),
        "the reply is dropped without an answer"
    );
    rig.guard(d).answer_pairing(true);
    assert!(rig.guard(d).ui.modals.is_empty());
}

/// The exact texts of design §8, with the vault names in sidebar order.
#[test]
fn pairing_texts_exact() {
    let mut rig = TestRig::new();
    let (d, home, work) = add_with_two_vaults(&mut rig);
    let (reply, _answer) = PairingReply::for_test();
    let _ = rig
        .guard(d)
        .open_pairing(PairingId(1), "Work laptop".into(), reply);
    assert_eq!(
        rig.guard(d).pairing_vm(),
        Some(PairingVm {
            title: "Connect Chrome?".into(),
            text: "Chrome (Work laptop) wants to connect to p2pass.".into(),
            vaults: vec![(home, "Home".into(), false), (work, "Work".into(), false)],
        })
    );
}

/// Task 5 carry-forward: the label comes from the browser. The dialog shows it without control,
/// bidi and other format characters and without white space at its ends; with nothing left, the
/// default name. Other text (emoji, right-to-left letters) stays.
#[test]
fn pairing_label_is_cleaned() {
    let mut rig = TestRig::new();
    let (d, _, _) = add_with_two_vaults(&mut rig);
    let cases = [
        ("\u{202E}Work\u{0007} laptop\u{200F}", "Work laptop"),
        ("  Work\u{2066}\u{2069} laptop \t\n", "Work laptop"),
        ("Wo\u{0000}rk\u{009F}\u{061C}\u{200E}\u{007F}", "Work"),
        (
            "\u{FEFF}Work\u{200B}\u{2060}\u{E0041}\u{2028}\u{2029}\u{00AD}",
            "Work",
        ),
        ("Büro 💻 עבודה", "Büro 💻 עבודה"),
        (
            "\u{202A}\u{202B}\u{202C}\u{202D}\u{2067}\u{2068} \u{001F}\u{0085}",
            "Chrome",
        ),
        ("", "Chrome"),
    ];
    for (n, (label, shown)) in cases.into_iter().enumerate() {
        let (reply, _answer) = PairingReply::for_test();
        let _ = rig
            .guard(d)
            .open_pairing(PairingId(n as u64 + 1), label.into(), reply);
        assert_eq!(
            pairing_text(&rig, d),
            format!("Chrome ({shown}) wants to connect to p2pass."),
            "{label:?}"
        );
        rig.guard(d).answer_pairing(false);
    }
}

/// A new pairing in place of an open one (the server's close of the old one can come after the
/// new one): the old reply goes without an answer, the new dialog shows.
#[test]
fn a_new_pairing_replaces_the_open_one() {
    let mut rig = TestRig::new();
    let (d, home, work) = add_with_two_vaults(&mut rig);
    let (first, mut first_answer) = PairingReply::for_test();
    let _ = rig.guard(d).open_pairing(PairingId(1), "One".into(), first);
    rig.guard(d).toggle_pairing_vault(home);
    let (second, mut second_answer) = PairingReply::for_test();
    let _ = rig
        .guard(d)
        .open_pairing(PairingId(2), "Two".into(), second);
    assert_eq!(first_answer.try_recv(), Err(TryRecvError::Closed));
    assert_eq!(rig.guard(d).ui.modals.len(), 1, "one pairing dialog");
    assert_eq!(
        pairing_text(&rig, d),
        "Chrome (Two) wants to connect to p2pass."
    );
    assert_eq!(
        pairing_vaults(&rig, d),
        [(home, "Home".into(), false), (work, "Work".into(), false)],
        "the new dialog has nothing ticked"
    );
    // The late close of the first one leaves the second.
    rig.guard(d).close_pairing(PairingId(1));
    rig.guard(d).toggle_pairing_vault(work);
    rig.guard(d).answer_pairing(true);
    assert_eq!(second_answer.try_recv(), Ok(Some(vec![work])));
}

/// A lock takes the dialog with the entry state: its reply goes without an answer (Don't
/// Allow for the server). On the lock screen no pairing dialog opens.
#[test]
fn pairing_goes_on_lock() {
    let mut rig = TestRig::new();
    let (d, _, _) = add_with_two_vaults(&mut rig);
    let (reply, mut answer) = PairingReply::for_test();
    let _ = rig
        .guard(d)
        .open_pairing(PairingId(1), "Chrome".into(), reply);
    rig.guard(d).lock();
    assert_eq!(answer.try_recv(), Err(TryRecvError::Closed));
    assert_eq!(rig.guard(d).pairing_vm(), None);

    let (reply, mut answer) = PairingReply::for_test();
    let followups = rig
        .guard(d)
        .open_pairing(PairingId(2), "Chrome".into(), reply);
    assert_eq!(followups, []);
    assert!(rig.guard(d).ui.modals.is_empty());
    assert_eq!(answer.try_recv(), Err(TryRecvError::Closed));
}

/// R104: a join request stays in front of the pairing dialog. While it shows, the pairing
/// dialog does not, and an answer does not reach it; it shows again when the request goes.
#[test]
fn pairing_waits_behind_a_join_request() {
    let mut rig = TestRig::new();
    let (d, home, _) = add_with_two_vaults(&mut rig);
    let join_request = CoreEvent::JoinConfirm {
        request: JoinRequestId(7),
        device_name: "Mac B".into(),
        vault_name: "Home".into(),
        sas: Sas(123_456),
        relayed: false,
        vault: home,
        peer: PeerId([8; 32]),
    };
    let _ = rig.guard(d).handle_event(join_request);
    let (reply, mut answer) = PairingReply::for_test();
    let _ = rig
        .guard(d)
        .open_pairing(PairingId(1), "Chrome".into(), reply);
    assert!(matches!(
        rig.guard(d).ui.modals.front(),
        Some(Modal::JoinConfirm { .. })
    ));
    assert_eq!(rig.guard(d).pairing_vm(), None);
    rig.guard(d).answer_pairing(true);
    assert_eq!(answer.try_recv(), Err(TryRecvError::Empty));

    let _ = rig.guard(d).handle_event(CoreEvent::JoinConfirmClosed {
        request: JoinRequestId(7),
    });
    assert!(rig.guard(d).pairing_vm().is_some());
    rig.guard(d).answer_pairing(false);
    assert_eq!(answer.try_recv(), Ok(None));
}

/// Design §8 "Open in p2pass": the entry is selected in its vault, as a click in the list does,
/// also from another vault with a kind filter and a search; on the lock screen nothing changes.
#[test]
fn open_entry_selects_entry() {
    let mut rig = TestRig::new();
    let (d, home, work) = add_with_two_vaults(&mut rig);
    let core = rig.core(d).clone();
    let bank = login("Bank", "me");
    core.entry().save(home, &bank).expect("save");
    core.entry().save(work, &login("VPN", "ops")).expect("save");
    select(&rig, d, RowKey::Vault(work));
    rig.settle_on(d, |c| titles(&vm(c)) == ["VPN"], WAIT);
    select(&rig, d, RowKey::Kind(Kind::Card));
    AppController::set_query(rig.ctl(d), &rig.handle(), "vpn".into());
    rig.settle_on(d, |c| c.reads().idle, WAIT);

    let followups = rig.guard(d).open_entry(home, bank.entry_id);
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    rig.settle_on(
        d,
        |c| detail_title(c).as_deref() == Some("Bank") && titles(&vm(c)) == ["Bank"],
        WAIT,
    );
    {
        let c = rig.guard(d);
        assert_eq!(c.ui.selected_vault, Some(home));
        assert_eq!(c.ui.selected_folder, FolderFilter::All);
        assert_eq!(c.ui.selected_kind, None);
        assert_eq!(c.ui.query, "");
        assert_eq!(c.ui.selected_entry, Some(bank.entry_id));
        let shown = vm(&c);
        assert_eq!(shown.selected, [RowKey::Vault(home)]);
        assert_eq!(shown.selected_entry, Some(bank.entry_id));
    }

    rig.guard(d).lock();
    let followups = rig.guard(d).open_entry(home, bank.entry_id);
    assert_eq!(followups, []);
    let c = rig.guard(d);
    assert_eq!(c.ui.page, Page::Lock);
    assert_eq!(c.ui.selected_vault, None);
    assert_eq!(c.ui.selected_entry, None);
}

// --------------------------------------- browser extension Task 10: Settings › Connected apps

/// The text of Settings › Connected apps with no browser (design §8, the designer's call).
const NO_BROWSER: &str = "No browser is connected.";

/// Opens the Settings sheet of device `d` on "Connected apps" (the third section), whose read
/// starts there.
fn open_connected_apps(rig: &TestRig, d: usize) {
    AppController::open_settings(rig.ctl(d), &rig.handle());
    let followups = rig.guard(d).select_settings_section(2);
    AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
    let vm = rig.guard(d).settings_vm().expect("Settings opens");
    assert_eq!(vm.sections[vm.section], "Connected apps");
    assert_eq!(vm.shown, SettingsSection::ConnectedApps);
}

/// Settings › Connected apps as the window of `c` shows it.
fn connected_apps(c: &Ctl) -> ConnectedAppsVm {
    c.settings_vm().expect("Settings").apps
}

/// The vaults of the browser rows of `c`: id, name, ticked.
fn client_vaults(c: &Ctl) -> Vec<Vec<(VaultId, String, bool)>> {
    connected_apps(c)
        .rows
        .into_iter()
        .map(|row| row.vaults)
        .collect()
}

/// Design 2026-11-19 §8, ADR 0014: one row per browser, with its cleaned label and a check box per
/// vault of the window (sidebar order), its vaults ticked. A toggle replaces the browser's vault
/// set in core (`clients().set_vaults`), and the row shows what core has. A vault that the window
/// does not list and a browser that is not listed change nothing.
#[test]
fn connected_apps_section_lists_and_toggles() {
    let mut rig = TestRig::new();
    let (d, home, work) = add_with_two_vaults(&mut rig);
    let (id, token) = rig
        .core(d)
        .clients()
        .create(ClientKind::Browser, " Work laptop\u{202E}\u{0007}", &[home])
        .expect("create client");
    open_connected_apps(&rig, d);
    let vaults =
        |h: bool, w: bool| vec![(home, "Home".to_owned(), h), (work, "Work".to_owned(), w)];
    rig.settle_on(d, |c| client_vaults(c) == [vaults(true, false)], WAIT);
    let vm = connected_apps(&rig.guard(d));
    assert_eq!(
        vm.rows,
        [ClientRowVm {
            id,
            label: "Work laptop".into(),
            vaults: vaults(true, false),
        }]
    );
    assert_eq!(vm.message, "");

    AppController::toggle_client_vault(rig.ctl(d), &rig.handle(), id, work);
    rig.settle_on(
        d,
        |c| !c.connected_apps_setting() && client_vaults(c) == [vaults(true, true)],
        WAIT,
    );
    let stored = |rig: &TestRig| {
        let client = rig
            .core(d)
            .clients()
            .get(id)
            .expect("get")
            .expect("the browser");
        client.vaults.into_iter().collect::<Vec<_>>()
    };
    let mut both = vec![home, work];
    both.sort();
    assert_eq!(stored(&rig), both, "core has A and B");

    AppController::toggle_client_vault(rig.ctl(d), &rig.handle(), id, home);
    rig.settle_on(
        d,
        |c| !c.connected_apps_setting() && client_vaults(c) == [vaults(false, true)],
        WAIT,
    );
    assert_eq!(stored(&rig), [work]);

    // Not a vault of the window, not a listed browser (a CLI client): nothing starts, so the
    // next toggle runs.
    AppController::toggle_client_vault(rig.ctl(d), &rig.handle(), id, VaultId([9; 32]));
    let (other, _) = rig
        .core(d)
        .clients()
        .create(ClientKind::Cli, "terminal", &[])
        .expect("create client");
    AppController::toggle_client_vault(rig.ctl(d), &rig.handle(), other, home);
    AppController::toggle_client_vault(rig.ctl(d), &rig.handle(), id, home);
    rig.settle_on(
        d,
        |c| !c.connected_apps_setting() && client_vaults(c) == [vaults(true, true)],
        WAIT,
    );
    assert_eq!(stored(&rig), both);
    let cli = rig
        .core(d)
        .clients()
        .get(other)
        .expect("get")
        .expect("the CLI client");
    assert!(
        cli.vaults.is_empty(),
        "a client that is not listed keeps its vaults"
    );
    assert!(rig.core(d).clients().find(&token).expect("find").is_some());
}

/// Design §8: "Remove…" asks first, with the cleaned label; Cancel keeps the browser, the confirm
/// removes it in core (`clients().remove`) and its row goes.
#[test]
fn remove_client_confirms_then_removes() {
    let mut rig = TestRig::new();
    let (d, home, _work) = add_with_two_vaults(&mut rig);
    let (id, token) = rig
        .core(d)
        .clients()
        .create(ClientKind::Browser, "\u{2066}Work laptop\u{2069} ", &[home])
        .expect("create client");
    open_connected_apps(&rig, d);
    rig.settle_on(d, |c| connected_apps(c).rows.len() == 1, WAIT);

    rig.guard(d).remove_client_prompt(id);
    let confirm = rig.guard(d).confirm_vm().expect("the confirmation");
    assert_eq!(
        confirm,
        ConfirmVm {
            title: "Remove browser".into(),
            text: "Remove Chrome (Work laptop)? It must connect again before it can fill.".into(),
            confirm: "Remove".into(),
            cancel: "Cancel".into(),
        }
    );
    assert!(matches!(
        rig.guard(d).ui.modals.front(),
        Some(Modal::Confirm { action: ConfirmAction::RemoveClient(client), .. }) if *client == id
    ));
    rig.guard(d).dismiss_modal();
    assert!(rig.guard(d).ui.modals.is_empty());
    assert!(
        rig.core(d).clients().find(&token).expect("find").is_some(),
        "Cancel keeps it"
    );

    rig.guard(d).remove_client_prompt(id);
    AppController::confirm_modal(rig.ctl(d), &rig.handle());
    rig.settle_on(
        d,
        |c| {
            let vm = connected_apps(c);
            vm.rows.is_empty() && vm.message == NO_BROWSER
        },
        WAIT,
    );
    assert!(rig.core(d).clients().find(&token).expect("find").is_none());
    assert!(rig.guard(d).ui.settings.is_some(), "the sheet stays");

    // A browser that is not listed asks nothing.
    rig.guard(d).remove_client_prompt(id);
    assert!(rig.guard(d).ui.modals.is_empty());
}

/// Design §8: a `ClientsChanged` while the section shows reads the browsers again (here: a
/// pairing's `create` through core). A CLI client is not a browser: no row. On another section,
/// or with the sheet closed, the event reads nothing.
#[test]
fn clients_changed_refreshes_open_section() {
    let mut rig = TestRig::new();
    let (d, home, work) = add_with_two_vaults(&mut rig);
    open_connected_apps(&rig, d);
    rig.settle_on(d, |c| connected_apps(c).message == NO_BROWSER, WAIT);
    assert_eq!(
        rig.guard(d).handle_event(CoreEvent::ClientsChanged),
        [Followup::ConnectedApps]
    );
    rig.core(d)
        .clients()
        .create(ClientKind::Cli, "terminal", &[home])
        .expect("create client");
    let (id, _) = rig
        .core(d)
        .clients()
        .create(ClientKind::Browser, "Chrome", &[work])
        .expect("create client");
    let row = ClientRowVm {
        id,
        label: "Chrome".into(),
        vaults: vec![(home, "Home".into(), false), (work, "Work".into(), true)],
    };
    rig.settle_on(d, |c| connected_apps(c).rows == [row.clone()], WAIT);
    assert_eq!(connected_apps(&rig.guard(d)).message, "");

    let _ = rig.guard(d).select_settings_section(0);
    assert_eq!(rig.guard(d).handle_event(CoreEvent::ClientsChanged), []);
    rig.guard(d).close_settings();
    assert_eq!(rig.guard(d).handle_event(CoreEvent::ClientsChanged), []);
}

/// Design §8 (the designer's call): with no browser, the section shows one line, "No browser is
/// connected.", and not before its read has ended.
#[test]
fn empty_section_text() {
    let mut rig = TestRig::new();
    let (d, _home, _work) = add_with_two_vaults(&mut rig);
    open_connected_apps(&rig, d);
    let vm = connected_apps(&rig.guard(d));
    assert_eq!((vm.rows, vm.message.as_str()), (Vec::new(), "Loading…"));
    rig.settle_on(d, |c| connected_apps(c).message == NO_BROWSER, WAIT);
    assert!(connected_apps(&rig.guard(d)).rows.is_empty());
}

/// Review F1 (Task 10): a toggle changes only the clicked vault, relative to the browser's vaults
/// as core has them when it writes. The race: the write's `ClientsChanged` starts a newer read, so
/// the change's own read-back is dropped, and until that newer read ends the section still shows
/// the list from before the change. A click in that period must not give back a vault that the
/// change removed, nor take away one that it added; and a click on a box that shows a stale tick
/// asks for the state opposite to what the box shows (no blind flip). Each case: a device with no
/// event pump (the test plays `ClientsChanged`), the first change's completion run only after the
/// newer read has started, then the second click in that period.
#[test]
fn a_click_behind_a_newer_read_keeps_the_earlier_change() {
    // (the browser's vaults at the start, the first click, the second click, what core then has)
    let cases: [(&[bool; 2], usize, usize, [bool; 2]); 3] = [
        // A+B, untick A, then untick B: A stays removed.
        (&[true, true], 0, 1, [false, false]),
        // None, tick A, then tick B: A stays.
        (&[false, false], 0, 1, [true, true]),
        // A+B, untick A, then a click on A, whose box still shows it ticked: it stays unticked.
        (&[true, true], 0, 0, [false, true]),
    ];
    for (n, (start, first, second, want)) in cases.into_iter().enumerate() {
        let mut rig = TestRig::new();
        let d = add_quiet_unlocked(&mut rig, "Mac A");
        let ids = [
            rig.core(d).vault().create("A").expect("create vault"),
            rig.core(d).vault().create("B").expect("create vault"),
        ];
        load_main(&rig, d);
        let has: Vec<VaultId> = (0..2).filter(|&i| start[i]).map(|i| ids[i]).collect();
        let (id, _) = rig
            .core(d)
            .clients()
            .create(ClientKind::Browser, "Chrome", &has)
            .expect("create client");
        let shown = |ticks: [bool; 2]| {
            vec![vec![
                (ids[0], "A".to_owned(), ticks[0]),
                (ids[1], "B".to_owned(), ticks[1]),
            ]]
        };
        rig.guard(d).ui.settings = Some(SettingsSheet {
            section: SettingsSection::ConnectedApps,
            devices: None,
            error: None,
            read: 0,
            general: GeneralState::default(),
            apps: Default::default(),
        });
        AppController::run_followups(rig.ctl(d), &rig.handle(), vec![Followup::ConnectedApps]);
        rig.settle_on(d, |c| client_vaults(c) == shown(*start), WAIT);
        // Nothing else waits: the next job is the first change's completion.
        while let Ok(job) = rig.jobs.recv_timeout(Duration::from_millis(200)) {
            job();
        }

        AppController::toggle_client_vault(rig.ctl(d), &rig.handle(), id, ids[first]);
        let completion = rig.jobs.recv_timeout(WAIT).expect("the first change ends");
        let followups = rig.guard(d).handle_event(CoreEvent::ClientsChanged);
        assert_eq!(followups, [Followup::ConnectedApps], "case {n}");
        AppController::run_followups(rig.ctl(d), &rig.handle(), followups);
        completion();
        assert!(!rig.guard(d).connected_apps_setting(), "case {n}");
        assert_eq!(
            client_vaults(&rig.guard(d)),
            shown(*start),
            "case {n}: the section still shows the list from before the change"
        );

        AppController::toggle_client_vault(rig.ctl(d), &rig.handle(), id, ids[second]);
        let settled = rig.try_settle_on(
            d,
            |c| !c.connected_apps_setting() && client_vaults(c) == shown(want),
            WAIT,
        );
        let stored = rig
            .core(d)
            .clients()
            .get(id)
            .expect("get")
            .expect("the browser");
        let expected: Vec<VaultId> = (0..2).filter(|&i| want[i]).map(|i| ids[i]).collect();
        assert_eq!(
            stored.vaults.into_iter().collect::<Vec<_>>(),
            {
                let mut e = expected;
                e.sort();
                e
            },
            "case {n}: core"
        );
        assert!(settled, "case {n}: the section shows what core has");
    }
}

// --------------------------------------- browser extension Task 11: the previous password

/// The field of the "Previous password" row (design G7, §8).
const PREVIOUS: &str = "previous_password";

/// Saves Login `entry` of `vault` on device `d` again with `password`: an edit of its password.
fn change_password_of(rig: &TestRig, d: usize, vault: VaultId, entry: EntryId, password: &str) {
    let mut changed = rig.core(d).entry().get(vault, entry).expect("get");
    match &mut changed.body {
        EntryBody::Login(l) => l.password = password.into(),
        _ => panic!("not a login"),
    }
    rig.core(d).entry().save(vault, &changed).expect("save");
}

/// The fields of the detail rows, in order.
fn row_fields(d: &DetailVm) -> Vec<String> {
    d.rows.iter().map(|r| r.field.clone()).collect()
}

/// Design §8: after a change of the password, the Login detail has a "Previous password" row
/// right under the password: masked, with Show and Copy, and the line "Changed <time>" in the
/// time text of the sync details (the core clock, the local offset). The view model holds no
/// old password. With no current password, the row takes the place of the password row.
#[test]
fn previous_password_row_after_change() {
    const DAY: u64 = 86_400_000;
    let mut rig = TestRig::new();
    let created = now_ms() - 10 * DAY;
    let (clock, wall) = Clock::manual(created);
    let d = rig.add_unlocked_at("Mac A", clock);
    let work = rig.core(d).vault().create("Work").expect("create vault");
    rig.settle(|c| c.ui.selected_vault == Some(work), WAIT);
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    let changed_at = created + 60_000;
    wall.store(changed_at, Ordering::SeqCst);
    change_password_of(&rig, d, work, bank.entry_id, "hunter3");
    // Three days later: the line has the date form, so the core clock made it.
    let now = changed_at + 3 * DAY;
    wall.store(now, Ordering::SeqCst);

    open_entry(&rig, d, work, bank.entry_id);
    let shown = detail(&rig.guard(d)).expect("detail");
    assert_eq!(row_fields(&shown), ["username", "password", PREVIOUS]);
    let row = field_row(&shown, PREVIOUS);
    assert_eq!(
        (
            row.label.as_str(),
            row.value.as_str(),
            row.concealed,
            row.copyable,
            row.multiline,
            row.file
        ),
        ("Previous password", MASK, true, true, false, false)
    );
    let expected = format!(
        "Changed {}",
        sync_time_text(Some(changed_at), now, local_offset_secs)
    );
    assert_eq!(row.note.as_deref(), Some(expected.as_str()));
    assert!(
        !expected.contains("today") && !expected.contains("yesterday"),
        "{expected}: a date"
    );
    assert!(
        shown
            .rows
            .iter()
            .filter(|r| r.field != PREVIOUS)
            .all(|r| r.note.is_none()),
        "only the previous password has a second line"
    );
    assert!(
        shown.rows.iter().all(|r| !r.value.contains("hunter2")
            && !r.note.as_deref().unwrap_or("").contains("hunter2")),
        "the old password is not in the view model"
    );
    assert!(revealed(&rig.guard(d)).is_none());

    // No current password: no password row, and the previous password follows the username.
    let emptied = now + 60_000;
    wall.store(emptied, Ordering::SeqCst);
    change_password_of(&rig, d, work, bank.entry_id, "");
    let note = |c: &Ctl| {
        detail(c)
            .and_then(|d| d.rows.into_iter().find(|r| r.field == PREVIOUS))
            .and_then(|r| r.note)
    };
    let expected = format!(
        "Changed {}",
        sync_time_text(Some(emptied), emptied, local_offset_secs)
    );
    // The entries event of the save reads the detail again.
    rig.settle(|c| note(c).as_deref() == Some(expected.as_str()), WAIT);
    let shown = detail(&rig.guard(d)).expect("detail");
    assert_eq!(row_fields(&shown), ["username", PREVIOUS]);
}

/// A change time ahead of the local clock (a record from a device whose clock is ahead, more than
/// `AHEAD_LIMIT_MS`) is clamped to now: "Changed today …", not "Changed never".
#[test]
fn previous_password_change_ahead_of_the_clock_is_now() {
    const DAY: u64 = 86_400_000;
    let mut rig = TestRig::new();
    let now = now_ms() - 10 * DAY;
    let (clock, wall) = Clock::manual(now);
    let d = rig.add_unlocked_at("Mac A", clock);
    let work = rig.core(d).vault().create("Work").expect("create vault");
    rig.settle(|c| c.ui.selected_vault == Some(work), WAIT);
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    // The change is made two days ahead of the clock that then reads the detail.
    wall.store(now + 2 * DAY, Ordering::SeqCst);
    change_password_of(&rig, d, work, bank.entry_id, "hunter3");
    wall.store(now, Ordering::SeqCst);
    assert_eq!(
        sync_time_text(Some(now + 2 * DAY), now, local_offset_secs),
        "never",
        "unclamped, the time text is never"
    );

    open_entry(&rig, d, work, bank.entry_id);
    let shown = detail(&rig.guard(d)).expect("detail");
    let expected = format!(
        "Changed {}",
        sync_time_text(Some(now), now, local_offset_secs)
    );
    assert!(expected.starts_with("Changed today "), "{expected}");
    assert_eq!(
        field_row(&shown, PREVIOUS).note.as_deref(),
        Some(expected.as_str())
    );
}

/// Design §4.3: no row while no older version has another password: a new Login, and a Login
/// whose edits kept its password.
#[test]
fn no_previous_password_row_for_new_login() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login_with("Bank", "me", "hunter2");
    rig.core(d).entry().save(work, &bank).expect("save");
    open_entry(&rig, d, work, bank.entry_id);
    let shown = detail(&rig.guard(d)).expect("detail");
    assert_eq!(row_fields(&shown), ["username", "password"]);

    // A new title, the same password.
    let mut renamed = rig.core(d).entry().get(work, bank.entry_id).expect("get");
    set_login_title(&mut renamed, "Bank 2");
    rig.core(d).entry().save(work, &renamed).expect("save");
    rig.settle(|c| detail_title(c).as_deref() == Some("Bank 2"), WAIT);
    let shown = detail(&rig.guard(d)).expect("detail");
    assert_eq!(row_fields(&shown), ["username", "password"]);
}

/// The detail leaves out a row with no value: an empty old password gives no row either.
#[test]
fn no_previous_password_row_for_an_empty_old_password() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let bank = login_with("Bank", "me", "");
    rig.core(d).entry().save(work, &bank).expect("save");
    change_password_of(&rig, d, work, bank.entry_id, "hunter2");
    open_entry(&rig, d, work, bank.entry_id);
    let shown = detail(&rig.guard(d)).expect("detail");
    assert_eq!(row_fields(&shown), ["username", "password"]);
}

/// Design §8: Show and Copy of the previous password, with the rules of the password row: each
/// reads the value again, Show keeps it only in `UiState.revealed`, Copy clears the clipboard
/// after `Timing::clipboard_clear_after` (90 s; 300 ms here), a result that a Hide or another
/// selection made old does nothing (R53), and another selection hides the value.
#[test]
fn reveal_and_copy_previous_password() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    rig.guard(d).set_timing(Timing {
        clipboard_clear_after: Duration::from_millis(300),
        ..Timing::DEFAULT
    });
    let bank = login_with("Bank", "me", "hunter2");
    let visa = card("Visa");
    for e in [&bank, &visa] {
        rig.core(d).entry().save(work, e).expect("save");
    }
    change_password_of(&rig, d, work, bank.entry_id, "hunter3");
    let clip = rig.clipboard(d).clone();
    open_entry(&rig, d, work, bank.entry_id);

    // Show, then Hide.
    AppController::reveal(rig.ctl(d), &rig.handle(), PREVIOUS);
    rig.settle(|c| c.ui.revealed.is_some(), WAIT);
    assert_eq!(
        revealed(&rig.guard(d)),
        Some((bank.entry_id, PREVIOUS.into(), "hunter2".into()))
    );
    let shown = detail(&rig.guard(d)).expect("detail");
    assert_eq!(
        field_row(&shown, PREVIOUS).value,
        MASK,
        "the value is not in the view model"
    );
    rig.guard(d).hide();
    assert!(revealed(&rig.guard(d)).is_none(), "hide drops it");

    // Copy, and the clear timer.
    AppController::copy(rig.ctl(d), &rig.handle(), PREVIOUS);
    rig.settle(|c| copies(c) == 1, WAIT);
    assert_eq!(clip.text().as_deref(), Some("hunter2"));
    rig.settle(|_| clip.text().is_none(), WAIT);

    // R53: a Show and a Copy whose read a Hide made old do nothing.
    let gets = rig.guard(d).entry_stats().gets;
    AppController::reveal(rig.ctl(d), &rig.handle(), PREVIOUS);
    AppController::copy(rig.ctl(d), &rig.handle(), PREVIOUS);
    rig.guard(d).hide();
    rig.settle(|c| c.entry_stats().gets == gets + 2, WAIT);
    assert!(revealed(&rig.guard(d)).is_none(), "a late Show after Hide");
    assert_eq!(
        (clip.text(), copies(&rig.guard(d))),
        (None, 1),
        "a late Copy after Hide"
    );

    // Another selection hides it.
    AppController::reveal(rig.ctl(d), &rig.handle(), PREVIOUS);
    rig.settle(|c| c.ui.revealed.is_some(), WAIT);
    AppController::select_entry(rig.ctl(d), &rig.handle(), work, visa.entry_id);
    assert!(
        revealed(&rig.guard(d)).is_none(),
        "a new selection drops it"
    );
    rig.settle(|c| detail_title(c).as_deref() == Some("Visa"), WAIT);
    assert!(revealed(&rig.guard(d)).is_none());
}

/// G7 is for a Login only: a Card whose concealed number changed has no such row.
#[test]
fn previous_password_not_for_card() {
    let mut rig = TestRig::new();
    let (d, work) = add_with_vault(&mut rig);
    let visa = card("Visa");
    rig.core(d).entry().save(work, &visa).expect("save");
    let mut changed = rig.core(d).entry().get(work, visa.entry_id).expect("get");
    match &mut changed.body {
        EntryBody::Card(c) => c.number = "5555555555554444".into(),
        _ => panic!("not a card"),
    }
    rig.core(d).entry().save(work, &changed).expect("save");
    open_entry(&rig, d, work, visa.entry_id);
    let shown = detail(&rig.guard(d)).expect("detail");
    assert_eq!(row_fields(&shown), ["holder", "number", "expiry", "cvv"]);
}
