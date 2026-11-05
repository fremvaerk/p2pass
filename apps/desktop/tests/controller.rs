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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use p2pass_core::keystore::MemoryKeyStore;
use p2pass_core::testutil::{
    TEST_NOW_MS, foreign_record, insert_foreign_record, paired_cores, second_member, vault_key,
};
use p2pass_core::transport::mem::{MemNetwork, MemTransport};
use p2pass_core::{Hlc, VaultKey};
use p2pass_desktop::controller::{
    AppController, Banner, BannerAction, ConfirmAction, EditForm, EntryRow, Epoch, Followup,
    KindForm, LOCAL_NETWORK_SETTINGS_URL, MainVm, Modal, OnlineCheck, Page, RowKey, SidebarRow,
    SlowTimerProbe, Timing, VaultStatusVm, VaultView,
};
use p2pass_desktop::core_api::{
    Card, Clock, Core, CoreConfig, CoreEvent, Diagnostics, Entry, EntryBody, EntryId, EntrySummary,
    Error, Folder, FolderFilter, JoinRequestId, KdfParams, KeyStore, Kind, LockState, Login,
    MemberInfo, Node, Passkey, PeerId, Sas, Secret, SecretField, SecretValue, SyncStatus, VaultId,
    VaultSummary,
};
use p2pass_desktop::runtime::{Rt, RtHandle, UiPost};
use tempfile::TempDir;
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
        let ctl = Arc::new(Mutex::new(AppController::new(node.clone(), online)));
        if events {
            AppController::forward_events(&ctl, &self.handle());
        }
        self.dirs.push(dir);
        self.devices.push(Device {
            core,
            ctl,
            node,
            keystore,
        });
        self.devices.len() - 1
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
    fn settle_on(&self, d: usize, mut cond: impl FnMut(&Ctl) -> bool, wait: Duration) {
        let deadline = Instant::now() + wait;
        loop {
            self.drain();
            if cond(&self.guard(d)) {
                return;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "the condition did not hold within {wait:?}"
            );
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
    c.ui.edit = Some(EditForm {
        vault,
        entry: Some(entry),
        folder: None,
        kind: KindForm::Login(Default::default()),
    });
    c.ui.modals.push_back(Modal::JoinConfirm {
        request: JoinRequestId(7),
        device_name: "Mac B".into(),
        vault_name: "Work".into(),
        sas: Sas(123_456),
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
}

fn assert_entry_state_cleared(c: &Ctl) {
    assert_eq!(c.ui.selected_vault, None);
    assert_eq!(c.ui.selected_folder, FolderFilter::All);
    assert_eq!(c.ui.selected_kind, None);
    assert_eq!(c.ui.selected_entry, None);
    assert_eq!(c.ui.query, "");
    assert!(c.ui.revealed.is_none(), "the revealed value is gone");
    assert!(c.ui.edit.is_none(), "the edit form is gone");
    assert!(c.ui.modals.is_empty(), "every modal is gone");
    assert_eq!(c.ui.toast, None);
    assert!(!c.ui.busy, "busy is off");
    // Task 5: the list models (Review Focus 1).
    assert!(c.ui.vaults.is_empty(), "the vault list is gone");
    assert!(c.ui.rows.is_empty(), "the rows are gone");
    assert!(c.ui.results.is_empty(), "the search results are gone");
    assert!(c.ui.diagnostics.is_none(), "the diagnostics are gone");
    assert!(c.ui.create_vault.is_none(), "the name dialog is gone");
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
    rig.settle(|c| c.ui.toast.as_deref() == Some("blocking done"), WAIT);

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
    for _ in 0..3 {
        let (hold, release) = mpsc::channel::<()>();
        holds.push(hold);
        let finished = Arc::clone(&finished);
        AppController::dispatch_blocking(
            rig.ctl(d),
            &rig.handle(),
            move || {
                let _ = release.recv();
            },
            move |_: &mut Ctl, ()| {
                finished.fetch_add(1, Ordering::SeqCst);
                Vec::new()
            },
        );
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
    // everything.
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
        assert_entry_state_cleared(&c);
        assert_eq!(c.ui.page, Page::Main);
    }
    assert_eq!(
        followups,
        [
            Followup::ReloadStatus,
            Followup::ReloadAll,
            Followup::Diagnostics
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
    assert_entry_state_cleared(&c);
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
    c.ui.modals.push_back(Modal::Info("earlier".into()));
    let join = |n: u64| CoreEvent::JoinConfirm {
        request: JoinRequestId(n),
        device_name: format!("Mac {n}"),
        vault_name: "Work".into(),
        sas: Sas(111_222),
    };
    assert_eq!(c.handle_event(join(1)), []);
    assert_eq!(c.handle_event(join(2)), []);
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

    assert_eq!(
        c.handle_event(CoreEvent::JoinAdmittedNoAck {
            device_name: "Mac C".into(),
            vault_name: "Work".into(),
        }),
        []
    );
    assert_eq!(
        c.ui.modals.back(),
        Some(&Modal::Info(
            "Mac C was added to Work but may not have received the key. If it doesn't appear \
             in sync, create a new invite."
                .into()
        ))
    );

    let epoch = c.epoch();
    assert_eq!(c.handle_event(CoreEvent::Locked), []);
    assert_eq!(c.ui.page, Page::Lock);
    assert_ne!(c.epoch(), epoch);
    assert!(c.ui.modals.is_empty());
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
        // R3: a new entry's form with changes (Tasks 6 and 7 build the real forms).
        c.ui.edit = Some(EditForm {
            vault,
            entry: None,
            folder: None,
            kind: KindForm::Login(Default::default()),
        });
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

    AppController::unlock_password(rig.ctl(d), &rig.handle(), secret(PASSWORD));
    let asked = Instant::now();
    let before = {
        let c = rig.guard(d);
        assert!(c.ui.busy, "busy during the derive");
        c.epoch()
    };
    // Well into the derive: the blocking thread runs `core.unlock` now.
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

    // After the derive: the completion is dropped and changes nothing.
    thread::sleep(derive * 2 + Duration::from_millis(500));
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

#[test]
fn lan_blocked_banner_shows_settings_path() {
    let mut rig = TestRig::new();
    let d = rig.add_unlocked("Mac A");
    let me = rig.core(d).peer_id();
    assert_eq!(
        LOCAL_NETWORK_SETTINGS_URL,
        "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork"
    );
    assert!(!vm(&rig.guard(d)).banners.contains(&lan_banner()));

    // `CoreEvent::LanBlocked { blocked: true }`.
    rig.net.set_lan_blocked(me, true);
    rig.settle(|c| vm(c).banners.contains(&lan_banner()), WAIT);

    // `node.lan_blocked()`, read again when events may be lost (start, R14).
    rig.guard(d).ui.lan_blocked = false;
    AppController::run_followups(rig.ctl(d), &rig.handle(), vec![Followup::ReloadStatus]);
    rig.settle(|c| vm(c).banners.contains(&lan_banner()), WAIT);

    // Restored: the banner goes.
    rig.net.set_lan_blocked(me, false);
    rig.settle(|c| !vm(c).banners.contains(&lan_banner()), WAIT);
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
