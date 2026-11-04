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
//! (`MemoryKeyStore`, `MemNetwork`, `MemTransport`) and for `crypto::derive_local_key`, which
//! times the Argon2id probe of `slow_kdf`; every other name comes from `p2pass_desktop::core_api`.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use p2pass_core::keystore::MemoryKeyStore;
use p2pass_core::transport::mem::{MemNetwork, MemTransport};
use p2pass_desktop::controller::{
    AppController, ConfirmAction, EditForm, Epoch, Followup, KindForm, Modal, OnlineCheck, Page,
};
use p2pass_desktop::core_api::{
    Clock, Core, CoreConfig, CoreEvent, EntryId, FolderFilter, JoinRequestId, KdfParams, KeyStore,
    Kind, LockState, Node, PeerId, Sas, VaultId,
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
    /// Kept for the tests of later tasks (sync, invites).
    _node: Node<MemTransport>,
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
        let dir = tempfile::tempdir().expect("temp dir");
        let core = Core::open(CoreConfig {
            db_path: dir.path().join("p2pass.sqlite3"),
            keystore: KeyStore::Memory(MemoryKeyStore::default()),
            kdf,
            clock: Clock::System,
            device_name: name.into(),
        })
        .expect("core opens");
        // `Node::start` spawns on the current runtime; the guard ends before the rig can drop
        // the runtime.
        let node = {
            let _rt = self.rt.tokio().enter();
            Node::start(core.clone(), self.net.transport(core.peer_id()))
        };
        let ctl = Arc::new(Mutex::new(AppController::new(
            node.clone(),
            always_online(),
        )));
        AppController::forward_events(&ctl, &self.handle());
        self.dirs.push(dir);
        self.devices.push(Device {
            core,
            ctl,
            _node: node,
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
    assert_eq!(followups, [Followup::ReloadStatus, Followup::ReloadAll]);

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
    assert_eq!(
        c.handle_event(CoreEvent::VaultsChanged),
        [Followup::ReloadVaults]
    );

    let epoch: Epoch = c.epoch();
    assert_eq!(c.handle_event(CoreEvent::Unlocked), [Followup::ReloadAll]);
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
        // Task 5: the list models are empty here too.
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
