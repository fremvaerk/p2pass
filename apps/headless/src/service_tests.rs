//! The service in-process on loopback (relay, mDNS and pkarr off), and the session ownership
//! contract of design §4.4a. The shutdown future stands in for SIGTERM (ruling R5); the child
//! process test `tests/restore.rs` sends the real signal. `ProbeLog` shows the core, each
//! released session and each stop step.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::time::SystemTime;

use p2pass_core::keystore::{KeyStore, MemoryKeyStore};
use p2pass_core::{Clock, Core, CoreConfig, JoinRequestId, KdfParams, PeerId, Sas, VaultId};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::*;
use crate::paths::{core_config, lock_node, save_device_name};
use crate::prompt::Prompt;
use crate::proto::{ErrorKind, Reply, Request, VaultReport};
use crate::{client, status};
use p2pass_core::ipc::HexSecret;
use p2pass_core::ipc::{MAX_FRAME, read_frame, write_frame};

const WAIT: Duration = Duration::from_secs(30);
/// Longer: an unlock with `KdfParams::DESKTOP` in a debug build.
const SLOW_WAIT: Duration = Duration::from_secs(120);
const PASSWORD: &str = "pw";

fn temp_paths() -> (tempfile::TempDir, Paths) {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let paths = Paths {
        dir: tmp.path().to_path_buf(),
    };
    (tmp, paths)
}

fn no_device_text(tmp: &tempfile::TempDir) -> String {
    format!(
        "no device in {}; run `p2pass-headless init` first",
        tmp.path().display()
    )
}

/// A set-up device named "node" (as `init` leaves it), with the master password [`PASSWORD`]
/// derived with `kdf`, and no vault.
fn make_bare_device_with(paths: &Paths, kdf: KdfParams) -> Core {
    let core = Core::open(CoreConfig {
        db_path: paths.db(),
        keystore: KeyStore::file(paths.keys()).unwrap(),
        kdf,
        clock: Clock::System,
        device_name: "node".into(),
    })
    .unwrap();
    core.setup(PASSWORD).unwrap();
    save_device_name(paths, "node").unwrap();
    core
}

/// [`make_bare_device_with`] the fast test KDF.
fn make_bare_device(paths: &Paths) -> Core {
    make_bare_device_with(paths, KdfParams::TEST)
}

/// [`make_bare_device`] with a vault "Shared".
fn make_device(paths: &Paths) -> (PeerId, VaultId) {
    let core = make_bare_device(paths);
    let vault = core.vault().create("Shared").unwrap();
    (core.peer_id(), vault)
}

/// A device whose unlock takes long (`KdfParams::DESKTOP`, 64 MiB), so a test can act while
/// it runs.
fn make_slow_device(paths: &Paths) {
    drop(make_bare_device_with(paths, KdfParams::DESKTOP));
}

fn opts() -> ServiceOpts {
    ServiceOpts::new(NetOpts {
        relay: false,
        mdns: false,
        pkarr: false,
        loopback: true,
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct Running {
    stop: oneshot::Sender<()>,
    task: JoinHandle<anyhow::Result<()>>,
}

/// Starts the service and waits (bounded) until its socket accepts.
async fn start(paths: &Paths) -> Running {
    start_with(paths, opts()).await
}

async fn start_with(paths: &Paths, opts: ServiceOpts) -> Running {
    start_inner(paths, opts, Probe::default()).await
}

/// [`start_with`], with a probe of the core, the sessions and the stop steps.
async fn start_probed(paths: &Paths, opts: ServiceOpts) -> (Running, Arc<ProbeLog>) {
    let probe = Arc::new(ProbeLog::default());
    let running = start_inner(paths, opts, Probe(Some(Arc::clone(&probe)))).await;
    (running, probe)
}

async fn start_inner(paths: &Paths, opts: ServiceOpts, probe: Probe) -> Running {
    let (stop, stopped) = oneshot::channel::<()>();
    let p = paths.clone();
    let task = tokio::spawn(async move {
        run_inner(
            &p,
            opts,
            async {
                let _ = stopped.await;
            },
            probe,
        )
        .await
    });
    let deadline = Instant::now() + WAIT;
    while UnixStream::connect(paths.socket()).await.is_err() {
        if task.is_finished() {
            panic!("the service stopped: {:?}", task.await);
        }
        assert!(Instant::now() < deadline, "the service did not listen");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Running { stop, task }
}

impl Running {
    /// The shutdown signal; waits (bounded) for `run_until` to return.
    async fn stop(self) -> anyhow::Result<()> {
        let _ = self.stop.send(());
        tokio::time::timeout(SLOW_WAIT, self.task)
            .await
            .expect("the service did not stop")
            .unwrap()
    }
}

impl ProbeLog {
    fn core(&self) -> &Core {
        self.core.get().expect("the service opened its core")
    }

    /// One entry per released session: whether an unlock still ran when the release began.
    fn releases(&self) -> Vec<bool> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::Released { unlock_running } => Some(unlock_running),
                Seen::Stop(..) => None,
            })
            .collect()
    }

    fn stops(&self) -> Vec<(StopStep, LockState)> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::Stop(step, state) => Some((step, state)),
                Seen::Released { .. } => None,
            })
            .collect()
    }

    /// Waits (bounded) until `n` sessions were released.
    async fn wait_releases(&self, n: usize) {
        let deadline = Instant::now() + SLOW_WAIT;
        while self.releases().len() < n {
            assert!(
                Instant::now() < deadline,
                "{} of {n} sessions released",
                self.releases().len()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

async fn ask(s: &mut UnixStream, req: Request) -> Reply {
    client::ask(s, &req).await.unwrap().expect("no answer")
}

/// [`ask`] with room for an unlock with `KdfParams::DESKTOP`.
async fn ask_slow(s: &mut UnixStream, req: Request) -> Reply {
    tokio::time::timeout(SLOW_WAIT, async {
        send(s, &req).await.unwrap();
        recv::<_, Reply>(s).await.unwrap().expect("closed")
    })
    .await
    .expect("no answer")
}

/// The next reply on `s`, without a request.
async fn next_reply(s: &mut UnixStream) -> Reply {
    tokio::time::timeout(WAIT, recv::<_, Reply>(s))
        .await
        .expect("no reply in time")
        .unwrap()
        .expect("the service closed the connection")
}

fn unlock(password: &str) -> Request {
    Request::Unlock {
        password: HexSecret::encode(password),
    }
}

fn create_invite(vault: VaultId) -> Request {
    Request::CreateInvite {
        vault: vault.to_hex(),
        sync_wait: 600,
    }
}

#[track_caller]
fn assert_kind(reply: &Reply, want: ErrorKind) {
    assert!(
        matches!(reply, Reply::Error { kind, .. } if *kind == want),
        "expected {want:?}, got {reply:?}"
    );
}

/// A connection that the service took: it answered a `Status`, so its uid check is done. A
/// client that closes before that check is never served (macOS answers the check of a closed
/// peer with `ENOTCONN`), so a test that disconnects at once needs this first.
async fn connected(paths: &Paths) -> UnixStream {
    let mut s = client::connect(paths).await.unwrap();
    assert!(matches!(
        ask(&mut s, Request::Status).await,
        Reply::Status(_)
    ));
    s
}

/// The service closed `s` without a reply.
async fn assert_closed(s: &mut UnixStream) {
    match tokio::time::timeout(Duration::from_secs(5), read_frame(s))
        .await
        .expect("the service kept the connection open")
    {
        Ok(None) => {}
        // Linux resets a unix stream whose peer closed with unread data.
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected a close, got {other:?}"),
    }
}

/// Another device in this process, on loopback as the service binds (the system clock, the
/// fast test KDF).
struct Peer {
    _dir: tempfile::TempDir,
    node: Node<IrohTransport>,
    transport: Arc<IrohTransport>,
}

impl Peer {
    async fn new(name: &str) -> Peer {
        let dir = tempfile::tempdir().unwrap();
        let core = Core::open(CoreConfig {
            db_path: dir.path().join("p2pass.db"),
            keystore: KeyStore::Memory(MemoryKeyStore::default()),
            kdf: KdfParams::TEST,
            clock: Clock::System,
            device_name: name.into(),
        })
        .unwrap();
        core.setup("peer pw").unwrap();
        let transport = bind_transport(&core, &opts().net).await.unwrap();
        let node = Node::start(core, transport.clone());
        Peer {
            _dir: dir,
            node,
            transport,
        }
    }

    fn core(&self) -> &Core {
        self.node.core()
    }

    async fn stop(self) {
        tokio::time::timeout(WAIT, async {
            self.node.shutdown().await;
            self.transport.close().await;
        })
        .await
        .expect("the peer stopped");
    }
}

/// The next `JoinConfirm` (request, code) or `JoinConfirmClosed` (request, `None`) on `events`.
async fn next_dialog(events: &mut broadcast::Receiver<CoreEvent>) -> (JoinRequestId, Option<Sas>) {
    tokio::time::timeout(WAIT, async {
        loop {
            match events.recv().await {
                Ok(CoreEvent::JoinConfirm { request, sas, .. }) => return (request, Some(sas)),
                Ok(CoreEvent::JoinConfirmClosed { request }) => return (request, None),
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect("no join dialog event")
}

/// A prompt that must never be asked.
struct NoPrompt;

impl Prompt for NoPrompt {
    fn secret(&mut self, label: &str) -> anyhow::Result<Zeroizing<String>> {
        panic!("asked {label:?}")
    }
    fn line(&mut self, label: &str) -> anyhow::Result<String> {
        panic!("asked {label:?}")
    }
    fn yes_no(&mut self, question: &str) -> anyhow::Result<bool> {
        panic!("asked {question:?}")
    }
    fn show_secret(&mut self, _: &str) -> anyhow::Result<()> {
        panic!("showed a secret")
    }
    fn say(&mut self, text: &str) -> anyhow::Result<()> {
        panic!("said {text:?}")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn run_refuses_before_init() {
    let (tmp, paths) = temp_paths();
    let err = run_until(&paths, opts(), std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), no_device_text(&tmp));
    // Nothing was created: no database, no device key, no lock file, no socket.
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    // A database without a master password (an init that stopped half-way) is no device.
    drop(Core::open(core_config(&paths, "x".into()).unwrap()).unwrap());
    let err = run_until(&paths, opts(), std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), no_device_text(&tmp));
    assert!(!paths.socket().exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_refuse_before_init() {
    // Ruling R4: `join` and `invite` too, before any prompt.
    let (tmp, paths) = temp_paths();
    let err = status::status(&paths, 24).await.unwrap_err();
    assert_eq!(err.to_string(), no_device_text(&tmp));
    let err = client::allow_relay(&paths, VaultId([1; 32]), true)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), no_device_text(&tmp));
    let err = client::join(&paths, &mut NoPrompt).await.unwrap_err();
    assert_eq!(err.to_string(), no_device_text(&tmp));
    let err = client::invite(&paths, None, Duration::from_secs(600), &mut NoPrompt)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), no_device_text(&tmp));
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_without_a_service_say_it_does_not_run() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let want = format!("the service does not run (no {})", paths.socket().display());
    let err = status::status(&paths, 24).await.unwrap_err();
    assert_eq!(err.to_string(), want);
    let err = client::allow_relay(&paths, vault, true).await.unwrap_err();
    assert_eq!(err.to_string(), want);
    // A stale socket file that nobody listens on.
    drop(std::os::unix::net::UnixListener::bind(paths.socket()).unwrap());
    let err = status::status(&paths, 24).await.unwrap_err();
    assert_eq!(err.to_string(), want);
}

#[tokio::test(flavor = "multi_thread")]
async fn socket_has_mode_0600() {
    let (_tmp, paths) = temp_paths();
    make_device(&paths);
    // A stale socket from a killed service is replaced.
    drop(std::os::unix::net::UnixListener::bind(paths.socket()).unwrap());
    let svc = start(&paths).await;
    let meta = std::fs::symlink_metadata(paths.socket()).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_frame_closes_the_connection() {
    let (_tmp, paths) = temp_paths();
    make_device(&paths);
    let svc = start(&paths).await;
    // Not JSON.
    let mut s = UnixStream::connect(paths.socket()).await.unwrap();
    write_frame(&mut s, b"not json").await.unwrap();
    assert_closed(&mut s).await;
    // JSON, but no request.
    let mut s = UnixStream::connect(paths.socket()).await.unwrap();
    write_frame(&mut s, br#"{"type":"Nope"}"#).await.unwrap();
    assert_closed(&mut s).await;
    // Not UTF-8.
    let mut s = UnixStream::connect(paths.socket()).await.unwrap();
    write_frame(&mut s, b"\xff\xfe").await.unwrap();
    assert_closed(&mut s).await;
    // An oversize length: the service reads no body.
    let mut s = UnixStream::connect(paths.socket()).await.unwrap();
    let len = u32::try_from(MAX_FRAME + 1).unwrap().to_ne_bytes();
    s.write_all(&len).await.unwrap();
    assert_closed(&mut s).await;
    // A request after a frame that ends early is never answered.
    let mut s = UnixStream::connect(paths.socket()).await.unwrap();
    s.write_all(&10u32.to_ne_bytes()).await.unwrap();
    s.write_all(b"{").await.unwrap();
    s.shutdown().await.unwrap();
    assert_closed(&mut s).await;
    // The service still answers a new connection.
    let mut s = client::connect(&paths).await.unwrap();
    assert!(matches!(
        ask(&mut s, Request::Status).await,
        Reply::Status(_)
    ));
    svc.stop().await.unwrap();
}

/// The fingerprint of `vault` as a node over the device in `paths` reads it (the service is
/// not running).
async fn fingerprint_of(paths: &Paths, vault: VaultId) -> p2pass_core::Fingerprint {
    let core = Core::open(core_config(paths, "check".into()).unwrap()).unwrap();
    let transport = bind_transport(&core, &opts().net).await.unwrap();
    let node = Node::start(core, transport.clone());
    let fingerprint = node.fingerprint(vault).unwrap();
    node.shutdown().await;
    transport.close().await;
    fingerprint
}

#[tokio::test(flavor = "multi_thread")]
async fn status_reports_the_fingerprint() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let expected = fingerprint_of(&paths, vault).await;
    assert!(expected.records > 0);
    let svc = start(&paths).await;
    let mut s = client::connect(&paths).await.unwrap();
    let Reply::Status(report) = ask(&mut s, Request::Status).await else {
        panic!("not a status reply");
    };
    let v = &report.vaults[0];
    assert_eq!(v.fingerprint, expected.short());
    assert_eq!(v.fingerprint.len(), 8);
    assert_eq!(v.record_count, expected.records);
    svc.stop().await.unwrap();
}

// Review Focus 5: a restart does not forget the two member times.
#[tokio::test(flavor = "multi_thread")]
async fn status_after_a_restart_keeps_both_times() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let svc = start(&paths).await;
    // A second member: the peer joins with an "allow".
    let c = Peer::new("new mac").await;
    let mut a = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut a, unlock(PASSWORD)).await, Reply::Unlocked);
    let Reply::InviteCode { code, .. } = ask(&mut a, create_invite(vault)).await else {
        panic!("no invite code");
    };
    let code = code.decode().unwrap();
    let session = tokio::time::timeout(WAIT, c.node.invite().accept(&code))
        .await
        .unwrap()
        .unwrap();
    let Reply::JoinRequested { request, .. } = next_reply(&mut a).await else {
        panic!("no JoinRequested");
    };
    send(
        &mut a,
        &Request::Confirm {
            request,
            allow: true,
        },
    )
    .await
    .unwrap();
    tokio::time::timeout(WAIT, session.finish())
        .await
        .unwrap()
        .unwrap();
    let peer = c.core().peer_id();
    drop(a);
    c.stop().await;
    svc.stop().await.unwrap();
    // The saved floors hold both times of the member (far below the live clock).
    let json = format!(
        r#"{{"floors":[{{"vault":"{}","peer":"{}","received_all_at":1000,"peer_had_all_at":2000}}]}}"#,
        vault.to_hex(),
        peer.to_hex()
    );
    std::fs::write(paths.health(), json).unwrap();
    let svc = start(&paths).await;
    let mut s = client::connect(&paths).await.unwrap();
    let Reply::Status(report) = ask(&mut s, Request::Status).await else {
        panic!("not a status reply");
    };
    let members = &report.vaults[0].members;
    assert_eq!(members.len(), 1, "{report:?}");
    assert_eq!(members[0].peer, peer.to_hex());
    assert_eq!(members[0].received_all_at, Some(1000));
    assert_eq!(members[0].peer_has_all_at, Some(2000));
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn status_answers_while_locked() {
    let (_tmp, paths) = temp_paths();
    let (id, vault) = make_device(&paths);
    let fingerprint = fingerprint_of(&paths, vault).await;
    let svc = start(&paths).await;
    let mut s = client::connect(&paths).await.unwrap();
    let before = now_ms();
    let Reply::Status(report) = ask(&mut s, Request::Status).await else {
        panic!("not a status reply");
    };
    assert!(report.now >= before && report.now <= now_ms(), "{report:?}");
    assert_eq!(report.device_id, id.to_hex());
    assert_eq!(report.device_name, "node");
    assert_eq!(
        report.vaults,
        [VaultReport {
            vault: vault.to_hex(),
            status: "NoPeers".into(),
            forked: false,
            member_count: 1,
            record_count: fingerprint.records,
            fingerprint: fingerprint.short(),
            members: vec![],
        }]
    );
    // The connection takes a second request.
    assert!(matches!(
        ask(&mut s, Request::Status).await,
        Reply::Status(_)
    ));
    // `status` prints the report and fails: the vault has no other member.
    assert!(!status::status(&paths, 24).await.unwrap());
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn status_fails_on_a_node_without_a_vault() {
    // Ruling R13: a node that holds no vault backs up nothing.
    let (_tmp, paths) = temp_paths();
    drop(make_bare_device(&paths));
    let svc = start(&paths).await;
    let mut s = client::connect(&paths).await.unwrap();
    let Reply::Status(report) = ask(&mut s, Request::Status).await else {
        panic!("not a status reply");
    };
    assert!(report.vaults.is_empty(), "{report:?}");
    assert!(!status::status(&paths, 24).await.unwrap());
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_connections_are_closed() {
    let (_tmp, paths) = temp_paths();
    make_device(&paths);
    let mut opts = opts();
    opts.idle_close = Duration::from_millis(300);
    let svc = start_with(&paths, opts).await;
    // A client that sends nothing.
    let mut silent = UnixStream::connect(paths.socket()).await.unwrap();
    // A client that stops inside a frame.
    let mut partial = UnixStream::connect(paths.socket()).await.unwrap();
    partial.write_all(&10u32.to_ne_bytes()).await.unwrap();
    partial.write_all(b"{").await.unwrap();
    assert_closed(&mut silent).await;
    assert_closed(&mut partial).await;
    // A client that asks in time is answered.
    let mut s = client::connect(&paths).await.unwrap();
    assert!(matches!(
        ask(&mut s, Request::Status).await,
        Reply::Status(_)
    ));
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn allow_relay_changes_the_toggle_at_once() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let svc = start(&paths).await;
    let check = Core::open(core_config(&paths, "check".into()).unwrap()).unwrap();
    assert!(!check.vault().allow_relay(vault).unwrap());
    client::allow_relay(&paths, vault, true).await.unwrap();
    assert!(check.vault().allow_relay(vault).unwrap());
    client::allow_relay(&paths, vault, false).await.unwrap();
    assert!(!check.vault().allow_relay(vault).unwrap());
    // A vault that this device does not hold.
    let other = VaultId([9; 32]);
    let err = client::allow_relay(&paths, other, true).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("no vault {} on this device", other.to_hex())
    );
    // A vault id that is not hex is a protocol error, and the connection closes.
    let mut s = client::connect(&paths).await.unwrap();
    let reply = ask(
        &mut s,
        Request::AllowRelay {
            vault: "nothex".into(),
            on: true,
        },
    )
    .await;
    assert_kind(&reply, ErrorKind::Protocol);
    assert_closed(&mut s).await;
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn second_run_is_refused_while_one_runs() {
    let (_tmp, paths) = temp_paths();
    make_device(&paths);
    let svc = start(&paths).await;
    let err = run_until(&paths, opts(), std::future::pending())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("is held by another process"),
        "{err}"
    );
    // The first service still serves its socket.
    let mut s = client::connect(&paths).await.unwrap();
    assert!(matches!(
        ask(&mut s, Request::Status).await,
        Reply::Status(_)
    ));
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_unlinks_the_socket_and_releases_the_lock() {
    let (_tmp, paths) = temp_paths();
    make_device(&paths);
    let svc = start(&paths).await;
    // An open client connection does not hold the shutdown up.
    let _idle = UnixStream::connect(paths.socket()).await.unwrap();
    assert!(lock_node(&paths).is_err());
    svc.stop().await.unwrap();
    assert!(!paths.socket().exists());
    let _lock = lock_node(&paths).unwrap();
    // The health floors were saved at shutdown.
    let mode = std::fs::metadata(paths.health())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let err = status::status(&paths, 24).await.unwrap_err();
    assert!(
        err.to_string().starts_with("the service does not run"),
        "{err}"
    );
}

// ---- unlocked sessions (design §4.4a, the session ownership contract) ----

#[tokio::test(flavor = "multi_thread")]
async fn second_unlocked_session_gets_busy() {
    let (_tmp, paths) = temp_paths();
    make_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    let mut a = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut a, unlock(PASSWORD)).await, Reply::Unlocked);
    assert_eq!(probe.core().lock_state(), LockState::Unlocked);
    let mut b = client::connect(&paths).await.unwrap();
    assert_kind(&ask(&mut b, unlock(PASSWORD)).await, ErrorKind::Busy);
    assert_closed(&mut b).await;
    // The first session goes on.
    assert_eq!(probe.core().lock_state(), LockState::Unlocked);
    assert!(matches!(
        ask(&mut a, Request::ListVaults).await,
        Reply::Vaults { .. }
    ));
    assert!(probe.releases().is_empty());
    // Its end locks the core.
    drop(a);
    probe.wait_releases(1).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_stays_locked_and_frees_the_slot() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    let mut a = client::connect(&paths).await.unwrap();
    assert_kind(
        &ask(&mut a, unlock("wrong")).await,
        ErrorKind::WrongPassword,
    );
    assert_closed(&mut a).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    assert_eq!(probe.releases(), [false]);
    // The slot is free: the next client unlocks.
    let mut b = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut b, unlock(PASSWORD)).await, Reply::Unlocked);
    let Reply::Vaults { vaults } = ask(&mut b, Request::ListVaults).await else {
        panic!("no vault list");
    };
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0].vault, vault.to_hex());
    assert_eq!(vaults[0].name, "Shared");
    drop(b);
    probe.wait_releases(2).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    svc.stop().await.unwrap();
}

// Review Focus 2.
#[tokio::test(flavor = "multi_thread")]
async fn second_unlock_on_one_connection_is_a_protocol_error() {
    let (_tmp, paths) = temp_paths();
    make_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    let mut a = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut a, unlock(PASSWORD)).await, Reply::Unlocked);
    assert_kind(&ask(&mut a, unlock(PASSWORD)).await, ErrorKind::Protocol);
    assert_closed(&mut a).await;
    // The session ended with the error: the core is locked, the slot free.
    assert_eq!(probe.releases(), [false]);
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    let mut b = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut b, unlock(PASSWORD)).await, Reply::Unlocked);
    drop(b);
    probe.wait_releases(2).await;
    svc.stop().await.unwrap();
}

// F3: a password or an invite code that is not hex is a protocol error; one with a JSON escape
// is a malformed frame. Neither unlocks the core or runs an operation.
#[tokio::test(flavor = "multi_thread")]
async fn a_secret_that_is_not_hex_is_refused() {
    let (_tmp, paths) = temp_paths();
    make_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    // The password as text, not as hex.
    let mut s = client::connect(&paths).await.unwrap();
    let reply = ask(
        &mut s,
        Request::Unlock {
            password: HexSecret::from_text(PASSWORD),
        },
    )
    .await;
    assert_kind(&reply, ErrorKind::Protocol);
    assert_closed(&mut s).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    // Hex with JSON escapes: closed without a reply.
    let mut s = UnixStream::connect(paths.socket()).await.unwrap();
    write_frame(
        &mut s,
        br#"{"type":"Unlock","password":"\u0037\u0030\u0037\u0037"}"#,
    )
    .await
    .unwrap();
    assert_closed(&mut s).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    assert!(probe.releases().is_empty(), "no session started");
    // An invite code that is not hex ends the session, and the core locks.
    let mut s = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut s, unlock(PASSWORD)).await, Reply::Unlocked);
    let reply = ask(
        &mut s,
        Request::Join {
            code: HexSecret::from_text("P2PASS1:code"),
        },
    )
    .await;
    assert_kind(&reply, ErrorKind::Protocol);
    assert_closed(&mut s).await;
    probe.wait_releases(1).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    svc.stop().await.unwrap();
}

// Review Focus 2.
#[tokio::test(flavor = "multi_thread")]
async fn privileged_request_before_unlock_is_a_protocol_error() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    let privileged = || {
        [
            Request::ListVaults,
            create_invite(vault),
            Request::Confirm {
                request: 1,
                allow: true,
            },
            Request::Join {
                code: HexSecret::encode("P2PASS1:code"),
            },
            Request::RelayConsent { yes: true },
        ]
    };
    // A locked core stays locked.
    for req in privileged() {
        let text = format!("{req:?}");
        let mut s = client::connect(&paths).await.unwrap();
        let reply = ask(&mut s, req).await;
        assert!(
            matches!(
                reply,
                Reply::Error {
                    kind: ErrorKind::Protocol,
                    ..
                }
            ),
            "{text}: {reply:?}"
        );
        assert_closed(&mut s).await;
        assert_eq!(probe.core().lock_state(), LockState::Locked, "{text}");
    }
    // Another connection's session is no authorization, and it stays unlocked.
    let mut owner = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut owner, unlock(PASSWORD)).await, Reply::Unlocked);
    for req in privileged() {
        let text = format!("{req:?}");
        let mut s = client::connect(&paths).await.unwrap();
        assert_kind(&ask(&mut s, req).await, ErrorKind::Protocol);
        assert_closed(&mut s).await;
        assert_eq!(probe.core().lock_state(), LockState::Unlocked, "{text}");
    }
    assert!(probe.releases().is_empty());
    assert!(matches!(
        ask(&mut owner, Request::ListVaults).await,
        Reply::Vaults { .. }
    ));
    drop(owner);
    probe.wait_releases(1).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_during_a_running_unlock_leaves_the_core_locked() {
    let (_tmp, paths) = temp_paths();
    make_slow_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    let mut a = connected(&paths).await;
    send(&mut a, &unlock(PASSWORD)).await.unwrap();
    drop(a);
    probe.wait_releases(1).await;
    // The cleanup waited for the unlock that still ran, then locked.
    assert_eq!(probe.releases(), [true]);
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    // Nothing unlocks it later.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn old_cleanup_never_locks_a_newer_session() {
    let (_tmp, paths) = temp_paths();
    make_slow_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    // A session that ends during its unlock: its cleanup waits for the unlock.
    let mut a = connected(&paths).await;
    send(&mut a, &unlock(PASSWORD)).await.unwrap();
    drop(a);
    // A new session cannot start before that cleanup released the slot.
    let mut busy = 0;
    let deadline = Instant::now() + SLOW_WAIT;
    let mut b = loop {
        let mut b = client::connect(&paths).await.unwrap();
        match ask_slow(&mut b, unlock(PASSWORD)).await {
            Reply::Unlocked => break b,
            reply => {
                assert_kind(&reply, ErrorKind::Busy);
                busy += 1;
            }
        }
        assert!(Instant::now() < deadline, "no slot");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        busy > 0,
        "the new session started before the old cleanup ended"
    );
    assert_eq!(probe.releases(), [true]);
    // The old cleanup is over: the new session stays unlocked.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(probe.core().lock_state(), LockState::Unlocked);
    assert!(matches!(
        ask(&mut b, Request::ListVaults).await,
        Reply::Vaults { .. }
    ));
    drop(b);
    probe.wait_releases(2).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn status_client_and_rejected_client_never_run_cleanup() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    let mut owner = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut owner, unlock(PASSWORD)).await, Reply::Unlocked);
    // A status client and an allow-relay client come and go.
    status::status(&paths, 24).await.unwrap();
    client::allow_relay(&paths, vault, true).await.unwrap();
    let mut s = client::connect(&paths).await.unwrap();
    assert!(matches!(
        ask(&mut s, Request::Status).await,
        Reply::Status(_)
    ));
    drop(s);
    // A client that gets Busy, one with a malformed frame, one with a protocol error.
    let mut s = client::connect(&paths).await.unwrap();
    assert_kind(&ask(&mut s, unlock(PASSWORD)).await, ErrorKind::Busy);
    assert_closed(&mut s).await;
    let mut s = UnixStream::connect(paths.socket()).await.unwrap();
    write_frame(&mut s, b"not json").await.unwrap();
    assert_closed(&mut s).await;
    let mut s = client::connect(&paths).await.unwrap();
    assert_kind(&ask(&mut s, Request::ListVaults).await, ErrorKind::Protocol);
    assert_closed(&mut s).await;
    // None of them ran the cleanup.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(probe.releases().is_empty());
    assert_eq!(probe.core().lock_state(), LockState::Unlocked);
    assert!(matches!(
        ask(&mut owner, Request::ListVaults).await,
        Reply::Vaults { .. }
    ));
    drop(owner);
    probe.wait_releases(1).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    svc.stop().await.unwrap();
}

// Ruling R6: a short limit instead of paused time.
#[tokio::test(flavor = "multi_thread")]
async fn session_limit_locks_the_core() {
    let (_tmp, paths) = temp_paths();
    make_device(&paths);
    let mut opts = opts();
    opts.idle_close = Duration::from_millis(300);
    opts.session_limit = Duration::from_secs(2);
    let (svc, probe) = start_probed(&paths, opts).await;
    let started = Instant::now();
    let mut a = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut a, unlock(PASSWORD)).await, Reply::Unlocked);
    // The idle close does not end a session that waits (for a prompt answer, for example).
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(probe.core().lock_state(), LockState::Unlocked);
    // The limit does.
    let reply = next_reply(&mut a).await;
    assert_kind(&reply, ErrorKind::Failed);
    assert_closed(&mut a).await;
    assert!(started.elapsed() >= Duration::from_secs(2));
    assert_eq!(probe.releases(), [false]);
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    svc.stop().await.unwrap();
}

// Review Focus 1.
#[tokio::test(flavor = "multi_thread")]
async fn sigterm_during_a_session_locks_then_shuts_down() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    let mut a = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut a, unlock(PASSWORD)).await, Reply::Unlocked);
    assert!(matches!(
        ask(&mut a, create_invite(vault)).await,
        Reply::InviteCode { .. }
    ));
    svc.stop().await.unwrap();
    // The operation was cancelled and the core locked before the node stopped.
    assert_eq!(probe.releases(), [false]);
    use LockState::Locked;
    assert_eq!(
        probe.stops(),
        [
            (StopStep::ConnectionsEnded, Locked),
            (StopStep::CoreLocked, Locked),
            (StopStep::NodeStopped, Locked),
            (StopStep::TransportClosed, Locked),
            (StopStep::SocketRemoved, Locked),
        ]
    );
    // The client heard why, then the close.
    let reply = next_reply(&mut a).await;
    assert_kind(&reply, ErrorKind::Failed);
    assert_closed(&mut a).await;
    assert!(!paths.socket().exists());
    let _lock = lock_node(&paths).unwrap();
}

/// A session whose client stops reading: unlocked, the writes stalled, then a request whose
/// reply the client does not take. Returns the time of the stall.
async fn stalled_session(
    paths: &Paths,
    opts: ServiceOpts,
) -> (Running, Arc<ProbeLog>, UnixStream, Instant) {
    make_device(paths);
    let (svc, probe) = start_probed(paths, opts).await;
    let mut a = client::connect(paths).await.unwrap();
    assert_eq!(ask(&mut a, unlock(PASSWORD)).await, Reply::Unlocked);
    probe.stall_writes(true);
    let stalled = Instant::now();
    send(&mut a, &Request::ListVaults).await.unwrap();
    // The service now waits for the client to take the reply.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(probe.core().lock_state(), LockState::Unlocked);
    (svc, probe, a, stalled)
}

/// Well inside `WRITE_WAIT`: the bound of an end of a session that a stalled write must not
/// delay (F4).
const AT_ONCE: Duration = Duration::from_secs(3);

// F4: SIGTERM ends a session whose client does not read at once, not after the write timeout.
#[tokio::test(flavor = "multi_thread")]
async fn sigterm_locks_at_once_while_a_reply_waits_for_the_client() {
    let (_tmp, paths) = temp_paths();
    let (svc, probe, mut a, _) = stalled_session(&paths, opts()).await;
    let asked = Instant::now();
    let stopped = tokio::spawn(svc.stop());
    probe.wait_releases(1).await;
    assert!(asked.elapsed() < AT_ONCE, "{:?}", asked.elapsed());
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    // The client reads again: the stalled reply, then why the session ended, then the close.
    probe.stall_writes(false);
    assert!(matches!(next_reply(&mut a).await, Reply::Vaults { .. }));
    assert_kind(&next_reply(&mut a).await, ErrorKind::Failed);
    assert_closed(&mut a).await;
    stopped.await.unwrap().unwrap();
    assert_eq!(
        probe.stops()[0],
        (StopStep::ConnectionsEnded, LockState::Locked)
    );
}

// F4: the session limit ends a session whose client does not read on time.
#[tokio::test(flavor = "multi_thread")]
async fn the_session_limit_locks_on_time_while_a_reply_waits_for_the_client() {
    let (_tmp, paths) = temp_paths();
    let mut opts = opts();
    opts.session_limit = Duration::from_secs(2);
    let (svc, probe, mut a, stalled) = stalled_session(&paths, opts).await;
    probe.wait_releases(1).await;
    assert!(
        stalled.elapsed() < opts.session_limit + AT_ONCE,
        "{:?}",
        stalled.elapsed()
    );
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    probe.stall_writes(false);
    assert!(matches!(next_reply(&mut a).await, Reply::Vaults { .. }));
    assert_kind(&next_reply(&mut a).await, ErrorKind::Failed);
    assert_closed(&mut a).await;
    svc.stop().await.unwrap();
}

// F4: the end of the client's stream ends a session whose reply waits, at once.
#[tokio::test(flavor = "multi_thread")]
async fn an_eof_locks_at_once_while_a_reply_waits_for_the_client() {
    let (_tmp, paths) = temp_paths();
    let (svc, probe, mut a, _) = stalled_session(&paths, opts()).await;
    let closed = Instant::now();
    a.shutdown().await.unwrap();
    probe.wait_releases(1).await;
    assert!(closed.elapsed() < AT_ONCE, "{:?}", closed.elapsed());
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    probe.stall_writes(false);
    svc.stop().await.unwrap();
}

// F4: a client that sends requests and never reads their replies does not grow the queue
// without a bound: the connection closes and the session locks.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_never_reads_is_closed() {
    let (_tmp, paths) = temp_paths();
    let (svc, probe, mut a, _) = stalled_session(&paths, opts()).await;
    for _ in 0..QUEUED_REPLIES * 2 {
        if send(&mut a, &Request::Status).await.is_err() {
            break;
        }
    }
    let flooded = Instant::now();
    probe.wait_releases(1).await;
    assert!(flooded.elapsed() < AT_ONCE, "{:?}", flooded.elapsed());
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    probe.stall_writes(false);
    svc.stop().await.unwrap();
}

/// A prompt that answers every question and records what it asked.
#[derive(Default)]
struct Recorder(Vec<String>);

impl Prompt for Recorder {
    fn secret(&mut self, label: &str) -> anyhow::Result<Zeroizing<String>> {
        self.0.push(label.to_owned());
        Ok(Zeroizing::new("answer".into()))
    }
    fn line(&mut self, label: &str) -> anyhow::Result<String> {
        self.0.push(label.to_owned());
        Ok("1".into())
    }
    fn yes_no(&mut self, question: &str) -> anyhow::Result<bool> {
        self.0.push(question.to_owned());
        Ok(false)
    }
    fn show_secret(&mut self, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn say(&mut self, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

// F10 (design §4.4): `join` asks the invite code first, then the password, both before the
// connection, so the node is never unlocked while the user fetches the code.
#[tokio::test(flavor = "multi_thread")]
async fn join_asks_the_code_before_the_password() {
    let (_tmp, paths) = temp_paths();
    make_device(&paths);
    // No service: both are asked, then the connect fails.
    let mut prompt = Recorder::default();
    let err = client::join(&paths, &mut prompt).await.unwrap_err();
    assert!(
        err.to_string().starts_with("the service does not run"),
        "{err}"
    );
    assert_eq!(
        prompt.0,
        ["Invite code: ", "Master password of this node: "]
    );
}

// F11: a client's `CreateInvite` with a wait above the session limit is a protocol error.
#[tokio::test(flavor = "multi_thread")]
async fn create_invite_with_a_wait_above_the_session_limit_is_refused() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    let mut a = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut a, unlock(PASSWORD)).await, Reply::Unlocked);
    let req = Request::CreateInvite {
        vault: vault.to_hex(),
        sync_wait: u64::MAX,
    };
    assert_kind(&ask(&mut a, req).await, ErrorKind::Protocol);
    assert_closed(&mut a).await;
    probe.wait_releases(1).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    svc.stop().await.unwrap();
}

// Rule 3 of the session contract.
#[tokio::test(flavor = "multi_thread")]
async fn confirm_for_an_unknown_request_is_ignored() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    let c = Peer::new("new mac").await;
    let mut a = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut a, unlock(PASSWORD)).await, Reply::Unlocked);
    let Reply::InviteCode { code, .. } = ask(&mut a, create_invite(vault)).await else {
        panic!("no invite code");
    };
    let code = code.decode().unwrap();
    let accept = c.node.invite().accept(&code);
    let session = tokio::time::timeout(WAIT, accept).await.unwrap().unwrap();
    let Reply::JoinRequested {
        request,
        device_name,
        sas,
        relayed,
    } = next_reply(&mut a).await
    else {
        panic!("no JoinRequested");
    };
    assert_eq!(device_name, "new mac");
    assert_eq!(sas, session.sas().to_string());
    assert!(!relayed);
    // An answer to another request changes nothing and gets no reply.
    send(
        &mut a,
        &Request::Confirm {
            request: request + 1,
            allow: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        ask(&mut a, Request::ListVaults).await,
        Reply::Vaults { .. }
    ));
    // The answer to this request counts.
    send(
        &mut a,
        &Request::Confirm {
            request,
            allow: false,
        },
    )
    .await
    .unwrap();
    assert_kind(&next_reply(&mut a).await, ErrorKind::Denied);
    assert_closed(&mut a).await;
    let joined = tokio::time::timeout(WAIT, session.finish()).await.unwrap();
    assert!(
        matches!(joined, Err(p2pass_core::Error::JoinRejected)),
        "{joined:?}"
    );
    assert_eq!(probe.releases(), [false]);
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    assert!(c.core().vault().ids().unwrap().is_empty());
    c.stop().await;
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_during_invite_cancels_the_invite_and_locks() {
    let (_tmp, paths) = temp_paths();
    let (_, vault) = make_device(&paths);
    let (svc, probe) = start_probed(&paths, opts()).await;
    let mut a = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut a, unlock(PASSWORD)).await, Reply::Unlocked);
    let Reply::InviteCode { code, .. } = ask(&mut a, create_invite(vault)).await else {
        panic!("no invite code");
    };
    let code = code.decode().unwrap();
    drop(a);
    probe.wait_releases(1).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    // The code no longer admits anybody.
    let c = Peer::new("late mac").await;
    let joined = tokio::time::timeout(WAIT, async {
        c.node.invite().accept(&code).await?.finish().await
    })
    .await
    .unwrap();
    assert!(
        matches!(joined, Err(p2pass_core::Error::JoinRejected)),
        "{joined:?}"
    );
    assert_eq!(
        probe.core().vault().members(vault).unwrap().len(),
        1,
        "nobody joined"
    );
    c.stop().await;
    svc.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_during_join_aborts_and_locks() {
    let (_tmp, paths) = temp_paths();
    drop(make_bare_device(&paths));
    let (svc, probe) = start_probed(&paths, opts()).await;
    let inviter = Peer::new("laptop").await;
    let vault = inviter.core().vault().create("Shared").unwrap();
    let mut events = inviter.core().events();
    let ticket = inviter.node.invite().create(vault).unwrap();
    let mut a = client::connect(&paths).await.unwrap();
    assert_eq!(ask(&mut a, unlock(PASSWORD)).await, Reply::Unlocked);
    send(
        &mut a,
        &Request::Join {
            code: HexSecret::encode(&ticket.code),
        },
    )
    .await
    .unwrap();
    let (request, sas) = next_dialog(&mut events).await;
    let sas = sas.expect("a confirm dialog");
    assert_eq!(
        next_reply(&mut a).await,
        Reply::Sas {
            sas: sas.to_string()
        }
    );
    // The client goes away while the inviter's dialog is open.
    drop(a);
    probe.wait_releases(1).await;
    assert_eq!(probe.core().lock_state(), LockState::Locked);
    // The join ended: the dialog closed, and nothing was installed.
    assert_eq!(next_dialog(&mut events).await, (request, None));
    inviter.node.invite().confirm(request, true);
    assert!(probe.core().vault().ids().unwrap().is_empty());
    assert_eq!(inviter.core().vault().members(vault).unwrap().len(), 1);
    inviter.stop().await;
    svc.stop().await.unwrap();
}
