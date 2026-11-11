//! `p2pass-headless run`: the service (design §4.3, §4.4a). It is the only process that opens the
//! core and the iroh endpoint. It starts the node locked, syncs, and serves the control socket
//! `DIR/control.sock` until SIGTERM. Log lines go to stderr through `tracing`, never a frame.

use std::collections::BTreeMap;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use p2pass_core::{
    Core, CoreEvent, Error, LockState, MemberHealth, Node, NodeOptions, PeerId, SyncStatus,
    VaultId, covers,
};
use p2pass_net_iroh::{IrohConfig, IrohTransport, RelayChoice};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, timeout};
use tracing::{debug, info, warn};

use crate::health_file::{HealthFloors, not_ahead};
use crate::init::default_name;
use crate::paths::{Paths, core_config, load_device_name, lock_node};
use crate::proto::{
    ErrorKind, MemberReport, Reply, Request, StatusReport, VaultReport, recv, send,
};

/// The network flags of `run` (design §4.6).
#[derive(Clone, Copy, Debug)]
pub struct NetOpts {
    pub relay: bool,
    pub mdns: bool,
    pub pkarr: bool,
    /// Bind 127.0.0.1 only and keep loopback addresses (tests).
    #[cfg(feature = "test-seams")]
    pub loopback: bool,
}

/// Everything `run` takes besides `DIR`.
#[derive(Clone, Copy, Debug)]
pub struct ServiceOpts {
    pub net: NetOpts,
    /// A control connection with no complete request for this long is closed (default
    /// [`IDLE_CLOSE`]).
    pub idle_close: Duration,
}

/// The default of [`ServiceOpts::idle_close`].
pub const IDLE_CLOSE: Duration = Duration::from_secs(60);

impl ServiceOpts {
    /// `net` with the default for everything else.
    pub fn new(net: NetOpts) -> ServiceOpts {
        ServiceOpts {
            net,
            idle_close: IDLE_CLOSE,
        }
    }
}

/// The node's re-check interval: longer than the desktop's 5 minutes, so the desktop's
/// re-check vectors reach the node (`NodeOptions::recheck_after`, ruling R8).
pub const NODE_RECHECK: Duration = Duration::from_secs(6 * 60);
/// How long the node and the transport get to stop.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(10);
/// How often the health floors are merged and, if they changed, saved (plan call P1).
const HEALTH_SAVE_EVERY: Duration = Duration::from_secs(60);
/// A reply that the client does not take within this time closes the connection.
const WRITE_WAIT: Duration = Duration::from_secs(10);

/// What every connection task reads.
struct Shared {
    node: Node<IrohTransport>,
    floors: Mutex<HealthFloors>,
    device_name: String,
    /// The service's effective uid.
    me: u32,
    /// `ServiceOpts::idle_close`.
    idle_close: Duration,
}

/// Runs the service until SIGTERM or SIGINT.
pub async fn run(paths: &Paths, opts: ServiceOpts) -> anyhow::Result<()> {
    // Registered before the start, so a signal that comes during the start is not lost.
    let mut term = signal(SignalKind::terminate()).context("watch SIGTERM")?;
    let mut int = signal(SignalKind::interrupt()).context("watch SIGINT")?;
    run_until(paths, opts, async move {
        tokio::select! {
            _ = term.recv() => info!("SIGTERM: stopping"),
            _ = int.recv() => info!("SIGINT: stopping"),
        }
    })
    .await
}

/// Runs the service until `shutdown` completes (ruling R5: `run` passes the signals, tests a
/// channel).
///
/// Start: the device check (before the lock, so `run` before `init` creates no file), the node
/// lock, the core (locked), the iroh endpoint, the node, the control socket. Stop (Review Focus
/// 1): no new connection, the open ones end, the core locks, the node shuts down, the transport
/// closes, the health floors are saved, the socket is removed, and the lock is released last.
/// The node shutdown and the transport close are bounded each on its own (`stop_steps`); one
/// that does not finish makes the result an error, after every later step ran.
pub async fn run_until(
    paths: &Paths,
    opts: ServiceOpts,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    paths.require_device()?;
    let _lock = lock_node(paths)?;
    // The name only labels this device on the others, so a missing or bad file is no reason to
    // stop the backup.
    let device_name = match load_device_name(paths) {
        Ok(Some(name)) => name,
        other => {
            let name = default_name();
            let why = match other {
                Err(e) => format!("{e:#}"),
                _ => format!("{} is missing", paths.device_name().display()),
            };
            warn!("{why}; the device name is {name:?}");
            name
        }
    };
    let core = Core::open(core_config(paths, device_name.clone())?).context("open the core")?;
    if core.lock_state() == LockState::NeedsSetup {
        return Err(paths.no_device());
    }
    let floors = HealthFloors::load(&paths.health(), now_ms()).unwrap_or_else(|e| {
        warn!("{e:#}; the health times start empty");
        HealthFloors::default()
    });
    // Subscribed before the node starts, so no status change is missed.
    let events = core.events();
    let peer = core.peer_id();
    let transport = bind_transport(&core, &opts.net).await?;
    info!(
        "device {} {device_name:?} on iroh (relay {}, mdns {}, pkarr {})",
        peer.to_hex(),
        if opts.net.relay {
            "default"
        } else {
            "disabled"
        },
        on_off(opts.net.mdns),
        on_off(opts.net.pkarr),
    );
    let node = Node::start_with(
        core,
        transport.clone(),
        NodeOptions {
            recheck_after: NODE_RECHECK,
        },
    );
    let shared = Arc::new(Shared {
        node,
        floors: Mutex::new(floors),
        device_name,
        me: rustix::process::geteuid().as_raw(),
        idle_close: opts.idle_close,
    });
    let served = match bind_socket(paths) {
        Ok(listener) => {
            serve(paths, &shared, listener, events, shutdown).await;
            Ok(())
        }
        Err(e) => Err(e),
    };
    // No session exists before Task 7: nothing to cancel. Locking a locked core does nothing.
    shared.node.core().lock();
    let stopped = stop_steps(shared.node.shutdown(), transport.close(), SHUTDOWN_WAIT).await;
    save_floors(paths, &shared, true);
    if served.is_ok() {
        match std::fs::remove_file(paths.socket()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn!("remove {}: {e}", paths.socket().display()),
        }
    }
    info!("stopped");
    // The lock is released when `_lock` drops, after this.
    served.and(stopped)
}

/// The node shutdown, then the transport close, each bounded by `wait` on its own: the close
/// runs also when the shutdown did not finish. A step that does not finish is logged, and the
/// result is an error.
async fn stop_steps(
    node_shutdown: impl Future<Output = ()>,
    transport_close: impl Future<Output = ()>,
    wait: Duration,
) -> anyhow::Result<()> {
    let mut incomplete = Vec::new();
    if timeout(wait, node_shutdown).await.is_err() {
        incomplete.push(format!("the node did not stop within {wait:?}"));
    }
    if timeout(wait, transport_close).await.is_err() {
        incomplete.push(format!("the transport did not close within {wait:?}"));
    }
    for step in &incomplete {
        warn!("{step}");
    }
    if incomplete.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "shutdown did not complete: {}",
            incomplete.join("; ")
        ))
    }
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// The iroh endpoint with the device key (design §4.6); under `test-seams` with `loopback`,
/// bound to 127.0.0.1 only, as the dev tool binds it.
async fn bind_transport(core: &Core, net: &NetOpts) -> anyhow::Result<Arc<IrohTransport>> {
    #[cfg(feature = "test-seams")]
    let loopback = net.loopback;
    #[cfg(not(feature = "test-seams"))]
    let loopback = false;
    let cfg = IrohConfig {
        relay: if net.relay {
            RelayChoice::Default
        } else {
            RelayChoice::Disabled
        },
        mdns: net.mdns,
        pkarr_dns: net.pkarr,
        allow_loopback: loopback,
        ..IrohConfig::default()
    };
    let secret = core.transport_secret_key();
    #[cfg(feature = "test-seams")]
    if loopback {
        return IrohTransport::bind_with(secret, cfg, |b| {
            b.clear_ip_transports()
                .bind_addr("127.0.0.1:0")
                .expect("127.0.0.1:0 is a socket address")
        })
        .await
        .context("bind the iroh endpoint");
    }
    IrohTransport::bind(secret, cfg)
        .await
        .context("bind the iroh endpoint")
}

/// Removes a stale socket file (the node lock is held, so no service listens on it) and binds
/// the control socket with mode 0600.
fn bind_socket(paths: &Paths) -> anyhow::Result<UnixListener> {
    let socket = paths.socket();
    match std::fs::remove_file(&socket) {
        Ok(()) => info!("removed a stale {}", socket.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("remove {}", socket.display())),
    }
    let listener =
        UnixListener::bind(&socket).with_context(|| format!("bind {}", socket.display()))?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("set the mode of {}", socket.display()))?;
    info!("control socket {}", socket.display());
    Ok(listener)
}

/// The accept loop, until `shutdown`. Then the open connections end.
async fn serve(
    paths: &Paths,
    shared: &Arc<Shared>,
    listener: UnixListener,
    mut events: broadcast::Receiver<CoreEvent>,
    shutdown: impl Future<Output = ()>,
) {
    let mut conns = JoinSet::new();
    let mut save = tokio::time::interval_at(Instant::now() + HEALTH_SAVE_EVERY, HEALTH_SAVE_EVERY);
    save.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut events_open = true;
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    conns.spawn(connection(stream, Arc::clone(shared)));
                }
                Err(e) => {
                    warn!("accept on the control socket: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(joined) = conns.join_next(), if !conns.is_empty() => {
                if let Err(e) = joined
                    && e.is_panic()
                {
                    warn!("a control connection task panicked: {e}");
                }
            }
            _ = save.tick() => save_floors(paths, shared, false),
            event = events.recv(), if events_open => match event {
                Ok(event) => log_event(&event),
                Err(RecvError::Lagged(n)) => debug!("{n} core events missed"),
                Err(RecvError::Closed) => events_open = false,
            },
        }
    }
    drop(listener);
    conns.shutdown().await;
}

/// Logs a state change of the node.
fn log_event(event: &CoreEvent) {
    match event {
        CoreEvent::SyncStatus { vault, status } => {
            info!("vault {} {}", vault.to_hex(), status_name(status));
        }
        CoreEvent::ForkDetected { vault, author } => {
            warn!(
                "vault {}: device {} forked its history",
                vault.to_hex(),
                author.to_hex()
            );
        }
        _ => {}
    }
}

/// Merges the live `received_all_at` times into the floors and saves them when they changed
/// (or always, at shutdown).
fn save_floors(paths: &Paths, shared: &Shared, always: bool) {
    let health = match shared.node.sync_health() {
        Ok(health) => health,
        Err(e) => {
            warn!("read the sync health: {e}");
            return;
        }
    };
    let mut floors = shared.floors.lock().unwrap_or_else(PoisonError::into_inner);
    if let Err(e) = floors.merge_and_save(&health, now_ms(), &paths.health(), always) {
        warn!("{e:#}");
    }
}

/// One control connection: the uid check, then one reply per request. A malformed or
/// oversize frame, an idle connection or a protocol error closes it.
async fn connection(mut stream: UnixStream, shared: Arc<Shared>) {
    let uid = match stream.peer_cred() {
        Ok(cred) => cred.uid(),
        Err(e) => {
            warn!("a control connection without peer credentials: {e}");
            return;
        }
    };
    if !allowed(uid, shared.me) {
        warn!("refused a control connection of uid {uid}");
        return;
    }
    loop {
        // The error text never quotes the frame (`recv`), so it may be logged.
        let req = match timeout(shared.idle_close, recv::<_, Request>(&mut stream)).await {
            Ok(Ok(Some(req))) => req,
            Ok(Ok(None)) => return,
            Ok(Err(e)) => {
                warn!("closed a control connection: {e}");
                return;
            }
            Err(_) => {
                debug!("closed an idle control connection");
                return;
            }
        };
        let (reply, close) = answer(&shared, req);
        if !matches!(
            timeout(WRITE_WAIT, send(&mut stream, &reply)).await,
            Ok(Ok(()))
        ) {
            return;
        }
        if close {
            return;
        }
    }
}

fn error(kind: ErrorKind, message: impl Into<String>) -> Reply {
    Reply::Error {
        kind,
        message: message.into(),
    }
}

/// The reply to `req`, and whether the connection closes after it.
fn answer(shared: &Shared, req: Request) -> (Reply, bool) {
    match req {
        Request::Status => match status_report(shared) {
            Ok(report) => (Reply::Status(report), false),
            Err(e) => (
                error(ErrorKind::Failed, format!("read the sync health: {e}")),
                false,
            ),
        },
        Request::AllowRelay { vault, on } => {
            let Ok(id) = VaultId::from_hex(&vault) else {
                return (error(ErrorKind::Protocol, "not a vault id"), true);
            };
            match shared.node.core().vault().set_allow_relay(id, on) {
                Ok(()) => {
                    info!("vault {}: relayed sync {}", id.to_hex(), on_off(on));
                    (Reply::Done, false)
                }
                Err(Error::NotFound) => (
                    error(ErrorKind::NotFound, "no such vault on this device"),
                    false,
                ),
                Err(e) => (error(ErrorKind::Failed, e.to_string()), false),
            }
        }
        // The unlocked sessions come with Task 7.
        Request::Unlock { .. }
        | Request::ListVaults
        | Request::CreateInvite { .. }
        | Request::Confirm { .. }
        | Request::Join { .. }
        | Request::RelayConsent { .. } => (
            error(ErrorKind::NotAllowed, "this request is not available yet"),
            false,
        ),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The `Status` reply: `sync_health()` and the store, read while the core is locked.
fn status_report(shared: &Shared) -> p2pass_core::Result<StatusReport> {
    let node = &shared.node;
    let core = node.core();
    let mut vaults = Vec::new();
    for v in node.sync_health()? {
        let own = node.own_vector(v.vault)?;
        let record_count = core.vault().record_count(v.vault)?;
        vaults.push((v, own, record_count));
    }
    let now = now_ms();
    let floors = shared.floors.lock().unwrap_or_else(PoisonError::into_inner);
    let vaults = vaults
        .into_iter()
        .map(|(v, own, record_count)| VaultReport {
            vault: v.vault.to_hex(),
            status: status_name(&v.status).to_owned(),
            forked: !v.forked.is_empty(),
            // Ruling R2: this device counts.
            member_count: v.members.len() + 1,
            record_count,
            members: v
                .members
                .iter()
                .map(|m| member_report(m, floors.get(v.vault, m.peer), &own, now))
                .collect(),
        })
        .collect();
    Ok(StatusReport {
        device_id: core.peer_id().to_hex(),
        device_name: shared.device_name.clone(),
        now,
        vaults,
    })
}

/// The peer uid check (design §4.4a): the service's own uid and root only.
fn allowed(peer: u32, me: u32) -> bool {
    peer == me || peer == 0
}

/// One member line of the `Status` reply: the higher of the saved floor and the live
/// `received_all_at`, and the time of the member's last vector if it covers `own`.
fn member_report(
    m: &MemberHealth,
    floor: Option<u64>,
    own: &BTreeMap<PeerId, u64>,
    now: u64,
) -> MemberReport {
    // A floor far after now is from before a step back of the clock (`health_file`).
    let floor = floor.filter(|at| not_ahead(*at, now));
    MemberReport {
        peer: m.peer.to_hex(),
        name: m.name.clone(),
        // `None` is below every `Some`.
        received_all_at: floor.max(m.received_all_at),
        peer_has_all_at: m
            .last_vector
            .as_ref()
            .filter(|v| covers(&v.marks, own))
            .map(|v| v.at),
    }
}

/// The `status` string of a vault.
fn status_name(status: &SyncStatus) -> &'static str {
    match status {
        SyncStatus::NoPeers => "NoPeers",
        SyncStatus::Syncing => "Syncing",
        SyncStatus::InSync => "InSync",
        SyncStatus::Paused { .. } => "Paused",
    }
}

#[cfg(test)]
mod tests {
    use p2pass_core::PeerVector;

    use super::*;

    /// A wall time far from the small test times.
    const NOW: u64 = 1_000_000_000_000;

    #[test]
    fn peer_uid_check_refuses_another_uid() {
        assert!(allowed(501, 501));
        assert!(allowed(0, 501));
        assert!(!allowed(502, 501));
        assert!(!allowed(501, 0));
        assert!(allowed(0, 0));
    }

    #[test]
    fn member_report_takes_the_higher_time_and_a_covering_vector() {
        let (a, b) = (PeerId([1; 32]), PeerId([2; 32]));
        let own = BTreeMap::from([(a, 3), (b, 2)]);
        let m = MemberHealth {
            peer: a,
            name: Some("laptop".into()),
            received_all_at: Some(100),
            last_vector: Some(PeerVector {
                at: 90,
                marks: BTreeMap::from([(a, 3), (b, 2)]),
            }),
        };
        assert_eq!(
            member_report(&m, Some(200), &own, NOW),
            MemberReport {
                peer: a.to_hex(),
                name: Some("laptop".into()),
                received_all_at: Some(200),
                peer_has_all_at: Some(90),
            }
        );
        assert_eq!(
            member_report(&m, Some(50), &own, NOW).received_all_at,
            Some(100)
        );
        assert_eq!(
            member_report(&m, None, &own, NOW).received_all_at,
            Some(100)
        );
        let never = MemberHealth {
            received_all_at: None,
            last_vector: None,
            ..m.clone()
        };
        assert_eq!(
            member_report(&never, Some(50), &own, NOW).received_all_at,
            Some(50)
        );
        assert_eq!(member_report(&never, None, &own, NOW).received_all_at, None);
        assert_eq!(member_report(&never, None, &own, NOW).peer_has_all_at, None);
        // A vector that lacks a record of this node.
        let behind = MemberHealth {
            last_vector: Some(PeerVector {
                at: 90,
                marks: BTreeMap::from([(a, 3), (b, 1)]),
            }),
            ..m
        };
        assert_eq!(
            member_report(&behind, None, &own, NOW).peer_has_all_at,
            None
        );
    }

    #[test]
    fn member_report_ignores_a_floor_far_after_now() {
        use crate::health_file::AHEAD_LIMIT_MS;

        let m = MemberHealth {
            peer: PeerId([1; 32]),
            name: None,
            received_all_at: Some(100),
            last_vector: None,
        };
        let own = BTreeMap::new();
        // The node's clock stepped back after the floor was saved.
        let ahead = NOW + AHEAD_LIMIT_MS + 1;
        assert_eq!(
            member_report(&m, Some(ahead), &own, NOW).received_all_at,
            Some(100)
        );
        assert_eq!(
            member_report(&m, Some(NOW + AHEAD_LIMIT_MS), &own, NOW).received_all_at,
            Some(NOW + AHEAD_LIMIT_MS)
        );
    }

    #[tokio::test]
    async fn a_shutdown_step_that_hangs_still_closes_the_transport_and_fails() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let wait = Duration::from_millis(50);
        // The node shutdown never finishes: the transport close still runs.
        let closed = AtomicBool::new(false);
        let close = async {
            closed.store(true, Ordering::SeqCst);
        };
        let err = stop_steps(std::future::pending(), close, wait)
            .await
            .unwrap_err();
        assert!(closed.load(Ordering::SeqCst));
        assert_eq!(
            err.to_string(),
            "shutdown did not complete: the node did not stop within 50ms"
        );
        // The transport close never finishes.
        let err = stop_steps(async {}, std::future::pending(), wait)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "shutdown did not complete: the transport did not close within 50ms"
        );
        // Both finish.
        stop_steps(async {}, async {}, wait).await.unwrap();
    }

    #[test]
    fn status_names() {
        assert_eq!(status_name(&SyncStatus::NoPeers), "NoPeers");
        assert_eq!(status_name(&SyncStatus::Syncing), "Syncing");
        assert_eq!(status_name(&SyncStatus::InSync), "InSync");
        assert_eq!(
            status_name(&SyncStatus::Paused { relay_only: vec![] }),
            "Paused"
        );
    }
}

/// The service in-process on loopback (relay, mDNS and pkarr off).
#[cfg(all(test, feature = "test-seams"))]
mod service_tests {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::time::SystemTime;

    use p2pass_core::keystore::KeyStore;
    use p2pass_core::{Clock, Core, CoreConfig, KdfParams, VaultId};
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;
    use tokio::time::Instant;
    use zeroize::Zeroizing;

    use super::*;
    use crate::frame::{MAX_FRAME, read_frame, write_frame};
    use crate::paths::{core_config, lock_node, save_device_name};
    use crate::proto::{ErrorKind, Reply, Request, VaultReport};
    use crate::{client, status};

    const WAIT: Duration = Duration::from_secs(30);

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

    /// A set-up device named "node" (as `init` leaves it, but with the fast test KDF: the service
    /// never unlocks it), with no vault.
    fn make_bare_device(paths: &Paths) -> Core {
        let core = Core::open(CoreConfig {
            db_path: paths.db(),
            keystore: KeyStore::file(paths.keys()).unwrap(),
            kdf: KdfParams::TEST,
            clock: Clock::System,
            device_name: "node".into(),
        })
        .unwrap();
        core.setup("pw").unwrap();
        save_device_name(paths, "node").unwrap();
        core
    }

    /// [`make_bare_device`] with a vault "Shared".
    fn make_device(paths: &Paths) -> (PeerId, VaultId) {
        let core = make_bare_device(paths);
        let vault = core.vault().create("Shared").unwrap();
        (core.peer_id(), vault)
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
        let (stop, stopped) = oneshot::channel::<()>();
        let p = paths.clone();
        let task = tokio::spawn(async move {
            run_until(&p, opts, async {
                let _ = stopped.await;
            })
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
            tokio::time::timeout(WAIT, self.task)
                .await
                .expect("the service did not stop")
                .unwrap()
        }
    }

    async fn ask(s: &mut UnixStream, req: Request) -> Reply {
        client::ask(s, &req).await.unwrap().expect("no answer")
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
        // `join` and `invite` join this test in Task 7 (ruling R4).
        let (tmp, paths) = temp_paths();
        let err = status::status(&paths, 24).await.unwrap_err();
        assert_eq!(err.to_string(), no_device_text(&tmp));
        let err = client::allow_relay(&paths, VaultId([1; 32]), true)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), no_device_text(&tmp));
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

    #[tokio::test(flavor = "multi_thread")]
    async fn status_answers_while_locked() {
        let (_tmp, paths) = temp_paths();
        let (id, vault) = make_device(&paths);
        let records = Core::open(core_config(&paths, "check".into()).unwrap())
            .unwrap()
            .vault()
            .record_count(vault)
            .unwrap();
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
                record_count: records,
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
        assert!(
            matches!(
                reply,
                Reply::Error {
                    kind: ErrorKind::Protocol,
                    ..
                }
            ),
            "{reply:?}"
        );
        assert_closed(&mut s).await;
        svc.stop().await.unwrap();
    }

    // Temporary: Task 7 replaces it with the session tests.
    #[tokio::test(flavor = "multi_thread")]
    async fn privileged_requests_are_not_allowed_yet() {
        let (_tmp, paths) = temp_paths();
        let (_, vault) = make_device(&paths);
        let svc = start(&paths).await;
        let mut s = client::connect(&paths).await.unwrap();
        for req in [
            Request::Unlock {
                password: Zeroizing::new("pw".into()),
            },
            Request::ListVaults,
            Request::CreateInvite {
                vault: vault.to_hex(),
            },
            Request::Confirm {
                request: 1,
                allow: true,
            },
            Request::Join {
                code: Zeroizing::new("code".into()),
            },
            Request::RelayConsent { yes: true },
        ] {
            let text = format!("{req:?}");
            let reply = ask(&mut s, req).await;
            assert!(
                matches!(
                    reply,
                    Reply::Error {
                        kind: ErrorKind::NotAllowed,
                        ..
                    }
                ),
                "{text}: {reply:?}"
            );
        }
        // The connection stays usable.
        assert!(matches!(
            ask(&mut s, Request::Status).await,
            Reply::Status(_)
        ));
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

    // In-process: the shutdown future stands in for SIGTERM (ruling R5). Task 7's child-process
    // test sends the real signal.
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
}
