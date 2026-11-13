//! `p2pass-headless run`: the service (design §4.3, §4.4a). It is the only process that opens the
//! core and the iroh endpoint. It starts the node locked, syncs, and serves the control socket
//! `DIR/control.sock` until SIGTERM. Log lines go to stderr through `tracing`, never a frame.

use std::collections::VecDeque;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use p2pass_core::{
    Core, CoreEvent, Error, LockState, MemberHealth, Node, NodeOptions, SyncStatus, VaultId,
};
use p2pass_net_iroh::{IrohConfig, IrohTransport, RelayChoice};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, timeout};
use tracing::{debug, info, warn};

use p2pass_core::{Floor, HealthFloors, not_ahead};

use crate::health_file;
use crate::init::default_name;
use crate::ops::{self, Answer, Link, LinkEnd};
use crate::paths::{Paths, core_config, load_device_name, lock_node};
use crate::proto::{
    ErrorKind, MemberReport, Reply, Request, StatusReport, VaultLine, VaultReport, recv, send,
};
use crate::session::{ConnId, Finished, Reservation, SESSION_LIMIT, Slot};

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
    /// A control connection without a session and with no complete request for this long is
    /// closed (default [`IDLE_CLOSE`]).
    pub idle_close: Duration,
    /// An unlocked session ends after this long (default [`SESSION_LIMIT`], ruling R6).
    pub session_limit: Duration,
}

/// The default of [`ServiceOpts::idle_close`].
pub const IDLE_CLOSE: Duration = Duration::from_secs(60);

impl ServiceOpts {
    /// `net` with the default for everything else.
    pub fn new(net: NetOpts) -> ServiceOpts {
        ServiceOpts {
            net,
            idle_close: IDLE_CLOSE,
            session_limit: SESSION_LIMIT,
        }
    }
}

/// The steps of the stop sequence (Review Focus 1), in order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum StopStep {
    /// Every connection ended; each session cancelled its operation and locked the core.
    ConnectionsEnded,
    CoreLocked,
    NodeStopped,
    TransportClosed,
    SocketRemoved,
}

/// What the service tests observe (`ProbeLog`); empty outside them.
#[derive(Default)]
pub(crate) struct Probe(#[cfg(all(test, feature = "test-seams"))] Option<Arc<ProbeLog>>);

/// The core of the service, each released session and each stop step, for the service tests.
#[cfg(all(test, feature = "test-seams"))]
#[derive(Default)]
pub(crate) struct ProbeLog {
    pub core: std::sync::OnceLock<Core>,
    seen: Mutex<Vec<Seen>>,
    /// While set, no reply write makes progress: a client that does not read and whose
    /// socket buffer is full.
    stall_writes: std::sync::atomic::AtomicBool,
}

#[cfg(all(test, feature = "test-seams"))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Seen {
    /// A session released the slot; `unlock_running`: its unlock still ran when the release
    /// began.
    Released { unlock_running: bool },
    /// A stop step, with the lock state of the core right after it.
    Stop(StopStep, LockState),
}

#[cfg(all(test, feature = "test-seams"))]
impl ProbeLog {
    pub fn stall_writes(&self, on: bool) {
        self.stall_writes
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The node's re-check interval: longer than the desktop's 5 minutes (ruling R8). Both sides
/// of an idle session send their own re-checks (`NodeOptions::recheck_after`); the longer
/// interval still makes the re-check vectors of a desktop on an older build reach the node.
pub const NODE_RECHECK: Duration = Duration::from_secs(6 * 60);
/// How long the node and the transport get to stop.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(10);
/// How long the open sessions get to end at a stop: an unlock that still derives its key is
/// waited for (rule 5).
const SESSIONS_WAIT: Duration = Duration::from_secs(30);
/// How often the health floors are merged and, if they changed, saved (plan call P1).
const HEALTH_SAVE_EVERY: Duration = Duration::from_secs(60);
/// A reply that the client does not take within this time closes the connection.
const WRITE_WAIT: Duration = Duration::from_secs(10);
/// A client with more replies than this waiting for it does not read them: the connection
/// closes (its requests produce replies faster than it takes them).
const QUEUED_REPLIES: usize = 16;

/// What every connection task reads.
struct Shared {
    node: Node<IrohTransport>,
    floors: Mutex<HealthFloors>,
    device_name: String,
    /// The service's effective uid.
    me: u32,
    /// `ServiceOpts::idle_close`.
    idle_close: Duration,
    /// `ServiceOpts::session_limit`.
    session_limit: Duration,
    /// The one unlocked session (design §4.4a).
    slot: Arc<Slot>,
    #[cfg(all(test, feature = "test-seams"))]
    probe: Probe,
}

impl Shared {
    fn note_stop(&self, step: StopStep) {
        #[cfg(all(test, feature = "test-seams"))]
        if let Some(p) = &self.probe.0 {
            let state = self.node.core().lock_state();
            p.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Seen::Stop(step, state));
        }
        #[cfg(not(all(test, feature = "test-seams")))]
        let _ = step;
    }

    /// The service tests' stand-in for a client that does not read (`ProbeLog::stall_writes`).
    fn writes_stalled(&self) -> bool {
        #[cfg(all(test, feature = "test-seams"))]
        if let Some(p) = &self.probe.0 {
            return p.stall_writes.load(std::sync::atomic::Ordering::SeqCst);
        }
        false
    }

    fn note_released(&self, unlock_running: bool) {
        #[cfg(all(test, feature = "test-seams"))]
        if let Some(p) = &self.probe.0 {
            p.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Seen::Released { unlock_running });
        }
        #[cfg(not(all(test, feature = "test-seams")))]
        let _ = unlock_running;
    }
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
    run_inner(paths, opts, shutdown, Probe::default()).await
}

/// [`run_until`], observed by `probe` (the service tests).
async fn run_inner(
    paths: &Paths,
    opts: ServiceOpts,
    shutdown: impl Future<Output = ()>,
    probe: Probe,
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
    #[cfg(all(test, feature = "test-seams"))]
    if let Some(p) = &probe.0 {
        let _ = p.core.set(core.clone());
    }
    #[cfg(not(all(test, feature = "test-seams")))]
    let Probe() = probe;
    let floors = health_file::load(&paths.health(), now_ms()).unwrap_or_else(|e| {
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
    let slot = Slot::new(core.clone());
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
        session_limit: opts.session_limit,
        slot,
        #[cfg(all(test, feature = "test-seams"))]
        probe,
    });
    let served = match bind_socket(paths) {
        Ok(listener) => {
            serve(paths, &shared, listener, events, shutdown).await;
            Ok(())
        }
        Err(e) => Err(e),
    };
    shared.note_stop(StopStep::ConnectionsEnded);
    // Every session locked the core at its end (rule 5); this lock is the last guard.
    shared.node.core().lock();
    shared.note_stop(StopStep::CoreLocked);
    let node_stopped = async {
        shared.node.shutdown().await;
        shared.note_stop(StopStep::NodeStopped);
    };
    let transport_closed = async {
        transport.close().await;
        shared.note_stop(StopStep::TransportClosed);
    };
    let stopped = stop_steps(node_stopped, transport_closed, SHUTDOWN_WAIT).await;
    save_floors(paths, &shared, true);
    if served.is_ok() {
        match std::fs::remove_file(paths.socket()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn!("remove {}: {e}", paths.socket().display()),
        }
        shared.note_stop(StopStep::SocketRemoved);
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
    let (stop, stopped) = watch::channel(false);
    let mut next_conn: ConnId = 0;
    let mut save = tokio::time::interval_at(Instant::now() + HEALTH_SAVE_EVERY, HEALTH_SAVE_EVERY);
    save.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut events_open = true;
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    next_conn += 1;
                    conns.spawn(connection(stream, Arc::clone(shared), next_conn, stopped.clone()));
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
    // Review Focus 1: each connection ends its session first: it cancels the operation, waits
    // for it and locks the core (rule 5). Only a connection that does not end in time is
    // aborted; its reservation then locks the core as it drops.
    // K3: no unlock takes effect from now on, also one whose thread starts late.
    shared.slot.close();
    stop.send_replace(true);
    let ended = timeout(SESSIONS_WAIT, async {
        while let Some(joined) = conns.join_next().await {
            if let Err(e) = joined
                && e.is_panic()
            {
                warn!("a control connection task panicked: {e}");
            }
        }
    })
    .await;
    if ended.is_err() {
        warn!("a control connection did not end within {SESSIONS_WAIT:?}; aborting it");
        conns.shutdown().await;
        // The aborted session's reservation locked as it dropped; its cleanup task frees the
        // slot once the worker and the unlock ended, and locks again (rule 5).
        let freed = timeout(SESSIONS_WAIT, async {
            while shared.slot.is_held() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        if freed.is_err() {
            warn!("an aborted session did not end its cleanup");
        }
    }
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
    if let Err(e) =
        health_file::merge_and_save(&mut floors, &health, now_ms(), &paths.health(), always)
    {
        warn!("{e:#}");
    }
}

/// The last reply of a session that the limit ended (design §4.4a: at most 15 minutes).
const SESSION_TIME_LIMIT: &str = "the session reached its time limit; this node is locked again";
/// The last reply of a session that SIGTERM ended.
const SERVICE_STOPPING: &str = "the service is stopping; this node is locked again";
/// The reason of a session whose client went away.
const CLIENT_GONE: &str = "the client went away";

/// What the reader task of a connection hands over.
enum Incoming {
    Request(Request),
    /// The end of the stream.
    End,
    /// A malformed or oversize frame.
    Bad(std::io::Error),
}

/// Reads requests until the end of the stream or a bad frame. A task of its own, so the
/// connection can wait for other things at the same time (`read_frame` is not cancel safe).
async fn read_requests(mut rd: OwnedReadHalf, tx: mpsc::Sender<Incoming>) {
    loop {
        let incoming = match recv::<_, Request>(&mut rd).await {
            Ok(Some(req)) => Incoming::Request(req),
            Ok(None) => Incoming::End,
            Err(e) => Incoming::Bad(e),
        };
        let last = !matches!(incoming, Incoming::Request(_));
        if tx.send(incoming).await.is_err() || last {
            return;
        }
    }
}

/// The session of a connection that holds the slot.
struct Session {
    reservation: Reservation,
    /// `ServiceOpts::session_limit` after the reservation.
    deadline: Instant,
    /// The link of the running operation.
    op: Option<LinkEnd>,
}

impl Session {
    fn unlocked(session: &Option<Session>) -> bool {
        session
            .as_ref()
            .is_some_and(|s| s.reservation.is_unlocked())
    }
}

/// Writes the replies of `out` in order, each bounded by `WRITE_WAIT`. A task of its own, so
/// the connection never waits for a write itself (finding F4) and `send` is never cancelled
/// half-way through a frame. It returns at the first reply that the client does not take:
/// `out` drops, and the connection sees it through `Sender::closed`.
async fn write_replies(
    shared: Arc<Shared>,
    mut wr: OwnedWriteHalf,
    mut out: mpsc::Receiver<Reply>,
) {
    while let Some(reply) = out.recv().await {
        if !write(&shared, &mut wr, &reply).await {
            return;
        }
    }
}

/// Queues `reply` for the writer; false when the client does not read its replies.
fn queue(outbox: &mut VecDeque<Reply>, reply: Reply) -> bool {
    outbox.push_back(reply);
    outbox.len() <= QUEUED_REPLIES
}

/// What a connection does next.
enum Next {
    Stop,
    Limit,
    Idle,
    /// The writer handed a reply on, or it gave up (`false`: the client does not read).
    Wrote(bool),
    OpReply(Reply),
    Finished(Finished),
    Incoming(Option<Incoming>),
}

/// One control connection: the uid check, then the requests. Without a session it answers
/// `Status` and `AllowRelay`, and closes after `idle_close` without a request. An `Unlock`
/// reserves the session slot first (rule 1); then only this connection may run the privileged
/// requests (rule 2). Every way out of a session goes through [`end_session`] (rule 5), and the
/// connection waits for the end of the stream, the session limit and the service stop at all
/// times (rule 4), also while the unlock or the operation runs and while a reply waits for the
/// client (F4): replies go through `outbox` to a writer task, in the same `select!`. After a
/// session ends, its last replies are written (bounded), so the core locks first.
async fn connection(
    stream: UnixStream,
    shared: Arc<Shared>,
    conn: ConnId,
    mut stop: watch::Receiver<bool>,
) {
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
    let (rd, wr) = stream.into_split();
    let (tx, mut incoming) = mpsc::channel(1);
    let reader = tokio::spawn(read_requests(rd, tx));
    let (out, out_rx) = mpsc::channel(1);
    let mut writer = tokio::spawn(write_replies(Arc::clone(&shared), wr, out_rx));
    // The replies that the writer has not taken yet, in order.
    let mut outbox: VecDeque<Reply> = VecDeque::new();
    let mut session: Option<Session> = None;
    // The replies after the session ended; `None`: the client is gone.
    let last: Option<Vec<Reply>> = loop {
        let next = {
            let idle = session.is_none();
            let (reservation, op, deadline) = match session.as_mut() {
                Some(s) => (Some(&mut s.reservation), s.op.as_mut(), Some(s.deadline)),
                None => (None, None, None),
            };
            tokio::select! {
                biased;
                () = stopping(&mut stop) => Next::Stop,
                // The writer gave up on a reply that the client did not take.
                () = out.closed() => Next::Wrote(false),
                permit = out.reserve(), if !outbox.is_empty() => match permit {
                    Ok(permit) => {
                        permit.send(outbox.pop_front().expect("the outbox is not empty"));
                        Next::Wrote(true)
                    }
                    Err(_) => Next::Wrote(false),
                },
                Some(reply) = op_reply(op) => Next::OpReply(reply),
                finished = finished_of(reservation) => Next::Finished(finished),
                () = sleep_until_some(deadline) => Next::Limit,
                () = tokio::time::sleep(shared.idle_close), if idle => Next::Idle,
                msg = incoming.recv() => Next::Incoming(msg),
            }
        };
        match next {
            Next::Stop => {
                let ended = end_session(&shared, session.take(), SERVICE_STOPPING).await;
                break Some(ended.map_or_else(Vec::new, |e| {
                    e.or_else(|| error(ErrorKind::Failed, SERVICE_STOPPING))
                }));
            }
            Next::Limit => {
                let ended = end_session(&shared, session.take(), SESSION_TIME_LIMIT).await;
                break Some(ended.map_or_else(Vec::new, |e| {
                    e.or_else(|| error(ErrorKind::Failed, SESSION_TIME_LIMIT))
                }));
            }
            Next::Idle => {
                debug!("closed an idle control connection");
                break None;
            }
            Next::Wrote(true) => {}
            Next::Wrote(false) => {
                end_session(&shared, session.take(), CLIENT_GONE).await;
                break None;
            }
            Next::OpReply(reply) => {
                if !queue(&mut outbox, reply) {
                    end_session(&shared, session.take(), CLIENT_GONE).await;
                    break None;
                }
            }
            Next::Finished(Finished::Unlock(result)) => match result {
                Some(Ok(())) => {
                    info!("session {conn}: unlocked");
                    if !queue(&mut outbox, Reply::Unlocked) {
                        end_session(&shared, session.take(), CLIENT_GONE).await;
                        break None;
                    }
                }
                Some(Err(Error::WrongPassword)) => {
                    info!("session {conn}: wrong password");
                    end_session(&shared, session.take(), "wrong password").await;
                    break Some(vec![error(ErrorKind::WrongPassword, "wrong password")]);
                }
                other => {
                    let why = match other {
                        Some(Err(e)) => format!("unlock: {e}"),
                        _ => "the unlock failed".to_owned(),
                    };
                    warn!("session {conn}: {why}");
                    end_session(&shared, session.take(), "the unlock failed").await;
                    break Some(vec![error(ErrorKind::Failed, why)]);
                }
            },
            Next::Finished(Finished::Worker(reply)) => {
                let reply =
                    reply.unwrap_or_else(|| error(ErrorKind::Failed, "the operation failed"));
                let ended = end_session(&shared, session.take(), "done").await;
                let mut replies = ended.map_or_else(Vec::new, Ended::all);
                replies.push(reply);
                break Some(replies);
            }
            Next::Incoming(None | Some(Incoming::End)) => {
                end_session(&shared, session.take(), CLIENT_GONE).await;
                break None;
            }
            Next::Incoming(Some(Incoming::Bad(e))) => {
                // The error text never quotes the frame (`recv`), so it may be logged.
                warn!("closed a control connection: {e}");
                end_session(&shared, session.take(), CLIENT_GONE).await;
                break None;
            }
            Next::Incoming(Some(Incoming::Request(req))) => {
                match request(&shared, conn, &mut session, req) {
                    Ok(None) => {}
                    Ok(Some(reply)) => {
                        if !queue(&mut outbox, reply) {
                            end_session(&shared, session.take(), CLIENT_GONE).await;
                            break None;
                        }
                    }
                    // A reply, then the close.
                    Err(reply) => {
                        let ended = end_session(&shared, session.take(), "a protocol error").await;
                        let mut replies = ended.map_or_else(Vec::new, Ended::all);
                        replies.push(reply);
                        break Some(replies);
                    }
                }
            }
        }
    };
    reader.abort();
    let Some(last) = last else {
        writer.abort();
        return;
    };
    // The session is over (the core is locked): the replies still waiting, then the last ones,
    // within one `WRITE_WAIT`.
    outbox.extend(last);
    let flush = async {
        for reply in outbox {
            if out.send(reply).await.is_err() {
                return;
            }
        }
        drop(out);
        let _ = (&mut writer).await;
    };
    let flushed = timeout(WRITE_WAIT, flush).await.is_ok();
    if !flushed {
        writer.abort();
    }
}

/// Waits until the service stops.
async fn stopping(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

async fn op_reply(op: Option<&mut LinkEnd>) -> Option<Reply> {
    match op {
        Some(op) => op.replies.recv().await,
        None => std::future::pending().await,
    }
}

async fn finished_of(reservation: Option<&mut Reservation>) -> Finished {
    match reservation {
        Some(r) => r.finished().await,
        None => std::future::pending().await,
    }
}

async fn sleep_until_some(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Writes `reply`, bounded; false when the client does not take it.
async fn write(shared: &Shared, wr: &mut OwnedWriteHalf, reply: &Reply) -> bool {
    let write = async {
        while shared.writes_stalled() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        send(wr, reply).await
    };
    matches!(timeout(WRITE_WAIT, write).await, Ok(Ok(())))
}

/// What an ended session leaves for its client: the replies of the operation that the client
/// has not seen yet, then the operation's last reply.
struct Ended {
    replies: Vec<Reply>,
    last: Option<Reply>,
}

impl Ended {
    /// The replies, then the last one, or `fallback` when the operation left none.
    fn or_else(self, fallback: impl FnOnce() -> Reply) -> Vec<Reply> {
        let mut replies = self.replies;
        replies.push(self.last.unwrap_or_else(fallback));
        replies
    }

    fn all(self) -> Vec<Reply> {
        let mut replies = self.replies;
        replies.extend(self.last);
        replies
    }
}

/// Ends `session`, if there is one (rule 5): cancels its operation with `reason`, takes the
/// operation's last reply, and releases the slot, so the core is locked when this returns.
async fn end_session(
    shared: &Shared,
    session: Option<Session>,
    reason: &'static str,
) -> Option<Ended> {
    let Session {
        mut reservation,
        op,
        ..
    } = session?;
    let conn = reservation.conn();
    reservation.cancel(reason);
    let mut last = None;
    if reservation.has_worker() {
        // The operation ends on the cancel. It starts only after the unlock finished, so the
        // worker is what finishes here.
        loop {
            if let Finished::Worker(reply) = reservation.finished().await {
                last = reply;
                break;
            }
        }
    }
    let mut replies = Vec::new();
    if let Some(mut op) = op {
        while let Ok(reply) = op.replies.try_recv() {
            replies.push(reply);
        }
    }
    shared.note_released(reservation.unlock_running());
    reservation.release(&shared.node).await;
    info!("session {conn}: locked ({reason})");
    Some(Ended { replies, last })
}

fn error(kind: ErrorKind, message: impl Into<String>) -> Reply {
    Reply::Error {
        kind,
        message: message.into(),
    }
}

fn protocol(message: &str) -> Reply {
    error(ErrorKind::Protocol, message)
}

/// Handles one request. `Ok(Some)`: a reply; `Ok(None)`: none (an answer was handed to the
/// operation, or ignored); `Err`: a reply, then the session ends and the connection closes.
fn request(
    shared: &Shared,
    conn: ConnId,
    session: &mut Option<Session>,
    req: Request,
) -> Result<Option<Reply>, Reply> {
    match req {
        Request::Status => Ok(Some(match status_report(shared) {
            Ok(report) => Reply::Status(report),
            Err(e) => error(ErrorKind::Failed, format!("read the sync health: {e}")),
        })),
        Request::AllowRelay { vault, on } => {
            let Ok(id) = VaultId::from_hex(&vault) else {
                return Err(protocol("not a vault id"));
            };
            Ok(Some(allow_relay(shared, id, on)))
        }
        Request::Unlock { password } => {
            if session.is_some() {
                return Err(protocol("a session has one unlock"));
            }
            let Some(password) = password.decode() else {
                return Err(protocol("the password is not hex"));
            };
            // Rule 1: the slot first, then the unlock.
            let Some(mut reservation) = shared.slot.try_reserve(conn) else {
                return Err(error(
                    ErrorKind::Busy,
                    "another join or invite runs on this node",
                ));
            };
            reservation.start_unlock(password);
            info!("session {conn}: unlocking");
            *session = Some(Session {
                reservation,
                deadline: Instant::now() + shared.session_limit,
                op: None,
            });
            Ok(None)
        }
        // Rule 2: only after this connection's own unlock succeeded.
        _ if !Session::unlocked(session) => Err(protocol("unlock first")),
        Request::ListVaults => Ok(Some(match shared.node.core().vault().list() {
            Ok(list) => Reply::Vaults {
                vaults: list
                    .into_iter()
                    .map(|v| VaultLine {
                        vault: v.id.to_hex(),
                        name: v.name,
                    })
                    .collect(),
            },
            Err(e) => error(ErrorKind::Failed, format!("read the vaults: {e}")),
        })),
        Request::CreateInvite { vault, sync_wait } => {
            let Ok(vault) = VaultId::from_hex(&vault) else {
                return Err(protocol("not a vault id"));
            };
            // The session ends within its limit anyway; a longer wait is no request of the
            // client (`invite --sync-wait` refuses it), and `Instant + wait` must not overflow.
            if sync_wait > SESSION_LIMIT.as_secs() {
                return Err(protocol("a sync wait above the session limit"));
            }
            let node = shared.node.clone();
            start_op(session, |link| {
                ops::invite(node, vault, Duration::from_secs(sync_wait), link)
            })?;
            info!("session {conn}: invite for vault {}", vault.to_hex());
            Ok(None)
        }
        Request::Join { code } => {
            let Some(code) = code.decode() else {
                return Err(protocol("the invite code is not hex"));
            };
            let node = shared.node.clone();
            start_op(session, |link| ops::join(node, code, link))?;
            info!("session {conn}: join");
            Ok(None)
        }
        Request::Confirm { request, allow } => {
            hand_over(session, Answer::Confirm { request, allow });
            Ok(None)
        }
        Request::RelayConsent { yes } => {
            hand_over(session, Answer::RelayConsent { yes });
            Ok(None)
        }
    }
}

/// Starts the one operation of an unlocked session.
fn start_op<F: Future<Output = Reply> + Send + 'static>(
    session: &mut Option<Session>,
    op: impl FnOnce(Link) -> F,
) -> Result<(), Reply> {
    let Some(s) = session.as_mut() else {
        return Err(protocol("unlock first"));
    };
    if s.op.is_some() || s.reservation.has_worker() {
        return Err(protocol("a session runs one invite or join"));
    }
    let (link, end) = ops::link(s.reservation.cancel_watch());
    s.reservation.start_worker(op(link));
    s.op = Some(end);
    Ok(())
}

/// Hands a client's answer to the running operation; without one it is ignored (rule 3: an
/// answer to no open question).
fn hand_over(session: &mut Option<Session>, answer: Answer) {
    if let Some(op) = session.as_ref().and_then(|s| s.op.as_ref()) {
        // A client that floods answers loses some; the operation reads one per question.
        let _ = op.answers.try_send(answer);
    }
}

/// `AllowRelay` (design §4.6): applied at once, also without a session.
fn allow_relay(shared: &Shared, id: VaultId, on: bool) -> Reply {
    match shared.node.core().vault().set_allow_relay(id, on) {
        Ok(()) => {
            info!("vault {}: relayed sync {}", id.to_hex(), on_off(on));
            Reply::Done
        }
        Err(Error::NotFound) => error(ErrorKind::NotFound, "no such vault on this device"),
        Err(e) => error(ErrorKind::Failed, e.to_string()),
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
        let fingerprint = node.fingerprint(v.vault)?;
        vaults.push((v, fingerprint));
    }
    let now = now_ms();
    let floors = shared.floors.lock().unwrap_or_else(PoisonError::into_inner);
    let vaults = vaults
        .into_iter()
        .map(|(v, fingerprint)| VaultReport {
            vault: v.vault.to_hex(),
            status: status_name(&v.status).to_owned(),
            forked: !v.forked.is_empty(),
            // Ruling R2: this device counts.
            member_count: v.members.len() + 1,
            record_count: fingerprint.records,
            fingerprint: fingerprint.short(),
            members: v
                .members
                .iter()
                .map(|m| member_report(m, floors.get(v.vault, m.peer), now))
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

/// One member line of the `Status` reply: for each of the two times the higher of the saved
/// floor and the live time. A saved or live time far after `now` is from before a step back of
/// the clock and is left out. `peer_has_all_at` is the receipt-time time of core: no check
/// at display time.
fn member_report(m: &MemberHealth, floor: Floor, now: u64) -> MemberReport {
    let higher = |saved: Option<u64>, live: Option<u64>| {
        // `None` is below every `Some`.
        saved
            .filter(|at| not_ahead(*at, now))
            .max(live.filter(|at| not_ahead(*at, now)))
    };
    MemberReport {
        peer: m.peer.to_hex(),
        name: m.name.clone(),
        received_all_at: higher(floor.received_all_at, m.received_all_at),
        peer_has_all_at: higher(floor.peer_had_all_at, m.peer_had_all_at),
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
    /// A floor with only `received_all_at`.
    fn fl(received_all_at: Option<u64>) -> Floor {
        Floor {
            received_all_at,
            peer_had_all_at: None,
        }
    }

    use p2pass_core::PeerId;

    use super::*;

    /// A wall time far from the small test times.
    const NOW: u64 = 1_000_000_000_000;

    // F7 (ruling R8): the node's re-check interval stays longer than the desktop's. Since
    // 2026-11-13 each side of an idle session sends its own re-checks (design 2026-11-13
    // §3.1), so the desktop's vectors reach the node without it: the order is not needed for
    // fresh times any more. It stays for a desktop on an older build, which resets its timer
    // on every frame in: there the desktop's timer must fire first, or its vector never comes
    // (no `received_all_at` refresh, no restore proof).
    #[test]
    fn the_node_rechecks_later_than_the_desktop() {
        assert!(NODE_RECHECK > NodeOptions::default().recheck_after);
    }

    #[test]
    fn peer_uid_check_refuses_another_uid() {
        assert!(allowed(501, 501));
        assert!(allowed(0, 501));
        assert!(!allowed(502, 501));
        assert!(!allowed(501, 0));
        assert!(allowed(0, 0));
    }

    #[test]
    fn member_report_takes_the_higher_saved_or_live_received_all_at() {
        let a = PeerId([1; 32]);
        let m = MemberHealth {
            peer: a,
            name: Some("laptop".into()),
            received_all_at: Some(100),
            peer_had_all_at: Some(90),
            last_vector: None,
        };
        assert_eq!(
            member_report(&m, fl(Some(200)), NOW),
            MemberReport {
                peer: a.to_hex(),
                name: Some("laptop".into()),
                received_all_at: Some(200),
                peer_has_all_at: Some(90),
            }
        );
        assert_eq!(
            member_report(&m, fl(Some(50)), NOW).received_all_at,
            Some(100)
        );
        assert_eq!(member_report(&m, fl(None), NOW).received_all_at, Some(100));
        let never = MemberHealth {
            received_all_at: None,
            peer_had_all_at: None,
            ..m.clone()
        };
        assert_eq!(
            member_report(&never, fl(Some(50)), NOW).received_all_at,
            Some(50)
        );
        assert_eq!(member_report(&never, fl(None), NOW).received_all_at, None);
        assert_eq!(member_report(&never, fl(None), NOW).peer_has_all_at, None);
    }

    #[test]
    fn member_report_takes_the_higher_saved_or_live_peer_had_all_at() {
        use p2pass_core::AHEAD_LIMIT_MS;

        let m = |live: Option<u64>| MemberHealth {
            peer: PeerId([1; 32]),
            name: None,
            received_all_at: None,
            peer_had_all_at: live,
            last_vector: None,
        };
        let saved = |at: Option<u64>| Floor {
            received_all_at: None,
            peer_had_all_at: at,
        };
        let had = |m: &MemberHealth, f: Floor| member_report(m, f, NOW).peer_has_all_at;
        // The saved time is lower: the live time wins.
        assert_eq!(had(&m(Some(20)), saved(Some(10))), Some(20));
        // The saved time is higher: it wins.
        assert_eq!(had(&m(Some(20)), saved(Some(30))), Some(30));
        // Only one of them.
        assert_eq!(had(&m(None), saved(Some(10))), Some(10));
        assert_eq!(had(&m(Some(20)), saved(None)), Some(20));
        assert_eq!(had(&m(None), saved(None)), None);
        // A saved time far after now is from before a step back of the clock: ignored.
        let ahead = NOW + AHEAD_LIMIT_MS + 1;
        assert_eq!(had(&m(Some(20)), saved(Some(ahead))), Some(20));
        assert_eq!(had(&m(None), saved(Some(ahead))), None);
        // A live time far after now is ignored as well.
        assert_eq!(had(&m(Some(ahead)), saved(Some(10))), Some(10));
        // Exactly at the limit still counts.
        assert_eq!(
            had(&m(None), saved(Some(NOW + AHEAD_LIMIT_MS))),
            Some(NOW + AHEAD_LIMIT_MS)
        );
    }

    #[test]
    fn member_report_ignores_a_floor_far_after_now() {
        use p2pass_core::AHEAD_LIMIT_MS;

        let m = MemberHealth {
            peer: PeerId([1; 32]),
            name: None,
            received_all_at: Some(100),
            peer_had_all_at: None,
            last_vector: None,
        };
        // The node's clock stepped back after the floor was saved.
        let ahead = NOW + AHEAD_LIMIT_MS + 1;
        assert_eq!(
            member_report(&m, fl(Some(ahead)), NOW).received_all_at,
            Some(100)
        );
        assert_eq!(
            member_report(&m, fl(Some(NOW + AHEAD_LIMIT_MS)), NOW).received_all_at,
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

#[cfg(all(test, feature = "test-seams"))]
#[path = "service_tests.rs"]
mod service_tests;
