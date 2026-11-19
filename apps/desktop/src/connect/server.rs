//! The socket server (design 2026-11-19 §4.2): the accept loop, the connections, the token
//! check, the dispatch of the requests and the pushes. The answers to the requests with a token
//! are in `handlers`.
//!
//! Tasks. One accept loop and one push task (the core events) per server. Per connection: a
//! reader task (frames to requests; `read_frame` is not cancel safe, so it never waits in a
//! `select!`), a writer task fed by one channel, so answers and pushes go out in the order they
//! were made, the connection task that starts one handler task per request, and those handlers.
//! Every synchronous core call runs on the blocking pool ([`blocking`]).
//!
//! A connection closes in one of two ways. [`Conn::close_after_queued`] (after a
//! `ProtocolError` and the `Unpaired` push): the writer sends what was queued before it, then
//! closes. [`Conn::close_now`] (the end of the stream, a failed or slow write, a full queue, the
//! server's drop): the writer stops at once. Either way the handlers are aborted; an open
//! pairing dialog closes.
//!
//! Log lines name what happened, never a frame, a token or a password; a `serde_json` error is
//! never logged, because its text can quote the frame.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::Serialize;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use zeroize::Zeroizing;

use super::handlers;
use super::pairing::{self, Desk};
use super::proto::{self, Answer, Push, Request, Token};
use super::{ConnectUi, MAX_CONNECTIONS, MAX_OPEN_REQUESTS};
use crate::core_api::{
    ClientId, ClientInfo, ClientKind, Core, CoreEvent, HexSecret, LABEL_LIMIT, LockState, VaultId,
    read_frame, write_frame,
};

/// The frames that may wait for the writer of one connection. A client with more does not read
/// them: the connection closes.
const QUEUE_LIMIT: usize = 32;
/// A frame that the client does not take within this time closes the connection.
const WRITE_WAIT: Duration = Duration::from_secs(10);

/// Runs `f` on the blocking pool with a clone of `core`; `None` if it panicked.
pub(super) async fn blocking<R: Send + 'static>(
    core: &Core,
    f: impl FnOnce(&Core) -> R + Send + 'static,
) -> Option<R> {
    let core = core.clone();
    tokio::task::spawn_blocking(move || f(&core)).await.ok()
}

/// What every task of one server reads.
pub(super) struct Shared {
    pub(super) core: Core,
    pub(super) ui: Arc<dyn ConnectUi>,
    pub(super) desk: Desk,
    conns: Mutex<Conns>,
    /// Counts the `ClientsChanged` checks of the push task (see [`Shared::bind`]).
    clients_seen: AtomicU64,
    /// The hooks of [`super::testing`].
    #[cfg(feature = "test-seams")]
    pub(super) hooks: super::testing::Hooks,
}

#[derive(Default)]
struct Conns {
    /// Set by the drop of the server: no new connection.
    stopped: bool,
    last_id: u64,
    open: HashMap<u64, Arc<Conn>>,
}

impl Shared {
    fn conns(&self) -> MutexGuard<'_, Conns> {
        self.conns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every registered connection.
    fn all(&self) -> Vec<Arc<Conn>> {
        self.conns().open.values().cloned().collect()
    }

    /// A new connection and the receiving end of its writer channel; `None` when
    /// [`MAX_CONNECTIONS`] are open or the server stopped.
    fn register(&self) -> Option<(Arc<Conn>, mpsc::Receiver<Outgoing>)> {
        let mut conns = self.conns();
        if conns.stopped || conns.open.len() >= MAX_CONNECTIONS {
            return None;
        }
        conns.last_id += 1;
        let (out, rx) = mpsc::channel(QUEUE_LIMIT);
        let conn = Arc::new(Conn {
            id: conns.last_id,
            out,
            phase: watch::Sender::new(Phase::Open),
            state: Mutex::default(),
        });
        conns.open.insert(conn.id, Arc::clone(&conn));
        Some((conn, rx))
    }

    fn forget(&self, id: u64) {
        self.conns().open.remove(&id);
    }

    fn push_all(&self, push: Push) {
        for conn in self.all() {
            conn.push(push);
        }
    }

    pub(super) fn clients_seen(&self) -> u64 {
        self.clients_seen.load(Ordering::SeqCst)
    }

    /// Makes `client`, with its vault set `vaults`, the client of `conn`. A connection keeps
    /// its first client for its whole life: if it has `client` already, it keeps the set the
    /// pushes last saw; if it has another client, nothing changes and the result is false.
    /// Thus the result of a client check always applies to the client it was read for.
    ///
    /// `seen` is [`Shared::clients_seen`] from before the read of `vaults`: if the push task
    /// checked the clients since then, it may have passed over this connection, so the
    /// connection is checked again.
    pub(super) fn bind(
        self: &Arc<Self>,
        conn: &Arc<Conn>,
        client: ClientId,
        vaults: BTreeSet<VaultId>,
        seen: u64,
    ) -> bool {
        {
            let mut state = conn.state();
            match &state.client {
                Some((id, _)) if *id == client => {}
                Some(_) => return false,
                None => state.client = Some((client, vaults)),
            }
        }
        if self.clients_seen() != seen {
            let shared = Arc::clone(self);
            let conn = Arc::clone(conn);
            tokio::spawn(async move { check_clients(&shared, vec![conn], false).await });
        }
        true
    }
}

/// Where a connection is in its life. It only moves forward.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Open,
    /// The writer sends what was queued, then closes.
    Closing,
    Closed,
}

/// One frame for the writer, or the mark of [`Conn::close_after_queued`].
enum Outgoing {
    Frame {
        body: Zeroizing<Vec<u8>>,
        /// Fires once the frame is written.
        written: Option<oneshot::Sender<()>>,
    },
    Close,
}

/// The client of a connection and its vault set as the pushes last saw it.
type Binding = (ClientId, BTreeSet<VaultId>);

/// One open request: its own number (a request id can be used again after a `Cancel`) and the
/// handler task, which a `Cancel` aborts.
struct OpenRequest {
    serial: u64,
    handler: Option<AbortHandle>,
}

/// An open request as its handler knows it. Only the handler with the ticket of the open
/// request can answer it; a cancelled handler cannot answer a later request with the same id.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Ticket {
    pub(super) request_id: u64,
    serial: u64,
}

#[derive(Default)]
struct ConnState {
    /// The open requests by request id.
    requests: HashMap<u64, OpenRequest>,
    last_serial: u64,
    /// The client of this connection (the first good token, or a pairing on it) and its
    /// vault set as the pushes last saw it. Once set, the client never changes.
    client: Option<Binding>,
    /// The connection task, which the server's drop aborts.
    task: Option<AbortHandle>,
    /// The pushes so far that can make the data of an answer stale: `Locked`, `AclChanged`,
    /// `Unpaired` ([`Conn::push`], [`Conn::answer_fresh`]).
    stale_pushes: u64,
}

impl ConnState {
    /// Removes the request of `ticket` from the open ones; false if it is not open (cancelled).
    fn end_request(&mut self, ticket: Ticket) -> bool {
        let open = self
            .requests
            .get(&ticket.request_id)
            .is_some_and(|open| open.serial == ticket.serial);
        if open {
            self.requests.remove(&ticket.request_id);
        }
        open
    }
}

/// One connection.
pub(super) struct Conn {
    id: u64,
    out: mpsc::Sender<Outgoing>,
    phase: watch::Sender<Phase>,
    state: Mutex<ConnState>,
}

impl Conn {
    fn state(&self) -> MutexGuard<'_, ConnState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_open(&self) -> bool {
        *self.phase.borrow() == Phase::Open
    }

    /// True while the connection is open and the request of `ticket` waits for its answer.
    pub(super) fn is_waiting(&self, ticket: Ticket) -> bool {
        self.is_open()
            && self
                .state()
                .requests
                .get(&ticket.request_id)
                .is_some_and(|open| open.serial == ticket.serial)
    }

    /// Waits until the connection starts to close.
    pub(super) async fn closing(&self) {
        let mut phase = self.phase.subscribe();
        let _ = phase.wait_for(|p| *p != Phase::Open).await;
    }

    /// Waits until the connection is closed.
    async fn closed(&self) {
        let mut phase = self.phase.subscribe();
        let _ = phase.wait_for(|p| *p == Phase::Closed).await;
    }

    /// Queues `msg` for the writer. False when the connection closes; a full queue (the client
    /// does not read) closes it.
    fn queue(&self, msg: &impl Serialize, written: Option<oneshot::Sender<()>>) -> bool {
        if !self.is_open() {
            return false;
        }
        let Some(body) = self.encode(msg) else {
            return false;
        };
        self.queue_body(body, written)
    }

    /// The JSON of `msg`; `None` when it does not encode, and the connection closes.
    fn encode(&self, msg: &impl Serialize) -> Option<Zeroizing<Vec<u8>>> {
        let body = proto::encode(msg).ok();
        if body.is_none() {
            eprintln!("p2pass-desktop: connected apps: could not encode a message");
            self.close_now();
        }
        body
    }

    /// Queues one encoded frame; a full queue closes the connection.
    fn queue_body(&self, body: Zeroizing<Vec<u8>>, written: Option<oneshot::Sender<()>>) -> bool {
        if self
            .out
            .try_send(Outgoing::Frame { body, written })
            .is_err()
        {
            self.close_now();
            return false;
        }
        true
    }

    /// Queues `push`. A push that can make the data of an answer stale (all but `Unlocked`) is
    /// counted and queued under the state lock, the lock of [`Conn::answer_fresh`].
    fn push(&self, push: Push) {
        let mut state = self.state();
        if push != Push::Unlocked {
            state.stale_pushes += 1;
        }
        self.queue(&push, None);
    }

    /// The count of the pushes so far that can make the data of an answer stale.
    pub(super) fn stale_pushes(&self) -> u64 {
        self.state().stale_pushes
    }

    /// Sends `answer`, an answer with vault data, for the open request of `ticket`, but only if
    /// no push that can make its data stale was queued since the count `seen`, which the handler
    /// read before the answer's final check (design §4.2). The count is compared and the answer
    /// queued under the state lock, under which [`Conn::push`] counts and queues: so the answer
    /// goes out before such a push, or not at all. `Err` gives the answer back after such a
    /// push; `Ok(false)` when the request was cancelled or the connection closes.
    pub(super) fn answer_fresh(
        &self,
        ticket: Ticket,
        answer: Answer,
        seen: u64,
    ) -> Result<bool, Answer> {
        debug_assert_eq!(answer.request_id(), Some(ticket.request_id));
        if !self.is_open() {
            return Ok(false);
        }
        // Encoded before the lock: a push never waits for a large answer.
        let Some(body) = self.encode(&answer) else {
            return Ok(false);
        };
        let mut state = self.state();
        if state.stale_pushes != seen {
            return Err(answer);
        }
        Ok(state.end_request(ticket) && self.queue_body(body, None))
    }

    /// Sends `answer` for the open request of `ticket` and ends the request. False when the
    /// request was cancelled or the connection closes.
    pub(super) fn answer(&self, ticket: Ticket, answer: Answer) -> bool {
        self.end_request(ticket, &answer) && self.queue(&answer, None)
    }

    /// [`Conn::answer`], and a receiver that fires once the answer is written; `None` when it
    /// was not queued.
    pub(super) fn answer_written(
        &self,
        ticket: Ticket,
        answer: Answer,
    ) -> Option<oneshot::Receiver<()>> {
        let (tx, rx) = oneshot::channel();
        (self.end_request(ticket, &answer) && self.queue(&answer, Some(tx))).then_some(rx)
    }

    /// Removes the request of `ticket` from the open ones; false if it is not open (cancelled).
    fn end_request(&self, ticket: Ticket, answer: &Answer) -> bool {
        debug_assert_eq!(answer.request_id(), Some(ticket.request_id));
        self.state().end_request(ticket)
    }

    /// Opens request `request_id` for its handler.
    fn open_request(&self, request_id: u64) -> Result<Ticket, Refusal> {
        let mut state = self.state();
        if state.requests.contains_key(&request_id) {
            return Err(Refusal::Taken);
        }
        if state.requests.len() >= MAX_OPEN_REQUESTS {
            return Err(Refusal::Full);
        }
        state.last_serial += 1;
        let serial = state.last_serial;
        state.requests.insert(
            request_id,
            OpenRequest {
                serial,
                handler: None,
            },
        );
        Ok(Ticket { request_id, serial })
    }

    /// Keeps the handler task of `ticket`, for a `Cancel`.
    fn set_handler(&self, ticket: Ticket, handler: AbortHandle) {
        if let Some(open) = self.state().requests.get_mut(&ticket.request_id)
            && open.serial == ticket.serial
        {
            open.handler = Some(handler);
        }
    }

    /// Cancels the open request `target`: its handler stops (an open pairing dialog closes)
    /// and its id is free at once. An unknown or finished target is ignored. The tail of a
    /// pairing after Allow is not a handler: it finds its request gone, so its client is
    /// removed again.
    fn cancel(&self, target: u64) {
        let open = self.state().requests.remove(&target);
        if let Some(handler) = open.and_then(|open| open.handler) {
            handler.abort();
        }
    }

    /// `ProtocolError`, then the close.
    pub(super) fn protocol_error(&self, request_id: Option<u64>) {
        self.queue(&Answer::ProtocolError { request_id }, None);
        self.close_after_queued();
    }

    /// The writer sends what was queued, then closes.
    pub(super) fn close_after_queued(&self) {
        let started = self.phase.send_if_modified(|p| {
            let open = *p == Phase::Open;
            if open {
                *p = Phase::Closing;
            }
            open
        });
        if started && self.out.try_send(Outgoing::Close).is_err() {
            self.close_now();
        }
    }

    /// Closes at once; queued frames are dropped.
    pub(super) fn close_now(&self) {
        self.phase.send_if_modified(|p| {
            let changed = *p != Phase::Closed;
            *p = Phase::Closed;
            changed
        });
    }

    /// The client and its vault set, if this connection has one.
    fn client(&self) -> Option<Binding> {
        self.state().client.clone()
    }

    /// Replaces the vault set the pushes saw, if `client` is the connection's client.
    fn saw_vaults(&self, client: ClientId, vaults: BTreeSet<VaultId>) {
        if let Some((id, set)) = &mut self.state().client
            && *id == client
        {
            *set = vaults;
        }
    }
}

/// The connected-app server. Its drop stops the listener and closes every connection (an open
/// pairing dialog closes), then removes the socket file.
pub struct ConnectServer {
    shared: Arc<Shared>,
    tasks: Vec<AbortHandle>,
    socket: PathBuf,
}

impl Drop for ConnectServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        let conns = {
            let mut conns = self.shared.conns();
            conns.stopped = true;
            std::mem::take(&mut conns.open)
        };
        for conn in conns.into_values() {
            conn.close_now();
            let task = conn.state().task.take();
            if let Some(task) = task {
                task.abort();
            }
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

#[cfg(feature = "test-seams")]
impl ConnectServer {
    pub(super) fn hooks(&self) -> &super::testing::Hooks {
        &self.shared.hooks
    }
}

/// Starts the server on `rt`: removes a stale socket file at `socket` (the single-instance lock
/// is held, so no other app serves it), binds it, sets mode 0600 and accepts. Call it from
/// any thread, also outside the runtime.
pub fn start(
    core: Core,
    ui: Arc<dyn ConnectUi>,
    rt: &tokio::runtime::Handle,
    socket: &Path,
) -> io::Result<ConnectServer> {
    match std::fs::remove_file(socket) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let _runtime = rt.enter();
    let listener = UnixListener::bind(socket)?;
    if let Err(e) = std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = std::fs::remove_file(socket);
        return Err(e);
    }
    // Before the first accept, so no lock change is missed.
    let events = core.events();
    let shared = Arc::new(Shared {
        core,
        ui,
        desk: Desk::default(),
        conns: Mutex::default(),
        clients_seen: AtomicU64::new(0),
        #[cfg(feature = "test-seams")]
        hooks: super::testing::Hooks::default(),
    });
    let accept = rt.spawn(accept(Arc::clone(&shared), listener));
    let pushes = rt.spawn(push_events(Arc::clone(&shared), events));
    Ok(ConnectServer {
        shared,
        tasks: vec![accept.abort_handle(), pushes.abort_handle()],
        socket: socket.to_owned(),
    })
}

/// The accept loop. A connection over [`MAX_CONNECTIONS`] is dropped at once: it closes.
async fn accept(shared: Arc<Shared>, listener: UnixListener) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let Some((conn, out)) = shared.register() else {
                    continue;
                };
                let task = tokio::spawn(connection(
                    Arc::clone(&shared),
                    Arc::clone(&conn),
                    stream,
                    out,
                ));
                conn.state().task = Some(task.abort_handle());
            }
            Err(e) => {
                eprintln!("p2pass-desktop: connected apps: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Aborts the task when dropped.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What the reader hands over.
enum Incoming {
    Request(Request),
    /// A frame that is not a request, or an oversize one.
    Bad,
    /// The end of the stream (also inside a frame).
    End,
}

/// Reads requests until the end of the stream or a bad frame.
async fn read_requests(mut rd: OwnedReadHalf, tx: mpsc::Sender<Incoming>) {
    loop {
        let incoming = match read_frame(&mut rd).await {
            Ok(Some(frame)) => proto::decode(&frame).map_or(Incoming::Bad, Incoming::Request),
            Ok(None) => Incoming::End,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Incoming::Bad,
            Err(_) => Incoming::End,
        };
        let last = !matches!(incoming, Incoming::Request(_));
        if tx.send(incoming).await.is_err() || last {
            return;
        }
    }
}

/// Writes the queued frames in order until the close mark, a failed or slow write, or
/// [`Conn::close_now`]. Its end closes the connection; the frames still queued drop, and their
/// `written` signals with them.
async fn write_frames(conn: Arc<Conn>, mut wr: OwnedWriteHalf, mut out: mpsc::Receiver<Outgoing>) {
    loop {
        let next = tokio::select! {
            biased;
            () = conn.closed() => break,
            next = out.recv() => next,
        };
        let Some(Outgoing::Frame { body, written }) = next else {
            break;
        };
        match tokio::time::timeout(WRITE_WAIT, write_frame(&mut wr, &body)).await {
            Ok(Ok(())) => {
                if let Some(written) = written {
                    let _ = written.send(());
                }
            }
            _ => break,
        }
    }
    conn.close_now();
    // Dropping `wr` shuts down the write side: the client reads the end of the stream.
}

/// One connection, until it closes.
async fn connection(
    shared: Arc<Shared>,
    conn: Arc<Conn>,
    stream: UnixStream,
    out: mpsc::Receiver<Outgoing>,
) {
    let (rd, wr) = stream.into_split();
    let (tx, mut incoming) = mpsc::channel(1);
    let reader = AbortOnDrop(tokio::spawn(read_requests(rd, tx)));
    let mut writer = AbortOnDrop(tokio::spawn(write_frames(Arc::clone(&conn), wr, out)));
    let mut handlers = JoinSet::new();
    loop {
        // Biased: once the connection closes, nothing more is read. (The reader ends after a
        // bad frame, so the end of `incoming` must not win over the close and drop the
        // `ProtocolError`.)
        tokio::select! {
            biased;
            () = conn.closing() => break,
            Some(joined) = handlers.join_next(), if !handlers.is_empty() => {
                // A handler that panicked never answers and keeps its slot: the connection
                // closes, and the browser connects again.
                if let Err(e) = joined
                    && e.is_panic()
                {
                    eprintln!("p2pass-desktop: connected apps: a request handler panicked");
                    conn.close_now();
                }
            }
            msg = incoming.recv() => match msg {
                Some(Incoming::Request(req)) => dispatch(&shared, &conn, &mut handlers, req),
                Some(Incoming::Bad) => conn.protocol_error(None),
                Some(Incoming::End) | None => conn.close_now(),
            },
        }
    }
    drop(reader);
    // A pairing wait ends here: its dialog closes.
    drop(handlers);
    // The writer sends what was queued before the close (each frame within `WRITE_WAIT`), or
    // stops at once.
    let _ = (&mut writer.0).await;
    shared.forget(conn.id);
}

/// True for a secret that is lower-case hex of UTF-8 bytes.
fn decodes(secret: &HexSecret) -> bool {
    secret.decode().is_some()
}

/// The checks of a parsed request that serde does not make: a label of 1 to [`LABEL_LIMIT`]
/// bytes, passwords that decode.
fn well_formed(req: &Request) -> bool {
    match req {
        Request::Pair { label, .. } => !label.is_empty() && label.len() <= LABEL_LIMIT,
        Request::CheckLogin {
            password,
            current_password,
            ..
        } => decodes(password) && current_password.as_ref().is_none_or(decodes),
        Request::SaveCredential { password, .. } | Request::UpdatePassword { password, .. } => {
            decodes(password)
        }
        _ => true,
    }
}

/// Starts the handler of one request, or answers at once: `Cancel` (no answer), a malformed
/// request or a request id that is open already (`ProtocolError`), more than
/// [`MAX_OPEN_REQUESTS`] (`Busy`).
fn dispatch(shared: &Arc<Shared>, conn: &Arc<Conn>, handlers: &mut JoinSet<()>, req: Request) {
    let request_id = req.request_id();
    if let Request::Cancel {
        target_request_id, ..
    } = req
    {
        conn.cancel(target_request_id);
        return;
    }
    if !well_formed(&req) {
        conn.protocol_error(Some(request_id));
        return;
    }
    match conn.open_request(request_id) {
        Ok(ticket) => {
            let handler = handlers.spawn(handle(Arc::clone(shared), Arc::clone(conn), req, ticket));
            conn.set_handler(ticket, handler);
        }
        Err(Refusal::Taken) => conn.protocol_error(Some(request_id)),
        Err(Refusal::Full) => {
            conn.queue(&Answer::Busy { request_id }, None);
        }
    }
}

/// Why a request could not open.
enum Refusal {
    /// A request with this id is open already: a protocol error.
    Taken,
    /// [`MAX_OPEN_REQUESTS`] are open.
    Full,
}

/// Answers the open request of `ticket`. A `Cancel` aborts it.
async fn handle(shared: Arc<Shared>, conn: Arc<Conn>, req: Request, ticket: Ticket) {
    #[cfg(feature = "test-seams")]
    super::testing::handler_delay().await;
    if let Request::Pair { label, .. } = req {
        return pairing::pair(shared, conn, ticket, label).await;
    }
    handlers::answer(&shared, &conn, req, ticket).await;
}

/// The client of `token`. An unknown token gets `Unpaired`, a token of kind `Cli` or of another
/// client than the connection's first one `ProtocolError` and the close, a failed lookup
/// `NotFound`; then the result is `None`. A `Browser` client becomes the client of a connection
/// that has none ([`Shared::bind`]).
pub(super) async fn authorize(
    shared: &Arc<Shared>,
    conn: &Arc<Conn>,
    ticket: Ticket,
    token: Token,
) -> Option<ClientInfo> {
    let request_id = ticket.request_id;
    let seen = shared.clients_seen();
    let found = blocking(&shared.core, move |core| core.clients().find(&token.0)).await;
    match found {
        Some(Ok(Some(info))) => match info.kind {
            ClientKind::Browser => {
                if shared.bind(conn, info.id, info.vaults.clone(), seen) {
                    Some(info)
                } else {
                    conn.protocol_error(Some(request_id));
                    None
                }
            }
            ClientKind::Cli => {
                conn.protocol_error(Some(request_id));
                None
            }
        },
        Some(Ok(None)) => {
            conn.answer(ticket, Answer::Unpaired { request_id });
            None
        }
        Some(Err(e)) => {
            eprintln!("p2pass-desktop: connected apps: could not check a token: {e}");
            conn.answer(ticket, Answer::NotFound { request_id });
            None
        }
        None => {
            eprintln!("p2pass-desktop: connected apps: a token check panicked");
            conn.answer(ticket, Answer::NotFound { request_id });
            None
        }
    }
}

/// Turns the core events into pushes: `Locked` and `Unlocked` to every connection, a
/// `ClientsChanged` into [`check_clients`]. After missed events: the lock state now, then the
/// check with `AclChanged` for every connection.
async fn push_events(shared: Arc<Shared>, mut events: broadcast::Receiver<CoreEvent>) {
    loop {
        match events.recv().await {
            Ok(CoreEvent::Locked) => shared.push_all(Push::Locked),
            Ok(CoreEvent::Unlocked) => shared.push_all(Push::Unlocked),
            Ok(CoreEvent::ClientsChanged) => {
                shared.clients_seen.fetch_add(1, Ordering::SeqCst);
                check_clients(&shared, shared.all(), false).await;
            }
            Ok(_) => {}
            Err(RecvError::Lagged(_)) => {
                shared.clients_seen.fetch_add(1, Ordering::SeqCst);
                let state = blocking(&shared.core, |core| core.lock_state()).await;
                shared.push_all(if state == Some(LockState::Unlocked) {
                    Push::Unlocked
                } else {
                    Push::Locked
                });
                check_clients(&shared, shared.all(), true).await;
            }
            Err(RecvError::Closed) => return,
        }
    }
}

/// Compares the client of each of `conns` with the store: a removed client gets `Unpaired` and
/// the close, a changed vault set `AclChanged`. With `all`, every connection that stays open
/// gets `AclChanged`.
async fn check_clients(shared: &Shared, conns: Vec<Arc<Conn>>, all: bool) {
    let bound: Vec<(Arc<Conn>, Option<Binding>)> = conns
        .into_iter()
        .map(|conn| {
            let client = conn.client();
            (conn, client)
        })
        .collect();
    let ids: BTreeSet<ClientId> = bound
        .iter()
        .filter_map(|(_, client)| client.as_ref().map(|(id, _)| *id))
        .collect();
    let found = blocking(&shared.core, move |core| {
        ids.into_iter()
            .map(|id| (id, core.clients().get(id)))
            .collect::<HashMap<_, _>>()
    })
    .await;
    let Some(found) = found else {
        eprintln!("p2pass-desktop: connected apps: reading the clients panicked");
        return;
    };
    for (conn, client) in bound {
        let Some((id, old)) = client else {
            if all {
                conn.push(Push::AclChanged);
            }
            continue;
        };
        match found.get(&id) {
            Some(Ok(None)) => {
                conn.push(Push::Unpaired);
                conn.close_after_queued();
            }
            Some(Ok(Some(info))) => {
                let changed = info.vaults != old;
                if changed {
                    conn.saw_vaults(id, info.vaults.clone());
                }
                if changed || all {
                    conn.push(Push::AclChanged);
                }
            }
            Some(Err(e)) => {
                eprintln!("p2pass-desktop: connected apps: could not read a client: {e}");
                if all {
                    conn.push(Push::AclChanged);
                }
            }
            None => {}
        }
    }
}
