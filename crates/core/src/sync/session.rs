//! One vault sync session on one stream (§5, ADR 0012).
//!
//! Both ends run the same code; the caller has exchanged `Hello` and picked the vault. Steps,
//! numbered as in plan 1B Task 4:
//!
//! 1. `Members` out. The peer's first frame must be `Members`; it is ingested
//!    (`ingest_members`) before anything else.
//! 2. `VersionVector` out. The peer's second frame must be its `VersionVector`.
//! 3. On the peer's vector: the checkpoint if the peer is fresh, the own-author rule, the
//!    backfill (step 4), then `Done` (step 5).
//! 6. On the peer's `Done`: the completion check. Complete: `on_complete`, and the session
//!    goes on. Not complete: the session closes the stream and returns `Ok` with
//!    `complete: false`; the manager retries with backoff.
//! 7. Live phase: local writes of the vault go out as `Records`; received `Records` are
//!    ingested; a received `VersionVector` (re-check) is answered with backfill. A re-check
//!    that comes while frames still wait in the outbound queue is kept (the latest wins) and
//!    answered when the queue is empty, so at most one re-check backfill waits in the queue.
//!    A change of the vault's member set on this device (`Core::member_changes`: a join
//!    admitted here, or new members from another session) sends `Members` again, so the peer
//!    knows a new member before its records or its `Hello` come.
//! 8. After `recheck_after` with no frame out and no `Records` frame in, `VersionVector`
//!    again. A `Members` or `VersionVector` frame in does not reset the timer, so each side
//!    of an idle session sends its own re-checks, also while the peer sends its own (before
//!    2026-11-13 any frame in reset it, and only the side whose timer fired first sent). A
//!    `Records` frame in does: data flows, and a re-check during a long transfer would make
//!    the sender backfill again what it sent meanwhile. A frame counts once it is fully read,
//!    so on a link where one frame takes longer than `recheck_after` (below about 0.9 KB/s) a
//!    re-check can still come during a transfer, and some records go twice.
//!
//! Members first. Every re-check `VersionVector` (step 8, and the one sent when the
//! local-write channel lagged) follows a `Members` frame, and so does the answer to a re-check
//! when it sends anything (backfill or the own vector). The backfill can hold records of an
//! author the peer has not seen as a member yet; the peer's ingest refuses those
//! (`UnknownAuthor`), so the member records go first.
//!
//! Own-author rule: the write block lives from the peer's first vector until the peer's
//! `Done` passes the claim check (at the latest until the session ends). While it lives, each
//! frame of the peer must come within 30 s. A re-check vector that claims more of this
//! device's records than it holds is a protocol error; the next session applies the rule.
//!
//! Forked authors (§5, SQ40). A forked author with lowest fork `seq` `s` is treated as if
//! its log ended at `s - 1`: both vectors (the own one and the peer's) cap its mark at
//! `s - 1` (`cap_forked`; a fork at 1 leaves the author out), and the checkpoint, the
//! backfill and the incoming filter keep only its records below `s`. `Done` leaves forked
//! authors out; the completion check also leaves out an author the peer's `Done` omits (the
//! peer treats it as forked) when this side holds no more of it than the peer's first vector
//! offered. Own pushes of a forked own author stay suppressed, and the own-author checks are
//! skipped for it. A received `Forked` marks only a valid member at a `seq` in
//! `1..=i64::MAX` (SQ41); any other is a protocol error.
//!
//! Sync health. The session reports to `observe` (`Observation`): the peer's first vector and
//! each re-check vector when it comes (not when it is answered), forked authors capped, as
//! `PeerVector` (never a `Done` vector); `ReceivedAll` when the `Done` exchange completes and
//! when a re-check vector names no record this side lacks; `PeerHadAll` when the first vector
//! or a re-check vector covers the own vector of a complete own copy with no forked author
//! (`had_all_of_ours`), after the other observations of that frame. Never from a `Done`.
//!
//! Structure. `tokio::io::split` gives a read half and a write half. The read half is in a
//! `futures::stream::unfold` that keeps the frame being read in its own state, so dropping
//! one `next()` in a `select!` never cuts a frame (`wire::read_msg` is not cancel-safe). The
//! write half belongs to a writer that writes the frames of an unbounded queue in order.
//! The main loop reads and processes frames and queues every frame it sends, so both sides
//! always read while they write: two sides that backfill a lot at once cannot block each
//! other on full stream buffers. The reader, the writer and the main loop run in the task
//! that awaits `run_session`. Any error ends the session and drops the stream; nothing reads
//! from or writes to a stream after a cancelled read or write.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::StreamExt;
use serde_bytes::ByteBuf;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio::time::Instant;

use crate::core::{Core, CoreEvent, LocalWrite, WriteBlock};
use crate::members::{MemberRecord, valid_peers};
use crate::record::Record;
use crate::store::Store;
use crate::sync::health::covers;
use crate::transport::{PathKind, PathPolicy, Stream, TransportError};
use crate::wire::{self, Msg};
use crate::{Error, PeerId, Result, VaultId};

/// Default of `SessionOpts::recheck_after` (SQ36).
pub(crate) const RECHECK_AFTER: Duration = Duration::from_secs(5 * 60);

/// The shortest re-check interval: a zero `recheck_after` would send vectors in a loop.
const MIN_RECHECK: Duration = Duration::from_secs(1);

/// The longest wait for the next frame of the peer while the own-author write block lives,
/// and for the last frames of a session that ends on purpose (§6: a network wait is at most
/// 30 s).
const NETWORK_WAIT: Duration = Duration::from_secs(30);

/// The highest `seq` the store can hold (it stores `i64`).
const MAX_SEQ: u64 = i64::MAX as u64;

/// What a session reports when it returns.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct SessionOutcome {
    /// The `Done` exchange matched (step 6) and `on_complete` ran. When it did not match,
    /// the session closed the stream right after the exchange.
    pub complete: bool,
    /// An `IngestReport.deferred` was `Some`, or `records_from` / `checkpoint_records`
    /// reported `undecodable > 0`, or `Store::members` skipped a row, or `version_vector`
    /// skipped a malformed author, during the session. The session goes on; Task 5 counts
    /// `!complete || degraded` as a failure for backoff only.
    pub degraded: bool,
}

/// What a session proves about the peer while it runs, for the sync health
/// (`sync::health`). The session reports it through the `observe` callback of `run_session`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Observation {
    /// A `VersionVector` of the peer, forked authors capped: its first vector (step 3), or a
    /// re-check vector when it comes and passes the claim check (step 8). Never the vector of
    /// a `Done`: a `Done` names what the peer expects to hold once the exchange is complete,
    /// not what it holds.
    PeerVector(Vector),
    /// This device holds every record the peer offered: the `Done` exchange completed (step 6,
    /// reported before `on_complete` runs), or a re-check vector of the peer names no record
    /// this device lacks.
    ReceivedAll,
    /// The peer had every record of this device at `at` (wall ms of the core clock, read before
    /// the own snapshot; sync details design §3.2): a vector of the peer that came then covers
    /// the own vector, and the own copy is complete (no gap, no damaged author value) and has
    /// no forked author. The vector is the peer's first vector (step 3) or a re-check vector
    /// that passes the claim check (step 8). Never its `Done`: a `Done` is a promise of what
    /// the peer holds once this side's backfill reaches it, not proof that it did. Coverage by
    /// sequence marks only: two different records under one (author, seq) that no device
    /// compared yet still cover.
    PeerHadAll { at: u64 },
}

/// How a session runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct SessionOpts {
    /// Send the checkpoint to a fresh peer (step 3; optional for the sender, §5 amended).
    pub send_checkpoint: bool,
    /// Time with no frame out and no `Records` frame in before the vector is sent again
    /// (step 8). At least one second is used.
    pub recheck_after: Duration,
    /// Test seam: every frame in resets the re-check timer, as before 2026-11-13 (a peer on
    /// an older build). Default `false`.
    #[cfg(test)]
    pub(crate) inbound_resets_recheck: bool,
}

impl Default for SessionOpts {
    fn default() -> SessionOpts {
        SessionOpts {
            send_checkpoint: true,
            recheck_after: RECHECK_AFTER,
            #[cfg(test)]
            inbound_resets_recheck: false,
        }
    }
}

impl SessionOpts {
    /// Whether the frame `msg` of the peer resets the re-check timer (step 8): a `Records`
    /// frame does (data flows, no re-check is due), any other frame does not.
    fn resets_recheck(&self, msg: &Msg) -> bool {
        let records = matches!(msg, Msg::Records { .. });
        #[cfg(test)]
        let records = records || self.inbound_resets_recheck;
        records
    }
}

/// Highest contiguous `seq` per author.
pub(crate) type Vector = BTreeMap<PeerId, u64>;

/// An item of the writer's queue.
enum Out {
    Frame(Msg),
    /// Write nothing more: shut the write half down and end.
    Close,
}

/// Why the main loop ended.
enum End {
    /// The stream ended (`Closed`): the session result is its outcome.
    Closed,
    /// An error; frames still queued are not sent.
    Fail(Error),
    /// The main loop queued its last frames and `Out::Close`. The writer sends them (for at
    /// most `NETWORK_WAIT`); then the session returns `Err` with the error, or `Ok` with its
    /// outcome when there is none (an incomplete `Done` exchange).
    Flush(Option<Error>),
}

impl End {
    fn from_err(e: Error) -> End {
        match e {
            Error::Transport(TransportError::Closed) => End::Closed,
            e => End::Fail(e),
        }
    }
}

fn protocol(why: &str) -> Error {
    Error::Protocol(why.into())
}

fn relay_only() -> Error {
    Error::Transport(TransportError::RelayOnly)
}

/// Runs one vault session (steps 1–8 above) after `Hello` was exchanged. Returns when the
/// stream ends, or right after a `Done` exchange that is not complete (it closes the stream
/// then). `Ok` with the outcome for a closed stream (also before completion) and for an
/// incomplete exchange; `Err` for any other end (a protocol, ingest or transport error, a
/// fork, a relayed path under `DirectOnly`, a silent peer while the own-author block lives).
/// Both ends run the same code.
///
/// `path` starts at `stream.path()` (read before the split) and is updated by the manager
/// from `TransportEvent::PathChanged` for this peer. With `DirectOnly`, a `Relayed` path ends
/// the session with `Err(Transport(RelayOnly))`: it is checked before each frame read and
/// write and watched while the session waits.
///
/// A write block (own-author rule) lives until the peer's `Done` passes the claim check, at
/// the latest until this returns. While it lives, the peer must send each frame within 30 s
/// (`Err(Transport(Timeout))`).
///
/// `observe` gets each `Observation` when the session makes it, on the session's task.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_session(
    core: &Core,
    stream: Box<dyn Stream>,
    vault: VaultId,
    policy: PathPolicy,
    path: watch::Receiver<PathKind>,
    opts: SessionOpts,
    on_complete: impl FnOnce() + Send,
    observe: impl Fn(Observation) + Send + Sync,
) -> Result<SessionOutcome> {
    // Subscribe before any store read. A local write publishes its records under the store
    // mutex, after its commit, so each record is in a later store read or in this channel.
    // A member change is sent after its commit, so it is in `open`'s read or in its channel.
    let local = core.local_writes();
    let member_changes = core.member_changes();
    let peer = stream.peer();
    let direct_only = policy == PathPolicy::DirectOnly;
    let (read_half, write_half) = tokio::io::split(stream);
    let (queue, queue_rx) = mpsc::unbounded_channel();
    let queued = Arc::new(AtomicUsize::new(0));
    let drained = Arc::new(Notify::new());
    let mut session = Session {
        core,
        vault,
        me: core.peer_id(),
        peer,
        opts,
        out: queue,
        queued: queued.clone(),
        drained: drained.clone(),
        pending_recheck: None,
        last_in: Instant::now(),
        local,
        member_changes,
        on_complete: Some(on_complete),
        observe,
        recheck_at: Instant::now(),
        got_members: false,
        got_vector: false,
        sent_done: None,
        peer_first: Vector::new(),
        got_done: false,
        own_sent: 0,
        own_block: None,
        outcome: SessionOutcome::default(),
    };
    session.touch();
    // The other end may stop first and close the stream before this side sees the path
    // change: under `DirectOnly`, a stream that ends on a relayed path is `RelayOnly`.
    let path_now = path.clone();
    let closed = || {
        if direct_only {
            check_path(&path_now)
        } else {
            Ok(())
        }
    };
    let ended: Result<()> = {
        let mut main = pin!(session.run(frames(read_half), path.clone(), direct_only));
        let mut writer = pin!(write_frames(
            write_half,
            queue_rx,
            path,
            direct_only,
            queued,
            drained
        ));
        tokio::select! {
            end = &mut main => match end {
                End::Closed => closed(),
                End::Fail(e) => Err(e),
                End::Flush(e) => {
                    // The main loop queued `Out::Close` after its last frame.
                    let _ = tokio::time::timeout(NETWORK_WAIT, writer).await;
                    e.map_or(Ok(()), Err)
                }
            },
            written = &mut writer => match written {
                // The queue ends only after the main loop ends.
                Ok(()) | Err(Error::Transport(TransportError::Closed)) => closed(),
                Err(e) => Err(e),
            },
        }
    };
    ended.map(|()| session.outcome)
}

/// The frames of `r`, read one after the other. The read in progress lives in the stream's
/// state, so dropping a `next()` future does not lose part of a frame.
fn frames<R>(r: R) -> impl futures::Stream<Item = Result<Msg>> + Send + Unpin
where
    R: AsyncRead + Send + Unpin,
{
    Box::pin(futures::stream::unfold(r, |mut r| async move {
        let msg = wire::read_msg(&mut r).await;
        Some((msg, r))
    }))
}

/// Writes the queued frames in order until `Out::Close` (then shuts the write half down) or
/// a write error. `queued` counts the frames not written yet; `drained` is signalled when it
/// reaches 0.
async fn write_frames<W>(
    mut w: W,
    mut queue: mpsc::UnboundedReceiver<Out>,
    mut path: watch::Receiver<PathKind>,
    direct_only: bool,
    queued: Arc<AtomicUsize>,
    drained: Arc<Notify>,
) -> Result<()>
where
    W: AsyncWrite + Send + Unpin,
{
    while let Some(Out::Frame(msg)) = queue.recv().await {
        if direct_only {
            check_path(&path)?;
            tokio::select! {
                written = wire::write_msg(&mut w, &msg) => written?,
                () = relayed(&mut path) => return Err(relay_only()),
            }
        } else {
            wire::write_msg(&mut w, &msg).await?;
        }
        if queued.fetch_sub(1, Ordering::SeqCst) == 1 {
            drained.notify_one();
        }
    }
    // Best effort: the peer also sees the end when the session drops the stream.
    let _ = w.shutdown().await;
    Ok(())
}

fn check_path(path: &watch::Receiver<PathKind>) -> Result<()> {
    if *path.borrow() == PathKind::Relayed {
        return Err(relay_only());
    }
    Ok(())
}

/// Completes when the path becomes `Relayed`. Never completes once the manager drops the
/// sender (no more path changes).
async fn relayed(path: &mut watch::Receiver<PathKind>) {
    loop {
        if path.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *path.borrow() == PathKind::Relayed {
            return;
        }
    }
}

/// Strictly ascending peer ids (the wire form of a vector), else `Protocol`.
fn parse_vector(pairs: Vec<(PeerId, u64)>) -> Result<Vector> {
    if !pairs.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err(protocol("vector not in strictly ascending peer id order"));
    }
    Ok(pairs.into_iter().collect())
}

fn to_wire(v: &Vector) -> Vec<(PeerId, u64)> {
    v.iter().map(|(a, m)| (*a, *m)).collect()
}

/// Caps the mark of each forked author at `fork_seq - 1`; a forked author with `fork_seq <= 1`
/// (an empty prefix) is removed. Marks of other authors stay (SQ40).
fn cap_forked(v: &mut Vector, forked: &BTreeMap<PeerId, u64>) {
    for (author, &fork_seq) in forked {
        if fork_seq <= 1 {
            v.remove(author);
        } else if let Some(mark) = v.get_mut(author) {
            *mark = (*mark).min(fork_seq - 1);
        }
    }
}

/// The own vector of `vault` as a session sends it, and the number of malformed authors
/// `Store::version_vector` skipped: forked authors capped at their fork seq - 1 (`cap_forked`,
/// SQ40). Zero marks stay for the authors it does not remove: such an author still has
/// out-of-order records to backfill. `Node::own_vector` reads it here too.
pub(crate) fn capped_vector(store: &Store, vault: VaultId) -> Result<(Vector, usize)> {
    let (mut vector, malformed) = store.version_vector(vault)?;
    cap_forked(&mut vector, &store.forked_authors(vault)?);
    Ok((vector, malformed))
}

/// Without the `skip` authors and the zero marks (a zero mark and no mark are the same).
fn comparable(v: &Vector, skip: &BTreeSet<PeerId>) -> Vector {
    v.iter()
        .filter(|(a, m)| **m > 0 && !skip.contains(a))
        .map(|(a, m)| (*a, *m))
        .collect()
}

fn pointwise_max(a: &Vector, b: &Vector) -> Vector {
    let mut out = a.clone();
    for (author, mark) in b {
        let m = out.entry(*author).or_default();
        *m = (*m).max(*mark);
    }
    out
}

/// A fresh peer (step 3) holds at most the one record a join installs (its `VaultMeta`), so
/// its marks sum to at most 1. A literal empty vector never occurs after `install_vault`.
fn is_fresh(peer: &Vector) -> bool {
    peer.values()
        .try_fold(0u64, |sum, m| sum.checked_add(*m))
        .is_some_and(|sum| sum <= 1)
}

/// What processing one frame asks of the main loop.
enum Flow {
    Go,
    /// End once the queued frames are sent: with this error, or (`None`) with the outcome.
    FlushThenEnd(Option<Error>),
}

/// The state of one session. Store reads take the store mutex for one call each; no store
/// guard lives across an `.await` or across a call into the core.
struct Session<'a, F, O> {
    core: &'a Core,
    vault: VaultId,
    me: PeerId,
    /// The device at the other end (`Stream::peer`).
    peer: PeerId,
    opts: SessionOpts,
    out: mpsc::UnboundedSender<Out>,
    /// Frames in the outbound queue or being written (the writer counts them down).
    queued: Arc<AtomicUsize>,
    /// Signalled by the writer when `queued` reaches 0.
    drained: Arc<Notify>,
    /// A re-check vector that came while frames were queued. It is answered when the queue
    /// is empty, and a later one replaces it: at most one re-check backfill is queued.
    pending_recheck: Option<Vector>,
    /// When the last frame of the peer came (the own-author wait counts from it).
    last_in: Instant,
    local: broadcast::Receiver<LocalWrite>,
    /// The vaults whose member set changed on this device (`Core::member_changes`).
    member_changes: broadcast::Receiver<VaultId>,
    on_complete: Option<F>,
    /// The sync health callback (`Observation`).
    observe: O,
    /// When step 8 sends the vector again.
    recheck_at: Instant,
    got_members: bool,
    /// The peer's first vector arrived (steps 3 to 5 ran).
    got_vector: bool,
    /// The vector of the `Done` this side sent.
    sent_done: Option<Vector>,
    /// The peer's first vector, forked authors capped (`on_done` reads it).
    peer_first: Vector,
    got_done: bool,
    /// The highest own `seq` sent in a checkpoint or backfill. A local write at or below it
    /// existed at that read and was sent then, so it is not pushed again.
    own_sent: u64,
    /// Own-author rule (SQ34): held from the moment it applies until the peer's `Done`
    /// passes the claim check, at the latest until `run_session` returns.
    own_block: Option<WriteBlock>,
    outcome: SessionOutcome,
}

impl<F: FnOnce() + Send, O: Fn(Observation) + Send + Sync> Session<'_, F, O> {
    async fn run(
        &mut self,
        mut frames: impl futures::Stream<Item = Result<Msg>> + Unpin,
        mut path: watch::Receiver<PathKind>,
        direct_only: bool,
    ) -> End {
        if let Err(e) = self.open() {
            return End::from_err(e);
        }
        let (mut local_open, mut members_open) = (true, true);
        let drained = self.drained.clone();
        loop {
            if direct_only && let Err(e) = check_path(&path) {
                return End::Fail(e);
            }
            let step = tokio::select! {
                frame = frames.next() => match frame {
                    Some(Ok(msg)) => {
                        self.last_in = Instant::now();
                        if self.opts.resets_recheck(&msg) {
                            self.touch();
                        }
                        self.on_frame(msg)
                    }
                    Some(Err(e)) => Err(e),
                    None => Err(Error::Transport(TransportError::Closed)),
                },
                write = self.local.recv(), if local_open => match write {
                    Ok(write) => self.push_local(Some(write)).map(|()| Flow::Go),
                    // Records were lost from the channel: the step 8 path. The peer answers
                    // with its own vector, and this side backfills what it lacks.
                    Err(RecvError::Lagged(_)) => self.send_recheck().map(|()| Flow::Go),
                    Err(RecvError::Closed) => {
                        local_open = false;
                        Ok(Flow::Go)
                    }
                },
                change = self.member_changes.recv(), if members_open => match change {
                    Ok(vault) => self.on_member_change(vault == self.vault).map(|()| Flow::Go),
                    // Changes were lost: one of them may be of this vault.
                    Err(RecvError::Lagged(_)) => self.on_member_change(true).map(|()| Flow::Go),
                    Err(RecvError::Closed) => {
                        members_open = false;
                        Ok(Flow::Go)
                    }
                },
                () = relayed(&mut path), if direct_only => Err(relay_only()),
                () = drained.notified(), if self.pending_recheck.is_some() => {
                    self.answer_pending_recheck()
                }
                // While own writes are blocked, a silent peer must not keep them blocked.
                () = tokio::time::sleep_until(self.last_in + NETWORK_WAIT),
                    if self.own_block.is_some() =>
                {
                    Err(Error::Transport(TransportError::Timeout))
                }
                () = tokio::time::sleep_until(self.recheck_at) => {
                    self.send_recheck().map(|()| Flow::Go)
                }
            };
            match step {
                Ok(Flow::Go) => {}
                Ok(Flow::FlushThenEnd(e)) => {
                    let _ = self.out.send(Out::Close);
                    return End::Flush(e);
                }
                Err(e) => return End::from_err(e),
            }
        }
    }

    /// Steps 1 and 2: `Members`, then the own vector.
    fn open(&mut self) -> Result<()> {
        self.send_members()?;
        self.send_vector()
    }

    /// Step 7: the member set of a vault changed on this device (`this_vault`: maybe this
    /// one). The changes that wait in the channel are taken too, so a burst sends `Members`
    /// once.
    fn on_member_change(&mut self, this_vault: bool) -> Result<()> {
        let mut due = this_vault;
        loop {
            match self.member_changes.try_recv() {
                Ok(vault) => due |= vault == self.vault,
                Err(TryRecvError::Lagged(_)) => due = true,
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            }
        }
        if due {
            self.send_members()?;
        }
        Ok(())
    }

    fn on_frame(&mut self, msg: Msg) -> Result<Flow> {
        match msg {
            Msg::Members { records } => self.on_members(records)?,
            _ if !self.got_members => return Err(protocol("the first frame is not Members")),
            Msg::VersionVector { vector } => {
                let peer = parse_vector(vector)?;
                if !self.got_vector {
                    self.on_first_vector(peer)?;
                } else {
                    let peer = self.receive_recheck(peer)?;
                    if self.queued.load(Ordering::SeqCst) > 0 {
                        // Answered when the queue is empty (`answer_pending_recheck`).
                        self.pending_recheck = Some(peer);
                    } else {
                        self.pending_recheck = None;
                        self.on_recheck(peer)?;
                    }
                }
            }
            _ if !self.got_vector => {
                return Err(protocol("the second frame is not VersionVector"));
            }
            Msg::Records { items, checkpoint } => return self.on_records(items, checkpoint),
            Msg::Done { vector } => return self.on_done(parse_vector(vector)?),
            Msg::Forked { author, seq } => return Err(self.on_forked(author, seq)),
            Msg::Hello { .. }
            | Msg::JoinRequest { .. }
            | Msg::JoinAccepted { .. }
            | Msg::JoinRejected
            | Msg::JoinAck => return Err(protocol("unexpected message in a sync session")),
        }
        Ok(Flow::Go)
    }

    /// Step 1 on receipt. A later `Members` frame is ingested the same way.
    fn on_members(&mut self, records: Vec<ByteBuf>) -> Result<()> {
        let records = records
            .iter()
            .map(|b| MemberRecord::from_wire(b))
            .collect::<Result<Vec<_>>>()
            .map_err(|_| protocol("malformed member record"))?;
        self.core.ingest_members(self.vault, records)?;
        self.got_members = true;
        Ok(())
    }

    /// Steps 3 to 5, once, on the peer's first vector. Forked authors are capped in the
    /// peer's vector too (SQ40), so the backfill starts a forked author at
    /// `min(peer mark, s - 1) + 1`. The capped vector is observed (`PeerVector`), and
    /// `PeerHadAll` when it covers the own copy (`had_all_of_ours`).
    fn on_first_vector(&mut self, mut peer: Vector) -> Result<()> {
        let forked = self.forked()?;
        cap_forked(&mut peer, &forked);
        (self.observe)(Observation::PeerVector(peer.clone()));
        self.observe_had_all(&peer)?;
        self.got_vector = true;
        // A forked own author: the peer's capped mark says nothing about a restore.
        if !forked.contains_key(&self.me) {
            self.own_author_rule(&peer)?;
        }
        let mut sent = HashSet::new();
        if self.opts.send_checkpoint && is_fresh(&peer) {
            // Holds only records below a forked author's fork seq (`checkpoint_records`).
            let (records, undecodable) = self.core.checkpoint_records(self.vault)?;
            self.outcome.degraded |= undecodable > 0;
            sent.extend(records.iter().map(|r| (r.header.author, r.header.seq)));
            self.send_records(&records, true);
        }
        for batch in self.backfill(&peer, &sent)? {
            self.send_records(&batch, false);
        }
        // Step 5. The vector first, then the channel: every local write the vector holds was
        // published before the read (under the store mutex), so it goes out before `Done`.
        let own = self.vector()?;
        self.push_local(None)?;
        let done = comparable(
            &pointwise_max(&own, &peer),
            &forked.keys().copied().collect(),
        );
        self.send(Msg::Done {
            vector: to_wire(&done),
        });
        self.sent_done = Some(done);
        self.peer_first = peer;
        Ok(())
    }

    /// The own-author rule (§5 amended), on the peer's first vector: the peer holds more of
    /// this device's records than it does (a restore). The write block comes first, then the
    /// mark is read again and decides: a write that passed its block check before the guard
    /// holds the store mutex until it commits, so the read after the guard is a barrier and
    /// no own write starts after it. The peer sends this device's own records first
    /// (`backfill` puts the receiver's author first). The guard lives until the peer's `Done`
    /// passes the claim check (`on_done`). A write that committed before the guard and took a
    /// `seq` the peer holds shows up as a fork of this device.
    fn own_author_rule(&mut self, peer: &Vector) -> Result<()> {
        let theirs = peer.get(&self.me).copied().unwrap_or(0);
        if theirs <= self.own_mark()? {
            return Ok(());
        }
        let block = self.core.block_writes(self.vault);
        if theirs > self.own_mark()? {
            self.own_block = Some(block);
        }
        Ok(())
    }

    /// Step 4 (and the answer to a re-check): for every author this side holds, the records
    /// from the peer's mark + 1 in `seq` order, the peer's own author first, one batch per
    /// author that has any. A forked author's records stop below its fork seq (SQ40); one
    /// with an empty prefix is not in the own vector, so it is not visited. `skip` holds the
    /// records the checkpoint just sent.
    fn backfill(
        &mut self,
        peer: &Vector,
        skip: &HashSet<(PeerId, u64)>,
    ) -> Result<Vec<Vec<Record>>> {
        let forked = self.forked()?;
        let mut authors: Vec<PeerId> = self.vector()?.into_keys().collect();
        // Stable: the peer, then the others in peer id order.
        authors.sort_by_key(|a| *a != self.peer);
        let mut batches = Vec::new();
        for author in authors {
            let from = peer.get(&author).map_or(1, |m| m.saturating_add(1));
            let fork_seq = forked.get(&author).copied();
            // Nothing below the fork seq is left to send: do not read the rest.
            if from > MAX_SEQ || fork_seq.is_some_and(|s| from >= s) {
                continue;
            }
            let (records, undecodable) =
                self.core.store().records_from(self.vault, author, from)?;
            self.outcome.degraded |= undecodable > 0;
            let records: Vec<Record> = records
                .into_iter()
                .filter(|r| fork_seq.is_none_or(|s| r.header.seq < s))
                .filter(|r| !skip.contains(&(r.header.author, r.header.seq)))
                .collect();
            if !records.is_empty() {
                batches.push(records);
            }
        }
        Ok(batches)
    }

    /// Step 8 on receipt of a re-check vector, before its answer (`on_recheck`) is scheduled.
    /// Forked authors are capped in the peer's vector as in `on_first_vector` (SQ40). A vector
    /// that claims more of this device's records than it holds is a protocol error here: the
    /// write block belongs to the first exchange, and the next session applies the own-author
    /// rule. A forked own author skips the claim check.
    ///
    /// Then the vector is observed (`PeerVector`), `ReceivedAll` too when it names no record
    /// this side lacks, and `PeerHadAll` when it covers the own copy (`had_all_of_ours`). So
    /// every re-check vector is observed when it comes, also one that waits for an empty queue
    /// and one that a later vector replaces before that.
    fn receive_recheck(&mut self, mut peer: Vector) -> Result<Vector> {
        let forked = self.forked()?;
        cap_forked(&mut peer, &forked);
        if !forked.contains_key(&self.me)
            && peer.get(&self.me).copied().unwrap_or(0) > self.own_mark()?
        {
            return Err(protocol(
                "a re-check vector claims records of this device that it does not hold",
            ));
        }
        (self.observe)(Observation::PeerVector(peer.clone()));
        if covers(&self.vector()?, &peer) {
            (self.observe)(Observation::ReceivedAll);
        }
        self.observe_had_all(&peer)?;
        Ok(peer)
    }

    /// Step 8, the answer to a re-check vector that `receive_recheck` took: backfill what the
    /// peer lacks, and send the own vector when the peer holds what this side lacks (`ask`),
    /// so the peer backfills it. The backfill goes first, so the peer has it when it reads the
    /// vector and does not answer again. An answer that sends anything starts with `Members`:
    /// the backfill may hold records of an author the peer does not know as a member yet.
    ///
    /// Forked authors are capped again (a fork may be found while the vector waits for an
    /// empty queue), so `ask` compares capped marks: a peer that holds more of a forked author
    /// than the prefix does not make this side ask on every re-check (SQ40).
    fn on_recheck(&mut self, mut peer: Vector) -> Result<()> {
        cap_forked(&mut peer, &self.forked()?);
        let batches = self.backfill(&peer, &HashSet::new())?;
        let own = self.vector()?;
        let ask = !covers(&own, &peer);
        if batches.is_empty() && !ask {
            return Ok(());
        }
        self.send_members()?;
        for batch in batches {
            self.send_records(&batch, false);
        }
        if ask {
            self.send(Msg::VersionVector {
                vector: to_wire(&own),
            });
        }
        Ok(())
    }

    /// The writer emptied the queue: answer the re-check vector kept meanwhile. A stale
    /// signal (the queue filled again) waits for the next one.
    fn answer_pending_recheck(&mut self) -> Result<Flow> {
        if self.queued.load(Ordering::SeqCst) == 0
            && let Some(peer) = self.pending_recheck.take()
        {
            self.on_recheck(peer)?;
        }
        Ok(Flow::Go)
    }

    /// Ingests a `Records` frame. Records of a forked author at or above its fork seq are
    /// dropped first (SQ40): ingest refuses a whole batch that holds one. Its records below
    /// the fork seq are ingested; one that conflicts with a held record lowers the fork seq.
    /// A fork found now is reported to the peer (`Forked`, then close, SQ28); ingest has
    /// marked the author and sent `ForkDetected`.
    fn on_records(&mut self, items: Vec<ByteBuf>, checkpoint: bool) -> Result<Flow> {
        let mut records = items
            .iter()
            .map(|b| Record::from_wire(b))
            .collect::<Result<Vec<_>>>()
            .map_err(|_| protocol("malformed record"))?;
        let forked = self.forked()?;
        records.retain(|r| {
            forked
                .get(&r.header.author)
                .is_none_or(|&s| r.header.seq < s)
        });
        if records.is_empty() {
            return Ok(Flow::Go);
        }
        match self.core.ingest_records(self.vault, records, checkpoint) {
            Ok(report) => {
                self.outcome.degraded |= report.deferred.is_some();
                self.core.test_hook("session_ingested");
                Ok(Flow::Go)
            }
            Err(Error::Forked { author, seq }) => {
                self.send(Msg::Forked { author, seq });
                Ok(Flow::FlushThenEnd(Some(Error::Forked { author, seq })))
            }
            Err(e) => Err(e),
        }
    }

    /// Step 6. Every earlier frame of the peer is ingested by now (frames are processed in
    /// order). Complete when the peer's `Done`, this side's `Done` and this side's vector are
    /// equal, without forked authors (SQ23, SQ29) and without the authors the peer's `Done`
    /// omits (SQ40); the session then goes on. Otherwise it ends: both `Done`s are out, and
    /// the manager retries with backoff.
    ///
    /// A correct peer's `Done` holds every author of either vector unless it treats that
    /// author as forked, so an omission means "forked at the peer". Such an author is left
    /// out only when this side's `Done` mark for it is not above the peer's first vector:
    /// a device that does not know of the fork and holds only the prefix completes, and one
    /// that holds the author's records at or above the fork seq does not (it stays
    /// "syncing").
    ///
    /// A complete exchange reports `ReceivedAll`, and no `PeerHadAll`: the peer's `Done` is the
    /// pointwise maximum of its own vector and this side's first vector (step 5), a promise of
    /// what it holds once this side's backfill reaches it, not proof that it did. A stream cut
    /// before the backfill arrives would leave a false time. The next covering re-check vector
    /// records it.
    fn on_done(&mut self, peer_done: Vector) -> Result<Flow> {
        if self.got_done {
            return Err(protocol("a second Done"));
        }
        self.got_done = true;
        let sent = self
            .sent_done
            .clone()
            .ok_or_else(|| protocol("Done before the vector exchange"))?;
        let forked = self.forked()?;
        let own = self.vector()?;
        // Own-author rule: the peer backfilled before its Done, so it may not claim more of
        // this device's records than this device holds now.
        if !forked.contains_key(&self.me) {
            let claimed = peer_done.get(&self.me).copied().unwrap_or(0);
            if claimed > own.get(&self.me).copied().unwrap_or(0) {
                return Err(protocol(
                    "the peer claims records of this device that it did not send",
                ));
            }
        }
        // The peer sent every own record it claims: own writes are safe again.
        self.own_block = None;
        let omitted = sent.iter().filter(|(a, m)| {
            **m > 0
                && peer_done.get(a).copied().unwrap_or(0) == 0
                && **m <= self.peer_first.get(a).copied().unwrap_or(0)
        });
        let skip: BTreeSet<PeerId> = forked
            .keys()
            .copied()
            .chain(omitted.map(|(a, _)| *a))
            .collect();
        let sent = comparable(&sent, &skip);
        let complete = comparable(&peer_done, &skip) == sent && sent == comparable(&own, &skip);
        if complete {
            self.outcome.complete = true;
            // Before `on_complete`: a status of `InSync` shows with the time already kept.
            (self.observe)(Observation::ReceivedAll);
            if let Some(on_complete) = self.on_complete.take() {
                on_complete();
            }
        }
        self.core.test_hook("session_settled");
        Ok(if complete {
            Flow::Go
        } else {
            Flow::FlushThenEnd(None)
        })
    }

    /// A received `Forked`: mark the author here too (records already held stay; the lowest
    /// `seq` is kept), tell the UI, and end the session; the peer closes the stream after
    /// this frame. The frame carries no proof (SQ41): an author that is not a valid member of
    /// the vault, or a `seq` outside `1..=i64::MAX`, is a protocol error, and nothing is
    /// marked or announced then.
    fn on_forked(&mut self, author: PeerId, seq: u64) -> Error {
        let vault = self.vault;
        if let Err(e) = self.mark_forked_by_peer(author, seq) {
            return e;
        }
        self.core
            .broadcast(CoreEvent::ForkDetected { vault, author });
        Error::Forked { author, seq }
    }

    /// The validity check and the mark of `on_forked`, under one hold of the store mutex.
    fn mark_forked_by_peer(&self, author: PeerId, seq: u64) -> Result<()> {
        let vault = self.vault;
        let mut store = self.core.store();
        let genesis = store.vault_genesis(vault)?.ok_or(Error::NotFound)?;
        if !valid_peers(vault, &genesis, &store.members(vault)?.0).contains(&author) {
            return Err(protocol("Forked for an author that is not a valid member"));
        }
        if seq == 0 || seq > MAX_SEQ {
            return Err(protocol("Forked with a seq outside 1..=i64::MAX"));
        }
        store.tx(|tx| Store::mark_forked(tx, vault, author, seq))
    }

    /// Step 7: pushes the local writes of this vault that wait in the channel, `first` too.
    /// A lag sends the vector instead (the step 8 path).
    fn push_local(&mut self, first: Option<LocalWrite>) -> Result<()> {
        let mut batch = Vec::new();
        let mut lagged = false;
        let mut next = first;
        loop {
            if let Some((vault, record)) = next.take()
                && vault == self.vault
                && !(record.header.author == self.me && record.header.seq <= self.own_sent)
            {
                batch.push(record);
            }
            match self.local.try_recv() {
                Ok(write) => next = Some(write),
                Err(TryRecvError::Lagged(_)) => lagged = true,
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            }
        }
        // Own pushes of a forked own author stay suppressed (SQ40).
        if !batch.is_empty() && !self.forked()?.contains_key(&self.me) {
            self.send_records(&batch, false);
        }
        if lagged {
            self.send_recheck()?;
        }
        Ok(())
    }

    fn send_records(&mut self, records: &[Record], checkpoint: bool) {
        for r in records.iter().filter(|r| r.header.author == self.me) {
            self.own_sent = self.own_sent.max(r.header.seq);
        }
        for frame in wire::pack_records(records, checkpoint) {
            self.send(frame);
        }
    }

    /// Every member record of the vault this device holds (step 1, and again on a member
    /// change and before a re-check).
    fn send_members(&mut self) -> Result<()> {
        let (members, skipped) = self.core.store().members(self.vault)?;
        self.outcome.degraded |= skipped > 0;
        let records = members.iter().map(|m| ByteBuf::from(m.to_wire())).collect();
        self.send(Msg::Members { records });
        Ok(())
    }

    fn send_vector(&mut self) -> Result<()> {
        let vector = to_wire(&self.vector()?);
        self.send(Msg::VersionVector { vector });
        Ok(())
    }

    /// A re-check (step 8, or a lagged local-write channel): `Members`, then the own vector.
    fn send_recheck(&mut self) -> Result<()> {
        self.send_members()?;
        self.send_vector()
    }

    /// Queues a frame for the writer and counts it in `queued`. The writer lives until the
    /// main loop ends, so the queue never refuses.
    fn send(&mut self, msg: Msg) {
        self.queued.fetch_add(1, Ordering::SeqCst);
        let _ = self.out.send(Out::Frame(msg));
        self.touch();
    }

    /// A frame went out, or a `Records` frame came in (`SessionOpts::resets_recheck`): step 8
    /// waits `recheck_after` from now.
    fn touch(&mut self) {
        self.recheck_at = Instant::now() + self.opts.recheck_after.max(MIN_RECHECK);
    }

    /// The own vector (`capped_vector`).
    fn vector(&mut self) -> Result<Vector> {
        let (vector, malformed) = capped_vector(&self.core.store(), self.vault)?;
        self.outcome.degraded |= malformed > 0;
        Ok(vector)
    }

    /// The time for `Observation::PeerHadAll`: `Some` when `peer` covers the own vector and
    /// the own copy is complete (no gap, no damaged author value, as `Node::own_vector`) and
    /// has no forked author. The own vector caps a forked author, and sync does not send its
    /// records at and above the fork (SQ40), so a covering vector says nothing of them.
    ///
    /// The clock first, then the snapshot (marks, completeness and forked authors under one
    /// store guard), then the compare (design §3.2). A record written after the clock read is
    /// in the snapshot or after it, so the claim "at `at` the peer covered every record this
    /// device held at `at`" holds: in the other order a record written between the snapshot
    /// and the clock read would be held at `at` and not compared. The clock read is a call
    /// into the core, so it also cannot come under the store guard.
    fn had_all_of_ours(&mut self, peer: &Vector) -> Result<Option<u64>> {
        let at = self.core.now_ms();
        self.core.test_hook("own_snapshot");
        let store = self.core.store();
        let (own, malformed) = capped_vector(&store, self.vault)?;
        let complete = malformed == 0 && !store.has_gaps(self.vault)?;
        let forked = !store.forked_authors(self.vault)?.is_empty();
        drop(store);
        self.outcome.degraded |= malformed > 0;
        Ok((complete && !forked && covers(peer, &own)).then_some(at))
    }

    /// Observes `PeerHadAll` when `peer` covers the own copy (`had_all_of_ours`).
    fn observe_had_all(&mut self, peer: &Vector) -> Result<()> {
        if let Some(at) = self.had_all_of_ours(peer)? {
            (self.observe)(Observation::PeerHadAll { at });
        }
        Ok(())
    }

    fn forked(&self) -> Result<BTreeMap<PeerId, u64>> {
        self.core.store().forked_authors(self.vault)
    }

    fn own_mark(&self) -> Result<u64> {
        self.core.store().contiguous_mark(self.vault, self.me)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::future::Future;
    use std::io;
    use std::path::Path;
    use std::pin::{Pin, pin};
    use std::sync::atomic::AtomicU64;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::task::{Context, Poll, Waker, ready};

    use serde_bytes::ByteBuf;
    use tempfile::TempDir;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::sync::Notify;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::core::{CoreEvent, DEVICE_IDENTITY};
    use crate::hlc::Hlc;
    use crate::identity::DeviceIdentity;
    use crate::keystore::{KeyStore, MemoryKeyStore};
    use crate::members::{MemberRecord, Role};
    use crate::model::{Entry, EntryBody, Login};
    use crate::record::Record;
    use crate::testutil::{
        PAIRED_PASSWORD, TEST_NOW_MS, add_peer_member, core_in, foreign_record, identity_n,
        insert_foreign_record, install_from, open_in, padded_entry, paired_cores, reopen,
        second_member, vault_key,
    };
    use crate::transport::mem::MemNetwork;
    use crate::transport::{Transport, TransportError, io_error};
    use crate::wire::{self, Msg};
    use crate::{EntryId, FolderFilter, PeerId, VaultKey, codec, failpoint};

    /// Bound on every wait, so a broken session fails a test instead of hanging it.
    const WAIT: Duration = Duration::from_secs(30);

    // --- fixtures ---

    fn dirs<const N: usize>() -> [TempDir; N] {
        std::array::from_fn(|_| tempfile::tempdir().unwrap())
    }

    fn login(title: &str) -> Entry {
        Entry::new(EntryBody::Login(Login {
            title: title.into(),
            username: "user".into(),
            password: "pw".into(),
            urls: vec![],
            totp_secret: None,
            notes: String::new(),
        }))
    }

    fn titled(e: &Entry, title: &str) -> Entry {
        let mut e = e.clone();
        let EntryBody::Login(b) = &mut e.body else {
            panic!("not a login");
        };
        b.title = title.into();
        e
    }

    fn hlc(counter: u32) -> Hlc {
        Hlc {
            wall_ms: TEST_NOW_MS,
            counter,
        }
    }

    /// The memory key store `core` was opened with, to reopen it after a restore.
    fn keystore_of(core: &Core) -> MemoryKeyStore {
        match core.keystore() {
            KeyStore::Memory(m) => m.clone(),
            #[allow(unreachable_patterns)]
            _ => panic!("test cores use the memory key store"),
        }
    }

    /// Every live entry of every vault `core` can read, by id.
    fn state(core: &Core) -> BTreeMap<EntryId, Entry> {
        let mut out = BTreeMap::new();
        for v in core.vault().list().unwrap() {
            for s in core.entry().list(v.id, FolderFilter::All).unwrap() {
                out.insert(s.id, core.entry().get(v.id, s.id).unwrap());
            }
        }
        out
    }

    /// Rows beyond the first per `(vault, author, seq)`, over `records_from` of every author in
    /// `version_vector` (records and quarantine). The UNIQUE constraint keeps it at 0.
    fn dup_count(core: &Core) -> usize {
        let store = core.store();
        let mut dups = 0;
        for vault in store.vault_ids().unwrap() {
            let (vector, _) = store.version_vector(vault).unwrap();
            for author in vector.keys() {
                let (recs, _) = store.records_from(vault, *author, 1).unwrap();
                let seqs: BTreeSet<u64> = recs.iter().map(|r| r.header.seq).collect();
                dups += recs.len() - seqs.len();
            }
        }
        dups
    }

    fn marks(core: &Core, vault: VaultId) -> BTreeMap<PeerId, u64> {
        core.store().version_vector(vault).unwrap().0
    }

    fn mark(core: &Core, vault: VaultId, author: PeerId) -> u64 {
        core.store().contiguous_mark(vault, author).unwrap()
    }

    /// The one vault both cores hold (works while locked).
    fn shared_vault(a: &Core, b: &Core) -> VaultId {
        let theirs: BTreeSet<VaultId> = b.store().vault_ids().unwrap().into_iter().collect();
        let shared: Vec<VaultId> = a
            .store()
            .vault_ids()
            .unwrap()
            .into_iter()
            .filter(|v| theirs.contains(v))
            .collect();
        assert_eq!(shared.len(), 1, "the cores share one vault");
        shared[0]
    }

    /// `paired_cores`, with the handle of A's manual clock.
    fn paired_cores_with_clock(
        dir_a: &Path,
        dir_b: &Path,
    ) -> (Core, Core, VaultId, Arc<AtomicU64>) {
        let (a, _, clock) = core_in(dir_a);
        let (b, _, _) = core_in(dir_b);
        for core in [&a, &b] {
            core.setup(PAIRED_PASSWORD).unwrap();
        }
        let vault = a.vault().create("paired vault").unwrap();
        add_peer_member(&a, &b, vault);
        install_from(&a, &b, vault).unwrap();
        (a, b, vault, clock)
    }

    /// An identity whose peer id sorts below `peer`: a fixed one if one does, else a random
    /// one (`peer` is random too, and sorts below all 255 fixed ids once in 256 runs).
    fn identity_below(peer: PeerId) -> DeviceIdentity {
        (1..=255u8)
            .map(identity_n)
            .chain(std::iter::repeat_with(DeviceIdentity::generate).take(1_000_000))
            .find(|i| i.peer_id() < peer)
            .expect("an identity sorts below")
    }

    /// Lists `member` as a full member of `vault` on `core`, signed by `signer`.
    fn add_member(core: &Core, vault: VaultId, member: &DeviceIdentity, signer: &Core) {
        let record = MemberRecord::sign(
            vault,
            member.peer_id(),
            member.enc_public(),
            Role::Full,
            signer.peek_stamp().unwrap(),
            signer.identity(),
        );
        assert_eq!(core.ingest_members(vault, vec![record]).unwrap(), 1);
    }

    // --- one stream with a session on each end ---

    /// The test's handle on one stream end: the frames this end wrote, frames to drop, and a
    /// switch that closes the end (reads and writes fail `Closed`).
    #[derive(Default)]
    struct Tap {
        state: Mutex<TapState>,
    }

    #[derive(Default)]
    struct TapState {
        closed: bool,
        drop_frames: usize,
        dropped: usize,
        /// The time each frame of this end waits before it goes to the peer (`slow_down`).
        delay: Duration,
        written: Vec<Msg>,
        wakers: Vec<Waker>,
    }

    impl Tap {
        fn state(&self) -> std::sync::MutexGuard<'_, TapState> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn close(&self) {
            let wakers = {
                let mut s = self.state();
                s.closed = true;
                std::mem::take(&mut s.wakers)
            };
            wakers.into_iter().for_each(Waker::wake);
        }

        /// The next frame this end writes never reaches the peer.
        fn drop_next_frame(&self) {
            self.state().drop_frames += 1;
        }

        fn dropped(&self) -> usize {
            self.state().dropped
        }

        /// A slow link: from now on each frame this end writes waits `delay` before it goes to
        /// the peer, so the peer gets one frame per `delay`. The frame counts as written
        /// (`written`) when the wait starts.
        fn slow_down(&self, delay: Duration) {
            self.state().delay = delay;
        }

        fn written(&self) -> Vec<Msg> {
            self.state().written.clone()
        }

        /// Fails once closed; else keeps the waker of `cx`, so `close` wakes the task.
        fn gate(&self, cx: &Context<'_>) -> io::Result<()> {
            let mut s = self.state();
            if s.closed {
                return Err(io_error(TransportError::Closed));
            }
            if !s.wakers.iter().any(|w| w.will_wake(cx.waker())) {
                s.wakers.push(cx.waker().clone());
            }
            Ok(())
        }
    }

    /// A stream end behind a `Tap`. Writes are buffered and cut into frames at flush (a
    /// session flushes after each frame), so a frame can be recorded or dropped whole.
    struct TapStream {
        inner: Box<dyn Stream>,
        tap: Arc<Tap>,
        pending: Vec<u8>,
        outgoing: Vec<u8>,
        /// The wait of the frame in `outgoing` (`Tap::slow_down`), until it is written.
        wait: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl TapStream {
        fn take_frames(&mut self) {
            while self.pending.len() >= 4 {
                let len = u32::from_le_bytes(self.pending[..4].try_into().unwrap()) as usize;
                if self.pending.len() < 4 + len {
                    return;
                }
                let frame: Vec<u8> = self.pending.drain(..4 + len).collect();
                let mut s = self.tap.state();
                if s.drop_frames > 0 {
                    s.drop_frames -= 1;
                    s.dropped += 1;
                    continue;
                }
                s.written.push(
                    codec::from_canonical(&frame[4..]).expect("a session writes valid frames"),
                );
                drop(s);
                self.outgoing.extend_from_slice(&frame);
            }
        }
    }

    impl AsyncRead for TapStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.tap.gate(cx)?;
            Pin::new(&mut this.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TapStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            this.tap.gate(cx)?;
            this.pending.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.tap.gate(cx)?;
            this.take_frames();
            let delay = this.tap.state().delay;
            if !this.outgoing.is_empty() && !delay.is_zero() {
                let wait = this
                    .wait
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(delay)));
                ready!(wait.as_mut().poll(cx));
            }
            while !this.outgoing.is_empty() {
                let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.outgoing))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                this.outgoing.drain(..n);
            }
            this.wait = None;
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.as_mut().poll_flush(cx))?;
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    impl Stream for TapStream {
        fn peer(&self) -> PeerId {
            self.inner.peer()
        }

        fn path(&self) -> PathKind {
            self.inner.path()
        }

        fn export_keying_material(
            &self,
            label: &str,
            context: &[u8],
            out: &mut [u8],
        ) -> crate::TResult<()> {
            self.inner.export_keying_material(label, context, out)
        }
    }

    async fn bounded<T>(what: &str, f: impl Future<Output = T>) -> T {
        tokio::time::timeout(WAIT, f)
            .await
            .unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    /// Yields until `cond` holds (the session tasks run in between).
    async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        for _ in 0..100_000 {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("timed out waiting until {what}");
    }

    /// Every `Observation` one session reported, in order.
    #[derive(Clone, Default)]
    struct Observed(Arc<Mutex<Vec<Observation>>>);

    impl Observed {
        fn push(&self, o: Observation) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(o);
        }

        fn all(&self) -> Vec<Observation> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// The `PeerVector` observations only.
        fn vectors(&self) -> Vec<Vector> {
            self.all()
                .into_iter()
                .filter_map(|o| match o {
                    Observation::PeerVector(v) => Some(v),
                    Observation::ReceivedAll | Observation::PeerHadAll { .. } => None,
                })
                .collect()
        }
    }

    /// One end of a test stream and its session task.
    struct Side {
        tap: Arc<Tap>,
        path: watch::Sender<PathKind>,
        complete: Arc<Notify>,
        settled: Arc<Notify>,
        observed: Observed,
        task: JoinHandle<Result<SessionOutcome>>,
    }

    /// Runs a session of `core` on `stream` in a task. `settled` fires when the session has
    /// processed the peer's `Done`, complete or not (test hook `session_settled`).
    fn spawn_side(
        core: &Core,
        stream: Box<dyn Stream>,
        vault: VaultId,
        policy: PathPolicy,
        opts: SessionOpts,
    ) -> Side {
        let tap = Arc::new(Tap::default());
        let (path, path_rx) = watch::channel(stream.path());
        let settled = Arc::new(Notify::new());
        let hook = settled.clone();
        core.set_test_hook("session_settled", move |_| hook.notify_one());
        let complete = Arc::new(Notify::new());
        let on_complete = complete.clone();
        let observed = Observed::default();
        let log = observed.clone();
        let stream: Box<dyn Stream> = Box::new(TapStream {
            inner: stream,
            tap: tap.clone(),
            pending: Vec::new(),
            outgoing: Vec::new(),
            wait: None,
        });
        let core = core.clone();
        let task = tokio::spawn(async move {
            run_session(
                &core,
                stream,
                vault,
                policy,
                path_rx,
                opts,
                move || on_complete.notify_one(),
                move |o| log.push(o),
            )
            .await
        });
        Side {
            tap,
            path,
            complete,
            settled,
            observed,
            task,
        }
    }

    #[derive(Clone, Copy)]
    struct Setup {
        /// The policy A dials with.
        dial: PathPolicy,
        /// The policy both sessions run with.
        policy: PathPolicy,
        a: SessionOpts,
        b: SessionOpts,
    }

    impl Default for Setup {
        fn default() -> Setup {
            Setup {
                dial: PathPolicy::AllowRelay,
                policy: PathPolicy::AllowRelay,
                a: SessionOpts::default(),
                b: SessionOpts::default(),
            }
        }
    }

    struct Pair {
        a: Side,
        b: Side,
    }

    /// One new stream from `a` to `b` on `net`, with a session on each end.
    async fn start(net: &MemNetwork, a: &Core, b: &Core, setup: Setup) -> Pair {
        let vault = shared_vault(a, b);
        let (ta, tb) = (net.transport(a.peer_id()), net.transport(b.peer_id()));
        let dialer = ta
            .connect(b.peer_id(), None, setup.dial)
            .await
            .expect("A dials B");
        let (from, accepted) = tb.accept().await.expect("B accepts");
        assert_eq!(from, a.peer_id());
        Pair {
            a: spawn_side(a, dialer, vault, setup.policy, setup.a),
            b: spawn_side(b, accepted, vault, setup.policy, setup.b),
        }
    }

    impl Pair {
        fn taps(&self) -> [Arc<Tap>; 2] {
            [self.a.tap.clone(), self.b.tap.clone()]
        }

        fn observed(&self) -> [Observed; 2] {
            [self.a.observed.clone(), self.b.observed.clone()]
        }

        async fn completed(&self) {
            bounded("both sessions complete", async {
                self.a.complete.notified().await;
                self.b.complete.notified().await;
            })
            .await
        }

        async fn settled(&self) {
            bounded("both sessions settle", async {
                self.a.settled.notified().await;
                self.b.settled.notified().await;
            })
            .await
        }

        async fn join(self) -> [Result<SessionOutcome>; 2] {
            bounded("both sessions end", async {
                [
                    self.a.task.await.expect("session A"),
                    self.b.task.await.expect("session B"),
                ]
            })
            .await
        }

        /// Closes both ends of the stream and waits for both sessions.
        async fn close(self) -> [Result<SessionOutcome>; 2] {
            self.a.tap.close();
            self.b.tap.close();
            self.join().await
        }

        /// Waits until both sessions have processed the peer's `Done` (then closes the stream)
        /// or both have ended, and returns their results.
        async fn finish(self) -> [Result<SessionOutcome>; 2] {
            let Pair { a, b } = self;
            let (tap_a, tap_b) = (a.tap, b.tap);
            let (settled_a, settled_b) = (a.settled, b.settled);
            let (task_a, task_b) = (a.task, b.task);
            let mut joined = pin!(async {
                [
                    task_a.await.expect("session A"),
                    task_b.await.expect("session B"),
                ]
            });
            bounded("the sessions settle or end", async {
                tokio::select! {
                    out = &mut joined => out,
                    () = async { settled_a.notified().await; settled_b.notified().await } => {
                        tap_a.close();
                        tap_b.close();
                        joined.await
                    }
                }
            })
            .await
        }
    }

    async fn sync_with(
        net: &MemNetwork,
        a: &Core,
        b: &Core,
        setup: Setup,
    ) -> Result<(SessionOutcome, SessionOutcome)> {
        let [oa, ob] = start(net, a, b, setup).await.finish().await;
        Ok((oa?, ob?))
    }

    /// One stream from `a` to `b` on `net`, `run_session` on both ends, joined. The stream is
    /// closed once both sessions processed the other's `Done`.
    async fn sync_once(
        net: &MemNetwork,
        a: &Core,
        b: &Core,
    ) -> Result<(SessionOutcome, SessionOutcome)> {
        sync_with(net, a, b, Setup::default()).await
    }

    // --- frames ---

    fn kind(m: &Msg) -> &'static str {
        match m {
            Msg::Hello { .. } => "Hello",
            Msg::Members { .. } => "Members",
            Msg::VersionVector { .. } => "VersionVector",
            Msg::Records { .. } => "Records",
            Msg::Done { .. } => "Done",
            Msg::JoinRequest { .. } => "JoinRequest",
            Msg::JoinAccepted { .. } => "JoinAccepted",
            Msg::JoinRejected => "JoinRejected",
            Msg::JoinAck => "JoinAck",
            Msg::Forked { .. } => "Forked",
        }
    }

    fn kinds(tap: &Tap) -> Vec<&'static str> {
        tap.written().iter().map(kind).collect()
    }

    /// The kinds of the frames `tap` wrote after its `Done`.
    fn kinds_after_done(tap: &Tap) -> Vec<&'static str> {
        let all = kinds(tap);
        let done = all.iter().position(|k| *k == "Done").expect("a Done frame");
        all[done + 1..].to_vec()
    }

    /// Every `VersionVector` in `kinds` has a `Members` frame between it and the frame of the
    /// same kind before it (or the start): the peer holds the member records first.
    fn assert_members_lead(kinds: &[&str]) {
        let mut members = false;
        for kind in kinds {
            match *kind {
                "Members" => members = true,
                "VersionVector" => {
                    assert!(
                        members,
                        "a VersionVector without Members before it: {kinds:?}"
                    );
                    members = false;
                }
                _ => {}
            }
        }
    }

    fn is_member(core: &Core, vault: VaultId, peer: PeerId) -> bool {
        core.vault()
            .members(vault)
            .unwrap()
            .iter()
            .any(|m| m.peer == peer)
    }

    fn ids(items: &[ByteBuf]) -> Vec<(PeerId, u64)> {
        items
            .iter()
            .map(|b| {
                let r = Record::from_wire(b).unwrap();
                (r.header.author, r.header.seq)
            })
            .collect()
    }

    /// `(checkpoint, [(author, seq)])` of each `Records` frame `tap` wrote, in order.
    fn records_frames(tap: &Tap) -> Vec<(bool, Vec<(PeerId, u64)>)> {
        tap.written()
            .iter()
            .filter_map(|m| match m {
                Msg::Records { items, checkpoint } => Some((*checkpoint, ids(items))),
                _ => None,
            })
            .collect()
    }

    fn members_of(core: &Core, vault: VaultId) -> Msg {
        let (members, _) = core.store().members(vault).unwrap();
        Msg::Members {
            records: members.iter().map(|m| ByteBuf::from(m.to_wire())).collect(),
        }
    }

    fn records_msg(recs: &[&Record]) -> Msg {
        Msg::Records {
            items: recs.iter().map(|r| ByteBuf::from(r.to_wire())).collect(),
            checkpoint: false,
        }
    }

    /// A hand-driven peer: one stream end the test reads and writes frame by frame.
    struct Raw(Box<dyn Stream>);

    impl Raw {
        async fn send(&mut self, m: Msg) {
            wire::write_msg(&mut self.0, &m)
                .await
                .expect("the raw peer writes");
        }

        async fn recv(&mut self) -> Result<Msg> {
            bounded("a frame", wire::read_msg(&mut self.0)).await
        }

        async fn recv_ok(&mut self) -> Msg {
            self.recv().await.expect("a frame from the session")
        }

        /// Reads the session's `Members` and `VersionVector`; returns the vector.
        async fn opening(&mut self) -> Vec<(PeerId, u64)> {
            assert!(matches!(self.recv_ok().await, Msg::Members { .. }));
            let Msg::VersionVector { vector } = self.recv_ok().await else {
                panic!("the second frame is not VersionVector");
            };
            vector
        }

        /// Reads frames until the stream ends: the frames and the error that ended it.
        async fn rest(&mut self) -> (Vec<Msg>, Error) {
            let mut frames = Vec::new();
            loop {
                match self.recv().await {
                    Ok(m) => frames.push(m),
                    Err(e) => return (frames, e),
                }
            }
        }
    }

    struct RawSession {
        raw: Raw,
        task: JoinHandle<Result<SessionOutcome>>,
        complete: Arc<Notify>,
        observed: Observed,
    }

    /// A session of `core` on one end of a new stream, a `Raw` peer with id `raw_id` on the
    /// other.
    async fn start_raw(
        net: &MemNetwork,
        raw_id: PeerId,
        core: &Core,
        vault: VaultId,
    ) -> RawSession {
        let (traw, tcore) = (net.transport(raw_id), net.transport(core.peer_id()));
        let raw = traw
            .connect(core.peer_id(), None, PathPolicy::AllowRelay)
            .await
            .expect("the raw peer dials");
        let (from, stream) = tcore.accept().await.expect("the core accepts");
        assert_eq!(from, raw_id);
        let side = spawn_side(
            core,
            stream,
            vault,
            PathPolicy::AllowRelay,
            SessionOpts::default(),
        );
        RawSession {
            raw: Raw(raw),
            task: side.task,
            complete: side.complete,
            observed: side.observed,
        }
    }

    // --- the session ---

    #[tokio::test]
    async fn version_vector_exchange_and_backfill_both_ways() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        for i in 0..3 {
            a.entry().save(vault, &login(&format!("a{i}"))).unwrap();
        }
        for i in 0..2 {
            b.entry().save(vault, &login(&format!("b{i}"))).unwrap();
        }
        let (oa, ob) = sync_once(&net, &a, &b).await.unwrap();
        assert!(oa.complete && ob.complete, "{oa:?} {ob:?}");
        assert!(!oa.degraded && !ob.degraded, "{oa:?} {ob:?}");
        assert_eq!(state(&a).len(), 5);
        assert_eq!(state(&a), state(&b));
        let want = BTreeMap::from([(a.peer_id(), 4), (b.peer_id(), 2)]);
        assert_eq!(marks(&a, vault), want);
        assert_eq!(marks(&b, vault), want);
        assert_eq!((dup_count(&a), dup_count(&b)), (0, 0));
    }

    #[tokio::test]
    async fn fresh_joiner_gets_checkpoint_then_backfill() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // A: seq 1 VaultMeta, 2..=4 three entries, 5 and 6 two edits of the first one.
        let first = login("first");
        a.entry().save(vault, &first).unwrap();
        a.entry().save(vault, &login("second")).unwrap();
        a.entry().save(vault, &login("third")).unwrap();
        a.entry().save(vault, &titled(&first, "first v2")).unwrap();
        a.entry().save(vault, &titled(&first, "first v3")).unwrap();
        // B holds only the VaultMeta record its install stored.
        assert_eq!(marks(&b, vault), BTreeMap::from([(a.peer_id(), 1)]));

        let pair = start(&net, &a, &b, Setup::default()).await;
        let [tap_a, tap_b] = pair.taps();
        let [oa, ob] = pair.finish().await;
        let (oa, ob) = (oa.unwrap(), ob.unwrap());
        assert!(oa.complete && ob.complete, "{oa:?} {ob:?}");

        // A sent the checkpoint (the highest record per entry) first, then the backfill of
        // the rest; B sent no records.
        let me = a.peer_id();
        let frames = records_frames(&tap_a);
        assert_eq!(frames.len(), 2, "{frames:?}");
        let (checkpoint, cp) = &frames[0];
        assert!(checkpoint);
        let cp: BTreeSet<(PeerId, u64)> = cp.iter().copied().collect();
        assert_eq!(cp, BTreeSet::from([(me, 1), (me, 3), (me, 4), (me, 6)]));
        assert_eq!(frames[1], (false, vec![(me, 2), (me, 5)]));
        assert!(records_frames(&tap_b).is_empty());
        assert_eq!(
            kinds(&tap_a),
            ["Members", "VersionVector", "Records", "Records", "Done"]
        );

        assert_eq!(state(&b).len(), 3);
        assert_eq!(state(&a), state(&b));
        assert_eq!(marks(&b, vault), marks(&a, vault));
        assert_eq!(mark(&b, vault, me), 6);
    }

    #[tokio::test]
    async fn interrupted_checkpoint_then_backfill_converges() {
        let [da, db] = dirs();
        let (a, b, _) = paired_cores(da.path(), db.path());
        let vault = shared_vault(&a, &b);
        let net = MemNetwork::new();
        // Ten records of about 4 KiB: one checkpoint frame of about 40 KiB.
        for _ in 0..10 {
            a.entry()
                .save(vault, &padded_entry(EntryId::random(), 4_000))
                .unwrap();
        }
        net.cut_after_bytes(a.peer_id(), b.peer_id(), 20_000); // session 1 dies mid-checkpoint
        let pair = start(&net, &a, &b, Setup::default()).await;
        let [tap_a, _] = pair.taps();
        let [_, ob] = pair.finish().await;
        // B, the receiver, never completes. A may: it holds every record, and B's Done can
        // reach it before the cut.
        if let Ok(ob) = ob {
            assert!(!ob.complete, "{ob:?}");
        }
        assert_eq!(kinds(&tap_a).last(), Some(&"Records"));
        assert!(records_frames(&tap_a)[0].0, "the cut hit the checkpoint");
        assert_ne!(state(&a), state(&b));

        let (oa, ob) = sync_once(&net, &a, &b).await.unwrap(); // session 2
        assert!(oa.complete && ob.complete, "{oa:?} {ob:?}");
        assert_eq!(state(&a), state(&b));
        assert_eq!(marks(&b, vault), marks(&a, vault));
        assert_eq!(dup_count(&b), 0);
    }

    #[tokio::test]
    async fn duplicate_delivery_is_idempotent() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        for i in 0..4 {
            a.entry().save(vault, &login(&format!("e{i}"))).unwrap();
        }
        // B holds A's seq 3 and 5 already (out of order): the session sends them again.
        let me = a.peer_id();
        let (held, _) = a.store().records_from(vault, me, 1).unwrap();
        insert_foreign_record(&b, vault, &held[2]);
        insert_foreign_record(&b, vault, &held[4]);
        assert_eq!(mark(&b, vault, me), 1);

        let pair = start(&net, &a, &b, Setup::default()).await;
        let [tap_a, _] = pair.taps();
        let [oa, ob] = pair.finish().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        let sent: Vec<(PeerId, u64)> = records_frames(&tap_a)
            .into_iter()
            .flat_map(|(_, ids)| ids)
            .collect();
        assert!(
            sent.contains(&(me, 3)) && sent.contains(&(me, 5)),
            "{sent:?}"
        );
        assert_eq!(state(&a), state(&b));
        assert_eq!(marks(&b, vault), marks(&a, vault));
        assert_eq!(dup_count(&b), 0);

        // A second session finds nothing to send and changes nothing.
        let before = state(&b);
        let (oa, ob) = sync_once(&net, &a, &b).await.unwrap();
        assert!(oa.complete && ob.complete);
        assert_eq!(state(&b), before);
        assert_eq!(dup_count(&b), 0);
    }

    #[tokio::test]
    async fn quarantined_record_is_forwarded_and_mark_advances() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // A holds D's seq 1, 2 and 4 in records and 3 in quarantine (sealed under a wrong key).
        let d = second_member(&a, vault);
        let vk = vault_key(&a, vault);
        let wrong = VaultKey::from_bytes([9; 32]);
        for seq in 1..=4u64 {
            let key = if seq == 3 { &wrong } else { &vk };
            let r = foreign_record(&d, vault, &login("d"), hlc(seq as u32), seq, None, key);
            insert_foreign_record(&a, vault, &r);
        }
        let quarantined = |c: &Core| -> Vec<(PeerId, u64)> {
            let q = c.store().quarantined(vault).unwrap();
            q.into_iter().map(|(p, s, _)| (p, s)).collect()
        };
        assert_eq!(quarantined(&a), [(d.peer_id(), 3)]);
        assert_eq!(mark(&a, vault, d.peer_id()), 4);
        assert_eq!(mark(&b, vault, d.peer_id()), 0);

        let (oa, ob) = sync_once(&net, &a, &b).await.unwrap();
        assert!(oa.complete && ob.complete, "{oa:?} {ob:?}");
        assert_eq!(mark(&b, vault, d.peer_id()), 4); // SQ11
        assert_eq!(quarantined(&b), [(d.peer_id(), 3)]);
        assert_eq!(state(&a), state(&b));
    }

    #[tokio::test]
    async fn out_of_order_records_do_not_advance_mark_until_gap_filled() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        for i in 0..3 {
            a.entry().save(vault, &login(&format!("e{i}"))).unwrap();
        }
        let me = a.peer_id();
        let (recs, _) = a.store().records_from(vault, me, 1).unwrap();
        // A hand-driven A sends seq 3 and 4 first, then 2.
        let mut s = start_raw(&net, me, &b, vault).await;
        assert_eq!(s.raw.opening().await, [(me, 1)]);
        s.raw.send(members_of(&a, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vec![(me, 4)],
            })
            .await;
        s.raw.send(records_msg(&[&recs[2], &recs[3]])).await;
        wait_until("B stores seq 3 and 4", || {
            b.store().records_from(vault, me, 3).unwrap().0.len() == 2
        })
        .await;
        assert_eq!(mark(&b, vault, me), 1);
        s.raw.send(records_msg(&[&recs[1]])).await;
        wait_until("the gap is filled", || mark(&b, vault, me) == 4).await;
        s.raw
            .send(Msg::Done {
                vector: vec![(me, 4)],
            })
            .await;
        bounded("B completes", s.complete.notified()).await;
        drop(s.raw);
        let ob = bounded("B ends", s.task).await.unwrap().unwrap();
        assert!(ob.complete && !ob.degraded, "{ob:?}");
        assert_eq!(state(&b), state(&a));
    }

    #[tokio::test]
    async fn concurrent_edits_converge_to_same_winner() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let x = login("x");
        a.entry().save(vault, &x).unwrap();
        sync_once(&net, &a, &b).await.unwrap();
        assert_eq!(b.entry().get(vault, x.entry_id).unwrap().body, x.body);
        // Both edit X offline.
        a.entry().save(vault, &titled(&x, "edit on a")).unwrap();
        b.entry().save(vault, &titled(&x, "edit on b")).unwrap();
        let (oa, ob) = sync_once(&net, &a, &b).await.unwrap();
        assert!(oa.complete && ob.complete);
        let (on_a, on_b) = (
            a.entry().get(vault, x.entry_id).unwrap(),
            b.entry().get(vault, x.entry_id).unwrap(),
        );
        assert_eq!(on_a, on_b);
        assert!([titled(&x, "edit on a").body, titled(&x, "edit on b").body].contains(&on_a.body));
        assert_eq!(state(&a), state(&b));
    }

    #[tokio::test]
    async fn live_push_after_done() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let pair = start(&net, &a, &b, Setup::default()).await;
        pair.completed().await;
        let id = a.entry().save(vault, &login("live")).unwrap();
        wait_until("B gets the push", || b.entry().get(vault, id).is_ok()).await;
        let [tap_a, _] = pair.taps();
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        // One Records frame after Done, with that record only: a push, no new exchange.
        assert_eq!(kinds_after_done(&tap_a), ["Records"]);
        let frames = records_frames(&tap_a);
        assert_eq!(frames.last().unwrap(), &(false, vec![(a.peer_id(), 2)]));
    }

    #[tokio::test]
    async fn lagged_local_writes_resend_version_vector() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let pair = start(&net, &a, &b, Setup::default()).await;
        pair.completed().await;
        // No await in this loop, so the session tasks do not run: more than EVENT_CAPACITY (64)
        // records wait in the local-write channel and the session's receiver lags.
        for i in 0..100 {
            a.entry().save(vault, &login(&format!("w{i}"))).unwrap();
        }
        let me = a.peer_id();
        wait_until("B has every write", || mark(&b, vault, me) == 101).await;
        let [tap_a, tap_b] = pair.taps();
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        assert_eq!(state(&a), state(&b));
        // A re-sent its vector after Done; B answered with its own and A backfilled.
        assert!(kinds_after_done(&tap_a).contains(&"VersionVector"));
        assert!(kinds_after_done(&tap_b).contains(&"VersionVector"));
        // Each of those vectors came after the member records of its side.
        assert_members_lead(&kinds_after_done(&tap_a));
        assert_members_lead(&kinds_after_done(&tap_b));
    }

    #[tokio::test]
    async fn receiver_converges_by_backfill_only_when_sender_skips_checkpoint() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let first = login("first");
        a.entry().save(vault, &first).unwrap();
        a.entry().save(vault, &login("second")).unwrap();
        a.entry().save(vault, &titled(&first, "first v2")).unwrap();
        let setup = Setup {
            a: SessionOpts {
                send_checkpoint: false,
                ..SessionOpts::default()
            },
            ..Setup::default()
        };
        let pair = start(&net, &a, &b, setup).await;
        let [tap_a, _] = pair.taps();
        let [oa, ob] = pair.finish().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        let me = a.peer_id();
        assert_eq!(
            records_frames(&tap_a),
            [(false, vec![(me, 2), (me, 3), (me, 4)])]
        );
        assert_eq!(state(&a), state(&b));
        assert_eq!(marks(&b, vault), marks(&a, vault));
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_after_five_idle_minutes_backfills_a_lost_push() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let pair = start(&net, &a, &b, Setup::default()).await;
        pair.completed().await;
        let [tap_a, tap_b] = pair.taps();
        tap_a.drop_next_frame(); // the next frame A writes is the push: it is lost
        let id = a.entry().save(vault, &login("lost")).unwrap();
        wait_until("A pushed", || tap_a.dropped() == 1).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(b.entry().get(vault, id).is_err(), "the push was lost");

        // After 5 idle minutes both sides send their vector again; A backfills the record.
        tokio::time::sleep(RECHECK_AFTER).await;
        assert!(b.entry().get(vault, id).is_ok());
        assert!(kinds_after_done(&tap_b).contains(&"VersionVector"));
        assert!(
            records_frames(&tap_a)
                .last()
                .unwrap()
                .1
                .contains(&(a.peer_id(), 2))
        );
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
    }

    // --- observations (sync health) ---

    #[tokio::test]
    async fn observe_reports_the_first_vector_and_the_completion() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        a.entry().save(vault, &login("from a")).unwrap();
        let (first_a, first_b) = (marks(&a, vault), marks(&b, vault));
        let pair = start(&net, &a, &b, Setup::default()).await;
        let [obs_a, obs_b] = pair.observed();
        pair.completed().await;
        // Each side saw the peer's first vector, then its own completion (reported before
        // `on_complete` runs). A's first vector covers B's records, so B also records that A
        // had all of them at receipt; B's first vector lacks A's record.
        assert_eq!(
            obs_a.all(),
            [Observation::PeerVector(first_b), Observation::ReceivedAll]
        );
        assert_eq!(
            obs_b.all(),
            [
                Observation::PeerVector(first_a),
                Observation::PeerHadAll { at: TEST_NOW_MS },
                Observation::ReceivedAll,
            ]
        );
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
    }

    #[tokio::test(start_paused = true)]
    async fn observe_reports_a_recheck_vector_and_received_all_when_nothing_is_missing() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // Only A re-checks: B's idle time is longer than this test.
        let setup = Setup {
            b: SessionOpts {
                recheck_after: Duration::from_secs(3_600),
                ..SessionOpts::default()
            },
            ..Setup::default()
        };
        let pair = start(&net, &a, &b, setup).await;
        let [obs_a, obs_b] = pair.observed();
        pair.completed().await;
        let [tap_a, _] = pair.taps();
        tap_a.drop_next_frame(); // the next frame A writes is the push: it is lost
        let id = a.entry().save(vault, &login("lost")).unwrap();
        wait_until("A pushed", || tap_a.dropped() == 1).await;
        let (held_a, held_b) = (marks(&a, vault), marks(&b, vault));
        assert_ne!(held_a, held_b, "B lacks the lost push");
        let (seen_a, seen_b) = (obs_a.all().len(), obs_b.all().len());

        // After 5 idle minutes A sends its vector again. It names the push B lacks: B asks
        // with its own vector, and reports no ReceivedAll (but PeerHadAll: A holds all of
        // B's records). B's vector names nothing that A lacks: A backfills the push and
        // reports the vector and ReceivedAll, and no PeerHadAll (B lacks the push).
        tokio::time::sleep(RECHECK_AFTER + Duration::from_secs(60)).await;
        assert!(b.entry().get(vault, id).is_ok(), "A backfilled the push");
        assert_eq!(
            obs_b.all()[seen_b..],
            [
                Observation::PeerVector(held_a),
                Observation::PeerHadAll { at: TEST_NOW_MS },
            ]
        );
        assert_eq!(
            obs_a.all()[seen_a..],
            [Observation::PeerVector(held_b), Observation::ReceivedAll]
        );
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
    }

    /// The `VersionVector` frames `tap` wrote after its `Done`.
    fn vectors_after_done(tap: &Tap) -> usize {
        kinds_after_done(tap)
            .iter()
            .filter(|k| **k == "VersionVector")
            .count()
    }

    #[tokio::test(start_paused = true)]
    async fn both_sides_receive_a_vector_in_an_idle_session() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // Both sides re-check after 5 idle minutes (the default).
        let pair = start(&net, &a, &b, Setup::default()).await;
        let [obs_a, obs_b] = pair.observed();
        pair.completed().await;
        // B's frame 10 s later is lost: B's timer counts from it, A's from the completion, so
        // A's fires first (as on a network, where the side that sent the last frame fires
        // first: the receiver saw that frame later). The frame holds the member records after
        // B added a member; B's re-check carries them to A.
        tokio::time::sleep(Duration::from_secs(10)).await;
        let [_, tap_b] = pair.taps();
        tap_b.drop_next_frame();
        add_member(&b, vault, &identity_n(7), &b);
        wait_until("B sent its member records", || tap_b.dropped() == 1).await;

        // In each cycle both sides send their vector, and the other side lacks nothing and
        // answers nothing. A `Members` or `VersionVector` frame in does not reset the timer,
        // so the side that fires second still fires.
        for cycle in 1..=2 {
            let (seen_a, seen_b) = (obs_a.all().len(), obs_b.all().len());
            tokio::time::sleep(RECHECK_AFTER + Duration::from_secs(30)).await;
            let (held_a, held_b) = (marks(&a, vault), marks(&b, vault));
            assert!(
                obs_a.all()[seen_a..].contains(&Observation::PeerVector(held_b)),
                "cycle {cycle}: A got no vector of B: {:?}",
                obs_a.all()
            );
            assert!(
                obs_b.all()[seen_b..].contains(&Observation::PeerVector(held_a)),
                "cycle {cycle}: B got no vector of A: {:?}",
                obs_b.all()
            );
        }
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
    }

    #[tokio::test(start_paused = true)]
    async fn different_intervals_give_vectors_to_both_sides() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // A re-checks after 5 idle minutes (the desktop), B after 6 (the backup node).
        let setup = Setup {
            b: SessionOpts {
                recheck_after: Duration::from_secs(6 * 60),
                ..SessionOpts::default()
            },
            ..Setup::default()
        };
        let pair = start(&net, &a, &b, setup).await;
        let [obs_a, obs_b] = pair.observed();
        pair.completed().await;
        let (held_a, held_b) = (marks(&a, vault), marks(&b, vault));
        // A fires at 5, 10 and 15 minutes, B at 6, 12 and 18. Each 6-minute cycle holds a fire
        // of each side (the first cycle is 30 s longer, so no fire falls on a cycle's end).
        for cycle in 1..=3 {
            let (seen_a, seen_b) = (obs_a.all().len(), obs_b.all().len());
            let idle = if cycle == 1 {
                Duration::from_secs(6 * 60 + 30)
            } else {
                Duration::from_secs(6 * 60)
            };
            tokio::time::sleep(idle).await;
            assert!(
                obs_a.all()[seen_a..].contains(&Observation::PeerVector(held_b.clone())),
                "cycle {cycle}: A got no vector of B: {:?}",
                obs_a.all()
            );
            assert!(
                obs_b.all()[seen_b..].contains(&Observation::PeerVector(held_a.clone())),
                "cycle {cycle}: B got no vector of A: {:?}",
                obs_b.all()
            );
        }
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
    }

    #[tokio::test(start_paused = true)]
    async fn crossed_rechecks_do_not_loop() {
        let [da, db] = dirs();
        let (a, b, _vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // Equal intervals: both timers fire at the same instants, so the re-checks cross.
        let pair = start(&net, &a, &b, Setup::default()).await;
        pair.completed().await;
        tokio::time::sleep(Duration::from_secs(30 * 60)).await;
        let [tap_a, tap_b] = pair.taps();
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        // Each side sent its own re-checks, at most one per interval. A crossed re-check names
        // nothing that the other side lacks or holds more of: no answer, no backfill.
        for tap in [&tap_a, &tap_b] {
            let after = kinds_after_done(tap);
            let vectors = vectors_after_done(tap);
            assert!((1..=30 / 5 + 1).contains(&vectors), "{after:?}");
            assert!(!after.contains(&"Records"), "{after:?}");
            assert_members_lead(&after);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn inbound_records_delay_the_recheck() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // Both sides re-check after 5 idle minutes (the default).
        let pair = start(&net, &a, &b, Setup::default()).await;
        pair.completed().await;
        let [tap_a, _] = pair.taps();
        // B pushes one record every 4 minutes for 20 minutes. Each `Records` frame in resets
        // A's timer before it fires: data flows, no re-check is due.
        for i in 1..=5 {
            tokio::time::sleep(Duration::from_secs(4 * 60)).await;
            let id = b.entry().save(vault, &login(&format!("push {i}"))).unwrap();
            wait_until("A has the push", || a.entry().get(vault, id).is_ok()).await;
        }
        assert_eq!(vectors_after_done(&tap_a), 0, "{:?}", kinds(&tap_a));
        // 5 minutes after the last push, A sends its re-check.
        tokio::time::sleep(RECHECK_AFTER + Duration::from_secs(30)).await;
        assert_eq!(vectors_after_done(&tap_a), 1, "{:?}", kinds(&tap_a));
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        assert_eq!(state(&a), state(&b));
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_transfer_sends_no_record_twice() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let me = a.peer_id();
        // About 720 KiB of records: a backfill of them is three `Records` frames.
        for _ in 0..12 {
            a.entry()
                .save(vault, &padded_entry(EntryId::random(), 60_000))
                .unwrap();
        }
        // A backfills (no checkpoint) and does not re-check during the test; B re-checks after
        // 5 idle minutes.
        let setup = Setup {
            a: SessionOpts {
                send_checkpoint: false,
                recheck_after: Duration::from_secs(3_600),
                ..SessionOpts::default()
            },
            ..Setup::default()
        };
        let pair = start(&net, &a, &b, setup).await;
        // The sessions have not run yet: the test has not yielded since `start` spawned them.
        // Each frame of A reaches B 2 minutes after the one before: `Members` at 2, the vector
        // at 4, the `Records` frames at 6, 8 and 10, `Done` at 12 minutes. B sends its `Done`
        // at 4 and then nothing for 6 minutes, more than its interval.
        let [tap_a, tap_b] = pair.taps();
        tap_a.slow_down(Duration::from_secs(2 * 60));
        tokio::time::sleep(Duration::from_secs(13 * 60)).await;
        assert_eq!(mark(&b, vault, me), 13, "the transfer is over");
        // Each `Records` frame reset B's timer: no re-check during the transfer.
        assert_eq!(vectors_after_done(&tap_b), 0, "{:?}", kinds(&tap_b));
        // B re-checks after the transfer (at 15 and 20 minutes); its vectors name every
        // record, so A answers nothing.
        tokio::time::sleep(2 * RECHECK_AFTER).await;
        assert!(vectors_after_done(&tap_b) >= 1, "{:?}", kinds(&tap_b));
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        let mut sent: BTreeMap<(PeerId, u64), usize> = BTreeMap::new();
        for (_, frame) in records_frames(&tap_a) {
            for id in frame {
                *sent.entry(id).or_default() += 1;
            }
        }
        assert_eq!(sent.len(), 12);
        assert!(
            sent.values().all(|n| *n == 1),
            "a record went twice: {sent:?}"
        );
        assert_eq!(state(&a), state(&b));
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_rule_peer_still_syncs() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // B runs the rule of an older build (every frame in resets its timer) with the
        // 6-minute interval of the backup node; A re-checks after 5 minutes.
        let setup = Setup {
            b: SessionOpts {
                recheck_after: Duration::from_secs(6 * 60),
                inbound_resets_recheck: true,
                ..SessionOpts::default()
            },
            ..Setup::default()
        };
        let pair = start(&net, &a, &b, setup).await;
        pair.completed().await;
        let [tap_a, tap_b] = pair.taps();
        tap_a.drop_next_frame(); // the next frame A writes is the push: it is lost
        let id = a.entry().save(vault, &login("lost")).unwrap();
        wait_until("A pushed", || tap_a.dropped() == 1).await;

        // A's re-check at 5 minutes names the push: B asks with its own vector, and A
        // backfills the push.
        tokio::time::sleep(RECHECK_AFTER + Duration::from_secs(30)).await;
        assert!(b.entry().get(vault, id).is_ok(), "A backfilled the push");
        assert_eq!(state(&a), state(&b));
        assert_eq!(marks(&a, vault), marks(&b, vault));
        // Two more idle cycles: A's re-checks reset B's timer each time, so B sends none of its
        // own. Its one vector after `Done` is the answer to A's first re-check.
        tokio::time::sleep(2 * RECHECK_AFTER).await;
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        assert_eq!(vectors_after_done(&tap_a), 3, "{:?}", kinds(&tap_a));
        assert_eq!(vectors_after_done(&tap_b), 1, "{:?}", kinds(&tap_b));
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_vectors_are_observed_at_receipt_while_the_queue_is_full() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let me = a.peer_id();
        // About 80 KiB of records: a backfill of all of them fills the 64 KiB stream buffer,
        // and A's queue stays full while the peer reads nothing.
        for _ in 0..20 {
            a.entry()
                .save(vault, &padded_entry(EntryId::random(), 4_000))
                .unwrap();
        }
        let mut s = start_raw(&net, b.peer_id(), &a, vault).await;
        let vector = s.raw.opening().await;
        assert_eq!(vector, [(me, 21)]);
        s.raw.send(members_of(&b, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vector.clone(),
            })
            .await;
        s.raw.send(Msg::Done { vector }).await;
        bounded("A completes", s.complete.notified()).await;
        // The peer asks for everything: A answers at once with the backfill, which fills the
        // stream. Paused time advances only when every task waits: A has read the frame.
        s.raw
            .send(Msg::VersionVector {
                vector: vec![(me, 0)],
            })
            .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let seen = s.observed.all().len();
        // Two re-check vectors that A covers, while its queue is full: each is observed when it
        // comes, not when the queue drains.
        for mark in [5, 21] {
            s.raw
                .send(Msg::VersionVector {
                    vector: vec![(me, mark)],
                })
                .await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        // Only the second covers A's own vector (21 records).
        let want = [
            Observation::PeerVector(Vector::from([(me, 5)])),
            Observation::ReceivedAll,
            Observation::PeerVector(Vector::from([(me, 21)])),
            Observation::ReceivedAll,
            Observation::PeerHadAll { at: TEST_NOW_MS },
        ];
        assert_eq!(s.observed.all()[seen..], want[..]);
        // A disconnect before the queue drains keeps them.
        drop(s.raw);
        bounded("A ends", s.task).await.unwrap().unwrap();
        assert_eq!(s.observed.all()[seen..], want[..]);
    }

    #[tokio::test]
    async fn observe_never_reports_a_done_vector() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // Both sides write, so each `Done` (the pointwise maximum) differs from both first
        // vectors.
        for i in 0..3 {
            a.entry().save(vault, &login(&format!("a{i}"))).unwrap();
        }
        for i in 0..2 {
            b.entry().save(vault, &login(&format!("b{i}"))).unwrap();
        }
        let pair = start(&net, &a, &b, Setup::default()).await;
        let [tap_a, tap_b] = pair.taps();
        let [obs_a, obs_b] = pair.observed();
        pair.completed().await;
        let as_vectors = |frames: Vec<Vec<(PeerId, u64)>>| -> Vec<Vector> {
            frames
                .into_iter()
                .map(|v| v.into_iter().collect())
                .collect()
        };
        // What A saw of B and what B saw of A.
        for (peer_tap, seen) in [(&tap_b, &obs_a), (&tap_a, &obs_b)] {
            let vectors = as_vectors(vectors_of(peer_tap, false));
            let dones = as_vectors(vectors_of(peer_tap, true));
            let seen = seen.vectors();
            assert_eq!(dones.len(), 1);
            assert!(!vectors.contains(&dones[0]), "the Done differs: {dones:?}");
            assert!(!seen.contains(&dones[0]), "a Done was observed: {seen:?}");
            // The observed vectors are the peer's VersionVector frames, in order.
            assert_eq!(seen, vectors);
        }
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
    }

    #[tokio::test]
    async fn cut_during_checkpoint_gives_no_covering_vector_from_the_receiver() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // The setup of `interrupted_checkpoint_then_backfill_converges`: the session dies
        // mid-checkpoint. B's `Done` (which names all of A's records) can reach A before the
        // cut, so A may complete; B never held A's records.
        for _ in 0..10 {
            a.entry()
                .save(vault, &padded_entry(EntryId::random(), 4_000))
                .unwrap();
        }
        net.cut_after_bytes(a.peer_id(), b.peer_id(), 20_000);
        let pair = start(&net, &a, &b, Setup::default()).await;
        let [tap_a, _] = pair.taps();
        let [obs_a, _] = pair.observed();
        let _ = pair.finish().await;
        assert!(records_frames(&tap_a)[0].0, "the cut hit the checkpoint");
        let own = marks(&a, vault);
        let seen = obs_a.vectors();
        // A sends the checkpoint only after it has B's first vector.
        assert!(!seen.is_empty(), "A saw B's first vector");
        assert!(
            seen.iter().all(|v| !covers(v, &own)),
            "{seen:?} covers {own:?}"
        );
        assert_ne!(state(&a), state(&b));
    }

    // --- PeerHadAll (design §3.2) ---

    // Ruling R3: a `Done` is a promise, not proof. A completion that sent a record to B records
    // `ReceivedAll` on A, and no `PeerHadAll` until B's next re-check vector covers A's copy.
    #[tokio::test(start_paused = true)]
    async fn completion_records_no_peer_had_all_until_a_covering_recheck() {
        let [da, db] = dirs();
        let (a, b, vault, clock_a) = paired_cores_with_clock(da.path(), db.path());
        let net = MemNetwork::new();
        // A holds a record that B lacks: B's first vector does not cover A's own vector, and
        // the exchange sends the record to B.
        a.entry().save(vault, &login("from a")).unwrap();
        let first_b = marks(&b, vault);
        let pair = start(&net, &a, &b, Setup::default()).await;
        let [tap_a, _] = pair.taps();
        let [obs_a, _] = pair.observed();
        pair.completed().await;
        assert!(
            records_frames(&tap_a)
                .iter()
                .any(|(_, ids)| ids.contains(&(a.peer_id(), 2))),
            "the exchange sent the record"
        );
        assert_eq!(
            obs_a.all(),
            [Observation::PeerVector(first_b), Observation::ReceivedAll]
        );
        // B's re-check after 5 idle minutes covers A's copy: A records the time, with its
        // clock then.
        let later = TEST_NOW_MS + 60_000;
        clock_a.store(later, Ordering::SeqCst);
        tokio::time::sleep(RECHECK_AFTER + Duration::from_secs(30)).await;
        assert_eq!(
            obs_a.all()[2..],
            [
                Observation::PeerVector(marks(&a, vault)),
                Observation::ReceivedAll,
                Observation::PeerHadAll { at: later },
            ]
        );
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
    }

    // Nothing to transfer: each first vector already covers the other side's copy, so each side
    // records the time at its receipt (and none at the completion).
    #[tokio::test]
    async fn a_covering_first_vector_records_peer_had_all() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let (first_a, first_b) = (marks(&a, vault), marks(&b, vault));
        assert_eq!(first_a, first_b);
        let pair = start(&net, &a, &b, Setup::default()).await;
        let [obs_a, obs_b] = pair.observed();
        pair.completed().await;
        for (seen, first) in [(&obs_a, first_b), (&obs_b, first_a)] {
            assert_eq!(
                seen.all(),
                [
                    Observation::PeerVector(first),
                    Observation::PeerHadAll { at: TEST_NOW_MS },
                    Observation::ReceivedAll,
                ]
            );
        }
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
    }

    #[tokio::test(start_paused = true)]
    async fn a_covering_recheck_records_peer_had_all() {
        let [da, db] = dirs();
        let (a, b, vault, clock_a) = paired_cores_with_clock(da.path(), db.path());
        let net = MemNetwork::new();
        let pair = start(&net, &a, &b, Setup::default()).await;
        let [obs_a, _] = pair.observed();
        pair.completed().await;
        let seen = obs_a.all().len();
        // A's clock moves on: the observation carries A's clock when B's re-check came.
        let later = TEST_NOW_MS + 60_000;
        clock_a.store(later, Ordering::SeqCst);
        tokio::time::sleep(RECHECK_AFTER + Duration::from_secs(30)).await;
        assert_eq!(
            obs_a.all()[seen..],
            [
                Observation::PeerVector(marks(&b, vault)),
                Observation::ReceivedAll,
                Observation::PeerHadAll { at: later },
            ]
        );
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
    }

    // Review focus 1: a local record right after a confirmation. The time does not move until a
    // vector of the peer names the record.
    #[tokio::test(start_paused = true)]
    async fn a_vector_that_lacks_a_new_record_records_nothing() {
        let [da, db] = dirs();
        let (a, b, vault, clock_a) = paired_cores_with_clock(da.path(), db.path());
        let net = MemNetwork::new();
        // Only B re-checks: A's idle time is longer than this test.
        let setup = Setup {
            a: SessionOpts {
                recheck_after: Duration::from_secs(3_600),
                ..SessionOpts::default()
            },
            ..Setup::default()
        };
        let pair = start(&net, &a, &b, setup).await;
        let [obs_a, _] = pair.observed();
        pair.completed().await;
        // B's first vector covered A's copy: the confirmation.
        assert!(
            obs_a
                .all()
                .contains(&Observation::PeerHadAll { at: TEST_NOW_MS })
        );
        let [tap_a, _] = pair.taps();
        tap_a.drop_next_frame(); // the next frame A writes is the push: it is lost
        let id = a.entry().save(vault, &login("lost")).unwrap();
        wait_until("A pushed", || tap_a.dropped() == 1).await;
        let held_b = marks(&b, vault);
        assert_ne!(held_b, marks(&a, vault), "B lacks the lost push");
        let seen = obs_a.all().len();
        clock_a.store(TEST_NOW_MS + 60_000, Ordering::SeqCst);

        // B's re-check after 5 idle minutes lacks the push: A records the vector (and
        // ReceivedAll: B holds nothing that A lacks), not PeerHadAll, and backfills the push.
        tokio::time::sleep(RECHECK_AFTER + Duration::from_secs(60)).await;
        assert!(b.entry().get(vault, id).is_ok(), "A backfilled the push");
        assert_eq!(
            obs_a.all()[seen..],
            [Observation::PeerVector(held_b), Observation::ReceivedAll]
        );
        // B's next re-check names the push: now A records it, with its clock then.
        let seen = obs_a.all().len();
        let later = TEST_NOW_MS + 11 * 60_000;
        clock_a.store(later, Ordering::SeqCst);
        tokio::time::sleep(RECHECK_AFTER).await;
        assert_eq!(
            obs_a.all()[seen..],
            [
                Observation::PeerVector(marks(&a, vault)),
                Observation::ReceivedAll,
                Observation::PeerHadAll { at: later },
            ]
        );
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
    }

    /// A session of `a` with a raw peer `b` that sends A's own vector three times: as its
    /// first vector, in its `Done` (a copy of A's `Done`), and as a re-check after the
    /// completion. Returns that vector and A's observations once it observed the re-check.
    async fn observed_with_a_covering_peer(
        a: &Core,
        b: &Core,
        vault: VaultId,
    ) -> (Vector, Vec<Observation>) {
        let net = MemNetwork::new();
        let mut s = start_raw(&net, b.peer_id(), a, vault).await;
        let vector = s.raw.opening().await;
        s.raw.send(members_of(b, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vector.clone(),
            })
            .await;
        let done = loop {
            if let Msg::Done { vector } = s.raw.recv_ok().await {
                break vector;
            }
        };
        s.raw.send(Msg::Done { vector: done }).await;
        bounded("A completes", s.complete.notified()).await;
        s.raw.send(members_of(b, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vector.clone(),
            })
            .await;
        wait_until("A observed the re-check", || {
            s.observed.vectors().len() == 2
        })
        .await;
        drop(s.raw);
        let _ = bounded("A ends", s.task).await;
        (vector.into_iter().collect(), s.observed.all())
    }

    /// What A observes of a covering peer (`observed_with_a_covering_peer`) when its own copy
    /// has a gap, a damaged author value or a forked author: the vectors and the completion,
    /// and never `PeerHadAll`.
    fn assert_no_peer_had_all(vector: Vector, seen: &[Observation]) {
        assert_eq!(
            seen,
            [
                Observation::PeerVector(vector.clone()),
                Observation::ReceivedAll,
                Observation::PeerVector(vector),
                Observation::ReceivedAll,
            ]
        );
    }

    // The control for the three tests below: with a complete own copy, the same peer records
    // `PeerHadAll` on its first vector and on its re-check (never on its `Done`).
    #[tokio::test]
    async fn a_complete_copy_records_peer_had_all_on_each_covering_vector() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        a.entry().save(vault, &login("one")).unwrap();
        let (vector, seen) = observed_with_a_covering_peer(&a, &b, vault).await;
        let had_all = Observation::PeerHadAll { at: TEST_NOW_MS };
        assert_eq!(
            seen,
            [
                Observation::PeerVector(vector.clone()),
                had_all.clone(),
                Observation::ReceivedAll,
                Observation::PeerVector(vector),
                Observation::ReceivedAll,
                had_all,
            ]
        );
    }

    // F1: a record past a gap. The own vector names B with 0, and the peer's vector covers it.
    #[tokio::test]
    async fn a_gap_records_no_peer_had_all() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let records: Vec<Record> = (0..2)
            .map(|i| {
                let id = b.entry().save(vault, &login(&format!("b{i}"))).unwrap();
                b.store().records_for_entry(vault, id).unwrap().remove(0)
            })
            .collect();
        insert_foreign_record(&a, vault, &records[1]);
        assert!(a.store().has_gaps(vault).unwrap());
        let (vector, seen) = observed_with_a_covering_peer(&a, &b, vault).await;
        assert_eq!(vector.get(&b.peer_id()), Some(&0));
        assert_no_peer_had_all(vector, &seen);
    }

    // F1: A's last record gets an author value that is not 32 bytes: the marks skip the row.
    #[tokio::test]
    async fn a_damaged_author_records_no_peer_had_all() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let pa = a.peer_id();
        a.entry().save(vault, &login("one")).unwrap();
        let damaged = rusqlite::Connection::open(da.path().join("p2pass.db"))
            .unwrap()
            .execute(
                "UPDATE records SET author = x'0102'
                 WHERE author = ?1
                   AND seq = (SELECT MAX(seq) FROM records WHERE author = ?1)",
                [pa.0.to_vec()],
            )
            .unwrap();
        assert_eq!(damaged, 1);
        assert_eq!(a.store().version_vector(vault).unwrap().1, 1);
        let (vector, seen) = observed_with_a_covering_peer(&a, &b, vault).await;
        assert_no_peer_had_all(vector, &seen);
    }

    // SQ40: A holds B's seq 1..=3 and marks B forked at seq 2. The own vector caps B at 1, and
    // sync sends none of B's records at and above the fork: a covering vector says nothing of
    // them.
    #[tokio::test]
    async fn a_forked_author_records_no_peer_had_all() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let pb = b.peer_id();
        for i in 0..3 {
            let id = b.entry().save(vault, &login(&format!("b{i}"))).unwrap();
            let record = b.store().records_for_entry(vault, id).unwrap().remove(0);
            insert_foreign_record(&a, vault, &record);
        }
        a.store()
            .tx(|tx| Store::mark_forked(tx, vault, pb, 2))
            .unwrap();
        let (vector, seen) = observed_with_a_covering_peer(&a, &b, vault).await;
        assert_eq!(vector.get(&pb), Some(&1));
        assert_no_peer_had_all(vector, &seen);
    }

    // Design §3.2 (Codex 4): the clock first, then the own snapshot. A record written between
    // the two is in the snapshot, so the peer's vector, which lacks it, records nothing. In
    // the other order the snapshot would miss the record, and the time read after it would
    // claim the record.
    #[tokio::test]
    async fn peer_had_all_reads_the_clock_before_the_own_snapshot() {
        let [da, db] = dirs();
        let (a, b, vault, clock_a) = paired_cores_with_clock(da.path(), db.path());
        let net = MemNetwork::new();
        let written = Arc::new(Mutex::new(None));
        let hook = written.clone();
        a.set_test_hook("own_snapshot", move |core| {
            clock_a.store(TEST_NOW_MS + 60_000, Ordering::SeqCst);
            let id = core.entry().save(vault, &login("between")).unwrap();
            *hook.lock().unwrap() = Some(id);
        });
        let mut s = start_raw(&net, b.peer_id(), &a, vault).await;
        // A's own vector, before the record.
        let vector = s.raw.opening().await;
        s.raw.send(members_of(&b, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vector.clone(),
            })
            .await;
        // A answers the first vector with the record and its `Done`.
        let mut answer = Vec::new();
        loop {
            match s.raw.recv_ok().await {
                Msg::Done { .. } => break,
                m => answer.push(m),
            }
        }
        let id = written.lock().unwrap().expect("the hook ran");
        let me = a.peer_id();
        let new_seq = vector.iter().find(|(p, _)| *p == me).unwrap().1 + 1;
        assert!(
            answer.iter().any(|m| matches!(m, Msg::Records { items, .. }
                if ids(items).contains(&(me, new_seq)))),
            "A sent the record: {answer:?}"
        );
        assert!(a.entry().get(vault, id).is_ok());
        assert_eq!(
            s.observed.all(),
            [Observation::PeerVector(vector.into_iter().collect())]
        );
        drop(s.raw);
        let _ = bounded("A ends", s.task).await;
    }

    #[tokio::test]
    async fn members_go_out_when_the_member_set_of_the_vault_changes() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let other = a.vault().create("other").unwrap();
        let net = MemNetwork::new();
        let pair = start(&net, &a, &b, Setup::default()).await;
        pair.completed().await;
        let [tap_a, tap_b] = pair.taps();
        // A new member of another vault: nothing for this session.
        add_member(&a, other, &identity_n(7), &a);
        // A new member of the vault: A sends its member records at once, and B lists the
        // member. B learned a member too, so its sessions send theirs (A learns nothing new).
        let x = identity_n(8);
        add_member(&a, vault, &x, &a);
        wait_until("B lists the new member and answers", || {
            is_member(&b, vault, x.peer_id()) && kinds_after_done(&tap_b) == ["Members"]
        })
        .await;
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        assert_eq!(kinds_after_done(&tap_a), ["Members"]);
        assert_eq!(kinds_after_done(&tap_b), ["Members"]);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_recheck_sends_members_before_the_vector() {
        let [da, db] = dirs();
        let (a, b, _vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // A re-checks after one minute, B after five: only A's re-check runs.
        let setup = Setup {
            a: SessionOpts {
                recheck_after: Duration::from_secs(60),
                ..SessionOpts::default()
            },
            ..Setup::default()
        };
        let pair = start(&net, &a, &b, setup).await;
        pair.completed().await;
        tokio::time::sleep(Duration::from_secs(61)).await;
        let [tap_a, tap_b] = pair.taps();
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        assert_eq!(kinds_after_done(&tap_a), ["Members", "VersionVector"]);
        // B holds nothing that A lacks and lacks nothing: no answer.
        assert!(kinds_after_done(&tap_b).is_empty(), "{:?}", kinds(&tap_b));
    }

    #[tokio::test]
    async fn recheck_answer_sends_members_first() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let (me, pb) = (a.peer_id(), b.peer_id());
        a.entry().save(vault, &login("two")).unwrap();
        let mut s = start_raw(&net, pb, &a, vault).await;
        let vector = s.raw.opening().await;
        assert_eq!(vector, [(me, 2)]);
        s.raw.send(members_of(&b, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vector.clone(),
            })
            .await;
        s.raw.send(Msg::Done { vector }).await;
        assert!(matches!(s.raw.recv_ok().await, Msg::Done { .. }));
        bounded("A completes", s.complete.notified()).await;
        // A re-check that lacks A's records: the member records, then the backfill.
        s.raw
            .send(Msg::VersionVector {
                vector: vec![(me, 0)],
            })
            .await;
        assert!(matches!(s.raw.recv_ok().await, Msg::Members { .. }));
        let Msg::Records { items, .. } = s.raw.recv_ok().await else {
            panic!("the backfill follows the member records");
        };
        assert_eq!(ids(&items), [(me, 1), (me, 2)]);
        // A re-check that holds more than A: the member records, then A's vector.
        let mut more = vec![(me, 2), (pb, 5)];
        more.sort();
        s.raw.send(Msg::VersionVector { vector: more }).await;
        assert!(matches!(s.raw.recv_ok().await, Msg::Members { .. }));
        assert!(matches!(
            s.raw.recv_ok().await,
            Msg::VersionVector { vector } if vector == [(me, 2)]
        ));
        drop(s.raw);
        let oa = bounded("A ends", s.task).await.unwrap().unwrap();
        assert!(oa.complete);
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_backfill_of_a_new_author_follows_its_member_record() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        // B re-checks after one minute, A after five: A answers B's re-check.
        let setup = Setup {
            b: SessionOpts {
                recheck_after: Duration::from_secs(60),
                ..SessionOpts::default()
            },
            ..Setup::default()
        };
        let pair = start(&net, &a, &b, setup).await;
        pair.completed().await;
        // A holds member C and an entry of C, stored behind the session's back (as if the
        // member-change signal were lost), so only the re-check carries them to B.
        let c = identity_n(9);
        let record = MemberRecord::sign(
            vault,
            c.peer_id(),
            c.enc_public(),
            Role::Full,
            a.peek_stamp().unwrap(),
            a.identity(),
        );
        a.store()
            .tx(|tx| Store::insert_member(tx, &record))
            .unwrap();
        let entry = login("from c");
        let from_c = foreign_record(&c, vault, &entry, hlc(0), 1, None, &vault_key(&a, vault));
        insert_foreign_record(&a, vault, &from_c);
        tokio::time::sleep(Duration::from_secs(61)).await;
        // B verified C as a member before C's record arrived: no UnknownAuthor.
        assert!(is_member(&b, vault, c.peer_id()));
        assert_eq!(mark(&b, vault, c.peer_id()), 1);
        assert!(b.entry().get(vault, entry.entry_id).is_ok());
        let [tap_a, _] = pair.taps();
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        assert_eq!(kinds_after_done(&tap_a), ["Members", "Records"]);
    }

    /// A copy of the database in `dir`, taken while the core is open (`VACUUM INTO`).
    fn snapshot(dir: &Path, to: &Path) {
        rusqlite::Connection::open(dir.join("p2pass.db"))
            .unwrap()
            .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
            .unwrap();
    }

    /// Puts the copy `from` back as the database in `dir` (the core is closed).
    fn restore(dir: &Path, from: &Path) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(dir.join(format!("p2pass.db{suffix}")));
        }
        std::fs::copy(from, dir.join("p2pass.db")).unwrap();
    }

    #[tokio::test]
    async fn own_author_rule_after_restore() {
        let [da, db, backup] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let ks = keystore_of(&a);
        let me = a.peer_id();
        a.entry().save(vault, &login("two")).unwrap();
        a.entry().save(vault, &login("three")).unwrap();
        // The backup holds A's store at seq 3. `VACUUM INTO` gives one consistent file while
        // the core is open, with no WAL or SHM file to copy.
        let copy = backup.path().join("p2pass.db");
        snapshot(da.path(), &copy);
        let four = a.entry().save(vault, &login("four")).unwrap();
        let five = a.entry().save(vault, &login("five")).unwrap();
        sync_once(&net, &a, &b).await.unwrap();
        assert_eq!(mark(&b, vault, me), 5);
        // B also holds records of D, whose peer id sorts below A's: B's backfill to A has two
        // authors, and A's own must come first.
        let d = identity_below(me);
        add_member(&b, vault, &d, &a);
        let vk = vault_key(&b, vault);
        for seq in 1..=2u64 {
            let r = foreign_record(&d, vault, &login("d"), hlc(seq as u32), seq, None, &vk);
            insert_foreign_record(&b, vault, &r);
        }

        // Restore: close A, put the copy back, reopen with the same key store.
        drop(a);
        restore(da.path(), &copy);
        let a = reopen(da.path(), &ks);
        a.unlock(PAIRED_PASSWORD).unwrap();
        assert_eq!(mark(&a, vault, me), 3);
        assert!(a.entry().get(vault, four).is_err());

        // A save at A's first ingest of the session (B's first Records frame) is refused.
        let during = Arc::new(Mutex::new(None));
        let seen = during.clone();
        a.set_test_hook("session_ingested", move |core| {
            let refused = matches!(
                core.entry().save(vault, &login("during")),
                Err(Error::OwnHistoryBehind)
            );
            *seen.lock().unwrap() = Some(refused);
        });
        let pair = start(&net, &a, &b, Setup::default()).await;
        pair.settled().await;
        assert_eq!(
            *during.lock().unwrap(),
            Some(true),
            "refused during the backfill"
        );
        // B's Done ended the block: a save works while the session is open, takes seq 6 and
        // goes out as a push.
        assert!(!a.is_write_blocked(vault));
        assert!(a.entry().get(vault, four).is_ok() && a.entry().get(vault, five).is_ok());
        let six = a.entry().save(vault, &login("six")).unwrap();
        let rec = a.store().records_for_entry(vault, six).unwrap().remove(0);
        assert_eq!(rec.header.seq, 6);
        wait_until("B gets seq 6", || mark(&b, vault, me) == 6).await;
        let [_, tap_b] = pair.taps();
        let [oa, ob] = pair.close().await;
        assert!(oa.unwrap().complete && ob.unwrap().complete);
        let frames = records_frames(&tap_b);
        assert_eq!(frames[0], (false, vec![(me, 4), (me, 5)]), "{frames:?}");
        assert_eq!(frames[1], (false, vec![(d.peer_id(), 1), (d.peer_id(), 2)]));
        assert_eq!(a.store().peek_next_seq(vault, me).unwrap(), 7);
    }

    #[tokio::test]
    async fn peer_claiming_more_of_my_records_than_it_sends_is_protocol_error() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let me = a.peer_id();
        a.entry().save(vault, &login("two")).unwrap();
        a.entry().save(vault, &login("three")).unwrap();
        let mut s = start_raw(&net, b.peer_id(), &a, vault).await;
        assert_eq!(s.raw.opening().await, [(me, 3)]);
        // The peer claims A's seq 4 and 5 but never sends them.
        s.raw.send(members_of(&b, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vec![(me, 5)],
            })
            .await;
        wait_until("A blocks its writes", || a.is_write_blocked(vault)).await;
        assert!(matches!(
            a.entry().save(vault, &login("blocked")),
            Err(Error::OwnHistoryBehind)
        ));
        s.raw
            .send(Msg::Done {
                vector: vec![(me, 5)],
            })
            .await;
        let r = bounded("A ends", s.task).await.unwrap();
        assert!(matches!(r, Err(Error::Protocol(_))), "{r:?}");
        let (_, end) = s.raw.rest().await;
        assert!(
            matches!(end, Error::Transport(TransportError::Closed)),
            "{end:?}"
        );
        assert!(!a.is_write_blocked(vault));
        a.entry().save(vault, &login("after")).unwrap();
    }

    /// B, C and C' with C's identity on C', all members of A's vault, and a fifth directory
    /// for a device that joins later. With a prefix (`forked_vault_with_prefix(n)`, `n > 0`),
    /// C first saved the entries e1..en and then an edit of e1 (C's seq 1..=n+1), and C' holds
    /// the same records (a clone holds the same state). B got the prefix from C' while a
    /// session with C' was open. C wrote X and C' wrote Y, both as C's next seq (1 without a
    /// prefix, n+2 with one): B got X from C in a second session; C' then pushed Y, B answered
    /// `Forked`, and both sessions ended.
    struct ForkedVault {
        dirs: [TempDir; 5],
        net: MemNetwork,
        a: Core,
        b: Core,
        c: Core,
        c2: Core,
        vault: VaultId,
        /// e1..en as saved last (e1 holds its edit); empty without a prefix.
        prefix: Vec<Entry>,
        x: EntryId,
        y: EntryId,
    }

    /// The fork at C's seq 1: no common prefix.
    async fn forked_vault() -> ForkedVault {
        forked_vault_with_prefix(0).await
    }

    async fn forked_vault_with_prefix(n: usize) -> ForkedVault {
        let dirs: [TempDir; 5] = dirs();
        let (a, b, vault) = paired_cores(dirs[0].path(), dirs[1].path());
        let net = MemNetwork::new();
        let (c, _, _) = core_in(dirs[2].path());
        let ks2 = MemoryKeyStore::default();
        KeyStore::Memory(ks2.clone())
            .put(DEVICE_IDENTITY, &c.identity().to_bytes())
            .unwrap();
        let c2 = open_in(dirs[3].path(), &ks2).unwrap();
        assert_eq!(c.peer_id(), c2.peer_id());
        for core in [&c, &c2] {
            core.setup(PAIRED_PASSWORD).unwrap();
        }
        add_peer_member(&a, &c, vault);
        install_from(&a, &c, vault).unwrap();
        install_from(&a, &c2, vault).unwrap();
        let author = c.peer_id();

        // The common prefix: C saves e1..en and an edit of e1; C' gets the same records.
        let mut prefix = Vec::new();
        if n > 0 {
            for i in 1..=n {
                let e = login(&format!("e{i}"));
                c.entry().save(vault, &e).unwrap();
                prefix.push(e);
            }
            prefix[0] = titled(&prefix[0], "e1 edited");
            c.entry().save(vault, &prefix[0]).unwrap();
            let records = c.store().records_from(vault, author, 1).unwrap().0;
            c2.ingest_records(vault, records, false).unwrap();
        }
        let fork_seq = if n == 0 { 1 } else { n as u64 + 2 };
        assert_eq!(mark(&c2, vault, author), fork_seq - 1);

        let live = start(&net, &b, &c2, Setup::default()).await;
        live.completed().await;
        assert_eq!(mark(&b, vault, author), fork_seq - 1);
        // B gets X (C's seq `fork_seq`) from C in a second session.
        let x = c.entry().save(vault, &login("on c")).unwrap();
        let (ob, oc) = sync_once(&net, &b, &c).await.unwrap();
        assert!(ob.complete && oc.complete);
        assert!(b.entry().get(vault, x).is_ok());
        // C' writes Y as C's seq `fork_seq` and pushes it on the open session.
        let mut events_b = b.events();
        let mut events_c2 = c2.events();
        let y = c2.entry().save(vault, &login("on c prime")).unwrap();
        let [_, tap_c2] = live.taps();
        let [rb, rc2] = live.join().await;
        assert!(
            matches!(rb, Err(Error::Forked { author: f, seq }) if f == author && seq == fork_seq),
            "{rb:?}"
        );
        assert!(
            matches!(rc2, Err(Error::Forked { author: f, seq }) if f == author && seq == fork_seq),
            "{rc2:?}"
        );
        assert_eq!(kinds_after_done(&tap_c2), ["Records"]);
        for (core, events) in [(&b, &mut events_b), (&c2, &mut events_c2)] {
            assert_eq!(
                core.store().forked_authors(vault).unwrap(),
                BTreeMap::from([(author, fork_seq)])
            );
            let fork = std::iter::from_fn(|| events.try_recv().ok()).any(|e| {
                matches!(e, CoreEvent::ForkDetected { vault: v, author: f } if v == vault && f == author)
            });
            assert!(fork, "ForkDetected");
        }
        // Records already held stay.
        assert!(b.entry().get(vault, x).is_ok());
        ForkedVault {
            dirs,
            net,
            a,
            b,
            c,
            c2,
            vault,
            prefix,
            x,
            y,
        }
    }

    /// The vectors of the `Done` (`done`) or `VersionVector` frames `tap` wrote.
    fn vectors_of(tap: &Tap, done: bool) -> Vec<Vec<(PeerId, u64)>> {
        tap.written()
            .into_iter()
            .filter_map(|m| match m {
                Msg::Done { vector } if done => Some(vector),
                Msg::VersionVector { vector } if !done => Some(vector),
                _ => None,
            })
            .collect()
    }

    fn title(core: &Core, vault: VaultId, id: EntryId) -> String {
        let entry = core.entry().get(vault, id).unwrap();
        let EntryBody::Login(login) = &entry.body else {
            panic!("not a login");
        };
        login.title.clone()
    }

    fn fork_events(events: &mut broadcast::Receiver<CoreEvent>, vault: VaultId) -> usize {
        std::iter::from_fn(|| events.try_recv().ok())
            .filter(|e| matches!(e, CoreEvent::ForkDetected { vault: v, .. } if *v == vault))
            .count()
    }

    /// A session of `core` with a hand-driven `raw` peer: the opening (the peer echoes the
    /// vector of `core`), then `Forked { author, seq }`. Returns the session's result.
    async fn send_forked(
        net: &MemNetwork,
        raw: &Core,
        core: &Core,
        vault: VaultId,
        author: PeerId,
        seq: u64,
    ) -> Result<SessionOutcome> {
        let mut s = start_raw(net, raw.peer_id(), core, vault).await;
        let vector = s.raw.opening().await;
        s.raw.send(members_of(raw, vault)).await;
        s.raw.send(Msg::VersionVector { vector }).await;
        s.raw.send(Msg::Forked { author, seq }).await;
        bounded("the session ends", s.task).await.unwrap()
    }

    #[test]
    fn cap_forked_caps_marks_and_removes_a_fork_at_one() {
        let [a, c, e] = [1, 2, 3].map(|n| identity_n(n).peer_id());
        let mut v = Vector::from([(a, 5), (c, 9), (e, 4)]);
        cap_forked(&mut v, &BTreeMap::from([(c, 4), (e, 1)]));
        assert_eq!(v, Vector::from([(a, 5), (c, 3)]));
        // A mark below the cap and a zero mark stay; a forked author with no mark is not
        // added.
        let mut w = Vector::from([(a, 2), (c, 0)]);
        cap_forked(&mut w, &BTreeMap::from([(a, 4), (c, 3), (e, 7)]));
        assert_eq!(w, Vector::from([(a, 2), (c, 0)]));
    }

    #[tokio::test]
    async fn forked_author_prefix_reaches_a_device_that_joins_after_the_fork() {
        // C's prefix is seq 1..=3 (e1, e2, the edit of e1); the fork is at seq 4.
        let f = forked_vault_with_prefix(2).await;
        let (vault, author) = (f.vault, f.c.peer_id());
        let (e1, e2) = (f.prefix[0].entry_id, f.prefix[1].entry_id);
        // D joins after the fork.
        let (d, _, _) = core_in(f.dirs[4].path());
        d.setup(PAIRED_PASSWORD).unwrap();
        add_peer_member(&f.a, &d, vault);
        install_from(&f.a, &d, vault).unwrap();

        let pair = start(&f.net, &f.b, &d, Setup::default()).await;
        let [tap_b, _] = pair.taps();
        let [ob, od] = pair.finish().await;
        let (ob, od) = (ob.unwrap(), od.unwrap());
        // D does not know of the fork and completes too.
        assert!(ob.complete && od.complete, "{ob:?} {od:?}");
        assert_eq!(title(&d, vault, e1), "e1 edited");
        assert_eq!(title(&d, vault, e2), "e2");
        assert!(d.entry().get(vault, f.x).is_err() && d.entry().get(vault, f.y).is_err());
        assert_eq!(mark(&d, vault, author), 3);
        assert!(d.store().forked_authors(vault).unwrap().is_empty());
        // B's frames: its vector caps C at 3; every record of C it sent is below the fork seq
        // (the checkpoint carries seq 2 and 3, the backfill seq 1); its Done leaves C out.
        let vectors = vectors_of(&tap_b, false);
        assert!(!vectors.is_empty());
        for vector in &vectors {
            assert!(vector.contains(&(author, 3)), "{vector:?}");
        }
        let seqs_of_c = |checkpoint: bool| -> Vec<u64> {
            let mut seqs: Vec<u64> = records_frames(&tap_b)
                .into_iter()
                .filter(|(cp, _)| *cp == checkpoint)
                .flat_map(|(_, ids)| ids)
                .filter(|(p, _)| *p == author)
                .map(|(_, seq)| seq)
                .collect();
            seqs.sort_unstable();
            seqs
        };
        assert_eq!(seqs_of_c(true), [2, 3]);
        assert_eq!(seqs_of_c(false), [1]);
        let dones = vectors_of(&tap_b, true);
        assert_eq!(dones.len(), 1);
        assert!(dones[0].iter().all(|(p, _)| *p != author), "{dones:?}");
        // A second session completes too.
        let (ob, od) = sync_once(&f.net, &f.b, &d).await.unwrap();
        assert!(ob.complete && od.complete, "{ob:?} {od:?}");
        // B keeps X (records already held stay): its mark is 4, its vector says 3.
        assert!(f.b.entry().get(vault, f.x).is_ok());
        assert_eq!(mark(&f.b, vault, author), 4);

        // C' knows of the fork: both sides cap C at 3, and the session completes.
        let pair = start(&f.net, &f.b, &f.c2, Setup::default()).await;
        let taps = pair.taps();
        let [ob, oc2] = pair.finish().await;
        let (ob, oc2) = (ob.unwrap(), oc2.unwrap());
        assert!(ob.complete && oc2.complete, "{ob:?} {oc2:?}");
        for tap in &taps {
            for vector in vectors_of(tap, false) {
                assert!(vector.contains(&(author, 3)), "{vector:?}");
            }
        }
        assert!(f.b.entry().get(vault, f.y).is_err());
        assert!(f.c2.entry().get(vault, f.x).is_err());

        // C does not know of the fork and holds X at seq 4, above B's mark 3: B completes, C
        // does not (the omitted-author rule must not hide the fork from it).
        let (ob, oc) = sync_once(&f.net, &f.b, &f.c).await.unwrap();
        assert!(ob.complete && !oc.complete, "{ob:?} {oc:?}");
        assert!(f.c.store().forked_authors(vault).unwrap().is_empty());
    }

    #[tokio::test]
    async fn conflict_below_the_fork_seq_lowers_it() {
        // B and C' hold C's seq 1..=3 (and X or Y at 4), with C forked at 4.
        let f = forked_vault_with_prefix(2).await;
        let (vault, author) = (f.vault, f.c.peer_id());
        for core in [&f.b, &f.c2] {
            assert_eq!(
                core.store().forked_authors(vault).unwrap(),
                BTreeMap::from([(author, 4)])
            );
        }
        // Half 1: a hand-driven C' sends B another record as C's seq 2.
        let vk = vault_key(&f.a, vault);
        let rival = foreign_record(f.c.identity(), vault, &login("c two"), hlc(9), 2, None, &vk);
        let mut events = f.b.events();
        let mut s = start_raw(&f.net, author, &f.b, vault).await;
        let vector = s.raw.opening().await;
        s.raw.send(members_of(&f.c2, vault)).await;
        s.raw.send(Msg::VersionVector { vector }).await;
        s.raw.send(records_msg(&[&rival])).await;
        let rb = bounded("B ends", s.task).await.unwrap();
        assert!(
            matches!(rb, Err(Error::Forked { author: x, seq: 2 }) if x == author),
            "{rb:?}"
        );
        let (frames, _) = s.raw.rest().await;
        assert!(
            frames
                .iter()
                .any(|m| matches!(m, Msg::Forked { author: x, seq: 2 } if *x == author)),
            "{:?}",
            frames.iter().map(kind).collect::<Vec<_>>()
        );
        assert_eq!(
            f.b.store().forked_authors(vault).unwrap(),
            BTreeMap::from([(author, 2)])
        );
        assert_eq!(fork_events(&mut events, vault), 1);

        // Half 2: a hand-driven B sends C' `Forked { C, 2 }`.
        let mut events = f.c2.events();
        let rc2 = send_forked(&f.net, &f.b, &f.c2, vault, author, 2).await;
        assert!(
            matches!(rc2, Err(Error::Forked { author: x, seq: 2 }) if x == author),
            "{rc2:?}"
        );
        assert_eq!(
            f.c2.store().forked_authors(vault).unwrap(),
            BTreeMap::from([(author, 2)])
        );
        assert_eq!(fork_events(&mut events, vault), 1);
    }

    #[tokio::test]
    async fn forked_frame_for_a_non_member_or_bad_seq_is_protocol_error() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let me = a.peer_id();
        // A member record signed by a stranger: B stores it, but its member is not valid.
        let (stranger, unvouched) = (identity_n(0x5b), identity_n(0x5c));
        let record = MemberRecord::sign(
            vault,
            unvouched.peer_id(),
            unvouched.enc_public(),
            Role::Full,
            b.peek_stamp().unwrap(),
            &stranger,
        );
        assert_eq!(b.ingest_members(vault, vec![record]).unwrap(), 0);
        let (members, _) = b.store().members(vault).unwrap();
        assert!(members.iter().any(|m| m.member == unvouched.peer_id()));
        assert!(!is_member(&b, vault, unvouched.peer_id()));

        let mut events = b.events();
        for (author, seq) in [
            (identity_n(0x5a).peer_id(), 1),
            (unvouched.peer_id(), 1),
            (me, 0),
            (me, i64::MAX as u64 + 1),
        ] {
            let r = send_forked(&net, &a, &b, vault, author, seq).await;
            assert!(matches!(r, Err(Error::Protocol(_))), "seq {seq}: {r:?}");
            assert!(b.store().forked_authors(vault).unwrap().is_empty());
            assert_eq!(fork_events(&mut events, vault), 0);
        }
        // Controls: a valid frame marks the author, and the lowest seq wins.
        for seq in [i64::MAX as u64, 1] {
            let r = send_forked(&net, &a, &b, vault, me, seq).await;
            assert!(
                matches!(r, Err(Error::Forked { author, seq: s }) if author == me && s == seq),
                "{r:?}"
            );
            assert_eq!(
                b.store().forked_authors(vault).unwrap(),
                BTreeMap::from([(me, seq)])
            );
            assert_eq!(fork_events(&mut events, vault), 1);
        }
    }

    #[tokio::test]
    async fn forked_author_reported_and_excluded_from_done() {
        let f = forked_vault().await;
        let author = f.c.peer_id();
        // B sent Forked{C, 1} on the closed session (checked in `forked_vault`); the next
        // session completes: the forked author is left out of the vectors and of Done.
        let pair = start(&f.net, &f.b, &f.c2, Setup::default()).await;
        let [tap_b, tap_c2] = pair.taps();
        let [ob, oc2] = pair.finish().await;
        assert!(ob.unwrap().complete && oc2.unwrap().complete);
        for tap in [&tap_b, &tap_c2] {
            for m in tap.written() {
                if let Msg::VersionVector { vector } | Msg::Done { vector } = &m {
                    assert!(vector.iter().all(|(p, _)| *p != author), "{vector:?}");
                }
                if let Msg::Records { items, .. } = &m {
                    assert!(ids(items).iter().all(|(p, _)| *p != author));
                }
            }
        }
        let _ = &f.a;
    }

    #[tokio::test]
    async fn forked_author_records_are_dropped_before_ingest_in_the_next_session() {
        let f = forked_vault().await;
        let (vault, author) = (f.vault, f.c.peer_id());
        assert_eq!(mark(&f.b, vault, author), 1);
        let vk = vault_key(&f.a, vault);
        let seq2 = foreign_record(f.c.identity(), vault, &login("c two"), hlc(9), 2, None, &vk);
        // A hand-driven C' sends C's seq 2 to B.
        let mut s = start_raw(&f.net, author, &f.b, vault).await;
        let vector = s.raw.opening().await;
        assert!(vector.iter().all(|(p, _)| *p != author), "{vector:?}");
        s.raw.send(members_of(&f.c2, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vector.clone(),
            })
            .await;
        s.raw.send(records_msg(&[&seq2])).await;
        s.raw
            .send(Msg::Done {
                vector: vector.clone(),
            })
            .await;
        bounded("B completes", s.complete.notified()).await;
        // Every frame B sent up to its Done leaves C out.
        loop {
            let m = s.raw.recv_ok().await;
            if let Msg::Records { items, .. } = &m {
                assert!(ids(items).iter().all(|(p, _)| *p != author));
            }
            if let Msg::Done { vector } = &m {
                assert!(vector.iter().all(|(p, _)| *p != author));
                break;
            }
        }
        drop(s.raw);
        let ob = bounded("B ends", s.task).await.unwrap().unwrap();
        assert!(ob.complete, "{ob:?}");
        // The record never reached ingest: no Forked error, and B's mark for C stays 1.
        assert_eq!(mark(&f.b, vault, author), 1);
        assert!(
            f.b.store()
                .records_from(vault, author, 2)
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[tokio::test]
    async fn degraded_when_ingest_defers_processing() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        a.entry().save(vault, &login("one")).unwrap();
        a.entry().save(vault, &login("two")).unwrap();
        // Thread-local: the sessions run on this thread (current-thread runtime). Only B
        // ingests (A lacks nothing), so B's first ingest hits it.
        failpoint::arm("process_entries");
        let (oa, ob) = sync_once(&net, &a, &b).await.unwrap();
        assert!(ob.degraded && ob.complete && !oa.degraded, "{oa:?} {ob:?}");
        assert!(oa.complete);
        // The records are stored (the marks advanced); the next processing step shows them.
        assert_eq!(marks(&b, vault), marks(&a, vault));
        b.lock();
        b.unlock(PAIRED_PASSWORD).unwrap();
        assert_eq!(state(&a), state(&b));
    }

    #[tokio::test]
    async fn degraded_when_backfill_row_is_undecodable() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        a.entry().save(vault, &login("two")).unwrap();
        a.entry().save(vault, &login("three")).unwrap();
        let damaged = rusqlite::Connection::open(da.path().join("p2pass.db"))
            .unwrap()
            .execute("UPDATE records SET wire = x'00' WHERE seq = 2", [])
            .unwrap();
        assert_eq!(damaged, 1);
        // No close from the test: B's Done check fails, so B ends the session, and A sees the
        // stream end.
        let [oa, ob] = start(&net, &a, &b, Setup::default()).await.join().await;
        let (oa, ob) = (oa.unwrap(), ob.unwrap());
        assert!(oa.degraded && oa.complete && !ob.complete, "{oa:?} {ob:?}");
        assert_eq!(mark(&b, vault, a.peer_id()), 1);
    }

    #[tokio::test]
    async fn degraded_when_a_member_row_is_damaged() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let d = second_member(&a, vault);
        let damaged = rusqlite::Connection::open(da.path().join("p2pass.db"))
            .unwrap()
            .execute(
                "UPDATE members SET wire = x'00' WHERE member = ?1",
                [d.peer_id().0.to_vec()],
            )
            .unwrap();
        assert_eq!(damaged, 1);
        let (oa, ob) = sync_once(&net, &a, &b).await.unwrap();
        assert!(oa.degraded && !ob.degraded, "{oa:?} {ob:?}");
        assert!(oa.complete && ob.complete);
    }

    #[tokio::test]
    async fn unknown_author_closes_session() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let stranger = identity_n(0x5a);
        let vk = vault_key(&a, vault);
        let r = foreign_record(&stranger, vault, &login("s"), hlc(1), 1, None, &vk);
        let mut s = start_raw(&net, a.peer_id(), &b, vault).await;
        let vector = s.raw.opening().await;
        s.raw.send(members_of(&a, vault)).await;
        s.raw.send(Msg::VersionVector { vector }).await;
        s.raw.send(records_msg(&[&r])).await;
        let res = bounded("B ends", s.task).await.unwrap();
        assert!(matches!(res, Err(Error::UnknownAuthor)), "{res:?}");
        let (_, end) = s.raw.rest().await;
        assert!(
            matches!(end, Error::Transport(TransportError::Closed)),
            "{end:?}"
        );
        assert_eq!(mark(&b, vault, stranger.peer_id()), 0);
    }

    #[tokio::test]
    async fn invalid_signature_closes_session() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let id = a.entry().save(vault, &login("signed")).unwrap();
        let mut r = a.store().records_for_entry(vault, id).unwrap().remove(0);
        r.sig[0] ^= 0x01;
        let mut s = start_raw(&net, a.peer_id(), &b, vault).await;
        let vector = s.raw.opening().await;
        s.raw.send(members_of(&a, vault)).await;
        s.raw.send(Msg::VersionVector { vector }).await;
        s.raw.send(records_msg(&[&r])).await;
        let res = bounded("B ends", s.task).await.unwrap();
        assert!(matches!(res, Err(Error::InvalidSignature)), "{res:?}");
        let (_, end) = s.raw.rest().await;
        assert!(
            matches!(end, Error::Transport(TransportError::Closed)),
            "{end:?}"
        );
        assert!(b.store().records_for_entry(vault, id).unwrap().is_empty());
    }

    #[tokio::test]
    async fn unsorted_version_vector_is_protocol_error() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let (lo, hi) = if a.peer_id() < b.peer_id() {
            (a.peer_id(), b.peer_id())
        } else {
            (b.peer_id(), a.peer_id())
        };
        // Out of order, then a repeated author: neither is strictly ascending.
        for vector in [vec![(hi, 1), (lo, 1)], vec![(lo, 1), (lo, 1)]] {
            let mut s = start_raw(&net, a.peer_id(), &b, vault).await;
            s.raw.opening().await;
            s.raw.send(members_of(&a, vault)).await;
            s.raw.send(Msg::VersionVector { vector }).await;
            let res = bounded("B ends", s.task).await.unwrap();
            assert!(matches!(res, Err(Error::Protocol(_))), "{res:?}");
        }
    }

    #[tokio::test]
    async fn recheck_claiming_more_own_records_is_protocol_error() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let me = a.peer_id();
        a.entry().save(vault, &login("two")).unwrap();
        a.entry().save(vault, &login("three")).unwrap();
        let mut s = start_raw(&net, b.peer_id(), &a, vault).await;
        let vector = s.raw.opening().await;
        assert_eq!(vector, [(me, 3)]);
        s.raw.send(members_of(&b, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vector.clone(),
            })
            .await;
        s.raw.send(Msg::Done { vector }).await;
        bounded("A completes", s.complete.notified()).await;
        // After Done, a re-check claims five more of A's records.
        s.raw
            .send(Msg::VersionVector {
                vector: vec![(me, 8)],
            })
            .await;
        let r = bounded("A ends", s.task).await.unwrap();
        assert!(matches!(r, Err(Error::Protocol(_))), "{r:?}");
        assert!(!a.is_write_blocked(vault));
        a.entry().save(vault, &login("after")).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn own_author_block_times_out_when_the_peer_sends_nothing() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let me = a.peer_id();
        a.entry().save(vault, &login("two")).unwrap();
        a.entry().save(vault, &login("three")).unwrap();
        let mut s = start_raw(&net, b.peer_id(), &a, vault).await;
        assert_eq!(s.raw.opening().await, [(me, 3)]);
        // The peer claims A's seq 4 and 5, then stays silent with the stream open.
        s.raw.send(members_of(&b, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vec![(me, 5)],
            })
            .await;
        wait_until("A blocks its writes", || a.is_write_blocked(vault)).await;
        let blocked_at = tokio::time::Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(600), s.task)
            .await
            .expect("A ends")
            .unwrap();
        assert!(
            matches!(r, Err(Error::Transport(TransportError::Timeout))),
            "{r:?}"
        );
        let waited = blocked_at.elapsed();
        assert!(
            waited >= Duration::from_secs(30) && waited < RECHECK_AFTER,
            "{waited:?}"
        );
        assert!(!a.is_write_blocked(vault));
        a.entry().save(vault, &login("after")).unwrap();
        drop(s.raw);
    }

    #[tokio::test]
    async fn incomplete_session_ends_after_done() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let me = a.peer_id();
        // A hand-driven A whose Done names records it never sends.
        let mut s = start_raw(&net, me, &b, vault).await;
        let vector = s.raw.opening().await;
        assert_eq!(vector, [(me, 1)]);
        s.raw.send(members_of(&a, vault)).await;
        s.raw.send(Msg::VersionVector { vector }).await;
        s.raw
            .send(Msg::Done {
                vector: vec![(me, 7)],
            })
            .await;
        // B ends on its own; the raw end stays open until B closes the stream.
        let ob = bounded("B ends", s.task).await.unwrap().unwrap();
        assert!(!ob.complete && !ob.degraded, "{ob:?}");
        let (frames, end) = s.raw.rest().await;
        assert_eq!(frames.last().map(kind), Some("Done"));
        assert!(
            matches!(end, Error::Transport(TransportError::Closed)),
            "{end:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_recheck_vectors_do_not_multiply_the_backfill() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let me = a.peer_id();
        // About 80 KiB of records: one backfill fills the 64 KiB stream buffer and stays in
        // the queue while the peer does not read.
        for _ in 0..20 {
            a.entry()
                .save(vault, &padded_entry(EntryId::random(), 4_000))
                .unwrap();
        }
        let mut s = start_raw(&net, b.peer_id(), &a, vault).await;
        let vector = s.raw.opening().await;
        assert_eq!(vector, [(me, 21)]);
        s.raw.send(members_of(&b, vault)).await;
        s.raw
            .send(Msg::VersionVector {
                vector: vector.clone(),
            })
            .await;
        s.raw.send(Msg::Done { vector }).await;
        bounded("A completes", s.complete.notified()).await;
        // The peer does not read and asks for everything 50 times.
        for _ in 0..50 {
            s.raw
                .send(Msg::VersionVector {
                    vector: vec![(me, 0)],
                })
                .await;
        }
        // Paused time advances only when every task waits: A has read all 50 vectors.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut seen: BTreeMap<(PeerId, u64), usize> = BTreeMap::new();
        while let Ok(frame) =
            tokio::time::timeout(Duration::from_secs(10), wire::read_msg(&mut s.raw.0)).await
        {
            if let Msg::Records { items, .. } = frame.unwrap() {
                for id in ids(&items) {
                    *seen.entry(id).or_default() += 1;
                }
            }
        }
        // The first re-check was answered at once; the 49 others as one, once the queue was
        // empty.
        assert_eq!(seen.len(), 21);
        assert!(seen.values().all(|n| *n <= 2), "{seen:?}");
        drop(s.raw);
        let oa = bounded("A ends", s.task).await.unwrap().unwrap();
        assert!(oa.complete);
    }

    #[tokio::test]
    async fn locked_device_syncs_and_indexes_on_unlock() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let id = a.entry().save(vault, &login("one")).unwrap();
        a.entry().save(vault, &login("two")).unwrap();
        b.lock();
        let (oa, ob) = sync_once(&net, &a, &b).await.unwrap();
        assert!(oa.complete && ob.complete, "{oa:?} {ob:?}");
        assert_eq!(mark(&b, vault, a.peer_id()), 3);
        assert!(b.entry().get(vault, id).is_err()); // locked
        b.unlock(PAIRED_PASSWORD).unwrap();
        assert!(b.entry().get(vault, id).is_ok()); // ADR 0009
        assert_eq!(state(&a), state(&b));
    }

    #[tokio::test]
    async fn direct_only_session_stops_on_relayed_path() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let direct = Setup {
            dial: PathPolicy::DirectOnly,
            policy: PathPolicy::DirectOnly,
            ..Setup::default()
        };
        let pair = start(&net, &a, &b, direct).await;
        pair.completed().await;
        // The path becomes relayed; the manager tells both sessions.
        net.set_path(a.peer_id(), b.peer_id(), PathKind::Relayed);
        pair.a.path.send_replace(PathKind::Relayed);
        pair.b.path.send_replace(PathKind::Relayed);
        let id = a.entry().save(vault, &login("not sent")).unwrap();
        let relay_only = |r: &Result<SessionOutcome>| {
            matches!(r, Err(Error::Transport(TransportError::RelayOnly)))
        };
        let [ra, rb] = pair.join().await;
        assert!(relay_only(&ra) && relay_only(&rb), "{ra:?} {rb:?}");
        assert!(b.entry().get(vault, id).is_err());

        // A session that starts on a relayed path stops before it writes a frame.
        let relayed = Setup {
            policy: PathPolicy::DirectOnly,
            ..Setup::default()
        };
        let pair = start(&net, &a, &b, relayed).await;
        let [tap_a, tap_b] = pair.taps();
        let [ra, rb] = pair.join().await;
        assert!(relay_only(&ra) && relay_only(&rb), "{ra:?} {rb:?}");
        assert!(tap_a.written().is_empty() && tap_b.written().is_empty());
    }
}
