//! Path policy (ADR 0002): application data crosses a relay only for a vault with "Allow relayed
//! sync" on.
//!
//! iroh selects one path per remote endpoint and applies it to every connection to it (the
//! selected path carries the data; QUIC keeps the others as backups). A watcher per connection
//! follows that selection ([`watch`]); on every path event (`Opened`, `Closed`, `Selected`,
//! `Lagged`) it reads the connection's selected path again from a new snapshot:
//! - it keeps `ConnState`'s selected path current (`IrohStream::path()` reads it);
//! - a `DirectOnly` outgoing connection that has carried a stream (open or ended) and whose
//!   selected path is not direct is stopped and closed ([`on_event`]): on a relay selection its
//!   streams then fail with `RelayOnly`; with no path selected (the selected path was abandoned,
//!   or the endpoint selected a path that this connection does not have yet) they fail with
//!   `Closed` ([`Stop`]), so core does not mark the peer relay-only for a direct → direct
//!   switch, and the next `connect` dials a new connection. With no validated selected path,
//!   QUIC may send data on a backup path, the relay path too, so such a connection must not go
//!   on. A never-used `DirectOnly` connection (after `RelayOnly`) stays; an `AllowRelay` or
//!   incoming connection is never closed for its path;
//! - it reports the selected path per peer (`PathChanged`, only when the peer's kind changes;
//!   no report while no path is selected).
//!
//! The decision and the stream count share one lock (`ConnState::set_selected`, `StreamSlot::direct`),
//! so a `DirectOnly` stream is either counted before the watcher decides (and the connection is
//! closed) or sees the selection (and is not opened).
//!
//! Residuals:
//! - Spec §3.1 accepts it ("closed on the path-change event"): QUIC packets already in flight when
//!   iroh switches paths can be resent over the relay before the watcher closes the connection;
//!   they are TLS ciphertext of encrypted records.
//! - A change with no event (iroh 1.4.1, final review I1): when the endpoint selects a path that
//!   this connection does not have yet (selected on another connection to the peer first),
//!   iroh sets this connection's paths to backup and its selection to none without a path
//!   event (`PathStateSender::record_selected` finds no path id and sends nothing). Until the
//!   new path is open and validated on this connection (about one round trip; then its
//!   `Opened` or `Selected` event wakes the watcher), QUIC may send this connection's data on a
//!   backup path, the relay path too, and the watcher does not see it. To report upstream to
//!   iroh: `record_selected` should send an event when the selection becomes none.

use std::sync::Arc;

use futures::StreamExt;
use iroh::TransportAddr;
use iroh::endpoint::{Connection, PathEventStream, PathList};
use p2pass_core::{PathKind, PathPolicy, PeerId, TransportError};

use crate::conn::{ConnState, Pool};

/// What the watcher does with a connection after a change of its selected path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathAction {
    Continue,
    /// Stop the connection ([`Stop`]) and close it.
    Violate,
}

/// Pure transition used by the watcher. `policy` is None for an incoming connection;
/// `has_carried_streams` is true once the connection carried a stream (open or ended: an ended
/// stream's unacknowledged data is still queued), false only for a never-used (kept) connection;
/// `selected_is_direct` is false for a relay path and for no selected path.
pub(crate) fn on_event(
    policy: Option<PathPolicy>,
    has_carried_streams: bool,
    selected_is_direct: bool,
) -> PathAction {
    if policy == Some(PathPolicy::DirectOnly) && has_carried_streams && !selected_is_direct {
        PathAction::Violate
    } else {
        PathAction::Continue
    }
}

/// Why the watcher stopped a `DirectOnly` connection; every stream of it then fails with
/// [`Stop::error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// A relay path was selected: the path policy was violated.
    RelayOnly,
    /// No path was selected.
    NoPath,
}

impl Stop {
    /// The stop for a `Violate` with `selected`: only a relay selection is `RelayOnly`.
    pub(crate) fn of(selected: Selected) -> Stop {
        match selected {
            Selected::Relayed => Stop::RelayOnly,
            Selected::None | Selected::Direct => Stop::NoPath,
        }
    }

    /// The error of every stream of a stopped connection: `RelayOnly` makes core mark the peer
    /// relay-only; `Closed` is a session that ended (core dials again with its backoff).
    pub(crate) fn error(self) -> TransportError {
        match self {
            Stop::RelayOnly => TransportError::RelayOnly,
            Stop::NoPath => TransportError::Closed,
        }
    }
}

/// The selected path of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Selected {
    /// No path selected (yet): not direct.
    None,
    /// An IP path.
    Direct,
    /// A relay path, or any other path that is not an IP path.
    Relayed,
}

impl Selected {
    fn of_addr(addr: &TransportAddr) -> Selected {
        if addr.is_ip() {
            Selected::Direct
        } else {
            Selected::Relayed
        }
    }

    /// The selected path of a snapshot.
    pub(crate) fn of_paths(paths: &PathList<'_>) -> Selected {
        paths
            .iter()
            .find(|p| p.is_selected())
            .map_or(Selected::None, |p| Selected::of_addr(p.remote_addr()))
    }

    pub(crate) fn kind(self) -> Option<PathKind> {
        match self {
            Selected::None => None,
            Selected::Direct => Some(PathKind::Direct),
            Selected::Relayed => Some(PathKind::Relayed),
        }
    }
}

/// Applies a change of `conn`'s selected path: the per-peer report first (so `path()` of every
/// connection to the peer reads `Relayed` at once, and `Direct` only after the report), then
/// `ConnState` (and the violation, under the same lock), then the close. Takes the pool's
/// `outgoing` lock on a violation, so never call it under that lock.
pub(crate) fn on_selected(
    pool: &Pool,
    conn: &Connection,
    state: &ConnState,
    peer: PeerId,
    selected: Selected,
) {
    if let Some(kind) = selected.kind() {
        pool.report_path(peer, kind, false);
    }
    if state.set_selected(selected) == PathAction::Violate {
        // The stop is set: no stream of this connection writes again.
        conn.close(0u32.into(), b"");
        pool.forget_violated(peer, conn.stable_id());
    }
}

/// The watcher of one connection: until the connection closes, every path event (`Opened`,
/// `Closed`, `Selected`, `Lagged`, and any later kind) makes it read the selected path from a new
/// snapshot and give it to [`on_selected`]. iroh changes the snapshot before it sends the event,
/// so the snapshot is at least as new as the event; an abandoned selected path, for example,
/// sends only `Closed`, and the snapshot then has no selected path. `events` was subscribed
/// before the first snapshot, so no change with an event falls between them.
pub(crate) async fn watch(
    pool: Arc<Pool>,
    conn: Connection,
    state: Arc<ConnState>,
    peer: PeerId,
    mut events: PathEventStream,
) {
    let closed = conn.closed();
    tokio::pin!(closed);
    loop {
        tokio::select! {
            biased;
            _ = &mut closed => return,
            event = events.next() => if event.is_none() {
                return;
            },
        }
        let selected = Selected::of_paths(&conn.paths());
        on_selected(&pool, &conn, &state, peer, selected);
    }
}

#[cfg(test)]
mod tests {
    use p2pass_core::PathPolicy;

    use super::*;

    #[test]
    fn policy_table() {
        // The third value: the selected path is direct.
        assert!(matches!(
            on_event(Some(PathPolicy::DirectOnly), true, false),
            PathAction::Violate
        ));
        assert!(matches!(
            on_event(Some(PathPolicy::DirectOnly), true, true),
            PathAction::Continue
        ));
        // A stream-less DirectOnly connection (after RelayOnly) stays, on any selection.
        assert!(matches!(
            on_event(Some(PathPolicy::DirectOnly), false, false),
            PathAction::Continue
        ));
        assert!(matches!(
            on_event(Some(PathPolicy::AllowRelay), true, false),
            PathAction::Continue
        ));
        assert!(matches!(on_event(None, true, false), PathAction::Continue));

        // Final review I1: "not direct" is a relay path or no path; only the relay one reads
        // `RelayOnly` (a relay-only mark in core), no path reads `Closed`.
        for selected in [Selected::Relayed, Selected::None] {
            let direct = selected == Selected::Direct;
            assert_eq!(
                on_event(Some(PathPolicy::DirectOnly), true, direct),
                PathAction::Violate,
                "{selected:?}"
            );
            assert_eq!(
                on_event(Some(PathPolicy::DirectOnly), false, direct),
                PathAction::Continue,
                "{selected:?}, never used"
            );
        }
        assert_eq!(
            Stop::of(Selected::Relayed).error(),
            TransportError::RelayOnly
        );
        assert_eq!(Stop::of(Selected::None).error(), TransportError::Closed);
    }
}
