//! Path policy (ADR 0002): application data crosses a relay only for a vault with "Allow relayed
//! sync" on.
//!
//! iroh selects one path per remote endpoint and applies it to every connection to it (the
//! selected path carries the data; QUIC keeps the others as backups). A watcher per connection
//! follows that selection ([`watch`]):
//! - it keeps `ConnState`'s selected path current (`IrohStream::path()` reads it);
//! - on a relay selection it closes a `DirectOnly` outgoing connection that has carried a stream
//!   (open or ended), after it set `violated` (its streams then fail with `RelayOnly`); a
//!   never-used `DirectOnly` connection (after `RelayOnly`) stays, an `AllowRelay` or incoming
//!   connection is never closed for its path ([`on_event`]);
//! - it reports the selected path per peer (`PathChanged`, only when the peer's kind changes).
//!
//! The decision and the stream count share one lock (`ConnState::set_selected`, `StreamSlot::direct`),
//! so a `DirectOnly` stream is either counted before the watcher decides (and the connection is
//! closed) or sees the relay selection (and is not opened).
//!
//! Residual (spec §3.1 accepts it, "closed on the path-change event"): QUIC packets already in
//! flight when iroh switches paths can be resent over the relay before the watcher closes the
//! connection; they are TLS ciphertext of encrypted records.

use std::sync::Arc;

use futures::StreamExt;
use iroh::TransportAddr;
use iroh::endpoint::{Connection, PathEvent, PathEventStream, PathList};
use p2pass_core::{PathKind, PathPolicy, PeerId};

use crate::conn::{ConnState, Pool};

/// What the watcher does with a connection after a change of its selected path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathAction {
    Continue,
    /// Set `violated` and close the connection.
    Violate,
}

/// Pure transition used by the watcher. `policy` is None for an incoming connection;
/// `has_carried_streams` is true once the connection carried a stream (open or ended: an ended
/// stream's unacknowledged data is still queued), false only for a never-used (kept) connection.
pub(crate) fn on_event(
    policy: Option<PathPolicy>,
    has_carried_streams: bool,
    selected_is_relay: bool,
) -> PathAction {
    if policy == Some(PathPolicy::DirectOnly) && has_carried_streams && selected_is_relay {
        PathAction::Violate
    } else {
        PathAction::Continue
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
        // `violated` is set: no stream of this connection writes again.
        conn.close(0u32.into(), b"");
        pool.forget_violated(peer, conn.stable_id());
    }
}

/// The watcher of one connection: until the connection closes, every `Selected` event (or, after
/// `Lagged`, the selected path of a new snapshot) goes to [`on_selected`]. `events` was
/// subscribed before the first snapshot, so no change falls between them. `Opened` and `Closed`
/// change nothing.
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
        let event = tokio::select! {
            biased;
            _ = &mut closed => return,
            event = events.next() => match event {
                Some(event) => event,
                None => return,
            },
        };
        let selected = match event {
            PathEvent::Selected { remote_addr, .. } => Selected::of_addr(&remote_addr),
            PathEvent::Lagged { .. } => Selected::of_paths(&conn.paths()),
            _ => continue,
        };
        on_selected(&pool, &conn, &state, peer, selected);
    }
}

#[cfg(test)]
mod tests {
    use p2pass_core::PathPolicy;

    use super::*;

    #[test]
    fn policy_table() {
        assert!(matches!(
            on_event(Some(PathPolicy::DirectOnly), true, true),
            PathAction::Violate
        ));
        assert!(matches!(
            on_event(Some(PathPolicy::DirectOnly), true, false),
            PathAction::Continue
        ));
        // A stream-less DirectOnly connection (after RelayOnly) stays.
        assert!(matches!(
            on_event(Some(PathPolicy::DirectOnly), false, true),
            PathAction::Continue
        ));
        assert!(matches!(
            on_event(Some(PathPolicy::AllowRelay), true, true),
            PathAction::Continue
        ));
        assert!(matches!(on_event(None, true, true), PathAction::Continue));
    }
}
