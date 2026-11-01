//! Transport abstraction (ADR 0003). `core` never depends on iroh: a transport crate implements
//! these traits, and `core` uses them generically (`Arc<T: Transport>`), never as `dyn Transport`.
//! `async fn` in a trait does not promise `Send` futures, so the methods return
//! `impl Future + Send`. `Stream` is object-safe and boxed.

use std::future::Future;

use serde::{Deserialize, Serialize};

#[cfg(any(test, feature = "mem-transport"))]
pub mod mem;

// Defined in ids.rs (`id_type!`: bstr serde, Display, to_hex/from_hex), re-exported here and at the crate root.
//   PeerId: Copy, Eq, Hash, Ord. Ed25519 public key (§3.1 Identity).
//   Topic:  Copy, Eq, Hash, no Ord. HMAC-SHA256(topic_key, "p2pass/topic/v1").
pub use crate::ids::{PeerId, Topic};

/// An address a peer can use to reach a device. Opaque to core; encoded by the transport.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AddrHint(#[serde(with = "serde_bytes")] pub Vec<u8>);

/// Whether a connection may use a relay.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PathPolicy {
    DirectOnly,
    AllowRelay,
}

/// The kind of network path a connection currently uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PathKind {
    Direct,
    Relayed,
}

/// Something the transport tells core about a peer or the network.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TransportEvent {
    PeerSeen {
        peer: PeerId,
        topic: Option<Topic>,
    },
    PathChanged {
        peer: PeerId,
        path: PathKind,
    },
    ConnectionLost {
        peer: PeerId,
    },
    /// macOS Local Network permission denied/restored (1C, SQ32).
    LanBlocked {
        blocked: bool,
    },
}

/// A transport failure. `RelayOnly` and `Closed` also travel inside `std::io::Error`
/// (see [`io_error`] and [`classify`]).
#[derive(thiserror::Error, Clone, PartialEq, Eq, Debug)]
pub enum TransportError {
    #[error("peer reachable only via relay")]
    RelayOnly,
    #[error("peer unreachable")]
    Unreachable,
    #[error("stream closed")]
    Closed,
    #[error("timeout")]
    Timeout,
    #[error("transport: {0}")]
    Other(String),
}

pub type TResult<T> = Result<T, TransportError>;

/// The network seen by core. Implemented by iroh (plan 1C) and in memory (`mem`, Task 2).
///
/// `connect(.., DirectOnly)` returns `Err(RelayOnly)` when no direct path exists after the
/// transport's upgrade window; a stream opened under `DirectOnly` whose path becomes `Relayed`
/// fails its next read/write with `RelayOnly`.
pub trait Transport: Send + Sync + 'static {
    fn local_peer_id(&self) -> PeerId;
    /// Addresses a peer can use to reach this device now; goes into `Invite.addr_hints` (SQ1).
    fn addr_hints(&self) -> Vec<AddrHint>;
    fn join_topic(&self, topic: Topic) -> impl Future<Output = TResult<()>> + Send;
    fn leave_topic(&self, topic: Topic) -> impl Future<Output = TResult<()>> + Send;
    fn connect(
        &self,
        peer: PeerId,
        addr_hint: Option<AddrHint>,
        policy: PathPolicy,
    ) -> impl Future<Output = TResult<Box<dyn Stream>>> + Send;
    fn accept(&self) -> impl Future<Output = TResult<(PeerId, Box<dyn Stream>)>> + Send;
    /// Each call returns a new subscription.
    fn events(&self) -> impl futures::Stream<Item = TransportEvent> + Send + Unpin + 'static;
}

/// One bidirectional byte stream to a peer.
pub trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {
    fn peer(&self) -> PeerId;
    /// Current path; may change during the stream's life.
    fn path(&self) -> PathKind;
    /// TLS 1.3 exporter (RFC 8446 §7.5) bound to this connection. Only key material a transport exposes.
    fn export_keying_material(&self, label: &str, context: &[u8], out: &mut [u8]) -> TResult<()>;
}

/// Wraps a [`TransportError`] in an `std::io::Error` (kind `Other`), so it can come out of a
/// stream read or write and still reach the sync engine through [`classify`].
pub fn io_error(e: TransportError) -> std::io::Error {
    std::io::Error::other(e)
}

/// Recovers a [`TransportError`] from an `std::io::Error`. An error made by [`io_error`] comes
/// back unchanged. `UnexpectedEof`, `BrokenPipe` and `ConnectionReset` mean `Closed`; anything
/// else is `Other`.
pub fn classify(e: &std::io::Error) -> TransportError {
    if let Some(t) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<TransportError>())
    {
        return t.clone();
    }
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::ConnectionReset => TransportError::Closed,
        _ => TransportError::Other(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, codec};

    #[test]
    fn relay_only_survives_io_roundtrip() {
        assert_eq!(
            classify(&io_error(TransportError::RelayOnly)),
            TransportError::RelayOnly
        );
        assert_eq!(
            classify(&std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            TransportError::Closed
        );
    }

    #[test]
    fn addr_hint_is_a_cbor_byte_string() {
        assert_eq!(
            codec::to_canonical(&AddrHint(vec![1, 2, 3])).unwrap(),
            [0x43, 1, 2, 3]
        );
    }

    #[test]
    fn transport_error_converts_into_error() {
        assert!(matches!(
            Error::from(TransportError::Closed),
            Error::Transport(TransportError::Closed)
        ));
    }

    // Compile-time checks.
    fn _object_safe(_: Box<dyn Stream>) {}
    fn _generic<T: Transport>(t: std::sync::Arc<T>) {
        let _ = t.local_peer_id();
    }
}
