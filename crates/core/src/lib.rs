//! p2pass core: vault, crypto, storage and sync logic. No UI and no iroh dependency.

mod biometric;
mod clients;
pub mod codec;
mod connected;
mod core;
pub mod crypto;
mod entry;
pub mod failpoint;
pub mod fingerprint;
pub mod generator;
pub mod hlc;
pub mod identity;
mod ids;
mod index;
mod ingest;
mod invite;
pub mod ipc;
mod join;
pub mod keystore;
pub mod lww;
pub mod members;
pub mod model;
mod node;
pub mod origin;
mod password;
pub mod record;
pub mod schema;
mod settings;
pub mod store;
mod sync;
#[cfg(test)]
pub(crate) mod test_vectors;
#[cfg(any(test, feature = "testutil"))]
pub mod testutil;
pub mod totp;
pub mod transport;
mod vault;
pub mod wire;

pub use crate::core::{
    Core, CoreConfig, CoreEvent, Diagnostics, JoinRequestId, LockState, Sas, SyncStatus,
};
pub use biometric::{BiometricApi, BiometricStatus};
pub use clients::{ClientApi, ClientId, ClientInfo, ClientKind, ClientToken, LABEL_LIMIT};
pub use connected::{
    CheckStatus, ConnectedApi, ConnectedError, ConnectedResult, Credential, LoginCheck, LoginItem,
};
pub use crypto::{KdfParams, LocalKey, TopicKey, VaultKey};
pub use entry::{EntryApi, EntrySummary, FolderFilter, FolderSummary, PreviousPassword};
pub use fingerprint::Fingerprint;
pub use hlc::{Clock, Hlc};
pub use identity::DeviceIdentity;
pub use ids::{EntryId, PeerId, Topic, VaultId};
pub use ingest::QuarantineReason;
pub use invite::Invite;
pub use join::JoinSession;
pub use node::{InviteApi, InviteTicket, Node, NodeOptions, OwnVector};
pub use settings::SettingsApi;
pub use sync::floors::{AHEAD_LIMIT_MS, Floor, HealthFloors, not_ahead};
pub use sync::health::{MemberHealth, PeerVector, VaultHealth, covers};
pub use transport::{
    AddrHint, PathKind, PathPolicy, Stream, TResult, Transport, TransportError, TransportEvent,
    classify, io_error,
};
pub use vault::{MemberInfo, VaultApi, VaultSummary};

/// True when a test feature (`test-keystore`, `mem-transport` or `testutil`) is on, also
/// through feature unification (for example `cargo build --workspace --all-targets`). A product
/// binary refuses to start when it is true (R6).
pub const TEST_FEATURES_ENABLED: bool = cfg!(any(
    feature = "test-keystore",
    feature = "mem-transport",
    feature = "testutil"
));

/// Result type used across the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Every failure the core reports.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("the vault store is locked")]
    Locked,
    #[error("the vault store is not set up yet")]
    NeedsSetup,
    #[error("the vault store is already set up")]
    AlreadySetUp,
    #[error("wrong password")]
    WrongPassword,
    #[error("not found")]
    NotFound,
    /// §4.3/§4.4 validation failure.
    #[error("schema violation: {0}")]
    Schema(String),
    /// Record larger than 65,536 bytes.
    #[error("record too large: {size} bytes (limit {limit})")]
    TooLarge { size: usize, limit: usize },
    #[error("record timestamp is too far ahead of the local clock")]
    ClockTooFarAhead,
    #[error("hybrid logical clock counter overflow")]
    ClockCounterOverflow,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("record author is unknown")]
    UnknownAuthor,
    /// Two different records under one `(vault, author, seq)`: the author is forked (§5).
    /// The author shows as its first 8 hex characters.
    #[error("device identity {} is in use on two computers (forked at seq {seq})", hex::encode(&.author.0[..4]))]
    Forked { author: PeerId, seq: u64 },
    #[error("invalid vault member")]
    InvalidMember,
    /// One error for every join failure (§6, no oracle).
    #[error("join rejected")]
    JoinRejected,
    /// `InviteApi::accept` found only a relayed path to the inviter, before any join request
    /// went out (§4.8 step 1): the invite is still pending. Ask the user for the relay
    /// consent, then call `InviteApi::accept_relayed` with the same code.
    #[error("the inviter is reachable only through a relay; ask the user, then use accept_relayed")]
    RelayConsentRequired,
    #[error("biometric unlock is unavailable")]
    BiometricUnavailable,
    #[error("biometric prompt was cancelled")]
    BiometricCancelled,
    #[error("biometric enrollment changed; unlock with the password")]
    BiometricInvalidated,
    #[error("transport: {0}")]
    Transport(#[from] TransportError),
    #[error("protocol error: {0}")]
    Protocol(String),
    /// A sync session is ingesting records of this device that it lost (a restore, §5): a
    /// write now would reuse a `seq` that the other devices hold.
    #[error("your other devices have newer records of this device; try again in a moment")]
    OwnHistoryBehind,
    #[error("storage error: {0}")]
    Storage(String),
    #[error("key store error: {0}")]
    KeyStore(String),
    #[error("cryptographic failure")]
    Crypto,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forked_error_shows_short_author_and_seq_only() {
        let e = Error::Forked {
            author: PeerId([0xab; 32]),
            seq: 12,
        };
        let msg = e.to_string();
        assert!(msg.contains("abababab"), "{msg}");
        assert!(!msg.contains("ababababa"), "{msg}");
        assert!(msg.contains("12"), "{msg}");
    }
}
