//! The allowlist of core names (§3). This is the only file of `apps/desktop/src` that names
//! the core crate: every other file imports from `crate::core_api`. One re-export per line, and
//! each line must be in the list "Core and net-iroh API as built" of the phase-1D plan;
//! `scripts/check.sh` checks it. Tasks 4a and 12 added their names; the sync details plan
//! (Task 6) added the health floors and the sync health, and its Task 7 the fingerprint.
//!
//! `KeyStore` is here only to build `CoreConfig`: `main.rs` writes `KeyStore::Keychain { .. }`
//! and nothing in the desktop calls its `get`, `put` or `delete`.

pub use p2pass_core::AHEAD_LIMIT_MS;
pub use p2pass_core::BiometricApi;
pub use p2pass_core::BiometricStatus;
pub use p2pass_core::Clock;
pub use p2pass_core::Core;
pub use p2pass_core::CoreConfig;
pub use p2pass_core::CoreEvent;
pub use p2pass_core::Diagnostics;
pub use p2pass_core::EntryApi;
pub use p2pass_core::EntryId;
pub use p2pass_core::EntrySummary;
pub use p2pass_core::Error;
pub use p2pass_core::Fingerprint;
pub use p2pass_core::Floor;
pub use p2pass_core::FolderFilter;
pub use p2pass_core::FolderSummary;
pub use p2pass_core::HealthFloors;
pub use p2pass_core::Invite;
pub use p2pass_core::InviteApi;
pub use p2pass_core::InviteTicket;
pub use p2pass_core::JoinRequestId;
pub use p2pass_core::JoinSession;
pub use p2pass_core::KdfParams;
pub use p2pass_core::LockState;
pub use p2pass_core::MemberHealth;
pub use p2pass_core::MemberInfo;
pub use p2pass_core::Node;
pub use p2pass_core::PeerId;
pub use p2pass_core::Result;
pub use p2pass_core::Sas;
pub use p2pass_core::SettingsApi;
pub use p2pass_core::SyncStatus;
pub use p2pass_core::TEST_FEATURES_ENABLED;
pub use p2pass_core::Transport;
pub use p2pass_core::TransportError;
pub use p2pass_core::VaultApi;
pub use p2pass_core::VaultHealth;
pub use p2pass_core::VaultId;
pub use p2pass_core::VaultSummary;
pub use p2pass_core::generator::Mode;
pub use p2pass_core::generator::generate;
pub use p2pass_core::keystore::KeyStore;
pub use p2pass_core::model::Card;
pub use p2pass_core::model::Entry;
pub use p2pass_core::model::EntryBody;
pub use p2pass_core::model::Folder;
pub use p2pass_core::model::Identity;
pub use p2pass_core::model::Kind;
pub use p2pass_core::model::Login;
pub use p2pass_core::model::Passkey;
pub use p2pass_core::model::Secret;
pub use p2pass_core::model::SecretField;
pub use p2pass_core::model::SecretValue;
pub use p2pass_core::model::SshKey;
pub use p2pass_core::not_ahead;
pub use p2pass_core::record::RECORD_LIMIT;
pub use p2pass_core::schema::FIELD_NAME_LIMIT;
pub use p2pass_core::schema::NAME_LIMIT;
pub use p2pass_core::totp::code;
