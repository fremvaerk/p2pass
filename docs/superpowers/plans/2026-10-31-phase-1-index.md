# Phase 1 Implementation Plan — Index

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement the sub-plans task-by-task. This index has no tasks of its own; it fixes the order of the sub-plans and the interfaces between them.

**Goal:** Ship phase 1 of p2pass: `crates/core` + `crates/net-iroh` + the macOS desktop app (`apps/desktop`, Slint).

**Architecture:** A platform-neutral Rust core owns all crypto, storage, sync and pairing and is tested against an in-memory `Transport`. `net-iroh` is the only real `Transport`. The Slint desktop app calls the core API from Rust and never sees keys or ciphertext.

**Tech Stack:** Rust 1.99.1, rusqlite (bundled SQLite), RustCrypto + dalek crates, ciborium, tokio, iroh 1.4, Slint 1.18 (`renderer-skia`), objc2 + security-framework on macOS.

**Spec:** `docs/superpowers/specs/2026-08-23-p2pass-design.md` (§2–§8, §11–§13) and `docs/adr/0001`–`0025`.

## Phase-1 acceptance (spec §13, verbatim)

> Two Macs create/join a vault via QR with SAS, CRUD all entry kinds (incl. `Secret` with text and bytes fields), sync over internet (direct) and LAN, correct pause + opt-in on relay-only paths, lock/unlock with Touch ID

Scope (ADR 0019, amended 2026-10-31): all entry kinds of §4.3 including `Folder` (one level, ADR 0022) and `Secret` (ADR 0023), password generator, vault create / join / leave (§6), unlock / lock (§7), relay policy (ADR 0002), topic from vault key (ADR 0021).

Out of phase 1: §9 (extension, native host, CLI, connected-app socket and ACL), ssh-agent, `crates/ffi`, `apps/mobile`, nested folders, Linux / Windows / Android, export / import, history UI.

## Sub-plans and order

| # | File | Ends with |
|---|---|---|
| 1A | `2026-10-31-phase-1a-core-local-vault.md` | A single-device vault (create, CRUD all kinds, lock / unlock, password change) that passes the §12 core tests that need no second device. |
| 1B | `2026-10-31-phase-1b-core-sync-pairing.md` | Two in-process cores pair with invite + SAS and converge over the in-memory transport, incl. relay pause / opt-in. |
| 1C | `2026-10-31-phase-1c-net-iroh.md` | Two processes pair and sync over real iroh on one machine and on a LAN; `DirectOnly` refuses a relay-only path and `AllowRelay` syncs. |
| 1D | `2026-10-31-phase-1d-desktop-slint.md` | The §13 acceptance on two Macs. |

Why this order:

- 1A first: every other plan consumes its record format, store and lock model. It needs no network.
- 1B before 1C: sync and pairing logic are written once against the `Transport` / `Stream` traits (ADR 0003) and proven with a deterministic in-memory transport (partitions, path changes, kills) before real networking adds noise.
- 1C before 1D: the desktop needs a real transport for the acceptance; 1C also proves the iroh assumptions (path detection, EKM, mDNS) that the UI status depends on.
- 1D last: it is a thin layer on a finished API. Its Touch ID task depends on an open decision (below), so the rest of 1D must not wait on it.

1C and 1D each start with a task that re-checks their Interfaces blocks against the real `crates/core` API and fixes the plan before any code is written.

## Global Constraints (all sub-plans)

- Rust 1.99.1 (rustup; `rust-toolchain.toml` pins it). Cargo workspace at the repo root, edition 2024, resolver 3.
- Crate names and paths (§11): `crates/core` = `p2pass-core`, `crates/net-iroh` = `p2pass-net-iroh`, `apps/desktop` = `p2pass-desktop`.
- Every crate's `Cargo.toml`: `license = "GPL-3.0-or-later"` (ADR 0025).
- §3: "`core` has no UI or iroh dependency. It is unit-testable with an in-memory `Transport`."
- §3: "Everything security-relevant lives in `core`. UIs call a narrow API (`vault.list()`, `entry.save()`, `invite.create()`, `invite.accept()`, `unlock(password)`, `lock()`) and never see keys or ciphertext."
- §3: "Keep it simple: no plugin systems, no generic event buses, no abstractions beyond `Transport` and the entry-type enum." (Platform choices inside core are concrete enums, not traits.)
- §4.5: "Nothing secret is ever written to disk in plaintext."
- Crypto values come from ADR 0020 and §4.1/§4.4; nothing is invented.
- Desktop: Slint 1.18.x, `renderer-skia` on macOS (ADR 0025), no business logic in `.slint` files, macOS first (Apple Silicon).
- `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass at the end of every task.
- Conventional commits; no AI co-author line and no "Generated with" line in any commit.

## Cross-plan interfaces

These signatures are the contract. 1A creates the core API, 1B the transport traits, `Node` and pairing, 1C implements `Transport` for iroh, 1D consumes all of it. A sub-plan that must change one of them updates this section in the same commit.

### `Transport` / `Stream` (1B, `crates/core/src/transport.rs`)

Spec §3.1 made compilable (Spec questions SQ1, SQ2). `async fn` in a trait does not promise `Send` futures, so the methods return `impl Future + Send`; core uses the trait generically (`Arc<T: Transport>`), never as `dyn Transport`. `Stream` is object-safe and boxed.

```rust
use std::future::Future;

// Defined in ids.rs (`id_type!`: bstr serde, Display, to_hex/from_hex), re-exported here and at the crate root.
//   PeerId: Copy, Eq, Hash, Ord. Ed25519 public key (§3.1 Identity).
//   Topic:  Copy, Eq, Hash, no Ord. HMAC-SHA256(topic_key, "p2pass/topic/v1").
pub use crate::ids::{PeerId, Topic};
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AddrHint(#[serde(with = "serde_bytes")] pub Vec<u8>);   // opaque to core; encoded by the transport; CBOR bstr

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PathPolicy { DirectOnly, AllowRelay }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PathKind { Direct, Relayed }

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TransportEvent {
    PeerSeen { peer: PeerId, topic: Option<Topic> },
    PathChanged { peer: PeerId, path: PathKind },
    ConnectionLost { peer: PeerId },
    LanBlocked { blocked: bool },        // macOS Local Network permission denied/restored (1C, SQ32)
}

#[derive(thiserror::Error, Clone, PartialEq, Eq, Debug)]
pub enum TransportError {
    #[error("peer reachable only via relay")] RelayOnly,
    #[error("peer unreachable")] Unreachable,
    #[error("stream closed")] Closed,
    #[error("timeout")] Timeout,
    #[error("transport: {0}")] Other(String),
}
pub type TResult<T> = Result<T, TransportError>;

pub trait Transport: Send + Sync + 'static {
    fn local_peer_id(&self) -> PeerId;
    /// Addresses a peer can use to reach this device now; goes into `Invite.addr_hints` (SQ1).
    fn addr_hints(&self) -> Vec<AddrHint>;
    fn join_topic(&self, topic: Topic) -> impl Future<Output = TResult<()>> + Send;
    fn leave_topic(&self, topic: Topic) -> impl Future<Output = TResult<()>> + Send;
    fn connect(&self, peer: PeerId, addr_hint: Option<AddrHint>, policy: PathPolicy)
        -> impl Future<Output = TResult<Box<dyn Stream>>> + Send;
    fn accept(&self) -> impl Future<Output = TResult<(PeerId, Box<dyn Stream>)>> + Send;
    /// Each call returns a new subscription.
    fn events(&self) -> impl futures::Stream<Item = TransportEvent> + Send + Unpin + 'static;
}

pub trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {
    fn peer(&self) -> PeerId;
    /// Current path; may change during the stream's life.
    fn path(&self) -> PathKind;
    /// TLS 1.3 exporter (RFC 8446 §7.5) bound to this connection. Only key material a transport exposes.
    fn export_keying_material(&self, label: &str, context: &[u8], out: &mut [u8]) -> TResult<()>;
}
```

Helpers in the same module: `pub fn io_error(e: TransportError) -> std::io::Error` and `pub fn classify(e: &std::io::Error) -> TransportError`, so a `RelayOnly` raised inside a stream read or write reaches the sync engine. Every item of this module is re-exported from the crate root (`p2pass_core::{PeerId, Topic, AddrHint, PathPolicy, PathKind, TransportEvent, TransportError, TResult, Transport, Stream, io_error, classify}`); 1C imports them from there, and the frame codec from `p2pass_core::wire` (1B Task 3). The in-memory implementation `MemNetwork` / `MemTransport` / `MemStream` is behind feature `mem-transport` (1B Task 2) at `p2pass_core::transport::mem`.

`connect(.., DirectOnly)` returns `Err(RelayOnly)` when no direct path exists after the transport's upgrade window; a stream opened under `DirectOnly` whose path becomes `Relayed` fails its next read/write with `RelayOnly`.

### Core API (1A; `Node` and invites in 1B; biometrics in 1D)

```rust
// crates/core/src/lib.rs re-exports
pub type Result<T> = std::result::Result<T, Error>;

#[derive(thiserror::Error, Debug)]
pub enum Error {
    Locked, NeedsSetup, AlreadySetUp, WrongPassword,
    NotFound,
    Schema(String),                    // §4.3/§4.4 validation failure
    TooLarge { size: usize, limit: usize }, // record > 65_536 bytes
    ClockTooFarAhead, ClockCounterOverflow,
    InvalidSignature, UnknownAuthor, InvalidMember,
    JoinRejected,                      // one error for every join failure (§6, no oracle)
    BiometricUnavailable, BiometricCancelled, BiometricInvalidated,
    Transport(TransportError),         // 1B Task 1: `#[from] TransportError`
    Protocol(String),
    Storage(String), KeyStore(String), Crypto,
    Forked { author: PeerId, seq: u64 },  // same (vault, author, seq), different bytes (§5 amended, 1A Task 10/16)
    OwnHistoryBehind,                     // 1B Task 4 (not in 1A): local write refused while my own records are backfilled after a restore (§5, SQ34)
}

// Record header (1A Tasks 7 and 10; §4.4 amended 2026-11-01). Canonical keys 1–9 (SQ20, SQ26).
pub struct RecordHeader { pub format: u8 /* 1 */, pub vault_id: VaultId, pub entry_id: EntryId, pub author: PeerId,
    pub seq: u64, pub hlc: Hlc, pub nonce: [u8; 24], pub vault_key_gen: u32 /* v1: 0 */, pub base: Option<(PeerId, u64)> }
pub enum QuarantineReason { DecryptOrParse, UnknownVaultKey }

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)] pub struct VaultId(pub [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)] pub struct EntryId(pub [u8; 16]);

pub struct KdfParams { pub m_kib: u32, pub t: u32, pub p: u32 }   // desktop: 65_536, 3, 4
impl KdfParams { pub const DESKTOP: KdfParams; pub const TEST: KdfParams /* 64 KiB, 1, 1 */; }

pub enum Clock { System, Manual(std::sync::Arc<std::sync::atomic::AtomicU64>) } // unix ms

pub enum KeyStore {
    Memory(MemoryKeyStore),                                  // tests
    #[cfg(target_os = "macos")] Keychain { service: String }, // login keychain, generic passwords
    #[cfg(feature = "test-keystore")] InsecureFile(std::path::PathBuf), // dev/test processes only
}

pub struct CoreConfig {
    pub db_path: std::path::PathBuf,
    pub keystore: KeyStore,
    pub kdf: KdfParams,
    pub clock: Clock,
    pub device_name: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockState { NeedsSetup, Locked, Unlocked }

#[derive(Clone)] pub struct Core { /* Arc<Inner> */ }
impl Core {
    pub fn open(cfg: CoreConfig) -> Result<Core>;   // creates the device identity when missing
    pub fn peer_id(&self) -> PeerId;
    /// Ed25519 seed for a `Transport` implementation only (§3.1: one key for transport and records).
    pub fn transport_secret_key(&self) -> zeroize::Zeroizing<[u8; 32]>;
    pub fn lock_state(&self) -> LockState;
    pub fn setup(&self, password: &str) -> Result<()>;              // §7 first run
    pub fn unlock(&self, password: &str) -> Result<()>;             // §7 unlock(password)
    pub fn lock(&self);                                            // §7 lock()
    pub fn change_password(&self, old: &str, new: &str) -> Result<()>;
    pub fn events(&self) -> tokio::sync::broadcast::Receiver<CoreEvent>;
    pub fn vault(&self) -> VaultApi<'_>;
    pub fn entry(&self) -> EntryApi<'_>;
    pub fn search(&self, query: &str) -> Result<Vec<EntrySummary>>; // all vaults, all folders
    pub fn settings(&self) -> SettingsApi<'_>;
    pub fn biometric(&self) -> BiometricApi<'_>;                    // 1D
    pub fn diagnostics(&self) -> Result<Diagnostics>;               // 1D Task 4a (R7); Err(Locked) while locked
}

impl VaultApi<'_> {
    pub fn list(&self) -> Result<Vec<VaultSummary>>;
    pub fn create(&self, name: &str) -> Result<VaultId>;
    pub fn rename(&self, vault: VaultId, name: &str) -> Result<()>;
    pub fn members(&self, vault: VaultId) -> Result<Vec<MemberInfo>>;
    pub fn quarantine_count(&self, vault: VaultId) -> Result<usize>;
    pub fn allow_relay(&self, vault: VaultId) -> Result<bool>;
    pub fn set_allow_relay(&self, vault: VaultId, allow: bool) -> Result<()>;
    // leave() is on Node (1B): it also leaves the topic.
}

impl EntryApi<'_> {
    pub fn list(&self, vault: VaultId, filter: FolderFilter) -> Result<Vec<EntrySummary>>;
    pub fn folders(&self, vault: VaultId) -> Result<Vec<FolderSummary>>;
    pub fn get(&self, vault: VaultId, entry: EntryId) -> Result<Entry>;   // one-shot; UI must not cache
    pub fn measure(&self, vault: VaultId, entry: &Entry) -> Result<usize>; // full record bytes
    pub fn save(&self, vault: VaultId, entry: &Entry) -> Result<EntryId>;  // §3 entry.save()
    pub fn delete(&self, vault: VaultId, entry: EntryId) -> Result<()>;
    pub fn dismiss_lost_versions(&self, vault: VaultId, entry: EntryId) -> Result<()>; // §4.4 lost-version warning (SQ27)
    pub fn move_to_vault(&self, from: VaultId, entry: EntryId, to: VaultId) -> Result<EntryId>;
}

pub enum FolderFilter { All, NoFolder, Folder(EntryId) }

pub struct Entry {
    pub entry_id: EntryId,
    pub folder: Option<EntryId>,
    pub created_at: u64, pub updated_at: u64,   // unix ms, informational
    pub deleted: bool,
    pub body: EntryBody,
}
impl Entry { pub fn new(body: EntryBody) -> Entry; /* random entry_id */ pub fn kind(&self) -> Kind; }
pub enum EntryBody { VaultMeta(VaultMeta), Folder(Folder), Login(Login), SshKey(SshKey),
                     Card(Card), Identity(Identity), Passkey(Passkey), Secret(Secret) }
pub enum Kind { VaultMeta, Folder, Login, SshKey, Card, Identity, Passkey, Secret }
// Field structs: plan 1A Task 5 (§4.3 verbatim + SQ7 for Identity).

pub struct VaultSummary { pub id: VaultId, pub name: String, pub entry_count: usize,
                          pub quarantined: usize, pub allow_relay: bool,
                          pub forked: Vec<MemberInfo> /* device identities seen on two computers, §5 */ }
pub struct FolderSummary { pub id: EntryId, pub name: String, pub entry_count: usize }
pub struct EntrySummary { pub vault: VaultId, pub id: EntryId, pub kind: Kind, pub title: String,
                          pub username: Option<String>, pub urls: Vec<String>, pub rp_id: Option<String>,
                          pub folder: Option<EntryId>, pub field_names: Vec<String>,
                          pub lost_version: bool /* parallel edit lost and not dismissed, §4.4 */ }
pub struct MemberInfo { pub peer: PeerId, pub name: Option<String>, pub is_self: bool }
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diagnostics { pub unreadable_vaults: Vec<VaultId>, pub damaged_vaults: Vec<VaultId>, // 1D Task 4a
                         pub damaged_entries: usize, pub skipped_rows: usize,
                         pub missing_topic_keys: Vec<VaultId> /* topic-key item missing: the vault never syncs */ }

pub struct SettingsApi<'a>;
impl SettingsApi<'_> {
    pub fn auto_lock_minutes(&self) -> Result<u32>;            // default 15
    pub fn set_auto_lock_minutes(&self, m: u32) -> Result<()>;
}

pub mod generator {
    pub enum Mode { Chars { length: usize, lower: bool, upper: bool, digits: bool, symbols: bool },
                    Passphrase { words: usize, separator: String, capitalize: bool } }
    pub fn generate(mode: &Mode) -> crate::Result<zeroize::Zeroizing<String>>;
}
pub mod totp { pub fn code(secret: &str, unix_s: u64) -> crate::Result<(String, u32 /* secs left */)>; }

#[derive(Clone, Debug)]
pub enum CoreEvent {
    Locked, Unlocked,
    VaultsChanged,
    EntriesChanged { vault: VaultId },
    QuarantineChanged { vault: VaultId, count: usize },
    SyncStatus { vault: VaultId, status: SyncStatus },               // 1B Task 5
    JoinConfirm { request: JoinRequestId, device_name: String, vault_name: String, sas: Sas }, // 1B Task 7
    JoinConfirmClosed { request: JoinRequestId },                    // 1B Task 7: timeout or disconnect
    JoinAdmittedNoAck { device_name: String, vault_name: String },   // 1B Task 7: §6 step 6 message
    ForkDetected { vault: VaultId, author: PeerId },                 // 1A Task 16 / 1B: §5 forked author
    LanBlocked { blocked: bool },                                    // 1B Task 5 forwards TransportEvent::LanBlocked
}

// SyncStatus: 1B Task 5; Sas and JoinRequestId: 1B Task 7 (all in core.rs, re-exported from lib.rs)
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SyncStatus { NoPeers, Syncing, InSync, Paused { relay_only: Vec<MemberInfo> } }
#[derive(Clone, Copy, PartialEq, Eq, Debug)] pub struct Sas(pub u32);  // Display: "123 456"
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)] pub struct JoinRequestId(pub u64);
```

### `Node` and invites (1B, `crates/core/src/node.rs`, `invite.rs`)

```rust
#[derive(Clone)] pub struct Node<T: Transport> { /* core, Arc<T>, sync manager handle */ }
impl<T: Transport> Node<T> {
    /// Spawns the accept loop and the sync scheduler on the current tokio runtime.
    pub fn start(core: Core, transport: std::sync::Arc<T>) -> Node<T>;
    pub fn core(&self) -> &Core;
    pub fn invite(&self) -> InviteApi<'_, T>;
    pub fn leave(&self, vault: VaultId) -> impl Future<Output = Result<()>> + Send;
    pub fn sync_status(&self, vault: VaultId) -> SyncStatus;
    pub fn sync_now(&self);                                   // trigger (§5)
    pub fn lan_blocked(&self) -> bool;                        // last TransportEvent::LanBlocked value
    pub fn shutdown(&self) -> impl Future<Output = ()> + Send;
}
impl<T: Transport> InviteApi<'_, T> {
    pub fn create(&self, vault: VaultId) -> Result<InviteTicket>;   // §3 invite.create()
    pub fn cancel(&self, ticket: &InviteTicket);
    pub fn confirm(&self, request: JoinRequestId, allow: bool);     // answer to CoreEvent::JoinConfirm
    pub fn accept(&self, code: &str) -> impl Future<Output = Result<JoinSession>> + Send; // §3 invite.accept()
}
pub struct InviteTicket { pub code: String /* "P2PASS1:" + base32 */, pub expires_at: u64 }
pub struct JoinSession { /* joiner side, after the SAS is known */ }
impl JoinSession {
    pub fn sas(&self) -> Sas;
    pub fn vault_id(&self) -> VaultId;
    /// Waits for JoinAccepted, commits, sends JoinAck. Err(JoinRejected) on decline/timeout/any failure.
    pub fn finish(self) -> impl Future<Output = Result<VaultId>> + Send;
}
```

Which 1B task adds what: Task 5 `Node::{start, core, sync_status, sync_now, lan_blocked, shutdown}`; Task 6 `Node::invite`, `InviteApi::{create, cancel}`, `InviteTicket`; Task 7 `InviteApi::{accept, confirm}`, `JoinSession`; Task 8 `Node::leave`.

### Biometric API (1D, `crates/core/src/biometric.rs`)

```rust
pub enum BiometricStatus { Unavailable, NotEnrolled, Enrolled, LockedOut }  // LockedOut once after a lockout deleted the item (1D R149, R179)
impl BiometricApi<'_> {
    pub fn status(&self) -> BiometricStatus;
    pub fn enroll(&self) -> Result<()>;         // needs Unlocked; stores local key under biometryCurrentSet
    pub fn disable(&self) -> Result<()>;
    /// Shows the Touch ID prompt; Ok → Unlocked. `Core::lock()` cancels it (BiometricCancelled), also while
    /// locked; in the desktop ⌘L, menu Lock and a system sleep call it in every state (1D R135, amends R16).
    pub fn unlock(&self) -> impl Future<Output = Result<()>> + Send;
}
```

### Desktop

1D consumes the items above and, from `p2pass-net-iroh` (1C), `IrohTransport::{bind, online, close}`, `IrohConfig::default()` and `RelayChoice`. It adds three core items of its own, each implemented inside `crates/core`: `BiometricApi` (1D Task 12, with a lock-request watch in `core.rs` so a `lock()` while locked — in the desktop only ⌘L / menu Lock — cancels a pending Touch ID prompt), `Core::diagnostics()` / `Diagnostics` (1D Task 4a, R7), and `pub const TEST_FEATURES_ENABLED: bool` in `crates/core/src/lib.rs` (1D Task 2: true when `test-keystore`, `mem-transport` or `testutil` is on; the desktop refuses to start then).

Room left for later phases (not planned here): the connected-app socket server goes in a `apps/desktop/src/connected_apps/` module on the Rust side (phase 2); the `clients` table and the ACL clean-up in Leave come with a phase-2 migration; `crates/ffi` wraps the same `Core`/`Node` API (phase 3).

## Phase-1 end-to-end acceptance checklist

Run in 1D Task 13 on two Apple Silicon Macs ("A" and "B"). Each line maps to a phrase of §13.

| §13 phrase | Check | Where proven first |
|---|---|---|
| "Two Macs create/join a vault via QR" | A creates vault "Shared"; A shows invite QR; B scans it with the camera; B lists "Shared". | 1B Task 9 (in-memory), 1C Task 7 (processes), 1D Tasks 9–10 |
| "with SAS" | B shows a 6-digit code; A's confirm dialog shows the same code; Allow → join completes. Decline on a second invite → B shows "Join was rejected". | 1B Task 7 |
| "CRUD all entry kinds" | On A: create, edit, delete one Login, SshKey, Card, Identity, Secret, Folder; Passkey: view, edit display fields, delete (SQ12). Each change appears on B. | 1A Task 14, 1D Tasks 6–8 |
| "incl. `Secret` with text and bytes fields" | Secret with a multiline text field and a 20 KiB `.p12` bytes field; B "Save to file" gives byte-identical output (`shasum`). | 1A Task 14, 1D Task 7 |
| "sync over internet (direct)" | A and B on different networks: B on a second network without a symmetric NAT (not the iPhone hotspot, which gave no direct path on 2026-11-03, `docs/testing/net-iroh-manual.md` L2); edit on A shows on B; evidence: the app's status "In sync" and the `p2pass-node` L2 log line with a direct `Ip(...)` path. | 1C Task 7 (manual), 1D Task 13 |
| "and LAN" | Both on one LAN with internet unplugged on the router; edit syncs via mDNS. | 1C Task 5, Task 7 |
| "correct pause + opt-in on relay-only paths" | Block UDP on B (`pf` rule from 1C Task 6 notes); A shows "B reachable only via relay — sync paused"; turn on "Allow relayed sync" on both; sync resumes. | 1B Task 5, 1C Task 6 |
| (2026-11-01) LAN with the signed app | First launch of the signed app shows the macOS Local Network alert; "Allow" → LAN sync works; "Don't Allow" → the LAN-blocked banner, internet sync still works. | 1C Task 5, 1D Task 13 D9 |
| (2026-11-01) parallel edit visible | A and B edit one Login offline; after sync both show the lost-version notice; Dismiss clears it. | 1A Tasks 11, 14; 1B Task 9; 1D Task 6 |
| "lock/unlock with Touch ID" | Lock (menu, auto-lock, sleep); unlock with Touch ID; lock while the Touch ID prompt is open closes it (met by ⌘L / menu Lock; idle and sleep do not lock while locked, 1D R16); after reboot the password is required. Blocked on Open decision 1 (fork a). | 1D Task 12 |

## Open decisions for the user

1. **Code signing for the ADR 0010 Keychain item. — DECIDED 2026-11-01: (a).** Identity `Apple Development: anatolii.lapytskyi@gmail.com (MMF5SA93UV)` (valid after installing the WWDR G3 intermediate), Team ID `FKCZ69Z8U6`, bundle id `dk.fremvaerk.p2pass.desktop`, provisioning profile `~/Library/Developer/Xcode/UserData/Provisioning Profiles/6015e87e-f1f4-46ad-b591-d8fe00e3b9da.provisionprofile` (Mac Team Provisioning Profile, platform OSX, `keychain-access-groups = FKCZ69Z8U6.*`, this Mac only; free Personal Team profile, expires 2026-11-14 (renewed 2026-11-07; the first one expired 2026-11-08) — Xcode reuses a profile that is still valid, so to renew one before it expires, move the old file out of `~/Library/Developer/Xcode/UserData/Provisioning Profiles/`, then Clean Build Folder (⇧⌘K) and Build (⌘B) in the temporary project `p2pass-signing`, then Clean Build Folder again (the stub app has p2pass's bundle id)). The original options stay below for the record.
   Original text: **Code signing for the ADR 0010 Keychain item.** A Keychain item with a `biometryCurrentSet` access control lives in the data-protection keychain and needs a signed `.app` with a `keychain-access-groups` entitlement. On this Mac `security find-identity -v -p codesigning` reports **0 valid identities**. Plan 1D Task 12 has a fork:
   - **(a)** You create an Apple Development signing identity: a free Apple ID "Personal Team" in Xcode (enough for local dev builds), or the paid Apple Developer Program (needed anyway for Developer ID distribution and notarization). Then Task 12 signs a dev build and proves the Keychain path (enrol, Touch ID unlock, reboot invalidation, generation check, lock cancels the prompt).
   - **(b)** No identity now. 1D ships password unlock first, and Task 12 stays blocked on (a). The §13 phrase "lock/unlock with Touch ID" is then not met. The plan does not offer a weaker substitute (for example an LAContext-only gate around a key in memory), because that does not meet ADR 0010.
   - Side effect in both cases: device keys and `topic_key`s use generic passwords in the login keychain (works unsigned). Unsigned or ad-hoc-signed dev builds change identity on each rebuild, so macOS asks "p2pass wants to use … in your keychain" after a rebuild. A stable signing identity from (a) removes most of these prompts.
   - Known: Team ID `FKCZ69Z8U6`, identity `Apple Development: anatolii.lapytskyi@gmail.com (MMF5SA93UV)`, bundle id `dk.fremvaerk.p2pass.desktop` (SQ16). Needed from you for (a): a macOS development provisioning profile for that bundle id with the Keychain Sharing capability (Xcode makes it; `keychain-access-groups` is a restricted entitlement on macOS and needs it).

2. **Keychain class for the device signing and encryption keys** (spec §4.1 amended 2026-11-01; ADR 0012 amendment). **Default (plans use it unless you choose otherwise): migratable.** Today the keys are generic passwords in the file-based login keychain: that keychain has no accessibility classes, is copied by Migration Assistant and restored by Time Machine. If the keys later move to the data-protection keychain (possible now that the app is signed), the class is `kSecAttrAccessibleAfterFirstUnlock`, not synchronizable, **not** `ThisDeviceOnly`. Intent: a Mac moved with Migration Assistant, or restored from its own backup, keeps its identity. This is **not verified**; 1D Task 13 D10 checks it. A clone used on two Macs is caught by fork detection (§5).
   - **Alternative: `ThisDeviceOnly`** (data-protection keychain). Stops clones, but a one-device user who restores from a backup loses the signing identity, and v1 has no export (ADR 0019) to move the vault to a new identity.
   - The biometric cache item stays `ThisDeviceOnly` (§4.1).

3. **Signing of public release builds. — OPEN, leaning (a) (user, 2026-11-07: "most likely (a), but not now").** Open source does not change what macOS requires. A local build from source is not quarantined, so Gatekeeper does not block it; it gets Touch ID only when its builder signs it with their own Apple Development identity and profile (`make-app.sh --sign --profile`), and an unstable signature brings keychain prompts after each rebuild. A downloaded build that is not notarized shows "Apple cannot check it for malicious software" (macOS 15 and later: System Settings → Privacy & Security → Open Anyway), has no Touch ID (`keychain-access-groups` is a restricted entitlement, -34018 without an Apple-issued profile) and gets keychain prompts after each update. The free Personal Team profile (7 days, this Mac only) is for development and the phase-1 acceptance run, not for distribution.
   - **(a)** The paid Apple Developer Program: a Developer ID certificate, notarization, and a Developer ID provisioning profile for the Keychain entitlement. Release builds open without a warning, Touch ID works, and updates keep keychain access. Also proves to users that a download comes from the project and was not changed.
   - **(b)** Source only, or unsigned downloads; the documentation says that Touch ID needs a self-built signed app. No ADR 0010-compliant Touch ID without the entitlement (a prompt-only `LAContext` gate does not meet it).
   - Decide before the first public release (the notarization task). Re-check `fast-apple-datapath` (iroh's private XNU API) only for an App Store build; Developer ID is fine.

## Spec questions

Each item names the choice the plans make. Items marked Decided are folded into the spec (dated amendment); the others stay open.

- **SQ1 (§3.1, §6)** `Transport` has no way to get this device's address hints, but `Invite.addr_hints` needs them. Plans add `fn addr_hints(&self) -> Vec<AddrHint>`.
- **SQ2 (§3.1)** The trait as written does not compile for a multi-threaded runtime. Plans use `impl Future + Send` returns, tokio's `AsyncRead`/`AsyncWrite`, `Stream: Unpin`, and a `TransportError` with a `RelayOnly` case.
- **SQ3 (§3.1, ADR 0021)** iroh 1.4 discovers by endpoint id and has no topic rendezvous. Plans dial known members by `PeerId` (pkarr/DNS on the internet, mDNS on the LAN) and publish 4-byte topic tags (at most 27, iroh's 245-byte `user_data` limit) in iroh's discovery `user_data` so `PeerSeen` can carry a topic. Rendezvous servers see the tags, which §2.1 already allows ("opaque topic hashes").
- **SQ4 (§4.2, §6, §8)** Member records have no device name, but the join dialog and Settings → Devices show one. Plans send `device_name` in `JoinRequest` and `Hello` and store it in `peers.name` (local, plaintext). The member record format is unchanged.
- **SQ5 (§2, §4.5, ADR 0002)** No table holds the "Allow relayed sync" toggle or the auto-lock interval. Plans add device-local tables `vault_settings` and `settings`. The accepting side also enforces its own vault policy, so relayed data flows only when both devices opted in.
- **SQ6 (§5, §6)** "One QUIC stream per shared vault" vs `Hello { vaults: [topic] }`. Plans send exactly one topic per stream (the list stays for format stability). Join uses the same ALPN; the first frame on a stream decides: `Hello` → sync, `JoinRequest` → join.
- **SQ7 (§4.3, §4.4)** Strict validation is specified only for `Secret`. Plans apply the same strictness (no unknown fields, all fields required) to every kind. `Identity` "name fields, address fields" becomes: `title, first_name, middle_name, last_name, company, address_line1, address_line2, city, region, postal_code, country, phone, email, notes`.
- **SQ8 (ADR 0025, §7)** ADR 0025 names robius-authentication plus a direct `LAContext.invalidate()`. robius 0.3.1 creates its own `LAContext` per call (`src/sys/apple.rs:59`), and `invalidate()` cancels only the context it is called on, so the two do not compose. 1D owns one objc2 `LAContext` for the prompt, the Keychain read, and the cancel, and does not use robius.
- **SQ9 (§4.5, §7)** With zero vaults nothing can be unwrapped, so a wrong password is not detectable. Plans add `devices.password_check` = wrap of a fixed 32-byte zero value with AAD `"p2pass/check/v1"`, tagged with `key_generation`.
- **SQ10 (§3.1, §6)** HKDF inputs are not split into salt/IKM/info. Plans: `topic_key = HKDF-SHA256(salt = none, ikm = vault_key, info = "p2pass/topic-key/v1")`; SAS = `HKDF-SHA256(salt = inviter_id || joiner_id, ikm = secret || ekm, info = "p2pass/sas/v1")`, first 8 output bytes as big-endian u64, `mod 1_000_000`.
- **SQ11 (§4.4, §5)** Quarantined records leave `records`. They passed signature and membership checks, so plans keep them in the log for transfer: they count toward the contiguous `seq` mark and are forwarded in backfill and checkpoint like any other record (the receiver quarantines them too).
- **SQ12 (§8, §13)** "CRUD all entry kinds" for `Passkey`: a passkey is created by WebAuthn (phase 2). Phase 1 offers view, edit of `rp_name`/`user_name`, delete, and move — no "New passkey" form.
- **SQ13 (§5 step 7)** Plans keep a session open after both `Done`s (a "live" phase) so local writes can be pushed on it.
- **SQ14 (ADR 0019)** Passphrase mode needs a word list. Plans use the EFF large word list (7,776 words, CC BY 3.0 US) with an attribution file.
- **SQ15 (§8)** Clipboard lifetime is unspecified. Plans clear a copied secret after 90 s, and on lock, if the clipboard still holds it. No "concealed" pasteboard marker in phase 1.
- **SQ16 (§9.1)** The desktop bundle id is a placeholder in the spec. Plans use `dk.fremvaerk.p2pass.desktop` (user's choice, 2026-11-01).
- **SQ17 (§7)** "Idle" for auto-lock is undefined. Plans use system-wide user idle time (`CGEventSourceSecondsSinceLastEventType`).
- **SQ18 (§6)** Invite string: `P2PASS1:` + RFC 4648 base32 without padding (uppercase fits QR alphanumeric mode).
- **SQ19 (§6)** "Every await … wrapped in a timeout": plans use 30 s for each network step and 2 min for the confirm dialog.
- **SQ20 (§4.2, §4.4)** Canonical CBOR needs a key scheme. Plans use small unsigned-integer keys for the record header, the record wrapper and member records, and serde field names (sorted per RFC 8949 §4.2.1) for the entry plaintext; assignments are in 1A Task 3.
- **SQ21 (§9.2)** `match: Exact` on Login entries is a phase-2 field. Under strict validation (SQ7) adding it later is a schema change; phase 1 does not add it.
- **SQ22 (§4.4, §4.5, §5)** `seq` is "per-author" and `records` is "unique on `(author, seq)`", but the version vector is per vault. With one counter per author across vaults, every vault would see gaps and its contiguous mark would stall. Plans number `seq` per author **per vault** and make `records` unique on `(vault_id, author, seq)`.
- **SQ23 (§5 step 6)** "Complete when both `Done` vectors are equal": a side may send `Done` before it has received the peer's records, so raw vectors can differ although the final states are equal. Plans send `Done.vector` = pointwise max of own and peer vector, and call a session complete when both `Done` vectors are equal **and** equal the local vector after all earlier frames are ingested.
- **SQ24 (§8)** "System notification brings [the join-confirm dialog] forward": a `UNUserNotification` needs a signed bundle. Plans activate the app and request critical dock attention instead; a notification can follow Open decision 1 (a).
- **SQ25 (§4.4)** HLC counter flood: a member can send a record with `counter` near `u32::MAX` at a `wall_ms` up to 1 h ahead; the local clock adopts it and local stamps fail with `ClockCounterOverflow` until real time passes that `wall_ms`. Plans keep §4.4 ("overflow is an error") and `observe` checks the 1 h bound; there is no counter cap. Possible fix if wanted: refuse remote counters above a bound, or let `stamp` move `wall_ms` forward by 1 on overflow.
- **SQ26 (§4.4)** Header keys for the amendment: `8: vault_key_gen` (uint), `9: base` (CBOR `null` or `[author bstr(32), seq uint]`). `format` stays 1.
- **SQ27 (§4.4, §8)** Lost-version warning: shown when a usable record is off the current record's `base` chain and not dismissed; "Dismiss" or a save of the entry stores the current lost record ids as dismissed (device-local table `dismissed_lost`); a new lost record shows it again. Copy: "Another version of this item was saved on another device at the same time. It is stored but not shown."
- **SQ28 (§5)** Fork reporting: the receiver sends a new frame `Forked { author, seq }` and then closes the stream; the other side marks the author forked too.
- **SQ29 (§5)** A forked author is left out of the `Done` comparison (not frozen at the fork point).
- **SQ30 (§4.5, §5)** Fork state: `peers.forked_at_seq` (lowest conflicting `seq`) per vault and author; every later record from that author in that vault is refused; records already held stay.
- **SQ31 (§3.1)** Remote-input caps: 2 relay URLs and 8 direct addresses per peer (invite, hint, discovery); 4 in-flight inbound connections per source address — an IP after address validation, or for a relayed connection the relay-reported endpoint id (SQ45). 1C uses one connection per (peer, policy) per direction with many streams, so a member needs at most 2 connections to a device, whatever the number of shared vaults.
- **SQ32 (§3.1, §8)** Local Network: `Info.plist` gets only `NSLocalNetworkUsageDescription` (TN3179: `NSBonjourServices` is for the Bonjour APIs, which net-iroh does not use; "the multicast entitlement isn't required on macOS"). Detection: a Network-framework probe (`nw_path_get_unsatisfied_reason` = local network denied) at bind and every 60 s; event `TransportEvent::LanBlocked`. Terminal runs are allowed automatically, so only the signed app proves it.
- **SQ33 (§4.1)** The requested class `kSecAttrAccessibleAfterFirstUnlock` exists only in the data-protection keychain; the plans' device keys are in the file-based login keychain, which has no classes and is migratable. See Open decision 2.
- **SQ34 (§5)** Own-author rule: during the block, `save`, `delete`, `move_to_vault` and `rename` of that vault return `Error::OwnHistoryBehind`; the UI says "Catching up with your other devices — try again in a moment."
- **SQ35 (§4.4)** Quarantine reasons are stored as the fixed strings `DecryptOrParse` and `UnknownVaultKey`, never an error text (an error text could quote secret values).
- **SQ36 (§5)** Re-check timing: 5 minutes without any frame sent or received on that session; a session-local timer.
- **SQ37 (§4.2)** The genesis author is pinned locally per vault (`vaults(vault_id, genesis)`) at create/join, because `VaultMeta.created_by` is encrypted and unreadable while locked; `valid_members(vault, genesis, records)` takes it. A joiner rejects a chain with ≠ 1 self-signed record. Several well-signed self-signed records of the pinned genesis author are all accepted by existing members (only the creator's key can make them).
- **SQ38 (§4.1, §7)** §4.1 deletes the biometric cache item before the new generation is committed, §7 after. The code follows §7 (both are safe: open and unlock reject a cache item whose generation differs from `devices.key_generation`). **Decided 2026-11-02 (user delegated):** follow §7. The biometric cache item is deleted after the new generation is committed (§4.1 amended). Deleting first and then failing the commit would lose the cache for nothing; the generation check makes "after" safe.
- **SQ39 (§5, ADR 0002)** Relay refusal: a responder whose vault policy is `DirectOnly` and whose stream path is `Relayed` replies `Hello { vaults: [] }` (the frame a non-member gets) and closes. A dialer that holds the peer as a valid member and reads that reply over a relayed path marks the peer relay-only and shows `Paused`. No new message type (the §5 message list stays fixed). Cost: on a relayed path a dialer cannot tell "removed member" from "relay refused" until a direct path appears. **Decided 2026-11-02 (user delegated):** accepted for v1 (written into §5 step 1). v1 has no member removal (ADR 0008 deferred), so the only "removed member" case is a device that left (Leave); it shows `Paused` until a direct path appears. Revisit when ADR 0008 adds removal: a distinct refusal frame sent only after the member check carries no oracle.
- **SQ40 (§5)** Records of a forked author are not exchanged any more, also below the fork `seq`: the author is left out of `VersionVector`, `Done` and backfill, and its records in an incoming `Records` batch are dropped before ingest (ingest rejects a whole batch that holds one). A third device may miss the forked author's pre-fork records that no peer holds yet. **Decided 2026-11-02 (user delegated):** changed: exchange the common prefix. A forked author with lowest fork `seq` `s` is treated as if its log ended at `s − 1`: ingest refuses only `seq ≥ s`, the vector holds the author capped at `s − 1`, backfill and checkpoint include its records with `seq < s` (the checkpoint picks the highest version among records the receiver accepts), the incoming filter drops only `seq ≥ s`, `Done` still leaves forked authors out (added while writing Task 0, not part of the decision: a side that does not know of the fork skips an author that the peer's `Done` omits when it holds no more of it than the peer's vector offered, so a device that joined after the fork completes), own pushes of a forked own author stay suppressed. This replaces the choice above (it lost data: a device that joins after the fork never got entries whose latest version the forked author wrote before the clone). Folded into §5; implemented in plan 1C Task 0.
- **SQ41 (§5, SQ28)** A received `Forked { author, seq }` is accepted without proof: any member can mark any author (own, another member, a non-member) forked on a peer, and that peer stops syncing the author's records until re-pair. Hardening option: `Forked` carries both conflicting signed records (a §5 message change). Accepted for v1 under the trust model (every member is the user's own device), like SQ25. **Decided 2026-11-02 (user delegated):** accepted under the trust model, plus a cheap check. A received `Forked { author, seq }` whose author is not a valid member of the vault, or whose `seq` is 0 or greater than `i64::MAX`, is a protocol error (close; failed session). A proof-carrying `Forked` (both conflicting signed records) stays deferred to the ADR 0008 (revocation) work, when members may no longer be fully trusted. Folded into §5; the check is in plan 1C Task 0.
- **SQ42 (§5 step 3)** "The peer's vector is empty" never holds for a joiner, because a joiner holds the `VaultMeta` record. Plans send the checkpoint when the sum of the peer's marks is ≤ 1; a false positive (a peer with exactly one record) re-sends idempotent records. **Decided 2026-11-02 (user delegated):** accepted. The checkpoint goes to a peer whose marks sum to at most 1 (a fresh joiner holds at most its `VaultMeta` record); a false positive only re-sends idempotent records. Folded into §5 (the Checkpoint phase is step 4 of the spec's list).
- **SQ43 (§5 own-author rule, SQ34)** The write block is released when the peer's `Done` passes the claim check (own mark ≥ the peer's claimed mark), not at session end; session end stays the fallback. While the block is held, every frame wait is ≤ 30 s. A re-check `VersionVector` that claims more of my own records than I hold is a protocol error; the next session applies the full rule. **Decided 2026-11-02 (user delegated):** accepted. The own-author write block is released when the peer's `Done` passes the claim check (own mark ≥ claimed); session end stays the fallback; while the block is held every frame wait is at most 30 s; a re-check `VersionVector` that claims more of this device's own records than it holds is a protocol error. Folded into §5.
- **SQ44 (§5 step 2)** `Members` is sent again on a member-set change and before every re-check `VersionVector` (the spec sends it only at step 2), and a member change also emits `VaultsChanged`. Reason: with 3 or more devices a new member could stay out of sync without bound. **Decided 2026-11-02 (user delegated):** accepted. `Members` is sent again on a member-set change and before every re-check `VersionVector`; a member change emits `VaultsChanged`. Folded into §5 (steps 2 and 8).
- **SQ45 (§3.1, SQ31)** An incoming connection through a relay shows no source IP (iroh's `IncomingAddr::Relay { url, endpoint_id }`), so SQ31's per-source limit cannot see the host behind a relay. Plans (1C Task 4) count a relayed source by the relay-reported endpoint id, which a stranger can change freely, and keep the totals apart: in flight at most 64 from IP sources and 64 from relayed sources, open at most 128 and 128, so strangers through a relay cannot block LAN connections. An IPv6 source counts by its /64 prefix. IP sources count only after QUIC address validation (`Incoming::retry()`), so a spoofed IP cannot fill another host's slots. Plans also cap open incoming connections (in flight and established) at 8 per source. Open: whether §3.1 should state the relayed case and the open caps.
- **SQ46 (§5, §3.1)** Core rules added by 1C Task 1a and its fix rounds. A relay-only mark expires after 5 minutes and allows one new dial (a `DirectOnly` pair that landed on `RelayOnly` is retried). An incoming Hello wins over this side's own dial that is still in `connect()` (an own dial with an open stream, Hello sent, still refuses the incoming Hello). Unknown topics never read the keystore: a stranger's Hello with an unknown topic is answered from the manager's topic cache, which refreshes on start, on `VaultsChanged`, on lag and after a failed read. `PeerSeen` scans only for a member or when `lift_relay` opened a gate, and net-iroh sends at most one `PeerSeen` per peer per 30 s (first sight and sight after `Expired` are immediate). Open: whether §5 should state these rules.
- **SQ47 (§3.1, SQ31, SQ45)** Inbound limits as built in 1C Task 4 (extends SQ31 and SQ45). Per source: 4 in flight, 8 open. LAN sources and internet sources have separate totals (64 in flight / 128 open each). Internet IPv6 counts per /64 with a /48 aggregate (8 in flight / 16 open). LAN IPv6 counts per full address with a /64 aggregate (16 / 32). Internet IPv4 has no aggregate above the full address. Relayed sources have their own totals (64 / 128) and a budget for unknown ids (8 / 16), where "known" means this side dialed that endpoint id. An IP source counts only after QUIC address validation. Open: whether §3.1 should state these numbers.
- **SQ48 (§3.1, ADR 0002)** `DirectOnly` enforcement as built in 1C Task 4 and the final fix wave. It fails closed: no stream opens before an IP path is selected; a used `DirectOnly` connection closes on any non-direct selection (`RelayOnly` for a relay selection, `Closed` for no selection, so core redials at once); a stream dropped without a clean shutdown on a relay path is reset, not finished. The accepting side has no policy and relies on core's path watch, fed by `PathChanged` (net-iroh re-emits it after a lag). Open: a per-stream policy on the accepting side needs a core `Stream` API change (1D or phase 2). Known gap: iroh 1.4.1 sends no event when a connection's selection becomes `None` on a path switch (see the 1C execution notes, Known residuals).
- **SQ49 (§5, §4.5)** A forked device identity (a restored copy and the original) can stay undetected: two copies that write the same next sequence offline, then sync, both show "In sync" with different records (backfill from the peer's mark + 1, `crates/core/src/sync/session.rs` ~633; completion compares version vectors only, ~787; detection needs a transmitted record at a held sequence, `ingest.rs` ~259–266; `RecordHeader` holds no hash). C keeps one session per (vault, PeerId) (`sync/manager.rs` ~560, ~1474–1479), so the desktop cannot run the live-push fork check (manual D11 steps 2–5 are blocked). Open: a record hash or a per-sequence digest in the exchange, or a documented limit. Found in 1D (R176, R181).
- **SQ50 (§7)** A stale Touch ID item (another boot session or key generation) is refused and deleted at the first attempt, not "on startup" (1D R156): reading the item's payload needs the prompt. Open: amend §7 to the first attempt, or add a non-secret generation/boot attribute so startup can delete it without a prompt. (1D R180.)
- **SQ51 (§8 clipboard)** Text copied with ⌘C from a shown `Secret` value goes through the system copy and gets no 90 s clear; only the Copy action clears (1D R178). Open: watch the pasteboard and clear such a copy too, or keep the system's normal copy for shown text.
