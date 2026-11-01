//! Fixtures shared by tests in this crate and, behind the `testutil` feature, by other crates.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use crate::codec::to_canonical;
use crate::core::{BiometricCachePayload, Core, CoreConfig};
use crate::crypto::random_nonce;
use crate::hlc::{Clock, Hlc};
use crate::identity::DeviceIdentity;
use crate::keystore::{KeyStore, MemoryKeyStore};
use crate::members::{MemberRecord, Role};
use crate::model::{Entry, EntryBody, Secret, SecretField, SecretValue};
use crate::record::{HeaderFields, RECORD_LIMIT, Record, RecordHeader, seal, seal_unchecked};
use crate::schema::encode_plaintext;
use crate::{EntryId, KdfParams, PeerId, VaultId, VaultKey};

/// A fixed device identity for tests.
pub fn test_identity() -> DeviceIdentity {
    DeviceIdentity::from_bytes(&[0x11; 64]).expect("64 bytes is a valid identity")
}

/// A fixed vault key for tests.
pub fn test_vault_key() -> VaultKey {
    VaultKey::from_bytes([0x22; 32])
}

/// A fixed vault id for tests.
pub fn test_vault_id() -> VaultId {
    VaultId([0x33; 32])
}

/// The entry id used by the size helpers.
pub fn test_entry_id() -> EntryId {
    EntryId([0x44; 16])
}

/// A `Secret` entry whose one concealed bytes field holds `pad_len` bytes.
pub fn padded_entry(entry_id: EntryId, pad_len: usize) -> Entry {
    Entry {
        entry_id,
        folder: None,
        created_at: 1,
        updated_at: 1,
        deleted: false,
        body: EntryBody::Secret(Secret {
            title: "padded".into(),
            fields: vec![SecretField {
                name: "pad".into(),
                value: SecretValue::Bytes(vec![0xAB; pad_len]),
                concealed: true,
            }],
            notes: String::new(),
            confirm_on_use: false,
        }),
    }
}

/// Seals a padded entry with the fixed fixtures and no size check.
fn unchecked_record(pad_len: usize) -> Record {
    let id = test_identity();
    let header = RecordHeader {
        format: 1,
        vault_id: test_vault_id(),
        entry_id: test_entry_id(),
        author: id.peer_id(),
        seq: 1,
        hlc: Hlc {
            wall_ms: 1_700_000_000_000,
            counter: 0,
        },
        nonce: random_nonce(),
        vault_key_gen: 0,
        base: None,
    };
    let plaintext =
        encode_plaintext(&padded_entry(test_entry_id(), pad_len)).expect("padded entry encodes");
    seal_unchecked(header, &plaintext, &test_vault_key(), &id)
}

/// Finds the padding length that gives a record of exactly `n` wire bytes. The wire size grows
/// by one per padding byte, apart from small jumps where a CBOR length head grows (at 256
/// bytes), so this is exact for every `n` the tests use (near 64 KiB).
fn record_with_wire_size(n: usize) -> Record {
    let base = unchecked_record(0).wire_len();
    assert!(n >= base, "no record is smaller than {base} bytes");
    let mut pad = n - base;
    for _ in 0..8 {
        let record = unchecked_record(pad);
        let size = record.wire_len();
        if size == n {
            return record;
        }
        pad = if size < n {
            pad + (n - size)
        } else {
            pad.checked_sub(size - n)
                .unwrap_or_else(|| panic!("wire size {n} is not reachable"))
        };
    }
    panic!("wire size {n} is not reachable");
}

/// A sealed record whose `wire_len()` is exactly `n`. `n` must not exceed `RECORD_LIMIT`.
pub fn record_of_wire_size(n: usize) -> Record {
    assert!(
        n <= RECORD_LIMIT,
        "use record_of_wire_size_unchecked above the limit"
    );
    record_with_wire_size(n)
}

/// Wire bytes of a record of exactly `n` bytes, built without `seal`'s size check.
pub fn record_of_wire_size_unchecked(n: usize) -> Vec<u8> {
    record_with_wire_size(n).to_wire()
}

/// A distinct fixed device identity per `n`, for tests that need several authors.
pub fn identity_n(n: u8) -> DeviceIdentity {
    DeviceIdentity::from_bytes(&[n; 64]).expect("64 bytes is a valid identity")
}

/// Seals `entry` as `author` into the fixed test vault, with `vault_key_gen` 0.
pub fn record_with(
    author: &DeviceIdentity,
    entry: &Entry,
    seq: u64,
    hlc: Hlc,
    base: Option<(PeerId, u64)>,
) -> Record {
    seal(
        HeaderFields {
            vault_id: test_vault_id(),
            entry_id: entry.entry_id,
            seq,
            hlc,
            vault_key_gen: 0,
            base,
        },
        entry,
        &test_vault_key(),
        author,
    )
    .expect("test entry seals")
}

/// The fixed time of the manual clock of `core_in` and `reopen`.
pub const TEST_NOW_MS: u64 = 1_700_000_000_000;

fn test_config(dir: &Path, ks: &MemoryKeyStore, clock: Clock) -> CoreConfig {
    CoreConfig {
        db_path: dir.join("p2pass.db"),
        keystore: KeyStore::Memory(ks.clone()),
        kdf: KdfParams::TEST,
        clock,
        device_name: "test device".into(),
    }
}

/// A new core in `dir` with `KdfParams::TEST`, an in-memory key store and a manual clock at
/// `TEST_NOW_MS`. Returns the key store (for `reopen`) and the clock handle.
pub fn core_in(dir: &Path) -> (Core, MemoryKeyStore, Arc<AtomicU64>) {
    let ks = MemoryKeyStore::default();
    let (clock, now) = Clock::manual(TEST_NOW_MS);
    let core = Core::open(test_config(dir, &ks, clock)).expect("test core opens");
    (core, ks, now)
}

/// Opens the core in `dir` with `ks` and the settings of `core_in`; errors are returned.
pub fn open_in(dir: &Path, ks: &MemoryKeyStore) -> crate::Result<Core> {
    let (clock, _) = Clock::manual(TEST_NOW_MS);
    Core::open(test_config(dir, ks, clock))
}

/// Opens the core in `dir` again with the same key store, as after a restart.
pub fn reopen(dir: &Path, ks: &MemoryKeyStore) -> Core {
    open_in(dir, ks).expect("test core reopens")
}

/// The vault key of `vault` in an unlocked `core`, for tests that seal records themselves.
pub fn vault_key(core: &Core, vault: VaultId) -> VaultKey {
    core.with_unlocked(|u| {
        let keys = u.vault_keys();
        let key = keys.get(&vault).ok_or(crate::Error::NotFound)?;
        Ok(VaultKey::from_bytes(*key.as_bytes()))
    })
    .expect("vault key is in the unlocked state")
}

/// A new device identity that is a member of `vault`: its member record is signed by the
/// identity of `core` and goes through `ingest_members`, as it would arrive from a peer.
pub fn second_member(core: &Core, vault: VaultId) -> DeviceIdentity {
    let member = DeviceIdentity::generate();
    let hlc = core.peek_stamp().expect("clock has room");
    let record = MemberRecord::sign(
        vault,
        member.peer_id(),
        member.enc_public(),
        Role::Full,
        hlc,
        core.identity(),
    );
    let added = core
        .ingest_members(vault, vec![record])
        .expect("member record is stored");
    assert_eq!(added, 1, "the member is valid");
    member
}

/// `entry` sealed by `author` into `vault` under `vk`, with `vault_key_gen` 0: a record as
/// another device would send it.
pub fn foreign_record(
    author: &DeviceIdentity,
    vault: VaultId,
    entry: &Entry,
    hlc: Hlc,
    seq: u64,
    base: Option<(PeerId, u64)>,
    vk: &VaultKey,
) -> Record {
    seal(
        HeaderFields {
            vault_id: vault,
            entry_id: entry.entry_id,
            seq,
            hlc,
            vault_key_gen: 0,
            base,
        },
        entry,
        vk,
        author,
    )
    .expect("test entry seals")
}

/// Ingests `record` as if it arrived from another device (`ingest_records`). The caller
/// builds a record that passes the ingest checks.
pub fn insert_foreign_record(core: &Core, vault: VaultId, record: &Record) {
    let report = core
        .ingest_records(vault, vec![record.clone()], false)
        .expect("foreign record is ingested");
    assert_eq!(report.stored, 1, "the foreign record is new");
}

/// A `biometric-local-key` item for the local key of `generation`, with a dummy key.
pub fn biometric_item(generation: u64) -> Vec<u8> {
    to_canonical(&BiometricCachePayload {
        generation,
        boot_session: 1,
        local_key: vec![0x42; 32],
    })
    .expect("payload encodes")
}
