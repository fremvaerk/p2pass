//! Records (§4.4): the sync unit.
//!
//! A record is a plaintext header, the entry sealed under the vault key, and an Ed25519
//! signature. The canonical header is both the AEAD AAD and the first part of the signed
//! message, so no header field can change without breaking both checks.

use ciborium::Value;
use zeroize::Zeroizing;

use crate::codec::{ValueGuard, encode_value, from_canonical, int_map};
use crate::crypto::{aead_open, aead_seal, random_nonce};
use crate::hlc::Hlc;
use crate::identity::{DeviceIdentity, verify};
use crate::model::Entry;
use crate::schema::{decode_plaintext, encode_plaintext, validate};
use crate::{EntryId, Error, PeerId, Result, VaultId, VaultKey};

/// Largest record, as serialized on the wire (§4.4).
pub const RECORD_LIMIT: usize = 65_536;

/// Record format version.
pub(crate) const FORMAT: u8 = 1;

/// The plaintext part of a record. Its canonical encoding is the AEAD AAD.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RecordHeader {
    pub format: u8,
    pub vault_id: VaultId,
    pub entry_id: EntryId,
    pub author: PeerId,
    pub seq: u64,
    pub hlc: Hlc,
    pub nonce: [u8; 24],
    /// Generation of the vault key that encrypts this record. v1 writes 0.
    pub vault_key_gen: u32,
    /// `(author, seq)` of the record that was current when the edit started. `None` only for
    /// the first record of an entry. Merge compares plaintext headers only (ADR 0004).
    pub base: Option<(PeerId, u64)>,
}

/// The header fields the caller chooses. `format`, `author` and `nonce` are set by `seal`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HeaderFields {
    pub vault_id: VaultId,
    pub entry_id: EntryId,
    pub seq: u64,
    pub hlc: Hlc,
    pub vault_key_gen: u32,
    pub base: Option<(PeerId, u64)>,
}

/// The error for every malformed record. It never quotes the bytes.
pub(crate) fn malformed() -> Error {
    Error::Schema("malformed record".into())
}

impl RecordHeader {
    /// `{1: format, 2: vault_id, 3: entry_id, 4: author, 5: seq, 6: [wall_ms, counter],
    /// 7: nonce, 8: vault_key_gen, 9: base}`, where `base` is `null` or `[author, seq]`.
    fn to_value(&self) -> Value {
        let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
        int_map(vec![
            (1, Value::Integer(self.format.into())),
            (2, bytes(&self.vault_id.0)),
            (3, bytes(&self.entry_id.0)),
            (4, bytes(&self.author.0)),
            (5, Value::Integer(self.seq.into())),
            (
                6,
                Value::Array(vec![
                    Value::Integer(self.hlc.wall_ms.into()),
                    Value::Integer(self.hlc.counter.into()),
                ]),
            ),
            (7, bytes(&self.nonce)),
            (8, Value::Integer(self.vault_key_gen.into())),
            (
                9,
                match &self.base {
                    None => Value::Null,
                    Some((author, seq)) => {
                        Value::Array(vec![bytes(&author.0), Value::Integer((*seq).into())])
                    }
                },
            ),
        ])
    }

    /// The canonical CBOR bytes: AEAD AAD and the start of the signed message.
    pub fn canonical(&self) -> Vec<u8> {
        encode_value(&self.to_value()).to_vec()
    }

    fn from_value(v: &Value) -> Result<Self> {
        let [
            format,
            vault_id,
            entry_id,
            author,
            seq,
            hlc,
            nonce,
            vault_key_gen,
            base,
        ] = map_values(v, [1, 2, 3, 4, 5, 6, 7, 8, 9])?;
        let Value::Array(hlc) = hlc else {
            return Err(malformed());
        };
        let [wall_ms, counter] = hlc.as_slice() else {
            return Err(malformed());
        };
        let base = match base {
            Value::Null => None,
            Value::Array(items) => {
                let [author, seq] = items.as_slice() else {
                    return Err(malformed());
                };
                Some((PeerId(as_bytes(author)?), as_u64(seq)?))
            }
            _ => return Err(malformed()),
        };
        let format = as_u64(format)?;
        if format != u64::from(FORMAT) {
            return Err(malformed());
        }
        Ok(Self {
            format: FORMAT,
            vault_id: VaultId(as_bytes(vault_id)?),
            entry_id: EntryId(as_bytes(entry_id)?),
            author: PeerId(as_bytes(author)?),
            seq: as_u64(seq)?,
            hlc: Hlc {
                wall_ms: as_u64(wall_ms)?,
                counter: u32::try_from(as_u64(counter)?).map_err(|_| malformed())?,
            },
            nonce: as_bytes(nonce)?,
            vault_key_gen: u32::try_from(as_u64(vault_key_gen)?).map_err(|_| malformed())?,
            base,
        })
    }
}

/// The values of a map whose integer keys are exactly `keys`, in the order of `keys`.
pub(crate) fn map_values<const N: usize>(v: &Value, keys: [u64; N]) -> Result<[&Value; N]> {
    let Value::Map(entries) = v else {
        return Err(malformed());
    };
    if entries.len() != N {
        return Err(malformed());
    }
    let mut found: [Option<&Value>; N] = [None; N];
    for (k, val) in entries {
        let Value::Integer(k) = k else {
            return Err(malformed());
        };
        let k = u64::try_from(*k).map_err(|_| malformed())?;
        let slot = keys.iter().position(|x| *x == k).ok_or_else(malformed)?;
        if found[slot].replace(val).is_some() {
            return Err(malformed());
        }
    }
    let mut out = [&Value::Null; N];
    for (o, f) in out.iter_mut().zip(found) {
        *o = f.ok_or_else(malformed)?;
    }
    Ok(out)
}

pub(crate) fn as_u64(v: &Value) -> Result<u64> {
    match v {
        Value::Integer(i) => u64::try_from(*i).map_err(|_| malformed()),
        _ => Err(malformed()),
    }
}

/// A byte string of exactly `N` bytes.
pub(crate) fn as_bytes<const N: usize>(v: &Value) -> Result<[u8; N]> {
    match v {
        Value::Bytes(b) => b.as_slice().try_into().map_err(|_| malformed()),
        _ => Err(malformed()),
    }
}

/// One signed, encrypted entry version.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Record {
    pub header: RecordHeader,
    /// `ciphertext || tag`.
    pub ciphertext: Vec<u8>,
    pub sig: [u8; 64],
}

/// Encrypts `plaintext` under `header` and signs it, with no size check.
pub(crate) fn seal_unchecked(
    header: RecordHeader,
    plaintext: &[u8],
    vk: &VaultKey,
    id: &DeviceIdentity,
) -> Record {
    let aad = header.canonical();
    let ciphertext = aead_seal(vk.as_bytes(), &header.nonce, plaintext, &aad);
    let mut msg = aad;
    msg.extend_from_slice(&ciphertext);
    let sig = id.sign(&msg);
    Record {
        header,
        ciphertext,
        sig,
    }
}

/// Seals raw plaintext bytes under a complete header (fixed nonce allowed: the vector test).
/// Refuses a record whose wire form is above `RECORD_LIMIT`.
pub(crate) fn seal_raw(
    header: RecordHeader,
    plaintext: &[u8],
    vk: &VaultKey,
    id: &DeviceIdentity,
) -> Result<Record> {
    let record = seal_unchecked(header, plaintext, vk, id);
    let size = record.wire_len();
    if size > RECORD_LIMIT {
        return Err(Error::TooLarge {
            size,
            limit: RECORD_LIMIT,
        });
    }
    Ok(record)
}

/// The header `seal` writes for `h`, signed by `id`, with a fresh nonce.
fn header_of(h: HeaderFields, id: &DeviceIdentity) -> RecordHeader {
    RecordHeader {
        format: FORMAT,
        vault_id: h.vault_id,
        entry_id: h.entry_id,
        author: id.peer_id(),
        seq: h.seq,
        hlc: h.hlc,
        nonce: random_nonce(),
        vault_key_gen: h.vault_key_gen,
        base: h.base,
    }
}

/// Validates `entry`, encrypts it under `vk` with a fresh nonce and signs it as `id`
/// (`format` 1, `author` = `id.peer_id()`). Fails with `TooLarge` if the wire form is above
/// `RECORD_LIMIT`.
pub fn seal(h: HeaderFields, entry: &Entry, vk: &VaultKey, id: &DeviceIdentity) -> Result<Record> {
    if entry.entry_id != h.entry_id {
        return Err(Error::Schema(
            "entry id does not match record header".into(),
        ));
    }
    validate(entry)?;
    let plaintext = encode_plaintext(entry)?;
    seal_raw(header_of(h, id), &plaintext, vk, id)
}

/// The wire size `seal` would give the same arguments, with no validation and no size limit:
/// the size shown while an entry is edited (`entry.measure`).
pub(crate) fn sealed_len(
    h: HeaderFields,
    entry: &Entry,
    vk: &VaultKey,
    id: &DeviceIdentity,
) -> Result<usize> {
    let plaintext = encode_plaintext(entry)?;
    Ok(seal_unchecked(header_of(h, id), &plaintext, vk, id).wire_len())
}

impl Record {
    /// `{1: header, 2: ciphertext, 3: sig}` as canonical CBOR.
    pub fn to_wire(&self) -> Vec<u8> {
        encode_value(&int_map(vec![
            (1, self.header.to_value()),
            (2, Value::Bytes(self.ciphertext.clone())),
            (3, Value::Bytes(self.sig.to_vec())),
        ]))
        .to_vec()
    }

    /// Strict decode. Input above `RECORD_LIMIT` is `TooLarge` before any decoding. Anything
    /// that is not canonical CBOR of exactly the record shape is `Error::Schema`.
    pub fn from_wire(b: &[u8]) -> Result<Record> {
        if b.len() > RECORD_LIMIT {
            return Err(Error::TooLarge {
                size: b.len(),
                limit: RECORD_LIMIT,
            });
        }
        let value = ValueGuard(from_canonical::<Value>(b)?);
        let [header, ciphertext, sig] = map_values(&value.0, [1, 2, 3])?;
        let Value::Bytes(ciphertext) = ciphertext else {
            return Err(malformed());
        };
        Ok(Record {
            header: RecordHeader::from_value(header)?,
            ciphertext: ciphertext.clone(),
            sig: as_bytes(sig)?,
        })
    }

    /// BLAKE3 of the wire form. Two records with the same `(vault_id, author, seq)` and a
    /// different hash mean the author is forked (§5).
    pub fn record_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.to_wire()).as_bytes()
    }

    /// Size of the wire form in bytes.
    pub fn wire_len(&self) -> usize {
        self.to_wire().len()
    }

    /// Checks the author's signature over `canonical(header) || ciphertext`. Whether the
    /// author is a vault member is the caller's check.
    pub fn verify_sig(&self) -> Result<()> {
        let mut msg = self.header.canonical();
        msg.extend_from_slice(&self.ciphertext);
        verify(&self.header.author, &msg, &self.sig)
    }

    /// Decrypts and strictly decodes the entry. Does NOT verify the signature: ingest calls
    /// `verify_sig` separately. A failed decryption is `Error::Crypto`. An entry whose id
    /// differs from the header's is refused.
    pub fn open(&self, vk: &VaultKey) -> Result<Entry> {
        let plaintext: Zeroizing<Vec<u8>> = aead_open(
            vk.as_bytes(),
            &self.header.nonce,
            &self.ciphertext,
            &self.header.canonical(),
        )?;
        let entry = decode_plaintext(&plaintext)?;
        if entry.entry_id != self.header.entry_id {
            return Err(Error::Schema(
                "entry id does not match record header".into(),
            ));
        }
        Ok(entry)
    }

    /// The last-writer-wins order of §4.4: `(wall_ms, counter, author)`.
    pub fn version(&self) -> (u64, u32, PeerId) {
        (
            self.header.hlc.wall_ms,
            self.header.hlc.counter,
            self.header.author,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::encode_value;
    use crate::crypto::random_nonce;
    use crate::identity::DeviceIdentity;
    use crate::test_vectors::{hex_field, vectors};
    use crate::testutil::*;
    use crate::{EntryId, Error, Hlc, PeerId, VaultId};

    fn sample_entry() -> Entry {
        padded_entry(EntryId([7; 16]), 10)
    }

    fn sample_record() -> Record {
        seal(
            HeaderFields {
                vault_id: test_vault_id(),
                entry_id: EntryId([7; 16]),
                seq: 3,
                hlc: Hlc {
                    wall_ms: 1_000,
                    counter: 2,
                },
                vault_key_gen: 0,
                base: Some((PeerId([5; 32]), 2)),
            },
            &sample_entry(),
            &test_vault_key(),
            &test_identity(),
        )
        .unwrap()
    }

    fn fields(entry_id: EntryId, seq: u64, hlc: Hlc) -> HeaderFields {
        HeaderFields {
            vault_id: test_vault_id(),
            entry_id,
            seq,
            hlc,
            vault_key_gen: 0,
            base: None,
        }
    }

    /// The header, author identity and vault key of the generated vectors (base is set).
    fn vector_inputs() -> (RecordHeader, DeviceIdentity, VaultKey) {
        let v = vectors();
        let n = |k: &str| v["inputs"][k].as_u64().unwrap();
        let mut ident = hex_field("inputs.author_seed");
        ident.extend_from_slice(&[0x55; 32]);
        let id = DeviceIdentity::from_bytes(&ident).unwrap();
        assert_eq!(id.peer_id().0.to_vec(), hex_field("inputs.author"));
        let header = RecordHeader {
            format: 1,
            vault_id: VaultId(hex_field("inputs.vault_id").try_into().unwrap()),
            entry_id: EntryId(hex_field("inputs.entry_id").try_into().unwrap()),
            author: id.peer_id(),
            seq: n("seq"),
            hlc: Hlc {
                wall_ms: n("hlc_wall_ms"),
                counter: u32::try_from(n("hlc_counter")).unwrap(),
            },
            nonce: hex_field("inputs.nonce").try_into().unwrap(),
            vault_key_gen: 0,
            base: Some((
                PeerId(hex_field("inputs.inviter_id").try_into().unwrap()),
                7,
            )),
        };
        let vk = VaultKey::from_bytes(hex_field("inputs.vault_key").try_into().unwrap());
        (header, id, vk)
    }

    #[test]
    fn record_matches_vector() {
        let v = vectors();
        let (header, id, vk) = vector_inputs();
        let r = seal_raw(header, &hex_field("record_plaintext"), &vk, &id).unwrap();
        assert_eq!(hex::encode(r.header.canonical()), v["record_header_cbor"]);
        assert_eq!(hex::encode(&r.ciphertext), v["record_ciphertext"]);
        assert_eq!(hex::encode(r.sig), v["record_sig"]);
        r.verify_sig().unwrap();
    }

    #[test]
    fn header_without_base_matches_vector() {
        let (mut header, _, _) = vector_inputs();
        header.base = None;
        assert_eq!(
            hex::encode(header.canonical()),
            vectors()["record_header_cbor_no_base"]
        );
    }

    #[test]
    fn seal_open_round_trip_through_wire() {
        let r = sample_record();
        let back = Record::from_wire(&r.to_wire()).unwrap();
        assert_eq!(back, r);
        assert_eq!(back.header.format, 1);
        assert_eq!(back.header.author, test_identity().peer_id());
        back.verify_sig().unwrap();
        assert_eq!(back.open(&test_vault_key()).unwrap(), sample_entry());
        assert_eq!(r.wire_len(), r.to_wire().len());
    }

    #[test]
    fn nonce_is_fresh_per_seal() {
        assert_ne!(sample_record().header.nonce, sample_record().header.nonce);
    }

    #[test]
    fn tamper_header_breaks_sig_and_aead() {
        let mut r = sample_record();
        r.header.seq += 1;
        assert!(matches!(r.verify_sig(), Err(Error::InvalidSignature)));
        assert!(matches!(r.open(&test_vault_key()), Err(Error::Crypto)));
    }

    #[test]
    fn tamper_vault_key_gen_or_base_breaks_sig_and_aead() {
        let vk = test_vault_key();
        let mut r = sample_record();
        r.header.vault_key_gen = 1;
        assert!(matches!(r.verify_sig(), Err(Error::InvalidSignature)));
        assert!(matches!(r.open(&vk), Err(Error::Crypto)));
        let mut r = sample_record();
        r.header.base = None;
        assert!(matches!(r.verify_sig(), Err(Error::InvalidSignature)));
        assert!(matches!(r.open(&vk), Err(Error::Crypto)));
        let mut r = sample_record();
        r.header.base = Some((PeerId([5; 32]), 3));
        assert!(matches!(r.verify_sig(), Err(Error::InvalidSignature)));
        assert!(matches!(r.open(&vk), Err(Error::Crypto)));
    }

    #[test]
    fn record_hash_is_blake3_of_wire() {
        let r = sample_record();
        assert_eq!(r.record_hash(), *blake3::hash(&r.to_wire()).as_bytes());
        let mut other = r.clone();
        other.header.base = None;
        assert_ne!(r.record_hash(), other.record_hash());
    }

    #[test]
    fn tamper_ciphertext_breaks_sig_and_aead() {
        let mut r = sample_record();
        r.ciphertext[0] ^= 1;
        assert!(matches!(r.verify_sig(), Err(Error::InvalidSignature)));
        assert!(matches!(r.open(&test_vault_key()), Err(Error::Crypto)));
    }

    #[test]
    fn wrong_author_or_key_fails() {
        let mut r = sample_record();
        let other = DeviceIdentity::generate();
        r.header.author = other.peer_id();
        assert!(r.verify_sig().is_err());
        let r = sample_record();
        let wrong = VaultKey::from_bytes([9; 32]);
        assert!(matches!(r.open(&wrong), Err(Error::Crypto)));
    }

    #[test]
    fn open_rejects_entry_id_that_differs_from_header() {
        let id = test_identity();
        let plaintext =
            crate::schema::encode_plaintext(&padded_entry(EntryId([8; 16]), 1)).unwrap();
        let header = RecordHeader {
            format: 1,
            vault_id: test_vault_id(),
            entry_id: EntryId([7; 16]),
            author: id.peer_id(),
            seq: 1,
            hlc: Hlc::default(),
            nonce: random_nonce(),
            vault_key_gen: 0,
            base: None,
        };
        let r = seal_raw(header, &plaintext, &test_vault_key(), &id).unwrap();
        r.verify_sig().unwrap();
        assert!(matches!(
            r.open(&test_vault_key()),
            Err(Error::Schema(m)) if m == "entry id does not match record header"
        ));
    }

    #[test]
    fn seal_refuses_entry_id_that_differs_from_header_id() {
        let r = seal(
            fields(EntryId([1; 16]), 1, Hlc::default()),
            &sample_entry(),
            &test_vault_key(),
            &test_identity(),
        );
        assert!(matches!(r, Err(Error::Schema(_))));
    }

    #[test]
    fn record_limit_exact() {
        let r = record_of_wire_size(RECORD_LIMIT);
        assert_eq!(r.wire_len(), RECORD_LIMIT);
        assert!(Record::from_wire(&r.to_wire()).is_ok());
        let big = record_of_wire_size_unchecked(RECORD_LIMIT + 1);
        assert_eq!(big.len(), 65_537);
        assert!(matches!(
            Record::from_wire(&big),
            Err(Error::TooLarge {
                size: 65_537,
                limit: 65_536
            })
        ));
    }

    #[test]
    fn seal_refuses_over_limit() {
        let id = test_identity();
        let entry = padded_entry(test_entry_id(), 65_536);
        let r = seal(
            fields(entry.entry_id, 1, Hlc::default()),
            &entry,
            &test_vault_key(),
            &id,
        );
        assert!(matches!(r, Err(Error::TooLarge { limit: 65_536, size }) if size > 65_536));
        // Exactly at the limit is accepted by the same path.
        let ok = record_of_wire_size(RECORD_LIMIT);
        let pt = ok.open(&test_vault_key()).unwrap();
        let again = seal(
            fields(pt.entry_id, 1, ok.header.hlc),
            &pt,
            &test_vault_key(),
            &id,
        )
        .unwrap();
        assert_eq!(again.wire_len(), RECORD_LIMIT);
    }

    #[test]
    fn from_wire_checks_size_before_decoding() {
        // Not CBOR at all, but too large: the size error wins.
        let junk = vec![0xff; RECORD_LIMIT + 1];
        assert!(matches!(
            Record::from_wire(&junk),
            Err(Error::TooLarge { .. })
        ));
    }

    #[test]
    fn version_order_is_wall_counter_author() {
        let mut a = sample_record();
        let mut b = sample_record();
        a.header.hlc = Hlc {
            wall_ms: 5,
            counter: 9,
        };
        b.header.hlc = Hlc {
            wall_ms: 6,
            counter: 0,
        };
        assert!(a.version() < b.version());
        a.header.hlc = Hlc {
            wall_ms: 6,
            counter: 1,
        };
        assert!(a.version() > b.version());
        b.header.hlc.counter = 1;
        a.header.author = PeerId([1; 32]);
        b.header.author = PeerId([2; 32]);
        assert!(a.version() < b.version());
        assert_eq!(a.version(), (6, 1, PeerId([1; 32])));
    }

    // Wire fixtures, hand-built so they reach `from_wire` as canonical CBOR.
    fn wire_of(header: Value, ct: Value, sig: Value) -> Vec<u8> {
        encode_value(&int_map(vec![(1, header), (2, ct), (3, sig)])).to_vec()
    }

    fn header_value(r: &Record) -> Vec<(u64, Value)> {
        let Value::Map(entries) = r.header.to_value() else {
            unreachable!()
        };
        entries
            .into_iter()
            .map(|(k, v)| (u64::try_from(k.into_integer().unwrap()).unwrap(), v))
            .collect()
    }

    type HeaderEdit<'a> = &'a dyn Fn(&mut Vec<(u64, Value)>);

    fn is_schema<T>(r: crate::Result<T>) -> bool {
        matches!(r, Err(Error::Schema(_)))
    }

    #[test]
    fn from_wire_rejects_malformed_records() {
        let r = sample_record();
        let ct = Value::Bytes(r.ciphertext.clone());
        let sig = Value::Bytes(r.sig.to_vec());
        let good = || int_map(header_value(&r));
        // control
        assert!(Record::from_wire(&wire_of(good(), ct.clone(), sig.clone())).is_ok());
        // unknown / missing header key
        let mut h = header_value(&r);
        h.push((10, Value::Null));
        assert!(is_schema(Record::from_wire(&wire_of(
            int_map(h),
            ct.clone(),
            sig.clone()
        ))));
        let mut h = header_value(&r);
        h.pop();
        assert!(is_schema(Record::from_wire(&wire_of(
            int_map(h),
            ct.clone(),
            sig.clone()
        ))));
        // wrong format number
        let mut h = header_value(&r);
        h[0].1 = Value::Integer(2u8.into());
        assert!(is_schema(Record::from_wire(&wire_of(
            int_map(h),
            ct.clone(),
            sig.clone()
        ))));
        // wrong byte-string lengths
        let mut h = header_value(&r);
        h[1].1 = Value::Bytes(vec![0; 31]);
        assert!(is_schema(Record::from_wire(&wire_of(
            int_map(h),
            ct.clone(),
            sig.clone()
        ))));
        let mut h = header_value(&r);
        h[6].1 = Value::Bytes(vec![0; 25]);
        assert!(is_schema(Record::from_wire(&wire_of(
            int_map(h),
            ct.clone(),
            sig.clone()
        ))));
        assert!(is_schema(Record::from_wire(&wire_of(
            good(),
            ct.clone(),
            Value::Bytes(vec![0; 63])
        ))));
        // text where bytes belong; HLC counter above u32; HLC with three elements
        assert!(is_schema(Record::from_wire(&wire_of(
            good(),
            Value::Text("x".into()),
            sig.clone()
        ))));
        let mut h = header_value(&r);
        h[5].1 = Value::Array(vec![
            Value::Integer(1u8.into()),
            Value::Integer(u64::from(u32::MAX).wrapping_add(1).into()),
        ]);
        assert!(is_schema(Record::from_wire(&wire_of(
            int_map(h),
            ct.clone(),
            sig.clone()
        ))));
        let mut h = header_value(&r);
        h[5].1 = Value::Array(vec![Value::Integer(1u8.into()); 3]);
        assert!(is_schema(Record::from_wire(&wire_of(
            int_map(h),
            ct.clone(),
            sig.clone()
        ))));
        // extra top-level key, non-map, empty, trailing bytes
        let extra = encode_value(&int_map(vec![
            (1, good()),
            (2, ct.clone()),
            (3, sig.clone()),
            (4, Value::Null),
        ]));
        assert!(is_schema(Record::from_wire(&extra)));
        assert!(is_schema(Record::from_wire(&[0x01])));
        assert!(is_schema(Record::from_wire(&[])));
        let mut trailing = r.to_wire();
        trailing.push(0);
        assert!(is_schema(Record::from_wire(&trailing)));
    }

    #[test]
    fn from_wire_requires_keys_8_and_9() {
        let r = sample_record();
        let ct = Value::Bytes(r.ciphertext.clone());
        let sig = Value::Bytes(r.sig.to_vec());
        let with = |edit: HeaderEdit| {
            let mut h = header_value(&r);
            edit(&mut h);
            Record::from_wire(&wire_of(int_map(h), ct.clone(), sig.clone()))
        };
        // control, and base = null round-trips
        assert_eq!(with(&|_| {}).unwrap(), r);
        let mut no_base = r.clone();
        no_base.header.base = None;
        assert_eq!(Record::from_wire(&no_base.to_wire()).unwrap(), no_base);
        // keys 1-7 only, or one of keys 8 and 9 missing
        assert!(is_schema(with(&|h| h.truncate(7))));
        assert!(is_schema(with(&|h| h.truncate(8))));
        assert!(is_schema(with(&|h| {
            h.remove(7);
        })));
        // vault_key_gen must fit u32
        assert!(is_schema(with(&|h| {
            h[7].1 = Value::Integer((u64::from(u32::MAX) + 1).into());
        })));
        assert!(with(&|h| h[7].1 = Value::Integer(u64::from(u32::MAX).into())).is_ok());
        assert!(is_schema(with(&|h| h[7].1 = Value::Null)));
        // base: array of exactly two (32-byte bstr, uint)
        let author = || Value::Bytes(vec![5; 32]);
        let seq = || Value::Integer(2u8.into());
        assert!(is_schema(with(&|h| {
            h[8].1 = Value::Array(vec![author(), seq(), seq()]);
        })));
        assert!(is_schema(with(&|h| h[8].1 = Value::Array(vec![author()]))));
        assert!(is_schema(with(&|h| h[8].1 = Value::Array(vec![]))));
        assert!(is_schema(with(&|h| {
            h[8].1 = Value::Array(vec![Value::Bytes(vec![5; 31]), seq()]);
        })));
        assert!(is_schema(with(&|h| {
            h[8].1 = Value::Array(vec![author(), Value::Integer((-1i8).into())]);
        })));
        assert!(is_schema(with(&|h| {
            h[8].1 = Value::Array(vec![seq(), author()]);
        })));
        assert!(is_schema(with(&|h| h[8].1 = seq())));
        assert!(is_schema(with(&|h| h[8].1 = author())));
        assert!(with(&|h| h[8].1 = Value::Array(vec![author(), seq()])).is_ok());
    }

    #[test]
    fn from_wire_rejects_more_malformed_records() {
        let r = sample_record();
        let ct = Value::Bytes(r.ciphertext.clone());
        let sig = Value::Bytes(r.sig.to_vec());
        let with = |edit: HeaderEdit| {
            let mut h = header_value(&r);
            edit(&mut h);
            wire_of(int_map(h), ct.clone(), sig.clone())
        };
        // wrong-length entry_id and author
        assert!(is_schema(Record::from_wire(&with(&|h| {
            h[2].1 = Value::Bytes(vec![0; 15]);
        }))));
        assert!(is_schema(Record::from_wire(&with(&|h| {
            h[3].1 = Value::Bytes(vec![0; 33]);
        }))));
        // Tag-wrapped fields
        assert!(is_schema(Record::from_wire(&with(&|h| {
            h[0].1 = Value::Tag(0, Box::new(Value::Integer(1u8.into())));
        }))));
        assert!(is_schema(Record::from_wire(&with(&|h| {
            h[4].1 = Value::Tag(1, Box::new(h[4].1.clone()));
        }))));
        let tagged = encode_value(&Value::Tag(9, Box::new(Value::Bytes(Vec::new()))));
        assert!(is_schema(Record::from_wire(&tagged)));
        // negative map keys, in the header and at the top level
        assert!(is_schema(Record::from_wire(&with(&|h| {
            h.remove(6);
            h.push((7, Value::Null));
        }))));
        let mut header = header_value(&r);
        header.remove(6);
        let mut entries: Vec<(Value, Value)> = header
            .into_iter()
            .map(|(k, v)| (Value::Integer(k.into()), v))
            .collect();
        entries.push((
            Value::Integer((-1i8).into()),
            Value::Bytes(r.header.nonce.to_vec()),
        ));
        let neg_header = encode_value(&Value::Map(entries));
        let mut wire = vec![0xa3, 0x01];
        wire.extend_from_slice(&neg_header);
        wire.push(0x02);
        wire.extend_from_slice(&encode_value(&ct));
        wire.push(0x03);
        wire.extend_from_slice(&encode_value(&sig));
        assert!(is_schema(Record::from_wire(&wire)));
        let neg_top = encode_value(&Value::Map(vec![
            (Value::Integer(1u8.into()), r.header.to_value()),
            (Value::Integer(2u8.into()), ct.clone()),
            (Value::Integer((-1i8).into()), sig.clone()),
        ]));
        assert!(is_schema(Record::from_wire(&neg_top)));
    }

    /// Top-level record bytes from already-encoded pieces, keys in the given order.
    fn raw_wire(parts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = vec![0xa0 + u8::try_from(parts.len()).unwrap()];
        for (key, bytes) in parts {
            out.push(*key);
            out.extend_from_slice(bytes);
        }
        out
    }

    #[test]
    fn from_wire_rejects_non_canonical_records() {
        let r = sample_record();
        let header = r.header.canonical();
        let ct = encode_value(&Value::Bytes(r.ciphertext.clone()));
        let sig = encode_value(&Value::Bytes(r.sig.to_vec()));
        // control: in order
        let ok = raw_wire(&[(1, &header), (2, &ct), (3, &sig)]);
        assert_eq!(ok, r.to_wire());
        assert!(Record::from_wire(&ok).is_ok());
        // top-level keys out of order
        assert!(is_schema(Record::from_wire(&raw_wire(&[
            (2, &ct),
            (1, &header),
            (3, &sig)
        ]))));
        // seq (key 5, value 3) written as the non-minimal 0x18 0x03
        assert_eq!(header[91..93], [0x05, 0x03]);
        let mut loose = header[..92].to_vec();
        loose.extend_from_slice(&[0x18, 0x03]);
        loose.extend_from_slice(&header[93..]);
        assert_eq!(loose[91..94], [0x05, 0x18, 0x03]);
        assert!(is_schema(Record::from_wire(&raw_wire(&[
            (1, &loose),
            (2, &ct),
            (3, &sig)
        ]))));
    }

    #[test]
    fn nested_map_key_input_is_refused_quickly() {
        let mut input = vec![0xa1; 64];
        input.push(0x00);
        input.extend(std::iter::repeat_n(0xf6, 64));
        let start = std::time::Instant::now();
        assert!(is_schema(Record::from_wire(&input)));
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn from_wire_errors_never_quote_bytes() {
        let r = sample_record();
        let mut h = header_value(&r);
        h[1].1 = Value::Bytes(b"CANARY-SECRET-42".to_vec());
        let wire = wire_of(
            int_map(h),
            Value::Bytes(r.ciphertext.clone()),
            Value::Bytes(r.sig.to_vec()),
        );
        let Err(Error::Schema(msg)) = Record::from_wire(&wire) else {
            panic!()
        };
        assert!(!msg.contains("CANARY"), "{msg}");
    }
}
