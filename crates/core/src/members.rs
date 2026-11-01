//! Member records (§4.2): plaintext signed statements "peer M, with encryption key K and role R,
//! belongs to this vault, added by peer A".
//!
//! A record is valid only through a chain of signatures back to the genesis record. Sync accepts
//! entry records only from valid members.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;

use crate::codec::{ValueGuard, encode_value, from_canonical, int_map};
use crate::hlc::Hlc;
use crate::identity::{DeviceIdentity, verify};
use crate::record::{RECORD_LIMIT, as_bytes, as_u64, malformed, map_values};
use crate::{Error, PeerId, Result, VaultId};

/// What a member may do. v1 creates only `Full`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Full,
    Storage,
}

/// A signed statement that `member` belongs to the vault.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MemberRecord {
    pub vault_id: VaultId,
    pub member: PeerId,
    pub enc_key: [u8; 32],
    pub role: Role,
    pub added_by: PeerId,
    pub hlc: Hlc,
    pub sig: [u8; 64],
}

impl Role {
    fn code(self) -> u8 {
        match self {
            Role::Full => 0,
            Role::Storage => 1,
        }
    }

    fn from_code(v: &Value) -> Result<Self> {
        match as_u64(v)? {
            0 => Ok(Role::Full),
            1 => Ok(Role::Storage),
            _ => Err(malformed()),
        }
    }
}

impl MemberRecord {
    /// Signs a record that adds `member`. `added_by` is the signer's peer id, so a record the
    /// signer makes for itself is self-signed (the genesis record).
    pub fn sign(
        vault_id: VaultId,
        member: PeerId,
        enc_key: [u8; 32],
        role: Role,
        hlc: Hlc,
        signer: &DeviceIdentity,
    ) -> MemberRecord {
        let mut record = MemberRecord {
            vault_id,
            member,
            enc_key,
            role,
            added_by: signer.peer_id(),
            hlc,
            sig: [0; 64],
        };
        record.sig = signer.sign(&record.signed_bytes());
        record
    }

    /// `{1: vault_id, 2: member, 3: enc_key, 4: role, 5: added_by, 6: [wall_ms, counter]}`.
    fn body_value(&self) -> Value {
        let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
        int_map(vec![
            (1, bytes(&self.vault_id.0)),
            (2, bytes(&self.member.0)),
            (3, bytes(&self.enc_key)),
            (4, Value::Integer(self.role.code().into())),
            (5, bytes(&self.added_by.0)),
            (
                6,
                Value::Array(vec![
                    Value::Integer(self.hlc.wall_ms.into()),
                    Value::Integer(self.hlc.counter.into()),
                ]),
            ),
        ])
    }

    /// The signed message: the canonical CBOR of the body.
    fn signed_bytes(&self) -> Vec<u8> {
        encode_value(&self.body_value()).to_vec()
    }

    /// Checks the signature of `added_by` over the body. Whether `added_by` is a valid member
    /// is the caller's check (`valid_members`).
    pub fn verify_sig(&self) -> Result<()> {
        verify(&self.added_by, &self.signed_bytes(), &self.sig)
    }

    /// `{1: body, 2: sig}` as canonical CBOR.
    pub fn to_wire(&self) -> Vec<u8> {
        encode_value(&int_map(vec![
            (1, self.body_value()),
            (2, Value::Bytes(self.sig.to_vec())),
        ]))
        .to_vec()
    }

    /// Strict decode: canonical CBOR of exactly the record shape, exact key sets and byte
    /// lengths, role 0 or 1. Input above `RECORD_LIMIT` is `TooLarge`. Any other failure is the
    /// same generic `Error::Schema`.
    pub fn from_wire(b: &[u8]) -> Result<MemberRecord> {
        if b.len() > RECORD_LIMIT {
            return Err(Error::TooLarge {
                size: b.len(),
                limit: RECORD_LIMIT,
            });
        }
        let value = ValueGuard(from_canonical::<Value>(b)?);
        let [body, sig] = map_values(&value.0, [1, 2])?;
        let [vault_id, member, enc_key, role, added_by, hlc] =
            map_values(body, [1, 2, 3, 4, 5, 6])?;
        let Value::Array(hlc) = hlc else {
            return Err(malformed());
        };
        let [wall_ms, counter] = hlc.as_slice() else {
            return Err(malformed());
        };
        Ok(MemberRecord {
            vault_id: VaultId(as_bytes(vault_id)?),
            member: PeerId(as_bytes(member)?),
            enc_key: as_bytes(enc_key)?,
            role: Role::from_code(role)?,
            added_by: PeerId(as_bytes(added_by)?),
            hlc: Hlc {
                wall_ms: as_u64(wall_ms)?,
                counter: u32::try_from(as_u64(counter)?).map_err(|_| malformed())?,
            },
            sig: as_bytes(sig)?,
        })
    }

    fn is_self_signed(&self) -> bool {
        self.member == self.added_by
    }
}

/// The records of `vault` that are valid members.
///
/// `genesis` is the peer that created the vault, pinned locally at create or join. The genesis
/// record is the self-signed record of `genesis` with a good signature. Every other self-signed
/// record is invalid. Any other record is valid if its signature verifies under `added_by` and
/// `added_by` is a valid member. The result does not depend on the order of `records`. Without
/// a genesis record it is empty. A member with several valid records (a re-join) appears once
/// per record. Results keep the input order.
pub fn valid_members<'a>(
    vault: VaultId,
    genesis: &PeerId,
    records: &'a [MemberRecord],
) -> Vec<&'a MemberRecord> {
    // Records that could be valid, checked once: signature good, and either the genesis record
    // or not self-signed.
    let candidates: Vec<(usize, &MemberRecord)> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| r.vault_id == vault)
        .filter(|(_, r)| {
            if r.is_self_signed() {
                r.member == *genesis && r.verify_sig().is_ok()
            } else {
                r.verify_sig().is_ok()
            }
        })
        .collect();
    if !candidates.iter().any(|(_, r)| r.is_self_signed()) {
        return Vec::new();
    }

    // Fixed point: grow the set of valid peers from the genesis until nothing changes.
    let mut peers: BTreeSet<PeerId> = BTreeSet::from([*genesis]);
    let mut by_adder: BTreeMap<PeerId, Vec<PeerId>> = BTreeMap::new();
    for (_, r) in candidates.iter().filter(|(_, r)| !r.is_self_signed()) {
        by_adder.entry(r.added_by).or_default().push(r.member);
    }
    let mut pending = vec![*genesis];
    while let Some(peer) = pending.pop() {
        for member in by_adder.remove(&peer).into_iter().flatten() {
            if peers.insert(member) {
                pending.push(member);
            }
        }
    }

    candidates
        .into_iter()
        .map(|(_, r)| r)
        .filter(|r| peers.contains(&r.added_by))
        .collect()
}

/// The set of valid member peers; see `valid_members`.
pub fn valid_peers(vault: VaultId, genesis: &PeerId, records: &[MemberRecord]) -> BTreeSet<PeerId> {
    valid_members(vault, genesis, records)
        .into_iter()
        .map(|r| r.member)
        .collect()
}

/// How many self-signed records `records` holds for `vault`, whatever their signatures. A
/// joining device refuses a chain with any count but one.
pub fn self_signed_count(vault: VaultId, records: &[MemberRecord]) -> usize {
    records
        .iter()
        .filter(|r| r.vault_id == vault && r.is_self_signed())
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{Rng, SeedableRng};

    fn ident(n: u8) -> DeviceIdentity {
        let mut b = [0u8; 64];
        b[..32].fill(n);
        b[32..].fill(n ^ 0x80);
        DeviceIdentity::from_bytes(&b).unwrap()
    }

    fn vault() -> VaultId {
        VaultId([7; 32])
    }

    fn h(n: u64) -> Hlc {
        Hlc {
            wall_ms: 1_700_000_000_000 + n,
            counter: 0,
        }
    }

    /// `signer` adds `member`.
    fn add(v: VaultId, member: &DeviceIdentity, signer: &DeviceIdentity) -> MemberRecord {
        MemberRecord::sign(
            v,
            member.peer_id(),
            member.enc_public(),
            Role::Full,
            h(1),
            signer,
        )
    }

    fn peers(records: Vec<&MemberRecord>) -> BTreeSet<PeerId> {
        records.into_iter().map(|r| r.member).collect()
    }

    fn set(ids: &[&DeviceIdentity]) -> BTreeSet<PeerId> {
        ids.iter().map(|i| i.peer_id()).collect()
    }

    fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        if items.len() <= 1 {
            return vec![items.to_vec()];
        }
        let mut out = Vec::new();
        for i in 0..items.len() {
            let mut rest = items.to_vec();
            let x = rest.remove(i);
            for mut p in permutations(&rest) {
                p.insert(0, x.clone());
                out.push(p);
            }
        }
        out
    }

    #[test]
    fn sign_verify_and_wire_roundtrip() {
        let (a, b) = (ident(1), ident(2));
        let r = add(vault(), &b, &a);
        assert_eq!(r.added_by, a.peer_id());
        r.verify_sig().unwrap();
        let wire = r.to_wire();
        let back = MemberRecord::from_wire(&wire).unwrap();
        assert_eq!(back, r);
        back.verify_sig().unwrap();
        assert_eq!(back.to_wire(), wire);
    }

    #[test]
    fn storage_role_roundtrips() {
        let a = ident(1);
        let r = MemberRecord::sign(
            vault(),
            a.peer_id(),
            a.enc_public(),
            Role::Storage,
            h(1),
            &a,
        );
        assert_eq!(
            MemberRecord::from_wire(&r.to_wire()).unwrap().role,
            Role::Storage
        );
    }

    #[test]
    fn tampered_field_breaks_signature() {
        let (a, b, c) = (ident(1), ident(2), ident(3));
        let r = add(vault(), &b, &a);
        let mut t = r.clone();
        t.member = c.peer_id();
        assert!(matches!(t.verify_sig(), Err(Error::InvalidSignature)));
        let mut t = r.clone();
        t.role = Role::Storage;
        assert!(matches!(t.verify_sig(), Err(Error::InvalidSignature)));
        let mut t = r.clone();
        t.enc_key[0] ^= 1;
        assert!(matches!(t.verify_sig(), Err(Error::InvalidSignature)));
        let mut t = r;
        t.hlc.counter += 1;
        assert!(matches!(t.verify_sig(), Err(Error::InvalidSignature)));
    }

    /// Wire form of a member record with arbitrary body entries, for malformed-input tests.
    fn wire_with(body: Vec<(u64, Value)>, sig: Value, extra: Option<(u64, Value)>) -> Vec<u8> {
        let mut top = vec![(1, int_map(body)), (2, sig)];
        top.extend(extra);
        encode_value(&int_map(top)).to_vec()
    }

    fn good_body(r: &MemberRecord) -> Vec<(u64, Value)> {
        let b = |x: &[u8]| Value::Bytes(x.to_vec());
        vec![
            (1, b(&r.vault_id.0)),
            (2, b(&r.member.0)),
            (3, b(&r.enc_key)),
            (4, Value::Integer(0u8.into())),
            (5, b(&r.added_by.0)),
            (
                6,
                Value::Array(vec![
                    Value::Integer(r.hlc.wall_ms.into()),
                    Value::Integer(r.hlc.counter.into()),
                ]),
            ),
        ]
    }

    #[test]
    fn from_wire_rejects_malformed_input() {
        let (a, b) = (ident(1), ident(2));
        let r = add(vault(), &b, &a);
        let sig = || Value::Bytes(r.sig.to_vec());
        // Control: the helper builds a record that decodes.
        assert_eq!(
            MemberRecord::from_wire(&wire_with(good_body(&r), sig(), None)).unwrap(),
            r
        );
        let mut cases: Vec<Vec<u8>> =
            vec![vec![], vec![0xff], vec![0xa0], r.to_wire()[..10].to_vec()];
        // Unknown role.
        for bad_role in [2u8, 255] {
            let mut body = good_body(&r);
            body[3].1 = Value::Integer(bad_role.into());
            cases.push(wire_with(body, sig(), None));
        }
        let mut body = good_body(&r);
        body[3].1 = Value::Integer((-1i8).into());
        cases.push(wire_with(body, sig(), None));
        // Wrong lengths and types.
        let mut body = good_body(&r);
        body[0].1 = Value::Bytes(vec![0; 31]);
        cases.push(wire_with(body, sig(), None));
        let mut body = good_body(&r);
        body[2].1 = Value::Bytes(vec![0; 33]);
        cases.push(wire_with(body, sig(), None));
        let mut body = good_body(&r);
        body[5].1 = Value::Array(vec![Value::Integer(1u8.into())]);
        cases.push(wire_with(body, sig(), None));
        let mut body = good_body(&r);
        body[5].1 = Value::Array(vec![
            Value::Integer(1u8.into()),
            Value::Integer(u64::MAX.into()),
        ]);
        cases.push(wire_with(body, sig(), None));
        cases.push(wire_with(good_body(&r), Value::Bytes(vec![0; 63]), None));
        cases.push(wire_with(good_body(&r), Value::Text("x".into()), None));
        // Extra and missing keys.
        let mut body = good_body(&r);
        body.push((7, Value::Null));
        cases.push(wire_with(body, sig(), None));
        let mut body = good_body(&r);
        body.pop();
        cases.push(wire_with(body, sig(), None));
        cases.push(wire_with(good_body(&r), sig(), Some((3, Value::Null))));
        // Trailing bytes.
        let mut w = r.to_wire();
        w.push(0);
        cases.push(w);
        for case in cases {
            match MemberRecord::from_wire(&case) {
                // Fixed strings from the codec or `malformed()`; none quotes the input.
                Err(Error::Schema(m)) => assert!(
                    [
                        "malformed record",
                        "CBOR decode failed",
                        "trailing bytes after CBOR item",
                        "non-canonical CBOR"
                    ]
                    .contains(&m.as_str()),
                    "{m}"
                ),
                Err(Error::TooLarge { .. }) => {}
                other => panic!("expected a generic error, got {other:?} for {case:02x?}"),
            }
        }
    }

    #[test]
    fn from_wire_refuses_oversized_input() {
        assert!(matches!(
            MemberRecord::from_wire(&vec![0u8; RECORD_LIMIT + 1]),
            Err(Error::TooLarge { .. })
        ));
    }

    #[test]
    fn chain_validation_order_independent() {
        let (a, b, c) = (ident(1), ident(2), ident(3));
        let v = vault();
        let g = add(v, &a, &a);
        let ab = add(v, &b, &a);
        let bc = add(v, &c, &b);
        for perm in permutations(&[g, ab, bc]) {
            assert_eq!(
                peers(valid_members(v, &a.peer_id(), &perm)),
                set(&[&a, &b, &c])
            );
            assert_eq!(valid_members(v, &a.peer_id(), &perm).len(), 3);
        }
    }

    #[test]
    fn result_contains_each_valid_record_of_a_rejoined_member() {
        let (a, b) = (ident(1), ident(2));
        let v = vault();
        let recs = vec![add(v, &a, &a), add(v, &b, &a), {
            MemberRecord::sign(v, b.peer_id(), b.enc_public(), Role::Full, h(9), &a)
        }];
        assert_eq!(valid_members(v, &a.peer_id(), &recs).len(), 3);
        assert_eq!(valid_peers(v, &a.peer_id(), &recs), set(&[&a, &b]));
    }

    #[test]
    fn second_self_signed_record_rejected() {
        let (a, b, c) = (ident(1), ident(2), ident(3));
        let v = vault();
        let recs = vec![add(v, &a, &a), add(v, &b, &a), add(v, &c, &c)];
        assert_eq!(valid_peers(v, &a.peer_id(), &recs), set(&[&a, &b]));
        assert_eq!(self_signed_count(v, &recs), 2);
        // A record added by the rejected self-signer is not valid either.
        let d = ident(4);
        let mut recs = recs;
        recs.push(add(v, &d, &c));
        assert_eq!(valid_peers(v, &a.peer_id(), &recs), set(&[&a, &b]));
    }

    #[test]
    fn self_signed_record_of_another_peer_is_not_the_genesis() {
        let (a, x) = (ident(1), ident(9));
        let v = vault();
        // The pinned genesis author is A; X's self-signed record cannot start a chain.
        let recs = vec![add(v, &x, &x)];
        assert!(valid_members(v, &a.peer_id(), &recs).is_empty());
    }

    #[test]
    fn no_genesis_record_gives_empty_result() {
        let (a, b) = (ident(1), ident(2));
        let v = vault();
        let recs = vec![add(v, &b, &a)];
        assert!(valid_members(v, &a.peer_id(), &recs).is_empty());
        assert!(valid_peers(v, &a.peer_id(), &[]).is_empty());
    }

    #[test]
    fn forged_genesis_with_bad_signature_gives_empty_result() {
        let (a, x) = (ident(1), ident(9));
        let v = vault();
        // X claims to be A's genesis: member == added_by == A, but signed by X.
        let mut forged = add(v, &a, &x);
        forged.added_by = a.peer_id();
        assert!(forged.verify_sig().is_err());
        let recs = vec![forged, add(v, &x, &a)];
        assert!(valid_members(v, &a.peer_id(), &recs).is_empty());
    }

    #[test]
    fn record_signed_by_non_member_rejected() {
        let (a, b, x, y) = (ident(1), ident(2), ident(8), ident(9));
        let v = vault();
        let recs = vec![add(v, &a, &a), add(v, &b, &a), add(v, &y, &x)];
        assert_eq!(valid_peers(v, &a.peer_id(), &recs), set(&[&a, &b]));
    }

    #[test]
    fn bad_signature_rejected() {
        let (a, b, c) = (ident(1), ident(2), ident(3));
        let v = vault();
        let mut ab = add(v, &b, &a);
        ab.sig[0] ^= 1;
        let recs = vec![add(v, &a, &a), ab, add(v, &c, &b)];
        assert_eq!(valid_peers(v, &a.peer_id(), &recs), set(&[&a]));
    }

    #[test]
    fn record_for_other_vault_ignored() {
        let (a, b) = (ident(1), ident(2));
        let v = vault();
        let other = VaultId([8; 32]);
        let recs = vec![add(v, &a, &a), add(other, &b, &a), add(other, &a, &a)];
        assert_eq!(valid_peers(v, &a.peer_id(), &recs), set(&[&a]));
        assert_eq!(self_signed_count(v, &recs), 1);
        assert_eq!(self_signed_count(other, &recs), 1);
    }

    #[test]
    fn self_signed_count_ignores_signature_validity() {
        let (a, b) = (ident(1), ident(2));
        let v = vault();
        let mut bad = add(v, &b, &b);
        bad.sig = [0; 64];
        assert_eq!(
            self_signed_count(v, &[add(v, &a, &a), bad, add(v, &b, &a)]),
            2
        );
    }

    proptest! {
        #[test]
        fn validation_is_permutation_invariant(seed in any::<u64>()) {
            let mut rng = StdRng::seed_from_u64(seed);
            let v = vault();
            let n = rng.gen_range(1..=8usize);
            let ids: Vec<DeviceIdentity> = (0..n).map(|i| ident(10 + i as u8)).collect();
            let outsiders: Vec<DeviceIdentity> = (0..3).map(|i| ident(100 + i)).collect();
            let genesis = ids[0].peer_id();
            // A valid chain: member i is added by a random earlier member.
            let mut chain = vec![add(v, &ids[0], &ids[0])];
            for i in 1..n {
                let parent = rng.gen_range(0..i);
                chain.push(add(v, &ids[i], &ids[parent]));
            }
            let expected: BTreeSet<PeerId> = ids.iter().map(|i| i.peer_id()).collect();
            prop_assert_eq!(valid_peers(v, &genesis, &chain), expected.clone());

            // Junk that must not change the result.
            let mut all = chain.clone();
            let other_vault = VaultId([9; 32]);
            for _ in 0..rng.gen_range(0..8) {
                let o = &outsiders[rng.gen_range(0..outsiders.len())];
                let m = &ids[rng.gen_range(0..n)];
                match rng.gen_range(0..5) {
                    0 => {
                        // Bad signature on a record by a real member.
                        let mut r = add(v, o, m);
                        r.sig[rng.gen_range(0..64)] ^= 1 << rng.gen_range(0..8);
                        all.push(r);
                    }
                    1 => all.push(add(other_vault, o, m)),
                    2 => all.push(add(v, o, o)), // extra self-signed
                    3 => all.push(add(v, m, o)), // signed by non-member
                    _ => {
                        // Chain through a rejected record.
                        let o2 = &outsiders[rng.gen_range(0..outsiders.len())];
                        all.push(add(v, o2, o));
                    }
                }
            }
            all.shuffle(&mut rng);
            prop_assert_eq!(valid_peers(v, &genesis, &all), expected.clone());
            // The valid records are exactly the chain's records, whatever the order.
            let mut got: Vec<[u8; 64]> =
                valid_members(v, &genesis, &all).iter().map(|r| r.sig).collect();
            let mut want: Vec<[u8; 64]> = chain.iter().map(|r| r.sig).collect();
            got.sort();
            want.sort();
            prop_assert_eq!(got, want);
        }
    }
}
