//! The fingerprint of the records a device keeps for one vault (sync details design §4). Two
//! devices that keep the same records show the same value, as two checkouts show the same
//! commit id. Eight hex digits are a visual check, not an authenticated integrity proof.

use std::collections::BTreeSet;
use std::fmt;

use rusqlite::types::ValueRef;

/// Domain prefix of the hash input.
const DOMAIN: &[u8] = b"p2pass fingerprint v1";

/// A value of one column in the identity: a tag, then the raw content. A clean value and a
/// damaged one never give the same bytes.
const TAG_CLEAN: u8 = 0;
const TAG_MALFORMED: u8 = 1;
const TAG_NULL: u8 = 2;
const TAG_OTHER_TYPE: u8 = 3;

/// The number of distinct records a device keeps for a vault, and the hash over their identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub records: u64,
    pub hash: [u8; 32],
}

impl Fingerprint {
    /// The first 8 lowercase hex digits of `hash`.
    pub fn short(&self) -> String {
        self.hash[..4].iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl fmt::Display for Fingerprint {
    /// `5 records · 3f9a1c07` (U+00B7 between spaces; `1 records` for one).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} records \u{b7} {}", self.records, self.short())
    }
}

/// A column of another storage type (REAL, TEXT): the raw bytes, so a damaged cell never fails.
fn put_other(out: &mut Vec<u8>, v: ValueRef<'_>) {
    match v {
        ValueRef::Text(t) => put_bytes(
            out,
            TAG_OTHER_TYPE,
            [b"t".as_slice(), t].concat().as_slice(),
        ),
        ValueRef::Real(r) => put_bytes(
            out,
            TAG_OTHER_TYPE,
            [b"r".as_slice(), r.to_be_bytes().as_slice()]
                .concat()
                .as_slice(),
        ),
        _ => put_bytes(out, TAG_OTHER_TYPE, b"?"),
    }
}

fn put_bytes(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Collects the identities of the rows of a vault from `records` and `quarantine`: (author,
/// seq, BLAKE3 of `wire`), recomputed from the row, with a marker and the raw values for a
/// damaged column. Equal identities count once.
#[derive(Default)]
pub(crate) struct Builder {
    identities: BTreeSet<Vec<u8>>,
}

impl Builder {
    pub(crate) fn add(&mut self, author: ValueRef<'_>, seq: ValueRef<'_>, wire: ValueRef<'_>) {
        let mut id = Vec::new();
        match author {
            ValueRef::Blob(a) if a.len() == 32 => put_bytes(&mut id, TAG_CLEAN, a),
            ValueRef::Blob(a) => put_bytes(&mut id, TAG_MALFORMED, a),
            ValueRef::Null => put_bytes(&mut id, TAG_NULL, &[]),
            other => put_other(&mut id, other),
        }
        match seq {
            ValueRef::Integer(s) if s > 0 => put_bytes(&mut id, TAG_CLEAN, &s.to_be_bytes()),
            ValueRef::Integer(s) => put_bytes(&mut id, TAG_MALFORMED, &s.to_be_bytes()),
            ValueRef::Null => put_bytes(&mut id, TAG_NULL, &[]),
            other => put_other(&mut id, other),
        }
        match wire {
            ValueRef::Blob(w) => put_bytes(&mut id, TAG_CLEAN, blake3::hash(w).as_bytes()),
            ValueRef::Null => put_bytes(&mut id, TAG_NULL, &[]),
            other => put_other(&mut id, other),
        }
        self.identities.insert(id);
    }

    pub(crate) fn finish(self, vault: &[u8; 32]) -> Fingerprint {
        let mut h = blake3::Hasher::new();
        h.update(DOMAIN);
        h.update(vault);
        for id in &self.identities {
            // Length-prefixed: no two identity lists give one byte stream.
            h.update(&(id.len() as u32).to_be_bytes());
            h.update(id);
        }
        Fingerprint {
            records: self.identities.len() as u64,
            hash: *h.finalize().as_bytes(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_and_display() {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&[0x3f, 0x9a, 0x1c, 0x07]);
        let f = Fingerprint { records: 5, hash };
        assert_eq!(f.short(), "3f9a1c07");
        assert_eq!(f.to_string(), "5 records \u{b7} 3f9a1c07");
    }
}
