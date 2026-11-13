//! The fingerprint of the records a device keeps for one vault (sync details design §4). Two
//! devices that keep the same records show the same value, as two checkouts show the same
//! commit id. Eight hex digits are a visual check, not an authenticated integrity proof.

use std::collections::BTreeSet;
use std::fmt;

use rusqlite::types::ValueRef;

/// Domain prefix of the hash input.
const DOMAIN: &[u8] = b"p2pass fingerprint v1";

/// The type tag of a column value in the identity. Every storage type keeps its complete raw
/// value, so two different cells never give one identity. `TAG_WIRE_HASH` is a clean `wire`
/// (a BLOB) as its recomputed BLAKE3.
const TAG_NULL: u8 = 0;
const TAG_INTEGER: u8 = 1;
const TAG_REAL: u8 = 2;
const TAG_TEXT: u8 = 3;
const TAG_BLOB: u8 = 4;
const TAG_WIRE_HASH: u8 = 5;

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

/// One column value: a type tag and its complete value (NULL, INTEGER as i64, REAL as f64 bits,
/// TEXT and BLOB length-prefixed). It reads the raw cell, so a damaged cell never fails.
fn put_value(out: &mut Vec<u8>, v: ValueRef<'_>) {
    match v {
        ValueRef::Null => put_bytes(out, TAG_NULL, &[]),
        ValueRef::Integer(i) => put_bytes(out, TAG_INTEGER, &i.to_be_bytes()),
        ValueRef::Real(r) => put_bytes(out, TAG_REAL, &r.to_bits().to_be_bytes()),
        ValueRef::Text(t) => put_bytes(out, TAG_TEXT, t),
        ValueRef::Blob(b) => put_bytes(out, TAG_BLOB, b),
    }
}

fn put_bytes(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Collects the identities of the rows of a vault from `records` and `quarantine`: (author,
/// seq, BLAKE3 of `wire`), recomputed from the row; any other storage type of a column keeps its
/// type tag and raw value. Equal identities count once.
#[derive(Default)]
pub(crate) struct Builder {
    identities: BTreeSet<Vec<u8>>,
}

impl Builder {
    pub(crate) fn add(&mut self, author: ValueRef<'_>, seq: ValueRef<'_>, wire: ValueRef<'_>) {
        let mut id = Vec::new();
        put_value(&mut id, author);
        put_value(&mut id, seq);
        match wire {
            ValueRef::Blob(w) => put_bytes(&mut id, TAG_WIRE_HASH, blake3::hash(w).as_bytes()),
            other => put_value(&mut id, other),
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
