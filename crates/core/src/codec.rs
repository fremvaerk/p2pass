//! Canonical (deterministic) CBOR, RFC 8949 §4.2.1.
//!
//! Record headers are AEAD AAD and signed bytes, so one logical value must have exactly one
//! encoding. Encoding sorts map keys by their encoded bytes; decoding refuses anything that
//! does not re-encode to the same bytes.

use ciborium::Value;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

/// Builds a map with unsigned-integer keys. Order does not matter: `encode_value` sorts.
pub(crate) fn int_map(entries: Vec<(u64, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::Integer(k.into()), v))
            .collect(),
    )
}

/// Zeroizes every `Text` and `Bytes` in a value tree in place (map keys included).
pub(crate) fn zeroize_value(v: &mut Value) {
    match v {
        Value::Text(s) => s.zeroize(),
        Value::Bytes(b) => b.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_value),
        Value::Tag(_, inner) => zeroize_value(inner),
        Value::Map(entries) => {
            for (k, val) in entries.iter_mut() {
                zeroize_value(k);
                zeroize_value(val);
            }
        }
        _ => {}
    }
}

/// Owns a `Value` tree and zeroizes it on drop, on every return path.
pub(crate) struct ValueGuard(pub(crate) Value);

impl Drop for ValueGuard {
    fn drop(&mut self) {
        zeroize_value(&mut self.0);
    }
}

impl<'de> Deserialize<'de> for ValueGuard {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Value::deserialize(d).map(ValueGuard)
    }
}

/// Counts bytes without storing them.
struct Counter(usize);

impl std::io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Plain CBOR bytes of a value. The buffer is sized exactly first, so it never reallocates and
/// leaves no unzeroized copy behind.
fn write_cbor(v: &Value) -> Zeroizing<Vec<u8>> {
    let mut counter = Counter(0);
    ciborium::into_writer(v, &mut counter).expect("CBOR encoding cannot fail");
    let mut out = Zeroizing::new(Vec::with_capacity(counter.0));
    // Writing into a Vec cannot fail and `sorted` leaves nothing ciborium refuses to encode.
    ciborium::into_writer(v, &mut *out).expect("CBOR encoding into a Vec cannot fail");
    out
}

/// Encodes a `Value` canonically: definite lengths, minimal integers, map keys sorted
/// recursively by the bytes of their own encoding.
pub fn encode_value(v: &Value) -> Zeroizing<Vec<u8>> {
    // A hand-built map with a repeated or composite key would encode to bytes `from_canonical`
    // refuses. One linear pass: the helpers never recurse into keys.
    debug_assert!(
        has_scalar_keys_only(v) && !has_duplicate_keys(v),
        "map with a duplicate or composite key"
    );
    let tree = ValueGuard(sorted(v));
    write_cbor(&tree.0)
}

/// Deep copy of `v` with every map sorted. The caller owns (and must zeroize) the copy.
fn sorted(v: &Value) -> Value {
    match v {
        Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
        Value::Tag(tag, inner) => Value::Tag(*tag, Box::new(sorted(inner))),
        Value::Map(entries) => {
            let mut keyed: Vec<(Zeroizing<Vec<u8>>, Value, Value)> = entries
                .iter()
                .map(|(k, val)| {
                    let k = sorted(k);
                    (write_cbor(&k), k, sorted(val))
                })
                .collect();
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Map(keyed.into_iter().map(|(_, k, val)| (k, val)).collect())
        }
        other => other.clone(),
    }
}

/// True if every map key, at any depth, is an integer, text string or byte string. p2pass never
/// uses composite keys, and refusing them keeps every helper below linear in the input size.
fn has_scalar_keys_only(v: &Value) -> bool {
    match v {
        Value::Array(items) => items.iter().all(has_scalar_keys_only),
        Value::Tag(_, inner) => has_scalar_keys_only(inner),
        Value::Map(entries) => entries.iter().all(|(k, val)| {
            matches!(k, Value::Integer(_) | Value::Text(_) | Value::Bytes(_))
                && has_scalar_keys_only(val)
        }),
        _ => true,
    }
}

/// True if any map, at any depth, holds the same key twice. Keys must be scalars
/// (`has_scalar_keys_only`); it never recurses into a key.
fn has_duplicate_keys(v: &Value) -> bool {
    match v {
        Value::Array(items) => items.iter().any(has_duplicate_keys),
        Value::Tag(_, inner) => has_duplicate_keys(inner),
        Value::Map(entries) => {
            let mut keys: Vec<Zeroizing<Vec<u8>>> =
                entries.iter().map(|(k, _)| write_cbor(k)).collect();
            keys.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
            keys.windows(2).any(|w| w[0] == w[1])
                || entries.iter().any(|(_, val)| has_duplicate_keys(val))
        }
        _ => false,
    }
}

/// Serializes any `Serialize` type to canonical CBOR in a buffer that zeroizes on drop. Use
/// this when the value holds secrets.
pub fn to_canonical_zeroizing<T: Serialize>(v: &T) -> Result<Zeroizing<Vec<u8>>> {
    // Error text names nothing of the value: it may be a secret.
    let tree =
        ValueGuard(Value::serialized(v).map_err(|_| Error::Schema("CBOR encode failed".into()))?);
    Ok(encode_value(&tree.0))
}

/// Serializes any `Serialize` type to canonical CBOR.
pub fn to_canonical<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    to_canonical_zeroizing(v).map(|z| z.to_vec())
}

/// Parses canonical CBOR. Input that is not byte-for-byte what `encode_value` would produce
/// (unsorted keys, non-minimal integers, indefinite lengths, duplicate keys) is refused,
/// as are trailing bytes. Error text is generic: it never quotes the input, because the
/// reason may be stored in plaintext.
pub fn from_canonical<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    let mut rest = b;
    let value = ValueGuard(
        ciborium::from_reader(&mut rest).map_err(|_| Error::Schema("CBOR decode failed".into()))?,
    );
    if !rest.is_empty() {
        return Err(Error::Schema("trailing bytes after CBOR item".into()));
    }
    // Order matters: the key check comes first so the later passes never see a composite key.
    if !has_scalar_keys_only(&value.0)
        || has_duplicate_keys(&value.0)
        || encode_value(&value.0).as_slice() != b
    {
        return Err(Error::Schema("non-canonical CBOR".into()));
    }
    value
        .0
        .deserialized()
        .map_err(|_| Error::Schema("CBOR does not match the expected type".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{hex_field, vectors};
    use serde::Deserialize;

    fn bstr(path: &str) -> Value {
        Value::Bytes(hex_field(path))
    }

    /// The record header (with `vault_key_gen` 0 and `base` set) as the record module builds it.
    fn header_value_for_vector() -> Value {
        let inputs = &vectors()["inputs"];
        let num = |k: &str| Value::Integer(inputs[k].as_u64().unwrap().into());
        int_map(vec![
            (1, Value::Integer(1u64.into())),
            (2, bstr("inputs.vault_id")),
            (3, bstr("inputs.entry_id")),
            (4, bstr("inputs.author")),
            (5, num("seq")),
            (
                6,
                Value::Array(vec![num("hlc_wall_ms"), num("hlc_counter")]),
            ),
            (7, bstr("inputs.nonce")),
            (8, Value::Integer(0u8.into())),
            (
                9,
                Value::Array(vec![bstr("inputs.inviter_id"), Value::Integer(7u8.into())]),
            ),
        ])
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "duplicate or composite key")]
    fn encoding_a_map_with_duplicate_keys_panics_in_debug() {
        encode_value(&int_map(vec![(1, Value::Null), (1, Value::Null)]));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "duplicate or composite key")]
    fn encoding_a_map_with_a_composite_key_panics_in_debug() {
        encode_value(&Value::Map(vec![(
            Value::Array(vec![Value::Null]),
            Value::Null,
        )]));
    }

    #[test]
    fn header_matches_cbor2_canonical() {
        let v = vectors();
        let h = header_value_for_vector();
        assert_eq!(hex::encode(encode_value(&h)), v["record_header_cbor"]);
    }

    #[test]
    fn header_entry_order_does_not_matter() {
        let Value::Map(mut entries) = header_value_for_vector() else {
            unreachable!()
        };
        entries.reverse();
        assert_eq!(
            encode_value(&Value::Map(entries)),
            encode_value(&header_value_for_vector())
        );
    }

    #[test]
    fn map_keys_sorted_and_minimal_ints() {
        #[derive(Serialize)]
        struct S {
            zz: u8,
            a: u64,
        }
        let b = to_canonical(&S { zz: 1, a: 23 }).unwrap();
        assert_eq!(hex::encode(b), "a2616117627a7a01"); // {"a": 23, "zz": 1}
    }

    #[test]
    fn nested_maps_are_sorted_too() {
        let inner = Value::Map(vec![
            (Value::Text("b".into()), Value::Integer(1.into())),
            (Value::Text("a".into()), Value::Integer(2.into())),
        ]);
        let outer = Value::Map(vec![(Value::Text("k".into()), inner)]);
        // {"k": {"a": 2, "b": 1}}
        assert_eq!(hex::encode(encode_value(&outer)), "a1616ba2616102616201");
    }

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct S {
        zz: u8,
        a: u64,
    }

    #[test]
    fn non_canonical_input_rejected() {
        // {"zz":1,"a":23} with keys out of order
        let b = hex::decode("a2627a7a01616117").unwrap();
        let err = from_canonical::<S>(&b).unwrap_err();
        assert!(matches!(err, Error::Schema(m) if m == "non-canonical CBOR"));
    }

    #[test]
    fn zeroize_value_clears_nested_text_and_bytes() {
        let mut v = Value::Map(vec![
            (
                Value::Text("key".into()),
                Value::Array(vec![
                    Value::Text("secret".into()),
                    Value::Bytes(vec![1, 2, 3]),
                    Value::Integer(7.into()),
                    Value::Tag(
                        5,
                        Box::new(Value::Map(vec![(
                            Value::Bytes(vec![9]),
                            Value::Text("deep".into()),
                        )])),
                    ),
                ]),
            ),
            (Value::Bool(true), Value::Null),
        ]);
        zeroize_value(&mut v);
        fn all_clear(v: &Value) -> bool {
            match v {
                Value::Text(s) => s.is_empty(),
                Value::Bytes(b) => b.is_empty(),
                Value::Array(a) => a.iter().all(all_clear),
                Value::Tag(_, i) => all_clear(i),
                Value::Map(m) => m.iter().all(|(k, v)| all_clear(k) && all_clear(v)),
                _ => true,
            }
        }
        assert!(all_clear(&v));
        // Non-secret scalars are untouched.
        let Value::Map(m) = &v else { panic!() };
        assert_eq!(m[1].0, Value::Bool(true));
    }

    #[test]
    fn decode_errors_never_quote_the_input() {
        // {"zz": "CANARY-SECRET-42", "a": 23}: string where u8 expected.
        let v = Value::Map(vec![
            (
                Value::Text("zz".into()),
                Value::Text("CANARY-SECRET-42".into()),
            ),
            (Value::Text("a".into()), Value::Integer(23.into())),
        ]);
        let Err(Error::Schema(msg)) = from_canonical::<S>(&encode_value(&v)) else {
            panic!("expected schema error")
        };
        assert!(!msg.contains("CANARY"), "{msg}");
    }

    #[test]
    fn round_trip() {
        let s = S { zz: 1, a: 23 };
        assert_eq!(from_canonical::<S>(&to_canonical(&s).unwrap()).unwrap(), s);
    }

    #[test]
    fn rejects_non_minimal_integer() {
        // {"a": 23} with 23 encoded as 0x18 0x17
        let b = hex::decode("a161611817").unwrap();
        assert!(from_canonical::<std::collections::BTreeMap<String, u64>>(&b).is_err());
    }

    #[test]
    fn rejects_indefinite_length() {
        // indefinite-length map {_ "a": 23}
        let b = hex::decode("bf616117ff").unwrap();
        assert!(from_canonical::<std::collections::BTreeMap<String, u64>>(&b).is_err());
        // indefinite-length array [_ 1]
        let b = hex::decode("9f01ff").unwrap();
        assert!(from_canonical::<Vec<u8>>(&b).is_err());
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut b = to_canonical(&S { zz: 1, a: 23 }).unwrap();
        b.push(0x00);
        assert!(from_canonical::<S>(&b).is_err());
    }

    #[test]
    fn rejects_duplicate_keys() {
        // {"a": 1, "a": 2}
        let b = hex::decode("a2616101616102").unwrap();
        let err = from_canonical::<Value>(&b).unwrap_err();
        assert!(matches!(err, Error::Schema(m) if m == "non-canonical CBOR"));
    }

    /// `d` nested single-entry maps used as keys: `{{{0: null}: null}: null}`.
    fn nested_map_key_input(d: usize) -> Vec<u8> {
        let mut b = vec![0xa1; d];
        b.push(0x00);
        b.extend(std::iter::repeat_n(0xf6, d));
        b
    }

    #[test]
    fn nested_map_keys_are_refused_quickly() {
        let input = nested_map_key_input(64);
        let start = std::time::Instant::now();
        let err = from_canonical::<Value>(&input).unwrap_err();
        assert!(matches!(err, Error::Schema(m) if m == "non-canonical CBOR"));
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn composite_map_keys_are_refused() {
        // {[1]: 2}, {{1: 2}: 3}, {null: 1}, {1.5: 1}, {true: 1}
        for hex in ["a18101 02", "a1a1010203", "a1f601", "a1f93e0001", "a1f501"] {
            let b = hex::decode(hex.replace(' ', "")).unwrap();
            let err = from_canonical::<Value>(&b).unwrap_err();
            assert!(
                matches!(err, Error::Schema(m) if m == "non-canonical CBOR"),
                "{hex}"
            );
        }
        // Scalar keys of the three allowed kinds still decode.
        for hex in ["a10102", "a1616102", "a1410102"] {
            assert!(
                from_canonical::<Value>(&hex::decode(hex).unwrap()).is_ok(),
                "{hex}"
            );
        }
    }

    #[test]
    fn rejects_truncated_input() {
        assert!(from_canonical::<S>(&hex::decode("a2616117").unwrap()).is_err());
        assert!(from_canonical::<S>(&[]).is_err());
    }

    #[test]
    fn byte_arrays_use_byte_strings() {
        #[derive(Serialize)]
        struct B {
            #[serde(with = "serde_bytes")]
            k: [u8; 3],
        }
        let b = to_canonical(&B { k: [1, 2, 3] }).unwrap();
        assert_eq!(hex::encode(b), "a1616b43010203");
    }

    #[test]
    fn header_decodes_back_as_canonical() {
        let v = vectors();
        let bytes = hex::decode(v["record_header_cbor"].as_str().unwrap()).unwrap();
        let value: Value = from_canonical(&bytes).unwrap();
        assert_eq!(*encode_value(&value), bytes);
    }
}
