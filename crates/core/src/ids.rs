//! Identifier newtypes. All hex forms are lowercase (§9.7).

use std::fmt;

use rand::RngCore;
use rand::rngs::OsRng;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Error, Result};

/// Decodes exactly `out.len()` bytes from lowercase hex. Uppercase and wrong lengths are refused.
fn decode_lower_hex(s: &str, out: &mut [u8]) -> Result<()> {
    if s.len() != out.len() * 2 {
        return Err(Error::Schema(format!(
            "expected {} hex characters, got {}",
            out.len() * 2,
            s.len()
        )));
    }
    if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Error::Schema("hex must be lowercase 0-9a-f".into()));
    }
    hex::decode_to_slice(s, out).map_err(|e| Error::Schema(format!("invalid hex: {e}")))
}

macro_rules! id_type {
    ($(#[$meta:meta])* $name:ident, $len:literal, $($derive:ident),*) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, $($derive),*)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Lowercase hex form.
            pub fn to_hex(&self) -> String {
                hex::encode(self.0)
            }

            /// Parses lowercase hex of exactly the right length.
            pub fn from_hex(s: &str) -> Result<Self> {
                let mut bytes = [0u8; $len];
                decode_lower_hex(s, &mut bytes)?;
                Ok(Self(bytes))
            }
        }

        /// A CBOR byte string of exactly the right length. Anything else is refused.
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                s.serialize_bytes(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                struct V;
                impl Visitor<'_> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        write!(f, "a byte string of {} bytes", $len)
                    }
                    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> std::result::Result<$name, E> {
                        <[u8; $len]>::try_from(v)
                            .map($name)
                            .map_err(|_| E::invalid_length(v.len(), &self))
                    }
                }
                d.deserialize_bytes(V)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }
    };
}

id_type!(
    /// Ed25519 public key of a device (§3.1 Identity).
    PeerId, 32, PartialOrd, Ord
);
id_type!(
    /// Rendezvous topic: HMAC-SHA256(topic_key, "p2pass/topic/v1").
    Topic, 32,
);
id_type!(
    /// Random identifier of a vault.
    VaultId, 32, PartialOrd, Ord
);
id_type!(
    /// Random identifier of an entry (also folders and the vault meta record).
    EntryId, 16, PartialOrd, Ord
);

impl VaultId {
    pub fn random() -> Self {
        let mut b = [0u8; 32];
        OsRng.fill_bytes(&mut b);
        Self(b)
    }
}

impl EntryId {
    /// The fixed id of the vault metadata record.
    pub const VAULT_META: EntryId = EntryId([0u8; 16]);

    pub fn random() -> Self {
        let mut b = [0u8; 16];
        OsRng.fill_bytes(&mut b);
        Self(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_roundtrip_hex() {
        let v = VaultId([0xab; 32]);
        assert_eq!(v.to_string(), "ab".repeat(32));
        assert_eq!(VaultId::from_hex(&v.to_hex()).unwrap(), v);
        assert!(EntryId::from_hex("AB").is_err()); // wrong length
        assert!(EntryId::from_hex(&"AB".repeat(16)).is_err()); // uppercase refused (§9.7 uses lowercase)
        assert_eq!(EntryId::VAULT_META.0, [0u8; 16]);
        assert_ne!(EntryId::random(), EntryId::random());
    }

    #[test]
    fn ids_are_cbor_byte_strings_of_exact_length() {
        use crate::codec::{from_canonical, to_canonical};
        let e = EntryId([3; 16]);
        let enc = to_canonical(&e).unwrap();
        assert_eq!(enc[0], 0x50); // bstr(16)
        assert_eq!(from_canonical::<EntryId>(&enc).unwrap(), e);
        assert!(from_canonical::<EntryId>(&to_canonical(&PeerId([3; 32])).unwrap()).is_err());
        assert!(from_canonical::<EntryId>(&to_canonical(&vec![3u8; 16]).unwrap()).is_err()); // array
    }
}
