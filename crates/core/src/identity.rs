//! Device identity: an Ed25519 signing key and an independent X25519 encryption key (§4.1,
//! ADR 0020). The X25519 key is generated separately, never converted from the Ed25519 key.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::{Error, PeerId, Result};

const SEED_LEN: usize = 32;
const KEY_LEN: usize = 32;
/// Serialized identity: Ed25519 seed (32) || X25519 secret (32).
const IDENTITY_LEN: usize = SEED_LEN + KEY_LEN;

/// The keys of one device. Both secrets zeroize on drop.
///
/// The X25519 secret is kept as `Zeroizing` bytes, not as a `crypto_box::SecretKey`: crypto_box
/// 0.9 zeroizes only the scalar of a `SecretKey`, not its raw-bytes copy, and `SecretKey` is
/// `Clone`. A `SecretKey` is built only inside the call that needs it (`enc_secret_key`) and
/// dropped at the end of that call; while it lives, an unzeroized copy of the bytes exists.
pub struct DeviceIdentity {
    signing: SigningKey,
    enc: Zeroizing<[u8; KEY_LEN]>,
}

impl DeviceIdentity {
    /// Two independent keys from the OS RNG.
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(&mut OsRng),
            enc: Zeroizing::new(crypto_box::SecretKey::generate(&mut OsRng).to_bytes()),
        }
    }

    /// A short-lived `SecretKey`; see the type documentation for the zeroization limit.
    fn enc_secret_key(&self) -> crypto_box::SecretKey {
        crypto_box::SecretKey::from_bytes(*self.enc)
    }

    /// The Ed25519 public key.
    pub fn peer_id(&self) -> PeerId {
        PeerId(self.signing.verifying_key().to_bytes())
    }

    /// The X25519 public key that vault keys are sealed to.
    pub fn enc_public(&self) -> [u8; 32] {
        self.enc_secret_key().public_key().to_bytes()
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }

    /// 64 bytes for the key store: Ed25519 seed (32) || X25519 secret (32).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(IDENTITY_LEN));
        out.extend_from_slice(&self.signing.to_bytes());
        out.extend_from_slice(&*self.enc);
        out
    }

    /// Reverses `to_bytes`. Any other length is `Error::Crypto`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != IDENTITY_LEN {
            return Err(Error::Crypto);
        }
        let (seed, enc) = bytes.split_at(SEED_LEN);
        let seed = Zeroizing::new(<[u8; SEED_LEN]>::try_from(seed).map_err(|_| Error::Crypto)?);
        let enc = Zeroizing::new(<[u8; KEY_LEN]>::try_from(enc).map_err(|_| Error::Crypto)?);
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
            enc,
        })
    }

    /// Opens a sealed box addressed to this device's encryption key. Used by the join flow
    /// (plan 1B); unused until then.
    #[allow(dead_code)]
    pub(crate) fn open_sealed(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        crate::crypto::open_sealed(&self.enc, ct)
    }
}

impl std::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("peer_id", &self.peer_id())
            .finish_non_exhaustive()
    }
}

/// Checks an Ed25519 signature. Uses strict verification, which also refuses small-order keys
/// and non-canonical signatures. A `PeerId` that is not a valid key is an invalid signature.
pub fn verify(peer: &PeerId, msg: &[u8], sig: &[u8; 64]) -> Result<()> {
    let key = VerifyingKey::from_bytes(&peer.0).map_err(|_| Error::InvalidSignature)?;
    key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
        .map_err(|_| Error::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{hex_field, vectors};

    #[test]
    fn identity_roundtrip_and_independent_x25519() {
        let id = DeviceIdentity::generate();
        let back = DeviceIdentity::from_bytes(&id.to_bytes()).unwrap();
        assert_eq!(back.peer_id(), id.peer_id());
        assert_eq!(back.enc_public(), id.enc_public());
        assert_ne!(id.enc_public(), id.peer_id().0); // separate key, not converted (ADR 0020)
        assert_eq!(id.to_bytes().len(), 64);
        assert_ne!(DeviceIdentity::generate().peer_id(), id.peer_id());
    }

    #[test]
    fn to_bytes_is_seed_then_x25519_secret() {
        let id = DeviceIdentity::generate();
        let bytes = id.to_bytes();
        assert_eq!(bytes[..32], id.signing.to_bytes());
        assert_eq!(bytes[32..], id.enc[..]);
    }

    #[test]
    fn open_sealed_method_opens_box_for_enc_public() {
        let id = DeviceIdentity::generate();
        let ct = crate::crypto::seal_to(&id.enc_public(), b"vault key material");
        assert_eq!(&*id.open_sealed(&ct).unwrap(), b"vault key material");
        let other = DeviceIdentity::generate();
        assert!(matches!(other.open_sealed(&ct), Err(Error::Crypto)));
    }

    #[test]
    fn from_bytes_rejects_wrong_lengths() {
        for len in [0, 1, 32, 63, 65, 96] {
            assert!(
                matches!(
                    DeviceIdentity::from_bytes(&vec![1u8; len]),
                    Err(Error::Crypto)
                ),
                "length {len}"
            );
        }
    }

    #[test]
    fn peer_id_matches_vector_seed() {
        let mut bytes = hex_field("inputs.author_seed");
        bytes.extend_from_slice(&[0x41; 32]);
        let id = DeviceIdentity::from_bytes(&bytes).unwrap();
        assert_eq!(
            id.peer_id().to_hex(),
            vectors()["inputs"]["author"].as_str().unwrap()
        );
    }

    // RFC 8032 §7.1 TEST 1: empty message.
    #[test]
    fn ed25519_rfc8032_test1_kat() {
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let mut bytes = seed;
        bytes.extend_from_slice(&[0u8; 32]);
        let id = DeviceIdentity::from_bytes(&bytes).unwrap();
        assert_eq!(
            id.peer_id().to_hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig = id.sign(b"");
        assert_eq!(
            hex::encode(sig),
            concat!(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
        );
        assert!(verify(&id.peer_id(), b"", &sig).is_ok());
    }

    #[test]
    fn verify_rejects_bad_signatures() {
        let id = DeviceIdentity::generate();
        let sig = id.sign(b"message");
        assert!(verify(&id.peer_id(), b"message", &sig).is_ok());
        assert!(matches!(
            verify(&id.peer_id(), b"messagf", &sig),
            Err(Error::InvalidSignature)
        ));
        let mut bad = sig;
        bad[10] ^= 1;
        assert!(matches!(
            verify(&id.peer_id(), b"message", &bad),
            Err(Error::InvalidSignature)
        ));
        let other = DeviceIdentity::generate();
        assert!(matches!(
            verify(&other.peer_id(), b"message", &sig),
            Err(Error::InvalidSignature)
        ));
        // A PeerId that is not a valid curve point is also an invalid signature, not a panic.
        assert!(matches!(
            verify(&PeerId([0xff; 32]), b"message", &sig),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn identity_debug_shows_no_key_bytes() {
        let id = DeviceIdentity::generate();
        let dbg = format!("{id:?}");
        let secret_hex = hex::encode(&*id.to_bytes());
        // No 8-byte (16 hex digit) window of the secret bytes may appear. Windows that start at
        // an odd digit are covered too, because the Debug output may be shifted.
        for start in 0..=secret_hex.len() - 16 {
            assert!(
                !dbg.contains(&secret_hex[start..start + 16]),
                "window at {start}"
            );
        }
    }
}
