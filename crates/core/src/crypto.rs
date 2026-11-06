//! Crypto primitives (§4.1, §3.1 Topics). Every security feature of the core calls these.
//!
//! One AEAD everywhere: XChaCha20-Poly1305 with a 24-byte nonce. Keys are fixed-size
//! newtypes that zeroize on drop and print as `<redacted>`.

use argon2::{Algorithm, Argon2, ParamsBuilder, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, Result, Topic, VaultId};

/// AAD prefix of the vault-key wrapping (§4.1).
const WRAP_AAD: &[u8] = b"p2pass/wrap/v1";
/// AAD of the password check blob (SQ9).
const CHECK_AAD: &[u8] = b"p2pass/check/v1";
/// HKDF info for `topic_key` (§3.1 Topics).
const TOPIC_KEY_INFO: &[u8] = b"p2pass/topic-key/v1";
/// HMAC message for `topic` (§3.1 Topics).
const TOPIC_INFO: &[u8] = b"p2pass/topic/v1";

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;

/// Argon2id cost parameters. They are stored next to the salt (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl KdfParams {
    /// m = 64 MiB, t = 3, p = 4 (§4.1).
    pub const DESKTOP: KdfParams = KdfParams {
        m_kib: 65_536,
        t: 3,
        p: 4,
    };
    /// Minimal cost for tests only.
    pub const TEST: KdfParams = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
    };
}

macro_rules! secret_key_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; KEY_LEN]);

        // Raw bytes stay inside the crate: UIs never see keys (§3).
        impl $name {
            pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
                &self.0
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

secret_key_type!(
    /// `Argon2id(master password, salt)`; wraps vault keys. Never leaves memory except in the
    /// biometric cache.
    LocalKey
);
secret_key_type!(
    /// 32 random bytes per vault; encrypts records.
    VaultKey
);
secret_key_type!(
    /// One-way derivation of the vault key; seeds the rendezvous topic.
    TopicKey
);

// The Touch ID unlock builds the cached key with this (`biometric.rs`); tests build fixed keys.
impl LocalKey {
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl VaultKey {
    /// A vault key that arrived in a join (`JoinSession::finish`), and fixed keys in tests.
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl TopicKey {
    /// A topic key read from the key store (`Core::vault_topics`).
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl VaultKey {
    /// A fresh random vault key from the OS RNG.
    pub fn generate() -> Self {
        let mut b = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut b);
        let key = Self(b);
        b.zeroize();
        key
    }
}

/// Derives the local key from the master password (Argon2id v0x13, 32-byte output).
/// No secret and no associated data: the salt and the stored parameters are the only inputs.
pub fn derive_local_key(password: &str, salt: &[u8; 16], p: &KdfParams) -> Result<LocalKey> {
    let mut builder = ParamsBuilder::new();
    builder
        .m_cost(p.m_kib)
        .t_cost(p.t)
        .p_cost(p.p)
        .output_len(KEY_LEN);
    let params = builder.build().map_err(|_| Error::Crypto)?;
    // The block buffer (64 MiB on desktop) holds password-derived state: clear it on drop. With
    // argon2's `zeroize` feature the initial hash and block hashes are cleared as well.
    let mut blocks = Zeroizing::new(vec![argon2::Block::default(); params.block_count()]);
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = LocalKey([0u8; KEY_LEN]);
    argon
        .hash_password_into_with_memory(
            password.as_bytes(),
            salt,
            &mut key.0,
            blocks.as_mut_slice(),
        )
        .map_err(|_| Error::Crypto)?;
    Ok(key)
}

/// A fresh 24-byte nonce from the OS RNG. Production code never uses a fixed nonce.
pub(crate) fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// XChaCha20-Poly1305 encrypt. Returns `ciphertext || tag`.
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 24], pt: &[u8], aad: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(nonce), Payload { msg: pt, aad })
        // Fails only when the plaintext exceeds the cipher's length limit (~256 GiB).
        .expect("XChaCha20-Poly1305 encryption of an in-memory buffer cannot fail")
}

/// XChaCha20-Poly1305 decrypt. Every failure (wrong key, nonce or AAD, tampering, input shorter
/// than the tag) is `Error::Crypto`.
pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    ct: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Crypto)
}

fn wrap_aad(vault: VaultId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WRAP_AAD.len() + 32);
    aad.extend_from_slice(WRAP_AAD);
    aad.extend_from_slice(&vault.0);
    aad
}

fn wrap_with(lk: &LocalKey, vault: VaultId, vk: &VaultKey, nonce: &[u8; 24]) -> Vec<u8> {
    let ct = aead_seal(&lk.0, nonce, &vk.0, &wrap_aad(vault));
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out
}

/// `nonce(24) || XChaCha20-Poly1305(local_key, nonce, vault_key, "p2pass/wrap/v1" || vault_id)`
/// with a fresh random nonce (§4.1).
pub fn wrap_vault_key(lk: &LocalKey, vault: VaultId, vk: &VaultKey) -> Vec<u8> {
    wrap_with(lk, vault, vk, &random_nonce())
}

/// Reverses `wrap_vault_key`. A wrong local key, wrong vault id, damaged or short input, or a
/// plaintext that is not 32 bytes is `Error::Crypto`.
pub fn unwrap_vault_key(lk: &LocalKey, vault: VaultId, wrapped: &[u8]) -> Result<VaultKey> {
    if wrapped.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::Crypto);
    }
    let (nonce, ct) = wrapped.split_at(NONCE_LEN);
    let nonce: &[u8; 24] = nonce.try_into().map_err(|_| Error::Crypto)?;
    let pt = aead_open(&lk.0, nonce, ct, &wrap_aad(vault))?;
    let bytes: [u8; KEY_LEN] = pt.as_slice().try_into().map_err(|_| Error::Crypto)?;
    Ok(VaultKey(bytes))
}

#[cfg(test)]
fn wrap_with_nonce_for_test(
    lk: &LocalKey,
    vault: VaultId,
    vk: &VaultKey,
    nonce: &[u8; 24],
) -> Vec<u8> {
    wrap_with(lk, vault, vk, nonce)
}

fn password_check_with(lk: &LocalKey, nonce: &[u8; 24]) -> Vec<u8> {
    let ct = aead_seal(&lk.0, nonce, &[0u8; KEY_LEN], CHECK_AAD);
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out
}

/// A blob that proves a local key is right without any vault (SQ9):
/// `nonce(24) || XChaCha20-Poly1305(local_key, nonce, 32 zero bytes, "p2pass/check/v1")`.
pub fn password_check(lk: &LocalKey) -> Vec<u8> {
    password_check_with(lk, &random_nonce())
}

/// True iff `blob` is a password check made with `lk`. Never panics on malformed input.
pub fn verify_password_check(lk: &LocalKey, blob: &[u8]) -> bool {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return false;
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    let Ok(nonce) = <&[u8; 24]>::try_from(nonce) else {
        return false;
    };
    aead_open(&lk.0, nonce, ct, CHECK_AAD).is_ok_and(|pt| pt.as_slice() == [0u8; KEY_LEN])
}

#[cfg(test)]
fn password_check_with_nonce_for_test(lk: &LocalKey, nonce: &[u8; 24]) -> Vec<u8> {
    password_check_with(lk, nonce)
}

/// HKDF-SHA256 with a 32-byte output. `salt = None` means the RFC 5869 default (zero salt).
pub fn hkdf32(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, &mut out)
        // Fails only when the output exceeds 255 * 32 bytes.
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// HMAC-SHA256.
pub fn hmac256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    // HMAC accepts keys of any length.
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// `topic_key = HKDF-SHA256(salt = none, ikm = vault_key, info = "p2pass/topic-key/v1")`.
pub fn topic_key(vk: &VaultKey) -> TopicKey {
    TopicKey(hkdf32(None, &vk.0, TOPIC_KEY_INFO))
}

/// `Topic = HMAC-SHA256(topic_key, "p2pass/topic/v1")`.
pub fn topic(tk: &TopicKey) -> Topic {
    Topic(hmac256(&tk.0, TOPIC_INFO))
}

/// Whether two 32-byte keys are equal, in constant time: every byte is read, with no early
/// exit (no new dependency for this one compare).
pub(crate) fn ct_eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// HMAC-SHA256 check of `tag` in constant time (`hmac::Mac::verify_slice`).
pub fn verify_hmac256(key: &[u8], msg: &[u8], tag: &[u8; 32]) -> bool {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(msg);
    mac.verify_slice(tag).is_ok()
}

/// The X25519 public keys of small order, as libsodium refuses them: the blocklist of
/// `has_small_order` in `src/libsodium/crypto_scalarmult/curve25519/ref10/x25519_ref10.c`.
/// The u-coordinates 0, 1, the two points of order 8, p - 1, p and p + 1 (p = 2^255 - 19),
/// little-endian. The compare ignores the top bit, as X25519 does. A box sealed to one of these
/// keys is open to anybody: the shared secret takes a handful of values. RustCrypto's
/// `crypto_box` does not check this, so `seal_to` does.
const SMALL_ORDER: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    small_order_near_p(0xec),
    small_order_near_p(0xed),
    small_order_near_p(0xee),
];

/// `p - 1`, `p` or `p + 1` (low byte `0xec`, `0xed`, `0xee`): `0xff` bytes and `0x7f` on top.
const fn small_order_near_p(low: u8) -> [u8; 32] {
    let mut k = [0xff; 32];
    k[0] = low;
    k[31] = 0x7f;
    k
}

/// Whether `enc_pub` is all zero or a key of `SMALL_ORDER` (top bit ignored).
fn is_weak_x25519_key(enc_pub: &[u8; 32]) -> bool {
    let mut k = *enc_pub;
    k[31] &= 0x7f;
    *enc_pub == [0; 32] || SMALL_ORDER.contains(&k)
}

/// `crypto_box_seal` to a device encryption key (libsodium sealed box).
///
/// Refuses a small-order or all-zero `enc_pub` with `Error::Crypto` (the all-zero key and the
/// points of libsodium's small-order blocklist, `SMALL_ORDER`), before sealing: a peer chooses
/// that key (`JoinRequest.enc_key`).
pub fn seal_to(enc_pub: &[u8; 32], pt: &[u8]) -> Result<Vec<u8>> {
    if is_weak_x25519_key(enc_pub) {
        return Err(Error::Crypto);
    }
    Ok(crypto_box::PublicKey::from_bytes(*enc_pub)
        .seal(&mut OsRng, pt)
        // Fails only when the plaintext exceeds the cipher's length limit.
        .expect("sealing an in-memory buffer cannot fail"))
}

/// `crypto_box_seal_open`. Any failure, including input too short to hold a sealed box, is
/// `Error::Crypto`.
pub fn open_sealed(enc_secret: &[u8; 32], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // Limitation: crypto_box 0.9 `SecretKey` zeroizes its scalar on drop but keeps a second,
    // unzeroized copy of the raw bytes, and `from_bytes` takes them by value. So the secret is
    // exposed in memory only while this `SecretKey` lives. Keep that scope as short as possible
    // and never hold a `SecretKey` longer than one call.
    let sk = crypto_box::SecretKey::from_bytes(*enc_secret);
    let opened = sk.unseal(ct);
    drop(sk);
    opened.map(Zeroizing::new).map_err(|_| Error::Crypto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{hex_field, vectors};

    fn arr<const N: usize>(path: &str) -> [u8; N] {
        hex_field(path)
            .try_into()
            .expect("vector has the wrong length")
    }

    fn lk() -> LocalKey {
        LocalKey::from_bytes(arr("inputs.local_key"))
    }
    fn vk() -> VaultKey {
        VaultKey::from_bytes(arr("inputs.vault_key"))
    }
    fn vault_id() -> VaultId {
        VaultId(arr("inputs.vault_id"))
    }

    // draft-irtf-cfrg-xchacha-03 §A.3.1 (AEAD_XCHACHA20_POLY1305).
    #[test]
    fn xchacha20poly1305_kat() {
        let pt = hex::decode(concat!(
            "4c616469657320616e642047656e746c656d656e206f662074686520636c6173",
            "73206f66202739393a204966204920636f756c64206f6666657220796f75206f",
            "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73",
            "637265656e20776f756c642062652069742e"
        ))
        .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let key: [u8; 32] =
            hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .unwrap()
                .try_into()
                .unwrap();
        let nonce: [u8; 24] = hex::decode("404142434445464748494a4b4c4d4e4f5051525354555657")
            .unwrap()
            .try_into()
            .unwrap();
        let expected = hex::decode(concat!(
            // Ciphertext
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
            "21f9664c97637da9768812f615c68b13b52e",
            // Tag
            "c0875924c1c7987947deafd8780acf49"
        ))
        .unwrap();
        let sealed = aead_seal(&key, &nonce, &pt, &aad);
        assert_eq!(sealed, expected);
        assert_eq!(&*aead_open(&key, &nonce, &sealed, &aad).unwrap(), &pt);
    }

    // RFC 9106 §5.3 (Argon2id test vector): m=32 KiB, t=3, p=4, tag length 32,
    // with the 8-byte secret and the 12-byte associated data.
    #[test]
    fn argon2id_rfc9106_kat() {
        use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
        let mut builder = ParamsBuilder::new();
        builder.m_cost(32).t_cost(3).p_cost(4).output_len(32);
        builder.data(AssociatedData::new(&[4u8; 12]).unwrap());
        let params = builder.build().unwrap();
        let argon = Argon2::new_with_secret(&[3u8; 8], Algorithm::Argon2id, Version::V0x13, params)
            .unwrap();
        let mut out = [0u8; 32];
        argon
            .hash_password_into(&[1u8; 32], &[2u8; 16], &mut out)
            .unwrap();
        assert_eq!(
            hex::encode(out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn derive_local_key_is_deterministic_and_input_sensitive() {
        let salt = [7u8; 16];
        let a = derive_local_key("correct horse", &salt, &KdfParams::TEST).unwrap();
        let b = derive_local_key("correct horse", &salt, &KdfParams::TEST).unwrap();
        let c = derive_local_key("correct horsf", &salt, &KdfParams::TEST).unwrap();
        let d = derive_local_key("correct horse", &[8u8; 16], &KdfParams::TEST).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), c.as_bytes());
        assert_ne!(a.as_bytes(), d.as_bytes());
        // Parameters that Argon2 refuses (m < 8 * p) surface as Error::Crypto.
        let bad = KdfParams {
            m_kib: 1,
            t: 1,
            p: 1,
        };
        assert!(matches!(
            derive_local_key("x", &salt, &bad),
            Err(Error::Crypto)
        ));
    }

    #[test]
    fn kdf_params_constants() {
        assert_eq!(
            (
                KdfParams::DESKTOP.m_kib,
                KdfParams::DESKTOP.t,
                KdfParams::DESKTOP.p
            ),
            (65_536, 3, 4)
        );
        assert_eq!(
            (KdfParams::TEST.m_kib, KdfParams::TEST.t, KdfParams::TEST.p),
            (64, 1, 1)
        );
    }

    // RFC 5869 Appendix A.1 (Test Case 1, SHA-256), L = 42.
    #[test]
    fn hkdf_rfc5869_a1_kat() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let okm =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
        // hkdf32 yields the first 32 bytes of the 42-byte OKM (HKDF output is prefix-stable).
        assert_eq!(hex::encode(hkdf32(Some(&salt), &ikm, &info)), okm[..64]);
        let mut full = [0u8; 42];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &ikm)
            .expand(&info, &mut full)
            .unwrap();
        assert_eq!(hex::encode(full), okm);
    }

    // RFC 5869 Appendix A.3 (Test Case 3): zero-length salt and info; None must equal the
    // RFC's "salt not provided" behaviour.
    #[test]
    fn hkdf_rfc5869_a3_kat_without_salt() {
        let ikm = [0x0bu8; 22];
        let okm =
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";
        assert_eq!(hex::encode(hkdf32(None, &ikm, &[])), okm[..64]);
    }

    // RFC 4231 §4.3 (Test Case 2), HMAC-SHA-256.
    #[test]
    fn hmac_rfc4231_case2_kat() {
        assert_eq!(
            hex::encode(hmac256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn wrap_matches_vector() {
        let nonce: [u8; 24] = arr("inputs.nonce");
        let w = wrap_with_nonce_for_test(&lk(), vault_id(), &vk(), &nonce);
        assert_eq!(hex::encode(&w), vectors()["wrap"].as_str().unwrap());
        let back = unwrap_vault_key(&lk(), vault_id(), &w).unwrap();
        assert_eq!(back.as_bytes(), vk().as_bytes());
    }

    #[test]
    fn wrap_uses_a_fresh_nonce_each_time() {
        let a = wrap_vault_key(&lk(), vault_id(), &vk());
        let b = wrap_vault_key(&lk(), vault_id(), &vk());
        assert_eq!(a.len(), 24 + 32 + 16);
        assert_ne!(a[..24], b[..24]);
        assert_ne!(a, b);
    }

    #[test]
    fn unwrap_with_wrong_vault_id_fails() {
        let w = wrap_vault_key(&lk(), VaultId([1; 32]), &vk());
        assert!(unwrap_vault_key(&lk(), VaultId([2; 32]), &w).is_err());
    }

    #[test]
    fn unwrap_rejects_wrong_key_tampering_and_short_input() {
        let w = wrap_vault_key(&lk(), vault_id(), &vk());
        let other = LocalKey::from_bytes([9; 32]);
        assert!(matches!(
            unwrap_vault_key(&other, vault_id(), &w),
            Err(Error::Crypto)
        ));
        let mut t = w.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(matches!(
            unwrap_vault_key(&lk(), vault_id(), &t),
            Err(Error::Crypto)
        ));
        for len in [0, 1, 23, 24, 39] {
            assert!(
                matches!(
                    unwrap_vault_key(&lk(), vault_id(), &w[..len]),
                    Err(Error::Crypto)
                ),
                "length {len}"
            );
        }
        // A well-formed AEAD whose plaintext is not 32 bytes is also refused.
        let nonce = [5u8; 24];
        let mut odd = nonce.to_vec();
        let mut aad = b"p2pass/wrap/v1".to_vec();
        aad.extend_from_slice(&vault_id().0);
        odd.extend(aead_seal(lk().as_bytes(), &nonce, &[0u8; 31], &aad));
        assert!(matches!(
            unwrap_vault_key(&lk(), vault_id(), &odd),
            Err(Error::Crypto)
        ));
    }

    #[test]
    fn aead_open_fails_on_every_kind_of_damage() {
        let key = [1u8; 32];
        let nonce = [2u8; 24];
        let ct = aead_seal(&key, &nonce, b"secret", b"aad");
        assert_eq!(&*aead_open(&key, &nonce, &ct, b"aad").unwrap(), b"secret");
        assert!(matches!(
            aead_open(&[3u8; 32], &nonce, &ct, b"aad"),
            Err(Error::Crypto)
        ));
        assert!(matches!(
            aead_open(&key, &[4u8; 24], &ct, b"aad"),
            Err(Error::Crypto)
        ));
        assert!(matches!(
            aead_open(&key, &nonce, &ct, b"AAD"),
            Err(Error::Crypto)
        ));
        let mut t = ct.clone();
        t[0] ^= 1;
        assert!(matches!(
            aead_open(&key, &nonce, &t, b"aad"),
            Err(Error::Crypto)
        ));
        for len in [0, 1, 15] {
            assert!(matches!(
                aead_open(&key, &nonce, &ct[..len], b"aad"),
                Err(Error::Crypto)
            ));
        }
    }

    #[test]
    fn topic_matches_vector() {
        let tk = topic_key(&vk());
        assert_eq!(
            hex::encode(tk.as_bytes()),
            vectors()["topic_key"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(topic(&tk).0),
            vectors()["topic"].as_str().unwrap()
        );
    }

    #[test]
    fn sealed_box_opens_vector() {
        let secret: [u8; 32] = arr("sealed_box.recipient_secret");
        let public: [u8; 32] = arr("sealed_box.recipient_public");
        assert_eq!(
            crypto_box::SecretKey::from(secret).public_key().to_bytes(),
            public
        );
        let ct = hex_field("sealed_box.ciphertext");
        let pt = open_sealed(&secret, &ct).unwrap();
        assert_eq!(pt.len(), 64);
        assert_eq!(pt[..32], hex_field("inputs.vault_key")[..]);
        assert_eq!(pt[32..], hex_field("topic_key")[..]);
    }

    #[test]
    fn verify_hmac256_accepts_the_vector_proof_and_rejects_a_flipped_bit() {
        let secret = hex_field("inputs.invite_secret");
        let ids = [
            hex_field("inputs.inviter_id"),
            hex_field("inputs.joiner_id"),
        ]
        .concat();
        let tag: [u8; 32] = arr("proof");
        assert!(verify_hmac256(&secret, &ids, &tag));
        assert_eq!(hmac256(&secret, &ids), tag);
        for bit in [0, 7, 8, 100, 255] {
            let mut t = tag;
            t[bit / 8] ^= 1 << (bit % 8);
            assert!(!verify_hmac256(&secret, &ids, &t), "bit {bit}");
        }
        // Another message or another key does not verify either.
        let mut other_ids = ids.clone();
        other_ids[63] ^= 1;
        assert!(!verify_hmac256(&secret, &other_ids, &tag));
        let mut other_key = secret.clone();
        other_key[0] ^= 1;
        assert!(!verify_hmac256(&other_key, &ids, &tag));
    }

    /// The seven encodings of libsodium's `has_small_order` blocklist
    /// (`crypto_scalarmult/curve25519/ref10/x25519_ref10.c`), typed here from the source.
    const LIBSODIUM_SMALL_ORDER: [&str; 7] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    #[test]
    fn seal_to_refuses_all_zero_and_small_order_keys() {
        let order_8: [u8; 32] = hex::decode(LIBSODIUM_SMALL_ORDER[2])
            .unwrap()
            .try_into()
            .unwrap();
        for key in [[0u8; 32], order_8] {
            assert!(matches!(seal_to(&key, b"vault key"), Err(Error::Crypto)));
        }
        // Every encoding of the list, also with the top bit set (X25519 ignores that bit).
        for hex_key in LIBSODIUM_SMALL_ORDER {
            let mut key: [u8; 32] = hex::decode(hex_key).unwrap().try_into().unwrap();
            assert!(
                matches!(seal_to(&key, b"x"), Err(Error::Crypto)),
                "{hex_key}"
            );
            key[31] |= 0x80;
            assert!(
                matches!(seal_to(&key, b"x"), Err(Error::Crypto)),
                "{hex_key}"
            );
        }
        // A normal key still round-trips.
        let sk = crypto_box::SecretKey::generate(&mut rand::rngs::OsRng);
        let ct = seal_to(sk.public_key().as_bytes(), b"vault key").unwrap();
        assert_eq!(&*open_sealed(&sk.to_bytes(), &ct).unwrap(), b"vault key");
    }

    #[test]
    fn ct_eq32_compares_every_byte() {
        let a = [7u8; 32];
        assert!(ct_eq32(&a, &a));
        for at in [0, 15, 31] {
            for bit in [0x01, 0x80] {
                let mut b = a;
                b[at] ^= bit;
                assert!(!ct_eq32(&a, &b), "byte {at}, bit {bit:#x}");
            }
        }
    }

    #[test]
    fn seal_to_round_trips_and_is_recipient_bound() {
        let sk = crypto_box::SecretKey::generate(&mut rand::rngs::OsRng);
        let other = crypto_box::SecretKey::generate(&mut rand::rngs::OsRng);
        let ct = seal_to(sk.public_key().as_bytes(), b"hello").unwrap();
        assert_eq!(&*open_sealed(&sk.to_bytes(), &ct).unwrap(), b"hello");
        assert!(matches!(
            open_sealed(&other.to_bytes(), &ct),
            Err(Error::Crypto)
        ));
        let mut t = ct.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(matches!(
            open_sealed(&sk.to_bytes(), &t),
            Err(Error::Crypto)
        ));
        for len in [0, 1, 32, 33] {
            assert!(matches!(
                open_sealed(&sk.to_bytes(), &ct[..len]),
                Err(Error::Crypto)
            ));
        }
    }

    #[test]
    fn password_check_matches_vector() {
        let nonce: [u8; 24] = arr("inputs.nonce");
        let blob = password_check_with_nonce_for_test(&lk(), &nonce);
        assert_eq!(
            hex::encode(&blob),
            vectors()["password_check"].as_str().unwrap()
        );
        assert!(verify_password_check(&lk(), &blob));
    }

    #[test]
    fn password_check_rejects_wrong_key_and_damage() {
        let blob = password_check(&lk());
        assert!(verify_password_check(&lk(), &blob));
        assert!(!verify_password_check(
            &LocalKey::from_bytes([9; 32]),
            &blob
        ));
        let mut t = blob.clone();
        t[30] ^= 1;
        assert!(!verify_password_check(&lk(), &t));
        for len in [0, 1, 23, 24, 39] {
            assert!(!verify_password_check(&lk(), &blob[..len]), "length {len}");
        }
        // A wrap blob is not a password check (different AAD).
        assert!(!verify_password_check(
            &lk(),
            &wrap_vault_key(&lk(), vault_id(), &vk())
        ));
    }

    #[test]
    fn key_debug_is_redacted() {
        assert_eq!(format!("{:?}", lk()), "LocalKey(<redacted>)");
        assert_eq!(format!("{:?}", vk()), "VaultKey(<redacted>)");
        assert_eq!(format!("{:?}", topic_key(&vk())), "TopicKey(<redacted>)");
    }
}
