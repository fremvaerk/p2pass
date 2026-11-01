#!/usr/bin/env python3
"""Generate known-answer vectors for p2pass-core from a second implementation.

Uses libsodium (through PyNaCl) and cbor2, never the Rust code under test.
Prints JSON to stdout and one self-check line to stderr.
Deterministic except `sealed_box.ciphertext` (crypto_box_seal is random).
"""
import hashlib
import hmac
import json
import sys

import cbor2
import nacl.bindings as nb
import nacl.public
import nacl.signing


def seq(first: int, last: int) -> bytes:
    """Bytes first..=last, for the fixed inputs (0x00..1f and so on)."""
    return bytes(range(first, last + 1))


def hkdf_sha256(salt, ikm: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256 (RFC 5869). salt=None means HashLen zero bytes."""
    if salt is None:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def self_check_hkdf() -> None:
    """RFC 5869 Appendix A.1. Abort the script if our HKDF is wrong."""
    okm = hkdf_sha256(seq(0, 12), b"\x0b" * 22, seq(0xF0, 0xF9), 42)
    expected = (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )
    if okm.hex() != expected:
        sys.exit("HKDF self-check FAILED: RFC 5869 A.1 mismatch")


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    return nb.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    return nb.crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext, aad, nonce, key)


def main() -> None:
    self_check_hkdf()

    # Fixed inputs (§ task brief).
    local_key = seq(0x00, 0x1F)
    vault_key = seq(0x20, 0x3F)
    vault_id = seq(0x40, 0x5F)
    entry_id = seq(0x60, 0x6F)
    author_seed = seq(0x70, 0x8F)
    nonce = seq(0x90, 0xA7)
    secret = seq(0xB0, 0xCF)
    ekm = seq(0xD0, 0xEF)
    inviter_seed = seq(0x01, 0x20)
    joiner_seed = seq(0x21, 0x40)
    recipient_seed = seq(0x41, 0x60)
    seq_no = 1
    hlc = [1767225600000, 0]
    plaintext = b"p2pass test plaintext v1" + seq(0x00, 0x3F)

    author_sk = nacl.signing.SigningKey(author_seed)
    author = bytes(author_sk.verify_key)
    inviter_id = bytes(nacl.signing.SigningKey(inviter_seed).verify_key)
    joiner_id = bytes(nacl.signing.SigningKey(joiner_seed).verify_key)
    recipient_sk = nacl.public.PrivateKey(recipient_seed)
    recipient_pk = bytes(recipient_sk.public_key)

    # Wrap (§4.1): nonce || AEAD(local_key, nonce, vault_key, AAD).
    wrap_aad = b"p2pass/wrap/v1" + vault_id
    wrap_ct = aead_encrypt(local_key, nonce, vault_key, wrap_aad)
    assert aead_decrypt(local_key, nonce, wrap_ct, wrap_aad) == vault_key
    wrap = nonce + wrap_ct

    # Record (§4.4): canonical header, AEAD with header as AAD, signature.
    # Keys 8 and 9 (amendment 2026-11-01): vault_key_gen (v1 writes 0) and base, which is
    # null or [author, seq]. The signed record uses base = [inviter_id, 7]; a second header
    # with base = null pins the other encoding.
    header_fields = {1: 1, 2: vault_id, 3: entry_id, 4: author, 5: seq_no, 6: hlc, 7: nonce, 8: 0}
    header_cbor = cbor2.dumps({**header_fields, 9: [inviter_id, 7]}, canonical=True)
    header_cbor_no_base = cbor2.dumps({**header_fields, 9: None}, canonical=True)
    record_ct = aead_encrypt(vault_key, nonce, plaintext, header_cbor)
    assert aead_decrypt(vault_key, nonce, record_ct, header_cbor) == plaintext
    record_sig = author_sk.sign(header_cbor + record_ct).signature
    author_sk.verify_key.verify(header_cbor + record_ct, record_sig)

    # Topic (SQ10).
    topic_key = hkdf_sha256(None, vault_key, b"p2pass/topic-key/v1", 32)
    topic = hmac_sha256(topic_key, b"p2pass/topic/v1")

    # Join proof and SAS (§6, SQ10).
    proof = hmac_sha256(secret, inviter_id + joiner_id)
    sas_okm = hkdf_sha256(inviter_id + joiner_id, secret + ekm, b"p2pass/sas/v1", 8)
    sas = int.from_bytes(sas_okm, "big") % 1_000_000

    # Sealed box (§4.1): random by design, so the Rust test opens it.
    sealed = nb.crypto_box_seal(vault_key + topic_key, recipient_pk)
    opened = nb.crypto_box_seal_open(sealed, recipient_pk, bytes(recipient_sk))
    assert opened == vault_key + topic_key

    # Password check (SQ9): wrap of 32 zero bytes, AAD "p2pass/check/v1".
    check_ct = aead_encrypt(local_key, nonce, bytes(32), b"p2pass/check/v1")
    assert aead_decrypt(local_key, nonce, check_ct, b"p2pass/check/v1") == bytes(32)
    password_check = nonce + check_ct

    h = lambda b: b.hex()  # noqa: E731
    out = {
        "inputs": {
            "local_key": h(local_key),
            "vault_key": h(vault_key),
            "vault_id": h(vault_id),
            "entry_id": h(entry_id),
            "author_seed": h(author_seed),
            "author": h(author),
            "seq": seq_no,
            "hlc_wall_ms": hlc[0],
            "hlc_counter": hlc[1],
            "nonce": h(nonce),
            "invite_secret": h(secret),
            "ekm": h(ekm),
            "inviter_seed": h(inviter_seed),
            "inviter_id": h(inviter_id),
            "joiner_seed": h(joiner_seed),
            "joiner_id": h(joiner_id),
        },
        "wrap": h(wrap),
        "record_header_cbor": h(header_cbor),
        "record_header_cbor_no_base": h(header_cbor_no_base),
        "record_plaintext": h(plaintext),
        "record_ciphertext": h(record_ct),
        "record_sig": h(record_sig),
        "topic_key": h(topic_key),
        "topic": h(topic),
        "proof": h(proof),
        "sas": sas,
        "sealed_box": {
            "recipient_secret": h(bytes(recipient_sk)),
            "recipient_public": h(recipient_pk),
            "ciphertext": h(sealed),
        },
        "password_check": h(password_check),
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
    print("self-check OK: HKDF RFC 5869 A.1, AEAD/signature/sealed-box round trips", file=sys.stderr)


if __name__ == "__main__":
    main()
