# Test vectors

`v1.json` holds known-answer vectors for the p2pass constructions (wrap,
record header and AEAD, topic, join proof, SAS, sealed box, password check).
`gen_vectors.py` produces them with libsodium (PyNaCl) and cbor2, a second
implementation, so a bug in a Rust helper cannot write its own expected value.

**Never edit `v1.json` by hand.** Regenerate it with the command below.

## Regenerate

```sh
python3 -m venv /tmp/p2pass-vectors-venv
/tmp/p2pass-vectors-venv/bin/pip install pynacl cbor2
/tmp/p2pass-vectors-venv/bin/python crates/core/tests/vectors/gen_vectors.py > crates/core/tests/vectors/v1.json
```

The script prints JSON on stdout and one self-check line on stderr. It aborts
if its HKDF fails RFC 5869 Appendix A.1.

The file was generated with:

- PyNaCl 1.6.2 (bundles libsodium 1.0.20; PyNaCl exposes no runtime version call)
- cbor2 6.1.5
- Python 3 (CPython, macOS arm64)

## Notes

- Output is deterministic except `sealed_box.ciphertext` (`crypto_box_seal` is
  random). A second run changes only that field. Rust tests open the sealed box
  with `sealed_box.recipient_secret` instead of comparing bytes.
- All byte fields are lowercase hex. `sas` is a decimal integer.
- `wrap` and `password_check` are `nonce(24) || ciphertext || tag`.
- `record_ciphertext` is XChaCha20-Poly1305 (IETF) ciphertext followed by the
  tag, with the canonical header bytes as AAD. `record_sig` is Ed25519 by
  `inputs.author_seed` over `record_header_cbor || record_ciphertext`.
- `record_plaintext` is a fixed opaque byte string (the UTF-8 text
  `p2pass test plaintext v1` followed by bytes 0x00..0x3f). It is not an entry.
- `record_header_cbor` is canonical CBOR of
  `{1: format, 2: vault_id, 3: entry_id, 4: author, 5: seq, 6: [wall_ms, counter], 7: nonce,
  8: vault_key_gen, 9: base}` with `vault_key_gen` 0 and `base` = `[inputs.inviter_id, 7]`.
  `record_header_cbor_no_base` is the same header with `base` = `null` (CBOR `f6`). The record
  ciphertext and signature are over `record_header_cbor`.
- Read from Rust with `include_str!("../tests/vectors/v1.json")` and `serde_json`.
