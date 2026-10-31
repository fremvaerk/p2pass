# 0023 — `Secret` entry kind: named text or bytes fields in one record

Status: accepted · Date: 2026-10-31

## Context
The user wants secrets from p2pass in a terminal, read non-interactively by
other tools (ADR 0024): the sops age identity (`AGE-SECRET-KEY-1...`, printed
by `SOPS_AGE_KEY_CMD`) and AWS access keys (`credential_process` needs an
access key id and a secret access key). The v1 kinds — Login, SshKey, Card,
Identity, Passkey — have no place for either. The same gap covers other
developer secrets: kubeconfig, `.env` files, PEM certificates, and small
binaries such as `.p12`/`.pfx`, `.jks`/`.keystore`, Kerberos keytabs.

ssh private keys are not part of this gap: `SshKey` and the phase-4
ssh-agent (ADR 0017) cover them.

## Options considered
1. **`File` kind** (`filename` + bytes). Fits the age key, but AWS needs two
   values, so it takes two entries or a file format the tools do not read.
2. **Custom fields on every kind.** Changes all five kinds and every edit
   screen, and the age key still needs a parent kind with no fixed fields.
3. **New `Secret` kind with named fields** — chosen. One entry holds one
   secret or a small set of related values (the two AWS keys), each
   addressable by name.

How to store binary values:

- a. Base64 inside a text value. No model change, but the user and every
  reader must encode and decode, and the editor cannot tell text from bytes.
- b. **Native `Bytes` value** — chosen. A CBOR byte string inside the
  existing canonical CBOR (ADR 0020); no format change.
- c. Chunked attachments over several records. Needed for large files;
  deferred (see Consequences).

## Decision
Option 3 with sub-option b, in phase 1.

```
Secret      { title, fields: Vec<SecretField>, notes, confirm_on_use: bool }
SecretField { name, value: Text(String) | Bytes(Vec<u8>), concealed: bool }
```

- Field names are non-empty, at most 128 UTF-8 bytes (designer's call, so
  connected-app metadata fits a frame), and unique within one entry, so a
  reference (ADR 0024) resolves to exactly one field. A record with an empty or
  duplicate field name fails schema validation and is quarantined (spec
  §4.4); the editor refuses to save such an entry.
- `Text` values may be multiline (age key, kubeconfig, `.env`, PEM). Small
  binaries are `Bytes` values. `fields` may be empty: a `Secret` with only
  `notes` is a secure note.
- One entry is one record, so the existing record limit (65,536 bytes for
  the fully serialized record, spec §4.4) applies to the whole entry: about
  60 KiB is usable after the header, AEAD tag, signature and CBOR overhead.
  The user confirmed this is enough. Before a save, core serializes and
  measures the complete record; the editor shows the size and refuses to
  save an entry above the limit.
- `confirm_on_use` makes the desktop ask before each read of the entry by a
  connected app: a CLI read (ADR 0024) and a copy from the extension popup.
  The desktop cannot verify that a socket request really comes from the
  popup, so the popup gets no exception (changed after review on
  2026-10-31). It does not apply inside the desktop UI.
- Folders (ADR 0022) apply to `Secret` entries like any other kind; the
  move-to-vault rules are unchanged.
- Search index: title and field names are indexed; values are never
  indexed (designer's call).
- UI (designer's calls): the desktop shows a concealed value only after a
  click, like a password. A `Bytes` value shows its size and a "Save to
  file" button, never the content. The extension never autofills `Secret`
  entries; the popup can search them and copy a text field. iOS (phase 3)
  shows and copies text fields.

## Consequences
- This partly reverses the "secure notes declined for v1" of ADR 0019: a
  `Secret` with `notes` and no fields covers a plain secure note. A
  dedicated note kind (rich text, attachments) stays out of v1. ADR 0019 is
  revised accordingly.
- Large files and attachments (chunked records) stay a later feature, and
  must come together with local log compaction: the append-only log keeps
  every version of every record on every device, so a frequently edited
  large file multiplies its size across history.
- The core gets one more kind in the entry-type enum and one more edit and
  detail screen per UI; the other five kinds do not change.
- Free-form field names mean p2pass cannot know which field is "the
  password" of a `Secret`; the extension therefore does not autofill it.
