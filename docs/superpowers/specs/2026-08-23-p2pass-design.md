# p2pass — Design Spec

Date: 2026-08-23 (revised 2026-09-20 after external review, 2026-10-31 folders, 2026-10-31 `Secret` kind and CLI)
Status: approved design, pre-implementation
Source brief: `docs/project.md`

## 1. Goal

A peer-to-peer password manager. A user owns one or more **vaults**; each vault
is replicated directly between the user's devices with no server holding data.
Desktop (macOS first), mobile (iOS first), and a Chrome extension that is a thin
client of the desktop app. A read-only CLI, also a thin client of the desktop
app, gives secrets to terminal tools (sops, AWS `credential_process`).

Non-goals for v1: sharing vaults with other people, device revocation / key
rotation, import from other managers, encrypted export/backup, a dedicated
secure-note kind (a `Secret` entry with only notes covers plain notes), entry
history UI, Linux/Windows/Android builds, self-hosted relay tooling, a
standalone (headless) CLI, CLI write commands. All
of these are designed-for (the data model and abstractions leave room) but not
built.

## 2. Decisions

Each row has a corresponding Architecture Decision Record with the options
considered and rejected: see `docs/adr/README.md`.

| Topic | Decision |
|---|---|
| Sync model | Fully symmetric p2p; every device is a full replica. No hosted data store. |
| Reachability | Sync works wherever a **direct** connection can be established: LAN (mDNS), or across the internet when hole-punching succeeds (~90% of residential/mobile pairings). When only a relayed path exists, sync **pauses** and the UI says so; a per-vault opt-in "Allow relayed sync (still end-to-end encrypted)" toggle, off by default, lifts the pause. |
| Networking | **iroh**. Relay/DHT used for discovery and hole-punch signaling; application data crosses a relay only if the per-vault toggle is on. mDNS on LAN. Relays are open-source and self-hostable; documented as untrusted rendezvous infrastructure. |
| p2p swappability | Core depends on a `Transport` trait; iroh lives in its own crate. |
| Conflicts | Per-entry last-writer-wins on a hybrid logical clock (HLC). The guarantee is a deterministic total order that tracks wall-clock time when clocks are sane; it is not a real-time guarantee under skew. No user-facing conflict UI. |
| Vault scope | Single user, many devices. A vault is the unit of pairing — each vault is its own peer group. No global "my devices" concept. |
| Keys | Per-vault random symmetric key; wrapped on each device by a local key derived from that device's master password (Argon2id). Master password may differ per device. |
| Pairing | Per-vault invite as QR or string. Single-use, 10-minute expiry by local timer, burned on any failure. Vault key is sent only after the joiner proves the secret and the inviter **confirms a short authentication string (SAS) in a dialog** — so even a photographed/leaked invite cannot admit an attacker unnoticed. |
| Revocation | Out of scope for v1. Signed member list exists from day one so rotation can be added. |
| Locked sync | Yes — sync continues while locked; records are stored encrypted and indexed on unlock. |
| Biometrics | Release an OS-secure-storage-cached copy of the local key (Touch ID / Face ID / Keystore). Password required after reboot, after the OS biometric lockout triggers, and after a master-password change. |
| Extension | Chrome MV3, thin client over Native Messaging. Desktop holds all keys and enforces a per-browser vault ACL **and** per-request origin checks. The extension persists exactly one thing: its browser authorization token (not a vault secret). |
| Extension scope | Autofill, save-on-submit, popup search/copy, TOTP, passkeys (WebAuthn interception with "use browser/OS instead" fallback). |
| Entry types | Login, SshKey, Card, Identity, Passkey, Secret (named text or bytes fields, one record per entry; ADR 0023). |
| Folders | One level per vault in v1 (a `Folder` entry + an optional `folder` field on every entry); folders inside folders in v2. Organization only: the vault stays the only boundary for pairing, keys, and the connected-app ACL. |
| CLI | Read-only `p2pass` binary, a thin client of the running desktop app over the extension's socket: `read`, `list`, `generate`. Pairs once, then each vault is approved once; per-entry `confirm_on_use`. Phase 2 (ADR 0024). |
| Extras | Password generator. |
| ssh-agent | Desktop app acts as an ssh-agent over a unix socket; keys never written to disk unencrypted. Phase 4. |
| iOS autofill | Native Swift Credential Provider extension linking the Rust core via uniffi; shared App Group + Keychain group. Phase 3. |
| Storage | Append-only encrypted record log + SQLite index (rusqlite). Log is source of truth; index is rebuildable. |
| Frontend | React + TypeScript + Tailwind inside Tauri 2. |
| Design | 1Password-like: polished, native-feeling, light and dark following the OS. |
| Recovery | No backup path in v1: paired devices are each other's backup. Losing every device (or every device's master password) loses the vault. Encrypted export is a later feature. |
| First usable milestone | Core + macOS app + Chrome extension. iOS after. |

### 2.1 What the privacy promise covers

- **Protected**: all entry contents and vault names (encrypted under the vault
  key); the local search index (encrypted under the local key); all keys.
- **Visible to rendezvous infrastructure (relay/DHT/mDNS peers)**: device
  identities (Ed25519 public keys), IP addresses, opaque topic hashes, timing.
  An observer can learn that two devices belong together, not what they hold.
- **Stored in plaintext locally only**: member lists, peer address hints,
  connected-app ACLs (browsers and CLI clients). These never leave the
  device except member records, which travel to vault members.

### 2.2 Why "no relays" is defined the way it is

Hole-punching between two NATed devices always requires a third party for
signaling (both sides must learn each other's public address and send
simultaneously). Pearpass/Hyperswarm uses DHT nodes for that role; iroh uses
relay servers (and optionally the Mainline DHT for address lookup). Neither
approach lets two devices behind home/CGNAT NATs connect with *zero* third
parties. The requirement is therefore interpreted as: **no third party ever
sees vault data**, and the rendezvous infrastructure must be open and
self-hostable. Because direct connectivity is not universal, the strict rule
is the default and the relayed data path is an explicit per-vault opt-in
(§2 Reachability). A strict "no relay at all" mode (`RelayMode::Disabled`:
LAN, public IP, or UPnP/NAT-PMP only) is a configuration option.

## 3. Architecture

```
┌──────────────── crates/core (p2pass-core) ─────────────────────┐
│ vault model · crypto · record log · SQLite index · sync engine │
│ Transport trait ──► crates/net-iroh                            │
│ crates/ffi (uniffi → Swift/Kotlin)                             │
└────────────────────────────────────────────────────────────────┘
        ▲                    ▲                     ▲
 apps/desktop (Tauri+React)  apps/mobile (Tauri)   Swift iOS AutoFill ext
 + apps/native-host shim     phase 3               phase 3
 + ssh-agent (phase 4)
        ▲                    (ext.sock, §9.1)
 apps/extension (Chrome MV3, TypeScript) — thin client
 apps/cli (`p2pass`, Rust) — thin client, phase 2
```

Rules:

- Everything security-relevant lives in `core`. UIs call a narrow API
  (`vault.list()`, `entry.save()`, `invite.create()`, `invite.accept()`,
  `unlock(password)`, `lock()`) and never see keys or ciphertext.
- `core` has no UI, Tauri, or iroh dependency. It is unit-testable with an
  in-memory `Transport`.
- The connected-app socket server (§9.1) is part of the desktop app's Rust
  side, not of its UI layer. `apps/native-host` and `apps/cli` hold no keys
  and no vault data; they only talk to that socket.
- Keep it simple: no plugin systems, no generic event buses, no abstractions
  beyond `Transport` and the entry-type enum.

### 3.1 `Transport` and `Stream` traits (crates/core)

```rust
pub trait Transport: Send + Sync {
    /// Stable identity of this device; also the signing key id used in records.
    fn local_peer_id(&self) -> PeerId;
    /// Make this device discoverable for `topic` and learn peers announcing it.
    async fn join_topic(&self, topic: Topic) -> Result<()>;
    async fn leave_topic(&self, topic: Topic) -> Result<()>;
    /// Open a bidirectional, authenticated, encrypted stream to a peer.
    async fn connect(&self, peer: PeerId, addr_hint: Option<AddrHint>, policy: PathPolicy) -> Result<Box<dyn Stream>>;
    /// Next inbound stream (peer identity is verified by the transport).
    async fn accept(&self) -> Result<(PeerId, Box<dyn Stream>)>;
    /// Discovery and connectivity events (peer seen, path changed, connection lost).
    fn events(&self) -> impl futures::Stream<Item = TransportEvent>;
}

pub enum PathPolicy { DirectOnly, AllowRelay }

pub trait Stream: AsyncRead + AsyncWrite + Send {
    fn peer(&self) -> PeerId;
    /// Current path; `Relayed` under `DirectOnly` is an error the sync engine treats as disconnect.
    fn path(&self) -> PathKind;               // Direct | Relayed
    /// TLS 1.3 keying-material exporter (RFC 8446 §7.5) bound to this connection.
    /// Used for SAS; the transport must not expose any other key material.
    fn export_keying_material(&self, label: &str, context: &[u8], out: &mut [u8]) -> Result<()>;
}
```

**Topics.** `Topic = HMAC-SHA256(topic_key, "p2pass/topic/v1")` where
`topic_key = HKDF(vault_key, "p2pass/topic-key/v1")`. Rendezvous
infrastructure never learns the vault id, and non-members cannot test a
guessed vault id against the DHT/relay. `topic_key` is one-way derived, so
holding it does not reveal the vault key; it is therefore **stored in the OS
keychain next to the device key**, accessible while locked, so a restarted
locked device can still announce and sync. A joiner receives `topic_key` in
`JoinAccepted` alongside the vault key; a future `Storage` member receives
only `topic_key`. The invite's address hints cover discovery during the join.

**Identity.** `PeerId` is the device's Ed25519 public key; iroh's endpoint id
is the same key, so transport authentication and record signatures share one
identity.

**net-iroh configuration.** mDNS discovery on; DNS/pkarr + relay discovery
on; QUIC ALPN `p2pass/sync/1`. `PathPolicy::DirectOnly` is implemented by
checking the connection's path after establishment and on every path-change
event; if it is (or becomes) relayed, the stream is closed and the sync engine
records "peer reachable only via relay" for the UI. `AllowRelay` is used only
for vaults with the opt-in toggle on. The join handshake (§6) runs under the
vault's policy; for a vault that does not exist yet on the joiner, the
joiner's default policy (`DirectOnly`) applies.

## 4. Data model

### 4.1 Identity and keys

- **Device signing key**: Ed25519 keypair generated on first run, stored in the
  OS keychain, accessible while the app is locked (needed for sync).
- **Device encryption key**: an independent X25519 keypair generated alongside
  it (no Ed25519→X25519 conversion), published in the device's member records.
  Stored like the signing key.
- **Local key**: 32 bytes = Argon2id(master password, per-device 16-byte
  salt). Parameters: m=64 MiB, t=3, p=4 on desktop; tuned lower on mobile
  during phase 3; the parameters used are stored next to the salt.
- **Vault key**: 32 random bytes per vault. Stored on each member device
  wrapped with the local key. Wrapping format:
  `nonce(24) || XChaCha20-Poly1305(local_key, nonce, vault_key, AAD = "p2pass/wrap/v1" || vault_id)`.
- **Sealing** (vault key to a joiner, §6): `crypto_box_seal` construction —
  ephemeral X25519 → HSalsa20-derived shared key → XSalsa20-Poly1305, as
  specified by libsodium's sealed boxes, against the joiner's device
  encryption key. Plaintext = `vault_key || topic_key`.
- **Biometric cache**: the local key, stored as a Keychain item with
  `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and a `SecAccessControl`
  of `biometryCurrentSet` (macOS/iOS; Android: Keystore key with
  `setUserAuthenticationRequired` + biometric-only). Failure lockout is the
  OS's own (LAContext / BiometricPrompt lock after repeated failures) — the app
  does not count attempts. Reboot invalidation: the cache item records the
  boot session (`kern.boottime`); on unlock, a mismatch discards it and
  requires the password. A master-password change deletes the item before the
  new generation is committed (§7).

### 4.2 Vault, genesis, and membership

```
VaultMeta record (encrypted, entry_id = 0x00..00, kind = VaultMeta):
  { name: String, created_by: PeerId, created_at }

Member record (plaintext, signed):
  { vault_id, member: PeerId, enc_key: X25519Pub, role: Full | Storage,
    added_by: PeerId, hlc, sig }
```

- **Genesis**: `vault_id` is random 32 bytes. The creator writes the first
  member record with `member == added_by == creator`, signed by the creator.
  This is the only self-signed member record a vault may have; any other
  self-signed record is invalid.
- **Chain validation**: a member record is valid iff its signature verifies
  under `added_by`, and `added_by` is itself a valid member of this vault (or
  it is the genesis record). Validation is order-independent: records are
  re-validated when new member records arrive.
- **Trust anchor for a joiner**: the invite (a physical hand-off between two
  devices the user holds) pins the inviter's `PeerId`. `JoinAccepted` carries
  the full member chain; the joiner accepts it iff every record validates and
  the inviter is in it. The creator's identity is thereby taken on the
  authority of the physically authenticated inviter, which is the intended
  trust model.
- The member list is the set of all valid member records. v1 never removes
  members; the record type exists so rotation/revocation can be added without
  a format change. `role` is reserved: v1 only ever creates `Full` members. A
  `Storage` member (deferred) is a device whose key is in the roster but which
  holds `topic_key` and never the vault key — it replicates and forwards
  signed ciphertext it cannot read (a "blind peer" in PearPass terms, e.g. an
  always-on home server), solving the "both devices must be online at once"
  gap without trusting anyone with secrets.

### 4.3 Entries

```
Entry {
  entry_id: [u8;16]
  kind:     VaultMeta | Folder | Login | SshKey | Card | Identity | Passkey | Secret
  fields:   per-kind struct
  folder:   Option<[u8;16]>  (entry_id of a Folder in the same vault)
  created_at, updated_at: u64 (unix ms, informational only)
  deleted:  bool   (tombstone)
}
Folder   { name }
Login    { title, username, password, urls: Vec<String>, totp_secret: Option<String>, notes }
SshKey   { title, private_key_pem, public_key, comment, confirm_on_use: bool }
Card     { title, holder, number, expiry, cvv, notes }
Identity { title, name fields, address fields, phone, email, notes }
Passkey  { rp_id, rp_name, user_handle, user_name, credential_id, private_key (COSE), created_at }
Secret   { title, fields: Vec<SecretField>, notes, confirm_on_use: bool }
SecretField { name, value: Text(String) | Bytes(Vec<u8>), concealed: bool }
```

**Secrets** (ADR 0023) hold values that no other kind has a place for: an age
identity, AWS access keys, a kubeconfig, a `.env` file, a PEM certificate
(`Text`, may be multiline), or a small binary such as `.p12`/`.pfx`,
`.jks`/`.keystore` or a keytab (`Bytes`, a CBOR byte string in the canonical
CBOR of §4.4; no format change).

- Field names are non-empty and unique within one entry, so a CLI reference
  (§9.7) resolves to exactly one field. A record with an empty or duplicate
  field name fails schema validation and is quarantined (§4.4); the editor
  refuses to save it.
- `fields` may be empty; a `Secret` with only `notes` is a secure note.
- The whole entry is one record, so the 64 KiB record limit (§4.4) applies
  to the entry: about 60 KiB is usable for fields and notes. The editor
  shows the size and refuses to save above the limit. Larger files need
  attachments (§10).
- `confirm_on_use` makes the desktop ask before each CLI read of the entry
  (§9.7). Designer's call: it does not apply to the desktop UI or to a copy
  from the extension popup, which are already direct user actions.
- The extension never autofills a `Secret`; the popup can search it and copy
  a `Text` field (§9.3).

**Passkeys** follow the synced-authenticator model (same as iCloud Keychain,
Bitwarden): the signature counter is **always 0** (allowed by WebAuthn for
multi-device credentials; a replicated incrementing counter would produce
non-monotonic values across devices). Authenticator flags: UP=1, UV=1 (the
vault is unlocked, i.e. the user authenticated via password or biometric),
BE=1, BS=1 (backup-eligible and backed up — a synced credential). Attestation
is `none`. Private keys are ES256 (P-256) by default.

**Folders** (one level in v1; ADR 0022) organize entries inside one vault
and grant nothing: pairing, keys, and the connected-app ACL stay per vault.
They apply to `Secret` entries like any other kind.

- A `Folder` is an ordinary LWW entry with a random `entry_id` (unlike
  `VaultMeta`'s fixed id). `folder` is always `None` on `Folder` and
  `VaultMeta` entries; v2 nesting adds `parent: Option<[u8;16]>` to
  `Folder` instead. A `Folder` or `VaultMeta` record with `folder` set fails
  schema validation and is quarantined (§4.4).
- `folder` is resolved only within the entry's own vault. If it does not
  resolve to a non-deleted `Folder` — not yet synced, deleted (also
  concurrently with a move), or another kind — the entry shows under
  "No folder". An unresolved `folder` is never a schema error, and neither
  ingest nor an index rebuild clears it.
- Moving an entry to a folder writes one new record of that entry. Under
  whole-entry LWW a concurrent move and edit of the same entry loses one
  change (§2 Conflicts).
- Deleting a folder writes one tombstone and does not rewrite its entries;
  they show under "No folder". If a concurrent higher-stamped folder edit
  undeletes it (§4.4), they show in it again. A dangling `folder` is cleared
  the next time the entry is saved with "No folder".
- Same-name folders created concurrently both exist; there is no dedup.

**Moving an entry to another vault** is not a folder operation. It writes
two records: a new entry in the target vault with a **fresh random
`entry_id`** (all fields kept, including a Passkey's `credential_id` and
private key; `folder` cleared), and a tombstone for the source entry. Both
records are committed in one local transaction and offered to peers only
after the commit, so a crash never leaves just one half. Each vault syncs
on its own, so other devices may see the halves at different times. A
concurrent source edit stamped higher than the tombstone wins (§4.4) and
leaves a live copy in the source vault; that edit is not forwarded to the
target. Prior versions stay decryptable in the source vault's history.

### 4.4 Records (the sync unit)

```
Record {
  header: RecordHeader {
    format:    u8 = 1
    vault_id:  [u8;32]
    entry_id:  [u8;16]
    author:    PeerId
    seq:       u64            // per-author, contiguous from 1, never reused
    hlc:       (wall_ms: u64, counter: u32)
    nonce:     [u8;24]        // random per record
  }
  ciphertext: Vec<u8>         // XChaCha20-Poly1305(vault_key, nonce, plaintext, AAD = canonical(header))
  sig:        [u8;64]         // Ed25519(author, canonical(header) || ciphertext)
}
plaintext = canonical CBOR of { format: 1, kind, entry: Entry }
```

- **Canonical encoding**: deterministic CBOR (RFC 8949 §4.2.1) of the header
  map with fixed key order. The same bytes are used as AEAD AAD and as the
  signed message, so no field can be altered without breaking both.
- **Version order** for LWW is `(hlc.wall_ms, hlc.counter, author bytes)`.
  `seq` is *not* part of the order; it exists for transfer bookkeeping (§5).
- **HLC rules** (per device, one clock for all vaults, persisted in
  `devices.clock` after every stamp so restarts never move backwards):
  - local write: `wall = max(now, last.wall)`; `counter = last.counter + 1`
    if `wall == last.wall` else `0`.
  - receiving a record with `(w, c)`: if `w > last.wall` then
    `last = (w, c)`; if `w == last.wall` then `last.counter = max(last.counter, c)`.
  - a record whose `wall_ms` is more than **1 hour ahead of local `now`** is
    rejected at ingest (`ClockTooFarAhead`), bounding how far one bad clock
    can drag the vault. `counter` is u32; reaching `u32::MAX` within one
    millisecond is treated as an error, not wrapped.
- **What the order guarantees**: a total order that all devices agree on,
  which equals wall-clock order whenever device clocks are within skew of
  each other. With skewed clocks the later-stamped edit wins, which may not
  be the later real-world edit. This is the accepted LWW trade-off; it is not
  presented to users as "newest always wins".
- **Current state** of an entry = the highest-version record that is
  *usable* (decrypts and parses). A record that verifies (signature,
  membership) but fails decryption or schema validation on unlock is moved to
  `quarantine`, the next-highest usable record becomes current, and the UI
  shows a per-vault warning. Older usable records are retained (history is
  free; UI for it is deferred).
- **Tombstones**: a delete is a stamped record with `deleted = true`. Records
  already seen cannot resurrect anything (they are already ordered). A
  *concurrent* edit stamped higher than the delete wins and undeletes — the
  same rule as any other concurrent write.
- A record is accepted only if `author` is a valid member (§4.2) at ingest
  time. Since member records are always transferred before entry records
  (§5), an unknown author is an error, not a buffering case.
- **Limits**: record size ≤ 64 KiB (attachments are not a v1 feature); one
  entry is one record, so this bounds a whole `Secret` entry (§4.3). A peer
  sending a larger frame is disconnected.

### 4.5 On-disk storage (SQLite, one file per device)

| table | content | protection |
|---|---|---|
| `devices` | own peer id, salt, Argon2 params, `clock` (last HLC), `key_generation` | plaintext (no secrets) |
| `wrapped_keys` | vault_id → wrapped vault key, `key_generation` | wrapped (§4.1) |
| `records` | all records, ciphertext; unique on `(author, seq)` | encrypted by vault key |
| `quarantine` | records that verified but did not decrypt/parse | encrypted by vault key |
| `members` | member records | signed, plaintext PeerIds |
| `peers` | known peer ids + last-seen addr hints per vault, backoff state | plaintext (ids only) |
| `entry_index` | one row per entry: `entry_id`, `vault_id`, encrypted blob of {kind, title, username, urls, rp_id, folder, field names} (a `Folder` row's title is its name; field names only for `Secret`, values are never indexed), `index_generation` | per-row XChaCha20-Poly1305 under local key |
| `clients` | connected apps (§9.1): client id, client kind (`Browser` \| `Cli`), label, token hash, allowed vault ids | token hashed (BLAKE3) |

**Index execution model**: on unlock the index rows are decrypted into an
in-memory structure (an in-memory SQLite database with FTS, or a plain
vector — decided in phase 1 by vault sizes tested); all search runs there.
Nothing decrypted is written to disk. A rebuild writes rows tagged with a new
`index_generation` and flips `devices.index_generation` in the same
transaction, so an interrupted rebuild is simply redone.

Nothing secret is ever written to disk in plaintext. Deleting the SQLite file
= leaving all vaults on this device.

## 5. Sync protocol

Per-author `seq` numbers are contiguous, so "I have everything from author A
up to seq N" is exact. That is the version vector:

```
VersionVector = { author PeerId → highest contiguous seq held }
```

Records received out of order (checkpoint mode, below) are stored but do not
advance the contiguous mark until the gap is filled; `records` is unique on
`(author, seq)`, so duplicates are dropped silently.

**Session** (one QUIC stream per shared vault):

1. `Hello { vaults: [topic] }` both ways; the intersection is synced.
2. `Members` — every member record the sender holds for the vault. Received
   member records are validated (§4.2) before anything else is accepted.
3. `VersionVector` both ways.
4. **Checkpoint phase** (only when the receiver's vector is empty for this
   vault, i.e. a fresh joiner): sender streams the current (highest usable)
   record for every entry plus all tombstones, marked `Checkpoint`. The
   receiver stores them as out-of-order records and immediately materialises
   a usable vault.
5. **Backfill phase**: for each author, sender streams records from the
   receiver's contiguous mark upwards in `seq` order; out-of-order records
   already held are skipped by the unique index and the contiguous mark
   advances over them.
6. `Done { vector }` from each side once it has nothing more to send. A sync is
   **complete** when both `Done` vectors are equal. An interrupted session
   leaves the store consistent: the contiguous marks reflect exactly what is
   held, and the next session resumes from them (a partially received
   checkpoint is simply completed by backfill).
7. Local writes are pushed immediately (`Records`) on every open session for
   that vault.

**Triggers and retry**: app start, unlock, transport connectivity/discovery
events, local write. Additionally, per peer: a failed connection attempt or a
session that ends without both `Done`s schedules a retry with exponential
backoff (1 s → 5 min, jittered), reset on success. Backoff state lives in
`peers`. A vault is shown as "in sync" only after a complete session with
every known peer that is currently reachable.

**Wire format**: length-prefixed (u32 LE, ≤ 256 KiB per frame) deterministic
CBOR. Message types: `Hello`, `Members`, `VersionVector`, `Records{items,
checkpoint: bool}`, `Done`. Any malformed frame, oversize frame, invalid
signature, or unknown author closes the stream (and counts as a failed
session for backoff).

## 6. Creating, joining, and leaving vaults

**Create** — any device. Generates `vault_id`, `vault_key`, `topic_key`,
the genesis member record, and a `VaultMeta` record; wraps the key; stores
`topic_key` in the keychain; joins the topic.

**Invite** — shown as QR and as a base32 string (same payload):

```
Invite { vault_id, inviter: PeerId, addr_hints: Vec<AddrHint>, secret: [u8;32], expires_at }
```

The inviter holds `secret` in memory only. It is single-use, is **burned on
any failure** (a rejected or failed join never re-arms the invite), and
expires after 10 minutes measured by a **local timer** on the inviter (immune
to clock skew; `expires_at` in the payload is advisory for the joiner's UI).
Every await in the join protocol is wrapped in a timeout.

**Join** —

1. Joiner connects to `inviter` (via hints, then discovery).
2. Joiner sends `JoinRequest { vault_id, proof = HMAC(secret, inviter_id || joiner_id), enc_key, device_name }`.
3. Inviter **claims** the invite under a mutex (state `Pending → Claimed`);
   a second `JoinRequest` for the same invite gets `JoinRejected`. It verifies
   the proof (failure → burn, `JoinRejected`). Both sides derive the **short
   authentication string**: 6 decimal digits =
   `HKDF(secret || ekm, inviter_id || joiner_id, "p2pass/sas/v1") mod 10^6`
   where `ekm` is 32 bytes from `Stream::export_keying_material("p2pass/sas/v1", vault_id)`.
   The joiner displays it; the inviter's **confirm dialog** shows it too:
   "*device_name* wants to join *vault name*. Code: **123 456** — does the
   joining device show the same code? Allow?" — with a 2-minute timeout.
   Decline or timeout → burn, `JoinRejected`, connection closed. Binding the
   SAS to the transport session means an attacker who photographed the invite
   QR cannot pass unnoticed: their session would show a different code on the
   inviter's screen than on the victim's.
4. On allow, the inviter **commits** in one SQLite transaction: new member
   record for the joiner (`role: Full`, `enc_key`), invite state `Admitted`.
   Only then does it send
   `JoinAccepted { members: full chain, vault_meta_record, sealed: seal(enc_key, vault_key || topic_key) }`.
5. Joiner validates the chain (§4.2), unwraps, and **commits** in one
   transaction: wrapped vault key, member records, `VaultMeta`; stores
   `topic_key` in the keychain; then sends `JoinAck` and starts a normal sync.
6. Inviter marks the invite `Completed` on `JoinAck`. If the connection drops
   between steps 4 and 6, the inviter shows: "*device_name* was added to
   *vault name* but may not have received the key. If it doesn't appear in
   sync, create a new invite." The membership stands (revocation is deferred);
   the joiner either has the key (and will sync) or has nothing (and must
   re-join with a new invite, producing a second member record for the same
   device — harmless).

A proof that doesn't verify, a burned secret, or an expired invite all yield
the same `JoinRejected` (no oracle).

**Leave** — in one transaction: delete wrapped key, records, quarantine,
index rows, member records, peer hints, and connected-app ACL entries for
that vault; remove `topic_key` from the keychain; leave the topic. Other devices
still list this device as a member and will offer to sync; this device answers
`Hello` without the vault's topic, so nothing is exchanged. Re-joining later
creates a fresh member record and starts with an empty connected-app ACL.

## 7. Unlock and lock

- **First run**: set master password → derive local key → create device
  signing + encryption keys → offer biometric enrolment.
- **Unlock**: password → Argon2id → local key in memory → unwrap vault keys →
  decrypt index into memory → rebuild stale index rows and process
  `quarantine` candidates. Or: biometric → OS releases cached local key.
- **Lock** = a single core event that (a) zeroizes local key, vault keys, the
  in-memory index, and every decrypted entry held by core; (b) fails every
  in-flight secret-returning call with `Locked`, including CLI `Read`s
  waiting for a confirm dialog; (c) is broadcast to UIs and connected apps.
  The desktop UI drops all entry state and shows the lock screen; the
  extension background receives `Locked` over the native port, clears its
  state, and closes any open popup; a CLI with a request in flight gets
  `Locked` and exits with an error (§9.7). Secrets handed to a UI are one-shot values the UI
  must not cache; the UI keeps them only while displayed. `entry_index` stays
  on disk (encrypted). Auto-lock after N minutes idle (default 15), on system
  sleep, and on explicit lock. Sync and the ssh-agent socket keep running; the
  agent refuses to sign while locked (and prompts for unlock).
- **Master-password change** is a generation switch: (1) derive the new local
  key; (2) in one SQLite transaction write new `wrapped_keys` and `entry_index`
  rows tagged `key_generation + 1`, delete the old ones, and set
  `devices.key_generation`; (3) delete the biometric cache item; (4) offer
  re-enrolment. On startup, a biometric cache whose stored generation ≠
  `devices.key_generation` is deleted and the password is required. A crash
  before (2) commits leaves the old generation intact; a crash between (2) and
  (3) leaves a stale cache that the generation check rejects.

## 8. Desktop app (apps/desktop)

Tauri 2, React 19, TypeScript, Tailwind. Tauri commands are a thin layer over
the core API; no business logic in TypeScript.

Layout: three panes — vaults (each with its folders and "No folder") &
entry kinds · entry list · entry detail. ⌘K search across permitted vaults
and all their folders. Light/dark follow the OS. Native macOS
window chrome, system font, native-feeling controls.

Screens (phase 1):
- Onboarding (master password, Touch ID enrolment)
- Vault list, create vault, invite (QR + copyable string), join (scan QR via
  camera or paste string), leave vault
- Entry list + detail + edit for all six kinds (Login, SshKey, Card,
  Identity, Passkey, Secret), password generator (length, charsets,
  passphrase mode)
- Secret edit/detail (§4.3): add, rename, reorder and remove fields; each
  field is text (multiline) or bytes ("Load from file"), and concealed or
  not; the form shows the entry size against the limit and the
  `confirm_on_use` toggle. Detail shows a concealed value only after a
  click, like a password; a bytes value shows its size and a "Save to
  file" button, never its content. Text fields have a copy button
- Folders (§4.3): create / rename / delete a folder in the sidebar (delete
  keeps its items, which move to "No folder"); the edit form has a Folder
  field; drag and drop an item onto a folder moves it there
- "Move to vault…": a separate action with its own confirmation, because it
  re-encrypts the item under the other vault key and changes which devices
  hold it (§4.3). The dialog states that, after sync, devices holding only
  the source vault normally no longer show the item, and that prior versions
  stay in the source vault's history
- Lock screen
- Sync status per vault: in sync / syncing / "device X reachable only via
  relay — sync paused" with the per-vault "Allow relayed sync" toggle
- Settings → Connected apps (phase 2): list of paired browsers and CLI
  clients with their kind and label, per-client vault checkboxes, revoke
  client
- Connected-app dialogs (phase 2, modal, brought forward like the
  join-confirm dialog): pairing ("Chrome (*profile*) wants to connect",
  "p2pass CLI wants to connect"), vault approval ("p2pass CLI wants access
  to vault *name*"), and the `confirm_on_use` confirm for a CLI read
- Settings → Devices: per-vault read-only list of member devices
- Join-confirm dialog with SAS code (modal, can appear while app is in
  background → system notification brings it forward)
- Vault warning banner when `quarantine` is non-empty

## 9. Connected apps: Chrome extension and CLI (apps/extension, apps/native-host, apps/cli)

The desktop app serves two kinds of local clients over one socket: the
Chrome extension (via the native host, §9.2–§9.6) and the CLI (§9.7). Both
are thin clients: they hold no keys and no vault data at rest.

### 9.1 Transport and trust boundary

- **native-host**: tiny Rust binary registered as the Native Messaging host.
  Its manifest restricts `allowed_origins` to the p2pass extension id, so
  Chrome launches it only for our extension. It forwards frames verbatim
  between stdin/stdout and the desktop app's unix socket
  (`$HOME/Library/Application Support/p2pass/ext.sock`, mode 0600, in a
  0700 directory); it holds no state and does no translation. If the app isn't
  running it launches it.
- **CLI**: `apps/cli` (§9.7) connects to the same socket directly, with the
  same framing; there is no shim. The socket keeps its name `ext.sock`. The
  socket server is in the desktop app's Rust side, not in its UI layer.
- **Framing**: both extension hops and the CLI use Chrome's Native
  Messaging format — u32 native-endian length prefix + UTF-8 JSON, ≤ 1 MiB
  per message (Chrome's limit).
  The desktop validates every message against a schema; a malformed or
  oversize message closes that client's connection.
- **Client kinds**: every paired client has a kind, `Browser` or `Cli`, fixed
  at pairing. Each kind has its own message set (§9.3); only `Pair` and
  `GeneratePassword` are shared. A message outside the token's kind is
  refused, so a CLI token cannot send `ListMatching` or `GetCredential`,
  and a browser token cannot send `Read`. Origin binding (§9.2) applies to
  browser messages only.
- **Local threat model**: any process running as the user can open the
  socket, and can run `p2pass` with the token the CLI keeps in the user's
  Keychain. That is the same boundary as the user's keychain. The socket
  does not grant anything by itself — every request must carry a client
  token (below), browser requests must pass origin checks, and the pairing
  dialog is the only way to mint a token. For the CLI, the token alone does
  not stop same-user malware: the per-vault approval and the per-entry
  `confirm_on_use` (§4.3) are what limit exposure.
- **Pairing**: first connection from a client → desktop shows a pairing
  dialog: "Chrome (*profile name*) wants to connect" or "p2pass CLI wants to
  connect". The profile name or CLI label is self-reported and is only a
  label. On allow, desktop mints a `client_id` + 32-byte random token. The
  extension stores both in `chrome.storage.local` (this token is its one
  persisted item and is an authorization token, not a vault secret); the
  CLI stores both in the macOS Keychain. Every subsequent message carries
  the token; the desktop matches its BLAKE3 hash and loads the client's kind
  and ACL. Revoking a client deletes the row.
- **Vault ACL**: `clients.allowed_vaults`. Enforced in the desktop process;
  a client never receives data from other vaults. A browser's vaults are
  ticked in Settings → Connected apps; a CLI client also gets a vault the
  first time a `Read` touches it and the user allows it (§9.7). The ACL
  stays per vault and ignores folders. The extension does not use folders
  (it matches by website), and `SaveCredential` writes `folder = None`.

### 9.2 Origin binding

Every request that touches a credential is bound to a page origin the
extension has **observed**, never one the page claims:

- The content script never sends an origin. The background service worker
  reads `sender.origin`, `sender.tab.id`, `sender.frameId`, and
  `sender.documentId` from the `chrome.runtime` message and attaches
  `{origin, tab_id, frame_id, document_id}` to the request. Requests from
  non-http(s) origins are refused.
- **Desktop-side checks** (core, not JS):
  - `ListMatching{origin}` returns only Login entries whose `urls` match the
    origin: scheme must be `https` (or `http` on localhost), and the host must
    be the entry URL's host or share its **registrable domain** (public-suffix
    list, eTLD+1), which is the Bitwarden "base domain" default. Per-entry
    `match: Exact` restricts to host equality.
  - `GetCredential{entry_id, origin}` re-runs the same match for that entry
    and refuses on mismatch, so a matching list for one origin cannot be
    replayed against another.
  - `SaveCredential{origin, ...}` stores the observed origin as the entry URL.
- **Navigation invalidation**: a fill or save is delivered only if the
  `document_id` in the response still matches the frame's current document;
  otherwise it is dropped. Fill happens only in the frame that requested it,
  and cross-origin iframes are handled as their own origin (no top-frame
  inheritance).
- **User authorization**: fills are user-initiated (click on the in-page
  dropdown or popup); there is no automatic fill on page load.

### 9.3 Messages

**Extension → desktop** (kind `Browser`):
`Pair{kind: Browser, label: profile_name}` ·
`ListMatching{origin}` → titles/usernames/entry ids ·
`GetCredential{entry_id, origin}` → one-shot secret ·
`SaveCredential{origin, username, password, vault_id}` ·
`Totp{entry_id, origin}` → code + ttl ·
`PasskeyCreate{...}` / `PasskeyGet{...}` (below) ·
`GeneratePassword{options}` ·
`CopySecretField{entry_id, field}` (designer's call) → one-shot text
value, accepted only from the extension's popup page (the background checks
the sender), never from a content script, and only for a `Text` field of a
`Secret` (§4.3) ·
desktop → extension: `Locked`, `Unlocked`, `AclChanged`.

Popup search includes `Secret` entries (title and field names).

**CLI → desktop** (kind `Cli`, §9.7): `Pair{kind: Cli, label}` → client id +
token · `List{}` → per approved vault: vault id and name, and per entry:
entry id, folder name, title, kind, readable field names (never values) ·
`Read{vault, entry, field}` (the decoded reference segments) → one-shot
value (`text`, or `bytes` as base64 in JSON), or an error: `NotFound`,
`Ambiguous{ids}`, `NotReadable` (kind or field not allowed), `Denied`
(approval or confirm declined or timed out), `Locked`, `Unpaired` (unknown
or revoked token) · `GeneratePassword{options}`.

### 9.4 Components

Background service worker (owns the port, caches nothing secret); content
script (form detection, fill, submit capture, WebAuthn bridge); popup (React,
shares components with desktop via a workspace package; state cleared on
close and on `Locked`).

### 9.5 Passkeys

- A page-context script wraps `navigator.credentials.create/get` and forwards
  the **options only** to the content script → background. The background
  builds the request with the observed origin (§9.2).
- Core enforces WebAuthn RP-ID scoping: `rp.id` (default = origin host) must
  equal the origin host or be a registrable-domain suffix of it; otherwise the
  request is refused. Core constructs `clientDataJSON` itself from the
  observed origin, challenge, and type — never from page-supplied data — and
  signs the authenticator data + client-data hash with the entry's key
  (§4.3: counter 0, UP/UV/BE/BS set).
- The p2pass prompt lists matching passkeys from permitted vaults and has a
  "Use browser/OS instead" button that calls the original implementation.
  Optional per-site "always use OS" preference.
- `PasskeyCreate` writes a new `Passkey` entry to the vault the user picks in
  the prompt.

### 9.6 Locked desktop

Extension shows "Unlock p2pass" and a button that focuses the desktop app;
all browser requests other than `Pair` return `Locked`. CLI requests wait
for unlock instead (§9.7).

### 9.7 CLI (apps/cli)

A small Rust binary `p2pass`, phase 2 (ADR 0024). It is read-only and holds no
keys and no vault data; the desktop app does all resolution, authorization
and decryption.

**Commands**

- `p2pass read <ref>` prints one field to stdout exactly as stored: a `Text`
  value as-is, a `Bytes` value as raw bytes, with no added newline. If stdout
  is a terminal, `read` refuses a `Bytes` value (redirect it to a file).
- `p2pass list` prints one line per entry of the approved vaults, tab-
  separated: vault, folder (empty for "No folder"), title, kind, readable
  field names. It never prints values and never opens an approval dialog;
  unapproved vaults are not shown.
- `p2pass generate [options]` prints a password made by the desktop
  generator, with the same options (length, charsets, passphrase mode). It
  needs no vault access and works while the desktop is locked.

**Reference**: `p2pass://<vault>/<entry>/<field>`. Folders are not part of
it. Designer's calls:

- Each segment is percent-encoded UTF-8 (a `/` in a title is `%2F`) and
  matches a vault name, an entry title or a field name exactly (case-
  sensitive) after decoding.
- A vault segment of 64 lowercase hex characters, or an entry segment of 32,
  is an ID (`vault_id` / `entry_id` in hex) and is matched as an ID.
- If a vault name or an entry title matches more than one non-deleted item,
  `read` fails with `Ambiguous` and prints the matching IDs; the user then
  uses an ID segment.
- Readable fields: every field of a `Secret`, and `username`, `password` and
  `totp` (the current code, computed by core) of a Login; `totp` of a Login
  without a TOTP secret is `NotFound`. All other kinds are
  `NotReadable`, including SshKey private keys (the ssh-agent covers them,
  §10) and Passkey keys.

**Authorization** (per CLI client, §9.1):

1. No token in the Keychain, or the desktop answers `Unpaired` → the CLI
   sends `Pair` and the desktop shows the pairing dialog.
2. A `Read` that touches a vault not in the client's ACL → desktop dialog
   "p2pass CLI wants access to vault *name*". Allow adds the vault to the
   ACL; there are no further prompts per call. Deny → `Denied`.
3. A `Read` of a `Secret` with `confirm_on_use` → desktop confirm dialog for
   that read ("p2pass CLI wants to read *field* of *title*"). Deny →
   `Denied`.

**Desktop not running or locked**: if the socket does not answer, the CLI
starts the desktop app, as the native host does. If the desktop is locked, it
holds the CLI request and shows its unlock prompt (Touch ID or password); the
request continues after unlock. Designer's call: the CLI waits at most 60
seconds for any step that needs the user (start, unlock, pairing, approval,
confirm). After that it exits with an error, and the desktop closes the open
dialog as declined. A lock (§7) during a request fails it with `Locked`.

**Exit codes** (designer's call): `0` success · `1` desktop unreachable or
protocol error · `2` usage or reference error (`NotFound`, `Ambiguous`,
`NotReadable`, bytes to a terminal) · `3` `Denied` (including a dialog
timeout) · `4` `Locked` (unlock timeout or lock during the request). Errors go
to stderr; stdout gets only the value.

**Examples** (also in the user docs):

```sh
# sops: age identity from a Secret entry "sops-age" with a text field "key"
export SOPS_AGE_KEY_CMD="p2pass read p2pass://Dev/sops-age/key"
```

```sh
#!/bin/sh
# AWS credential_process wrapper: ~/.aws/config →
#   credential_process = /path/to/p2pass-aws-prod
printf '{"Version":1,"AccessKeyId":"%s","SecretAccessKey":"%s"}' \
  "$(p2pass read p2pass://Dev/aws-prod/access_key_id)" \
  "$(p2pass read p2pass://Dev/aws-prod/secret_access_key)"
```

AWS key values contain only letters, digits, `+` and `/`, so no JSON escaping
is needed. There is no AWS-specific command (ADR 0024).

**Not in this version**: write commands, vault administration (create,
invite, join, lock), a standalone/headless CLI, an MCP server,
`inject`/`run` templating, an AWS command, attachments.

## 10. Later phases (designed for, not built in v1)

- **Phase 3 — iOS**: Tauri mobile app (same React UI, responsive list→detail;
  folders on the vault screen) plus a Swift `ASCredentialProviderViewController` extension (passwords +
  passkeys) linking `crates/ffi` as an XCFramework. SQLite file in an App
  Group container; local key in a shared Keychain access group, biometric-
  gated (the OS lockout and generation checks of §4.1/§7 apply across both
  processes). The extension reads and may **append records** (passkey
  registration, save-on-fill) — appends are safe because records are
  immutable and `seq` is per author, with the app and extension sharing the
  device identity under a file lock; sync and index rebuilds run in the main
  app only, so a stale index in the extension means "search the main app".
  The AutoFill extension ignores folders (it matches by website) and its
  saves write `folder = None`. Android mirrors this with the Autofill Framework and Keystore.
  iOS shows and copies the text fields of a `Secret` (§4.3).
- **Phase 4 — ssh-agent**: desktop listens on `$HOME/.p2pass/agent.sock`,
  implements the ssh-agent protocol (list identities, sign). Signing uses the
  decrypted `SshKey` entry in memory; `confirm_on_use` shows a dialog.
  Settings shows the `export SSH_AUTH_SOCK=...` line. This is how ssh keys
  reach terminal tools; the CLI (§9.7) does not print them.
- **Later**: encrypted export/backup (`.p2pass` file: records + vault key
  under a passphrase-derived key — closes the "lost every device" hole),
  device revocation + vault key rotation (new `KeyRotation` record type;
  prior art for the key-agreement side: Keyhive/BeeKEM by Ink & Switch —
  TreeKEM-style group keys with post-compromise security, pre-alpha as of
  2026-09),
  Linux/Windows builds, import (Bitwarden JSON, 1PUX, CSV), a dedicated
  secure-note kind (rich text; plain notes fit a `Secret`, §4.3),
  history UI, self-hosted relay guide, strict no-relay mode UI toggle,
  optional Nostr-based discovery backend (publish encrypted address hints as
  ephemeral events to a topic-derived room on free public Nostr relays — a
  second, self-hostable rendezvous network and a proof of the
  swappable-transport abstraction; prior art: Bramble), storage-only members
  ("blind peers", see §4.2 — prior art: PearPass), local log compaction
  (LWW permits pruning superseded records once all members have them; decide
  jointly with the history UI, which wants them kept), folders inside
  folders (v2, see ADR 0022: `parent` on `Folder` plus a deterministic
  cycle-repair rule), tags, attachments and large files (chunked records
  beyond the 64 KiB entry limit; they must ship together with log
  compaction, because the append-only log keeps every version on every
  device — ADR 0023), a standalone (headless) CLI that links core with its
  own device identity and sync, for servers and CI (ADR 0024), CLI write
  commands and `inject`/`run` templating.

## 11. Repository layout

```
Cargo.toml              # workspace
crates/core/            # p2pass-core: model, crypto, log, index, sync, Transport trait
crates/net-iroh/        # Transport impl on iroh
crates/ffi/             # uniffi bindings (phase 3)
apps/desktop/           # Tauri 2 + React
apps/extension/         # Chrome MV3 (TypeScript, Vite)
apps/native-host/       # Native Messaging shim
apps/cli/               # `p2pass` read-only CLI (phase 2)
packages/ui/            # shared React components (desktop + extension popup)
docs/
```

## 12. Testing

- **core**: unit tests for crypto (known-answer vectors for wrap, seal,
  record AEAD, canonical CBOR), record signing / verification, membership
  chain validation (order-independent, rejects second self-signed record),
  HLC rules (restart monotonicity, drift rejection, counter overflow error),
  LWW merge (property-based: merge is commutative, associative, idempotent),
  folders (deleting a folder keeps its items under "No folder"; concurrent
  folder delete + item move converges to "No folder"; an item synced before
  its folder shows under "No folder", then in the folder; a `folder` id from
  another vault is not resolved; a `Folder` with `folder` set is quarantined,
  a dangling `folder` is not), move to vault (a crash between the two writes
  exposes neither half; the target entry has a new `entry_id`; a concurrent
  higher-stamped source edit leaves a live source copy),
  sync with an in-memory `Transport`: version-vector exchange, interrupted
  checkpoint then backfill converges, duplicate delivery, out-of-order
  delivery, simulated partitions; quarantine fallback; lock zeroization and
  in-flight call cancellation; master-password change crash points (kill
  between each step, restart, assert state); index rebuild generations.
- **net-iroh**: integration tests — two endpoints on localhost: create +
  invite + join + sync with the relay disabled; SAS derivation matches on both
  ends; and, with a local iroh relay running and direct paths blocked
  (firewalled UDP), `DirectOnly` refuses to sync and `AllowRelay` syncs — the
  relay's traffic log shows only ciphertext frames. Path-change during a
  session under `DirectOnly` closes the stream.
- **desktop**: Tauri command tests against a temp SQLite; manual checklist for
  Touch ID, reboot invalidation, QR scan, join-confirm (including the
  disconnect-after-admit message), auto-lock.
- **extension**: Playwright against a fixture site (login form in top frame
  and cross-origin iframe, TOTP, WebAuthn virtual authenticator), using a mock
  native host; tests that a credential listed for `a.example` is refused for
  `b.example`, that a fill is dropped after navigation, and that an RP ID
  outside the origin is refused.
- **cli**: integration tests run the `p2pass` binary against a test desktop
  socket server over a temp SQLite: an unapproved vault opens the approval
  dialog (allow → value, deny → exit `3`) and a second read does not prompt;
  `confirm_on_use` opens the confirm dialog on each read; a locked desktop
  holds the request and the CLI exits `4` after 60 s without unlock; a lock
  during a read returns `Locked`; a CLI token is refused for `ListMatching`
  / `GetCredential`, and a browser token is refused for `Read`; an ambiguous
  vault name or entry title exits `2` and prints the IDs, and an ID segment
  then resolves; `read` of an SshKey or Passkey is `NotReadable`; a `Text`
  value is printed byte-exact with no added newline; `list` prints no
  values and no unapproved vaults. core unit tests cover `Secret` schema
  validation (duplicate or empty field name → quarantine) and the entry
  size limit.
- CI: `cargo test --workspace`, `cargo clippy -D warnings`, extension unit +
  Playwright, on macOS runners.

## 13. Phases

| Phase | Deliverable | Done when |
|---|---|---|
| 1 | core + net-iroh + macOS desktop | Two Macs create/join a vault via QR with SAS, CRUD all entry kinds (incl. `Secret` with text and bytes fields), sync over internet (direct) and LAN, correct pause + opt-in on relay-only paths, lock/unlock with Touch ID |
| 2 | Chrome extension + native host + CLI + connected-app ACL | Autofill, save-on-submit, popup search/copy, TOTP, passkeys with OS fallback, per-client vault access, origin binding and CLI tests green; sops decrypts with `SOPS_AGE_KEY_CMD` and the AWS CLI authenticates with the `credential_process` wrapper (§9.7) |
| 3 | iOS app + AutoFill/passkey extension | Phone joins a vault via QR, autofills in Safari/apps |
| 4 | ssh-agent | `ssh` uses a key from a vault with optional confirm |

Each phase gets its own implementation plan.

## Appendix — review log

- 2026-08-23: initial design (grilling session).
- 2026-08-24: amendments from Bramble review (HLC, SAS, invite hardening,
  key-derived topics) and PearPass review (Storage role, checkpoint sync,
  compaction).
- 2026-09-13: external review (Codex), 17 findings + 7 open questions.
  All applied on 2026-09-20: per-author `seq` reconciliation (#1),
  origin binding and RP-ID scoping (#2), HLC rules and narrowed guarantee
  (#3), genesis and chain validation, members-first transfer (#4), full
  crypto formats and separate X25519 key (#5), `Stream::export_keying_material`
  (#6), qualified reachability + per-vault relay opt-in (#7), lock semantics
  for plaintext (#8), quarantine and limits (#9), join state machine and
  commit points (#10), passkey counter/flags (#11), retry/backoff and sync
  completion (#12), password-change generations (#13), `VaultMeta` record
  (#14), `topic_key` in keychain (#15), index execution model (#16), framing
  (#17); open questions answered in §2 Recovery, §9.1, §6 Leave, §10 iOS,
  §2.1, §4.1.
- 2026-10-31: folders, one level per vault (ADR 0022): §2, §4.3, §4.5, §8,
  §9.1, §10, §12. Codex review of the change applied: Move to vault commits
  both records atomically and uses a fresh `entry_id`; folder schema errors
  vs dangling references; source copy can survive a move.
- 2026-10-31: `Secret` entry kind (ADR 0023) and read-only CLI as a desktop
  companion (ADR 0024): §1, §2, §2.1, §3, §4.3, §4.4, §4.5, §6, §7, §8, §9
  (retitled; §9.1 client kinds, §9.3 CLI messages, new §9.7), §10, §11,
  §12, §13. Settings → Browsers becomes Settings → Connected apps; the
  `browsers` table becomes `clients`.
