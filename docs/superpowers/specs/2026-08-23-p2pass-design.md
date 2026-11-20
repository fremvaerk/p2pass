# p2pass — Design Spec

Date: 2026-08-23 (revised 2026-09-20 after external review, 2026-10-31 folders, 2026-10-31 `Secret` kind and CLI, 2026-10-31 Slint UI, 2026-10-31 license and UI gate results, 2026-11-01 comparison with Anytype any-sync)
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
| Frontend | Slint (Skia renderer) for the desktop app and the iOS app; no web engine. The extension popup is React + TypeScript (ADR 0025). |
| Design | "Quiet native": system font, neutral greys, teal accent, light and dark following the OS; reference is the design canvas named in ADR 0025. |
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
- **Relayed joins** (amended 2026-11-10, ADR 0002 and 0026): a join may go through a relay after
  consent on both sides. The relay sees the same metadata (IP addresses, time, sizes) and never
  the data, which stays end-to-end encrypted.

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

Amended 2026-11-10 (ADR 0002, 0026): the strict rule also covers joins. A join connects direct
first; only if no direct path exists does the joiner ask for consent to a relayed path, and the
inviter's Allow on a confirm dialog with the relay line is its consent (§6). A relayed join turns
on "Allow relayed sync" for that vault on the side that consented.

## 3. Architecture

```
┌──────────────── crates/core (p2pass-core) ─────────────────────┐
│ vault model · crypto · record log · SQLite index · sync engine │
│ Transport trait ──► crates/net-iroh                            │
│ crates/ffi (uniffi → Swift/Kotlin)                             │
└────────────────────────────────────────────────────────────────┘
        ▲                    ▲                     ▲
 apps/desktop (Slint)        apps/mobile (Slint)   Swift iOS AutoFill ext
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
- `core` has no UI or iroh dependency. It is unit-testable with an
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
// Amended 2026-11-10 (ADR 0002): a join also starts `DirectOnly`. If that fails with `RelayOnly`
// before the `JoinRequest` leaves, the join API returns `RelayConsentRequired`, and the UI may
// retry with `AllowRelay` and the same invite code after the joiner's consent. The inviter
// accepts a relayed join stream whatever its vault toggle says; its consent is the Allow on a
// confirm dialog that carries the relay line (§6).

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

**macOS Local Network permission** (added 2026-11-01). From macOS 15, local
network privacy applies per app: mDNS (multicast), outgoing connections and
UDP sends to LAN addresses need the user's Local Network permission (Apple
TN3179). The desktop app's `Info.plist` carries `NSLocalNetworkUsageDescription`.
`NSBonjourServices` is only for the Bonjour APIs (net-iroh does its own mDNS
over sockets), and the multicast entitlement is not required on macOS
(TN3179). Command-line tools run from Terminal are allowed automatically, so a
test run from Terminal does not prove the signed app. net-iroh detects a
denial (Network framework path status `localNetworkDenied`) and reports
"LAN blocked"; the desktop then shows "LAN sync is blocked by macOS settings"
with the path System Settings → Privacy & Security → Local Network. Internet
paths keep working.

**Limits on remote input** (added 2026-11-01). Addresses from an invite, an
address hint or a discovery record are remote input: net-iroh takes at most
2 relay URLs and at most 8 direct addresses per peer and drops the rest, and
it accepts at most 4 in-flight inbound connections per source address.

## 4. Data model

### 4.1 Identity and keys

- **Device signing key**: Ed25519 keypair generated on first run, stored in the
  OS keychain, accessible while the app is locked (needed for sync). Keychain
  class (added 2026-11-01, default pending the user's decision):
  `kSecAttrAccessibleAfterFirstUnlock`, not synchronizable, **not**
  `ThisDeviceOnly`, so that Migration Assistant and a one-device Time Machine
  restore keep the identity (intent, not yet verified). A clone that runs on
  two Macs is caught by fork detection (§5). The alternative,
  `ThisDeviceOnly`, stops clones but makes a restored device lose its identity,
  and v1 has no export to move a vault to a new identity. The biometric cache
  item below stays `ThisDeviceOnly`.
- **Device encryption key**: an independent X25519 keypair generated alongside
  it (no Ed25519→X25519 conversion), published in the device's member records.
  Stored like the signing key.
- **Node key store** (amended 2026-11-10, ADR 0026): the headless backup node has no keychain. It
  keeps the device keys and the vault topic keys in `KeyStore::File`: files of mode 0600 in a
  0700 directory (`DIR/keys/`), account names `device-identity` and `topic-key/<hex>` only. It
  never stores a biometric item. See §4.5 for the plaintext exception.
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
  boot session (`kern.bootsessionuuid`; amended 2026-11-06, R151: `kern.boottime`
  moves when the calendar clock is stepped); on unlock, a mismatch discards it and
  requires the password. A master-password change deletes the item after the
  new generation is committed (§7; amended 2026-11-02, SQ38). Deleting first
  and then failing the commit would lose the cache for nothing, and the
  generation check (open and unlock reject an item whose generation differs
  from `devices.key_generation`) makes "after" safe.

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
  gap without trusting anyone with secrets. It matters most from phase 3: an
  iOS app in the background cannot keep a sync session open.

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
- Schema validation is strict: the value tag is exactly `Text` or `Bytes`,
  and `concealed` and `confirm_on_use` are required booleans (a missing
  `confirm_on_use` is a schema error, never a default of `false`). Core uses
  the same validator for a local save, at ingest/unlock, and in an index
  rebuild. A record that fails it is quarantined as a whole; none of its
  fields is readable.
- `fields` may be empty; a `Secret` with only `notes` is a secure note.
- The whole entry is one record, so the record limit (§4.4) applies to the
  entry: about 60 KiB is usable for fields and notes (guidance only). Before
  a save, core serializes the complete candidate record and measures it; the
  editor shows the size and refuses to save above the limit. Larger files
  need attachments (§10).
- `confirm_on_use` makes the desktop ask before each read of the entry by a
  connected app: a CLI `Read` (§9.7) and a popup `CopySecretField` (§9.3).
  The desktop cannot verify where a socket request comes from, so the popup
  gets no exception. It does not apply inside the desktop UI. The flag is an
  ordinary entry field under whole-entry LWW (§2 Conflicts): a concurrent
  edit on another device that did not see the flag change can revert it.
  Designer's call: this is accepted and stated in the user docs; the detail
  view always shows the current flag.
- The extension never autofills a `Secret`; the popup can search it and copy
  a `Text` field (§9.3).

**Name limits** (designer's call, so that connected-app metadata always
fits a frame, §9.3): an entry title, a vault name and a folder name are at
most 512 UTF-8 bytes each, and a `Secret` field name at most 128 bytes.
They are part of schema validation (§4.4): the editor refuses longer names,
and a record that breaks a limit is quarantined.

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
    vault_key_gen: u32        // generation of the vault key that encrypts this record; v1 writes 0
    base:      Option<(PeerId, u64)>  // (author, seq) of the record that was current when the edit started; None only for an entry's first record
  }
  ciphertext: Vec<u8>         // XChaCha20-Poly1305(vault_key, nonce, plaintext, AAD = canonical(header))
  sig:        [u8;64]         // Ed25519(author, canonical(header) || ciphertext)
}
plaintext = canonical CBOR of { format: 1, kind, entry: Entry }
```

- **Canonical encoding**: deterministic CBOR (RFC 8949 §4.2.1) of the header
  map with fixed key order. The same bytes are used as AEAD AAD and as the
  signed message, so no field can be altered without breaking both. This
  includes `vault_key_gen` and `base`. The format stays `format = 1`: nothing
  has shipped.
- **Vault-key generation** (added 2026-11-01, from any-sync's `readKeyId`):
  every record names the vault-key generation that encrypts it. v1 has one
  generation (0); rotation (ADR 0008) adds more, and topics follow the key
  (ADR 0021). A record whose `vault_key_gen` names a key this device does not
  hold goes to `quarantine` with its own reason, `UnknownVaultKey`, separate
  from "decrypt or parse failed".
- **Base version and parallel edits** (added 2026-11-01): `base` is the
  `(author, seq)` of the record that was current on the writing device when
  the edit started. It is in the plaintext header because merge compares
  plaintext headers only (ADR 0004). Two records of one entry with the same
  `base` are a **parallel edit** (any fork in the base tree has two children
  of one node). LWW still picks the current record; nothing merges in v1.
  The entry shows a **lost-version warning** when a usable record of the
  entry exists that is neither the current record nor on the current
  record's `base` chain (example: A writes v1 on base v0; B writes v2 on base
  v0, then v3 on base v2; LWW picks v3, and v1 lost). While a base record on
  the chain has not been received yet, no warning is shown until backfill
  completes. A per-field merge that uses `base` is a later feature.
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
  membership) but fails decryption or schema validation on unlock, or names an
  unknown `vault_key_gen`, is moved to `quarantine` (reason `DecryptOrParse`
  or `UnknownVaultKey`), the next-highest usable record becomes current, and
  the UI shows a per-vault warning. Older usable records are retained (history is
  free; UI for it is deferred).
- **Tombstones**: a delete is a stamped record with `deleted = true`. Records
  already seen cannot resurrect anything (they are already ordered). A
  *concurrent* edit stamped higher than the delete wins and undeletes — the
  same rule as any other concurrent write.
- A record is accepted only if `author` is a valid member (§4.2) at ingest
  time. Since member records are always transferred before entry records
  (§5), an unknown author is an error, not a buffering case.
- **Limits**: a record — the fully serialized `Record` (header,
  ciphertext with its AEAD tag, signature) in its CBOR wire encoding — is
  ≤ 65,536 bytes (attachments are not a v1 feature). One entry is one
  record, so this bounds a whole `Secret` entry (§4.3). A peer sending an
  oversize record is disconnected. This is separate from the sync frame
  limit (≤ 256 KiB, §5); one `Records` frame may batch several records.

### 4.5 On-disk storage (SQLite, one file per device)

| table | content | protection |
|---|---|---|
| `devices` | own peer id, salt, Argon2 params, `clock` (last HLC), `key_generation` | plaintext (no secrets) |
| `wrapped_keys` | vault_id → wrapped vault key, `key_generation` | wrapped (§4.1) |
| `records` | all records, ciphertext, BLAKE3 `record_hash` of the wire bytes; unique on `(vault_id, author, seq)` (`seq` counts per author per vault) | encrypted by vault key |
| `quarantine` | records that verified but did not decrypt/parse | encrypted by vault key |
| `members` | member records | signed, plaintext PeerIds |
| `peers` | known peer ids + last-seen addr hints per vault, backoff state, `forked` flag (§5) | plaintext (ids only) |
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

Amended 2026-11-10 (ADR 0026): the headless backup node is the one exception. Its key file
(`DIR/keys/`, §4.1) holds the device keys and the topic keys in plaintext, protected by file mode
0600 in a 0700 directory. The reason (the user's decision): a 0600 file is enough for now. A
copied disk lets an attacker sync ciphertext and act as this device for sync, but not read entries
without the master password; the local key and the vault keys are never on disk. A TPM or
`systemd-creds` store stays later.

## 5. Sync protocol

Per-author `seq` numbers are contiguous, so "I have everything from author A
up to seq N" is exact. That is the version vector:

```
VersionVector = { author PeerId → highest contiguous seq held }
```

Records received out of order (checkpoint mode, below) are stored but do not
advance the contiguous mark until the gap is filled; `records` is unique on
`(vault_id, author, seq)`, so a duplicate with **identical bytes** (same
`record_hash`) is dropped silently.

**Forked author** (added 2026-11-01). p2pass names a record by
`(author, seq)`, not by its hash, so two different records can share a name
when one device identity runs on two computers (Migration Assistant to a new
Mac while the old one stays in use, or a Time Machine restore that reuses
`seq` numbers). A record whose `(vault_id, author, seq)` is already held with
a **different** `record_hash` is not dropped: the receiver marks that author
`forked` for that vault (device-local, in `peers`) at the lowest conflicting
`seq` `s`, refuses every record of that author at or above `s` (records below
`s` stay exchangeable; amended 2026-11-02, SQ40), tells the other side with a
`Forked { author, seq }` frame before it closes the stream, and shows a
per-vault warning: "This device identity is in use on two computers. Remove
p2pass data on one of them and pair it again." A forked author is left out of
the `Done` comparison (step 6), so the vault shows the fork warning, not
"syncing". Re-signing a device's own colliding records with new `seq` values
is a later design item.

*Common prefix* (amended 2026-11-02, SQ40). A forked author with lowest fork
`seq` `s` is treated as if its log ended at `s - 1`. Its `VersionVector` mark
is capped at `s - 1` (a fork at `seq` 1 has an empty prefix, so the author is
left out of the vector). Backfill and checkpoint include its records with
`seq < s`; the checkpoint picks the highest usable record per entry among the
records the receiver accepts, so a record of the forked author at or above
`s` never hides an older version. An incoming `Records` batch drops only the
records of the forked author at or above `s`. A record below `s` that
conflicts with a held record goes through the same collision path and lowers
`s`; both sides keep the lowest. Own pushes of a forked own author stay
suppressed. Reason: refusing every record of the author lost data, because a
device that joined after the fork never received the entries whose latest
version the forked author wrote before the clone.

*`Forked` validity* (amended 2026-11-02, SQ41). A received `Forked { author,
seq }` whose author is not a valid member of the vault, or whose `seq` is 0
or greater than `i64::MAX`, is a protocol error (close the stream; a failed
session for backoff) and marks nothing. The frame carries no proof, so any
valid member can mark another valid author forked on this device. That is
accepted under the v1 trust model (every member is the user's own device). A
`Forked` that carries both conflicting signed records is deferred to the
revocation work (ADR 0008), when members may no longer be fully trusted.

**Own-author rule** (added 2026-11-01). If a peer's `VersionVector` has a
higher mark for **my own** author than I hold, my store is older than the
vault (a restore). I backfill my own records first, move my next `seq` above
that mark, and refuse local writes to that vault until this finishes. The
write block ends when the peer's `Done` passes the check below (my own mark is
at least the mark the peer claims for my author), and at the latest when the
session ends, with or without success (amended 2026-11-02, SQ43). While the
block is held, every wait for the peer's next frame is at most 30 s. A peer
whose `Done` mark for my author is higher than what it backfilled is a
protocol error (close the stream; a failed session for backoff). So is a
re-check `VersionVector` (step 8) that claims more of this device's own
records than it holds; the next session applies the full rule. Writes made
before that first sync can still collide; fork detection catches them.

**Session** (one QUIC stream per shared vault):

1. `Hello { vaults: [topic] }` both ways; the intersection is synced. A
   responder whose vault policy is `DirectOnly` and whose stream path is
   relayed (ADR 0002) answers `Hello { vaults: [] }`, the frame a non-member
   gets, and closes (amended 2026-11-02, SQ39). A dialer that holds the peer
   as a valid member and reads this frame on a relayed path marks the peer
   relay-only and shows `Paused`. No message type is added. v1 has no member
   removal (ADR 0008 is deferred), so the only "removed member" case is a
   device that left (§6 Leave); on a relayed path it shows `Paused` until a
   direct path appears. Revisit when ADR 0008 adds removal: a distinct
   refusal frame, sent only after the member check, carries no oracle.
2. `Members` — every member record the sender holds for the vault. Received
   member records are validated (§4.2) before anything else is accepted.
   `Members` is sent again when the vault's member set changes while the
   session is open, and before every re-check `VersionVector` (step 8); a
   member change emits `VaultsChanged` (amended 2026-11-02, SQ44). Without
   this, with three or more devices a new member could stay out of sync
   without bound.
3. `VersionVector` both ways.
4. **Checkpoint phase** (only when the marks of the receiver's vector sum to
   at most 1 for this vault, i.e. a fresh joiner, which holds at most its
   `VaultMeta` record; amended 2026-11-02, SQ42, a false positive only
   re-sends idempotent records): sender streams the current (highest usable)
   record for every entry plus all tombstones, marked `Checkpoint`. The
   receiver stores them as out-of-order records and immediately materialises
   a usable vault. The checkpoint is **optional for the sender** (added
   2026-11-01): a future `Storage` member cannot decrypt, so it cannot pick
   the highest usable record. The receiver must converge by backfill alone.
5. **Backfill phase**: for each author, sender streams records from the
   receiver's contiguous mark upwards in `seq` order; out-of-order records
   already held are skipped by the unique index and the contiguous mark
   advances over them. For a forked author only the records below its fork
   `seq` are sent (amended 2026-11-02, SQ40).
6. `Done { vector }` from each side once it has nothing more to send. A sync is
   **complete** when both `Done` vectors are equal, leaving out forked
   authors. A side that does not know of a fork also leaves out an author
   whose mark is missing from the peer's `Done`, but only when its own mark
   for that author is not above the mark the peer's `VersionVector` carried
   (the peer treats that author as forked; amended 2026-11-02, SQ40). So a
   device that joined after the fork completes, and a device that holds the
   author's records at or above the fork `seq` does not: it stays "syncing".
   An interrupted session
   leaves the store consistent: the contiguous marks reflect exactly what is
   held, and the next session resumes from them (a partially received
   checkpoint is simply completed by backfill).
7. Local writes are pushed immediately (`Records`) on every open session for
   that vault.
8. **Periodic re-check** (added 2026-11-01; any-sync re-runs head sync every
   20 s as a safety net for lost pushes): on an open session, each side sends
   `VersionVector` again after 5 minutes without traffic; a difference starts
   backfill. This is allowed after `Done`. Each re-check `VersionVector`
   follows a `Members` frame (amended 2026-11-02, SQ44).
   Amended 2026-11-11 (ADR 0026): the interval is per node
   (`NodeOptions::recheck_after`, `Node::start_with`; default 5 minutes, the
   desktop's). In an idle session only the side whose timer fires first sends
   its re-check vector: a frame in or out resets the timer, and the other side
   answers only when it lacks records. The headless backup node uses 6
   minutes, longer than the desktop's 5, so the desktop's vector reaches the
   node in every idle cycle; a unit test of the node pins this order. If the
   desktop's interval reached the node's, the node's vector would fire first,
   and the node's restore proof and its `received_all_at` refresh would stop
   (fail safe: "not synced yet", a `status` alarm after `--max-age`).
   Amended 2026-11-13 (sync details design §3.1): the timer resets on each
   frame out and on each `Records` frame in. An inbound `Members` or
   `VersionVector` frame no longer resets it, so each side of an idle session
   sends its own re-check vector, also while the other side sends its own. The
   reason: with the rule of 2026-11-11 the desktop (5 minutes) always fired
   first, and it never got a fresh vector of the node in a long idle session.
   An inbound `Records` frame still resets the timer: during a long transfer
   the receiver sends nothing, and a re-check then would make the sender keep
   the old vector until its queue is empty and backfill again what it sent
   meanwhile. Limit: a frame counts only when it is fully read, so on a link
   where one frame (up to 256 KiB) takes longer than one interval (below about
   0.9 KB/s) a re-check can still come during a transfer, and some records go
   two times; the design accepts this. The answer to a re-check does not
   change, so two re-checks that cross each get at most a backfill and one own
   vector, and no loop starts. The node keeps 6 minutes (R8): not needed for fresh
   vectors any more, and a desktop on an older build (old rule) still gets its
   vector to the node. Fresh vectors on the desktop need the new build on both
   sides.
   **Sync-health observations** (amended 2026-11-11, ADR 0026): each session
   reports what it proves of its peer: the peer's first or re-check
   `VersionVector` (never a `Done` vector, which names what the sender expects
   to hold) with the time of receipt and a per-node observation number, and
   the time this device held every record the peer offered (a completed
   exchange, or a re-check vector that names nothing this device lacks). The
   node keeps them in memory. `Node::sync_health()` returns them per vault and
   member, with the `SyncStatus` and the forked authors; `Node::own_vector()`
   returns this device's vector and whether it names every stored record (no
   record past a gap, no row with a damaged author); `Node::observation_mark()`
   returns the last observation number, so a caller can tell a later vector
   from an earlier one whatever the clock did. The backup node's restore
   proof and its `status` read them.

**Triggers and retry**: app start, unlock, transport connectivity/discovery
events, local write. Additionally, per peer: a failed connection attempt or a
session that ends without both `Done`s schedules a retry with exponential
backoff (1 s → 5 min, jittered), reset on success. Backoff state lives in
`peers`. A vault is shown as "in sync" only after a complete session with
every known peer that is currently reachable.

**Wire format**: length-prefixed (u32 LE, ≤ 256 KiB per frame) deterministic
CBOR. Message types: `Hello`, `Members`, `VersionVector`, `Records{items,
checkpoint: bool}`, `Done`, `Forked{author, seq}`. Any malformed frame, oversize frame, invalid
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

1. Joiner connects to `inviter` (via hints, then discovery), direct first. Amended 2026-11-10
   (ADR 0002): if only a relayed path exists, the connect fails with `RelayOnly` before any
   request is sent, and the join API returns `RelayConsentRequired`. After the joiner's consent
   (it also turns on "Allow relayed sync" for the vault) the joiner connects again with
   `AllowRelay` and the same code. A `RelayOnly` after the request has left is a normal failure.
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
   Amended 2026-11-10: the inviter accepts a relayed stream whatever its vault toggle says. If
   the path is relayed when the dialog opens, the dialog adds: "This join goes through a relay
   (end-to-end encrypted). Allow also turns on relayed sync for this vault on this device."; Allow
   is then the inviter's relay consent and turns the toggle on in the admit transaction. A dialog
   without that line keeps the join direct-only: a move to a relay before the admit declines and
   burns the invite. The dialog closes (`JoinConfirmClosed`) after an Allow that admits nothing.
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

Slint (Skia renderer) + Rust (ADR 0025). The UI code calls the core API
directly from Rust; no business logic in `.slint` files, which hold only
layout, styling and bindings. Async work (sync, network) runs on a tokio
runtime on its own thread and delivers results to the UI with
`slint::Weak::upgrade_in_event_loop`.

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
  to vault *name*", or a chooser that shows an ID prefix and member devices
  for each vault when a name matches several), and the `confirm_on_use`
  confirm for a CLI read or a popup copy. Each dialog belongs to one
  request and closes when that request is cancelled or times out; the
  shared unlock prompt closes when no request waits for it (§9.7)
- Settings → Devices: per-vault read-only list of member devices
- Join-confirm dialog with SAS code (modal, can appear while app is in
  background → system notification brings it forward)
- Vault warning banner when `quarantine` is non-empty
- Per-vault warning for a forked device identity (§5), and the per-entry
  lost-version warning for a parallel edit (§4.4): "Another version of this
  item was saved on another device at the same time. It is stored but not
  shown." (v1 has no history screen.)
- "LAN sync is blocked by macOS settings" with the path System Settings →
  Privacy & Security → Local Network (§3.1)


Amended 2026-11-19 (browser extension design `docs/superpowers/specs/2026-11-19-browser-extension-design.md` §8; execution notes
`docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`): the pairing dialog is
titled "Connect Chrome?" with the text "Chrome (*label*) wants to connect to p2pass." and the
vault checkboxes "Vaults this browser can use", none ticked; "Allow" creates the client with the
ticked vaults, "Don't Allow" and 2 minutes with no answer deny. Settings → Connected apps has one
row per browser (label, vault checkboxes, "Remove…" with a confirmation). A Login's detail has a
row "Previous password" under the password: the password of the newest older version whose
password differs from the current one, hidden, with a reveal and a copy button as the password
row has, and the line "Changed *time*" (the time text of the sync details). The row is read when
the detail opens, off the UI thread. There is no row when the core read gives nothing, and none
when the previous password is empty (R11: the detail omits empty fields, and a mask over an
empty value suggests a value that is not there). The read gives nothing for a deleted entry or
one that is not a Login (R5). "Open in p2pass" (`OpenEntry`) selects the entry in its vault as
a click in the list does; `ShowApp` shows the main window as "Open main window" does.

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
  does not grant anything by itself — every request except `Pair` must carry a
  client token (below), browser requests must pass origin checks, and the pairing
  dialog is the only way to mint a token. A token alone does not stop
  same-user malware (the desktop cannot tell the real extension or CLI from
  another process that holds the token): the per-vault ACL and the
  per-entry `confirm_on_use` (§4.3), which applies to every connected-app
  read, are what limit exposure. The `clients` table is plaintext (§4.5), so
  the desktop checks a token while locked; a caller without a valid token
  can make only the pairing dialog appear, never the unlock prompt.
- **Server authenticity** (designer's call): a same-user process could bind
  a fake socket to steal the CLI token. Before it sends a token, the CLI
  checks that the socket's directory is owned by the user with mode 0700,
  reads the server's audit token from the connection (`LOCAL_PEERTOKEN`,
  which identifies one process generation, unlike a reusable process id),
  gets that process's code object (`SecCodeCopyGuestWithAttributes` with
  the audit token), and checks it against the requirement
  `anchor apple generic and certificate leaf[subject.OU] = "<Team ID>" and
  identifier "<desktop bundle id>"`. On failure it sends nothing and exits
  `1`. The desktop app takes a single-instance lock at start, then removes a
  stale socket file before it binds.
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


Amended 2026-11-19 (browser extension design §4, §5, §7.1, §9): `Pair` while the desktop is
locked answers `Locked` (the vault names are encrypted, so the pairing dialog cannot list
vaults); the dialog has the vault checkboxes and none is ticked. A caller without a token can
also send `ShowApp`, which shows the main window (also while locked) and gives nothing else. The
native host does not check the server's code signature (that check is the CLI's, above): it
checks that the socket directory is owned by the user with mode 0700, and that its first
argument is `chrome-extension://<fixed id>/`; if the connect fails, it starts the `.app` bundle
that holds the host itself one time through LaunchServices without activation (`open -g
<bundle>`, not by bundle id, so that it never starts a development bundle against the real data;
R22; a host outside a bundle starts nothing), and tries again for up to 10 s. The app writes the
host manifest `dk.fremvaerk.p2pass.json` to `~/Library/Application
Support/Google/Chrome/NativeMessagingHosts/` at each start, if the content differs, only from an
`.app` bundle with the host next to it. The server allows at most 16 connections, 8 open
requests per connection and one pairing dialog (another `Pair` gets `Busy`). The extension keeps
its token in
`chrome.storage.local` after it has set the access level of that area to trusted contexts
(`setAccessLevel`), so that content scripts cannot read it; this works for the `local` area
from Chrome 140 (R12), so the manifest's `minimum_chrome_version` is `"140"`. The extension id
is fixed by the manifest `key` (`ipogbahaohkgnnafjleojnlmaedbnlbe`).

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


Amended 2026-11-19 (browser extension design §6, §7): phase 2a has the popup fill only (the
in-page dropdown is phase 2b). **Match rule** (design §6.2): the origin is `https://host[:port]`
or `http://host[:port]`; `http:` is allowed for every host (user, 2026-11-19), not only
localhost. The schemes of the origin and the entry URL must be equal, so an `https:` entry never
fills on an `http:` page and the reverse; the match is marked `secure: false` for an `http:`
origin and the popup shows "Not secure (http)". A URL without a scheme is read as `https:`; a URL
that does not parse never matches; hosts compare in their ASCII (IDNA) form; an explicit port
matches only that port and no port matches only the default port; hosts match when equal or when
they share the registrable domain of the public suffix list with its private section (so
`alice.github.io` does not match `bob.github.io`); an IP address or a single-label host matches
only itself. Per-entry `match: Exact` is not part of 2a. An origin that does not parse gets
`Refused` (R8). **Popup fill:** a popup click has no content-script sender, so the popup asks
the background for the state of its target tab; the background probes every frame of that tab
(`Probe`), each frame with a login form answers `RegisterFrame`, and the background takes
`{tab_id, frame_id, document_id, origin}` from that message's sender. At the click it takes a
snapshot of the target and delivers the credential only with `chrome.tabs.sendMessage(tab_id, …,
{frameId, documentId})`, so that Chrome drops it when the frame has a new document. A cross-origin
iframe is its own origin. **Context rules:** a content script may send only `RegisterFrame`,
`PageState` and `Captured`; the popup page may send only the popup actions and never carries an
origin, a password or a frame's metadata; there is no `externally_connectable`; a message without
`sender.documentId`, with an opaque origin or from a scheme other than `http:` or `https:` is
refused. `Captured` fields over 4096 UTF-8 bytes are refused, not cut (R16). A fill with an empty
stored username does not write the username field (R13: "" would erase what the user typed). A
content script sends its messages on a `chrome.runtime.connect` port named `p2pass-content`, one
port for each message, not with `chrome.runtime.sendMessage`, which would also give a `Captured`
message with its passwords to an open popup; the background reads the sender from `port.sender`
(R21).

### 9.3 Messages

Every connected-app message, from a browser or the CLI, carries a
`request_id` chosen by the client, unique among the open requests on its
connection; every answer echoes it. `Cancel{target_request_id}` (both
kinds, with its own `request_id`) cancels an open request on the same
connection (§9.7); it has no answer, an unknown or finished target is
ignored, and the cancelled request gets no further answer.

**Extension → desktop** (kind `Browser`):
`Pair{kind: Browser, label: profile_name}` ·
`ListMatching{origin}` → titles/usernames/entry ids ·
`GetCredential{entry_id, origin}` → one-shot secret ·
`SaveCredential{origin, username, password, vault_id}` ·
`Totp{entry_id, origin}` → code + ttl ·
`PasskeyCreate{...}` / `PasskeyGet{...}` (below) ·
`GeneratePassword{options}` ·
`PopupSearch{query}` (designer's call) → `{results, truncated}`: at most 50
results from the browser's approved vaults (entry id, vault name, title,
kind, and the username of a Login or the field names of a `Secret`; never
values), and fewer if the next result would make the frame larger than
1 MiB; `truncated` says that more results exist (refine the query) ·
`CopySecretField{entry_id, field}` (designer's call) → one-shot text
value, only for a `Text` field of a `Secret` (§4.3), under the waiting-read
contract of §9.7 (confirm for `confirm_on_use`, version binding,
revalidation, `Changed`) ·
`Cancel{target_request_id}` ·
desktop → extension: `Locked`, `Unlocked`, `AclChanged`.

`PopupSearch` and `CopySecretField` are for the popup only: the background
accepts them only from the extension's popup page, never from a content
script, and they carry no origin. The desktop cannot verify that a request
really comes from the popup (the native host forwards frames verbatim), so
for these two messages a browser token is a bearer token, as it is for the
origin-bound messages; `confirm_on_use` is the protection that holds against
a holder of the token. Autofill uses only `ListMatching`, which never
returns a `Secret`.


Amended 2026-11-19 (browser extension design §5): the 2a browser messages are `Pair`, `Status`,
`ListMatching`, `GetCredential{vault_id, entry_id, origin}`, `PopupSearch`, `CheckLogin`,
`SaveCredential`, `UpdatePassword`, `OpenEntry`, `ShowApp` and `Cancel`; `Totp`, `PasskeyCreate`,
`PasskeyGet` and `CopySecretField` are phase 2b. `Status` returns `{locked, vaults:
[{vault_id, name}]}` and, while locked, `Status{locked: true, vaults: []}`; after a vault leaves
the client's set it lists only the vaults still in the set (R7). `GetCredential` has `vault_id`,
because core addresses an entry by vault and entry. `ListMatching` and `PopupSearch` return Logins
only. `CheckLogin{origin, username, password, current_password}` returns `LoginCheck{status,
items}` with `status` `Known`, `New` or `Changed` (R9: `Known` and `New` re-check only the client
and the lock). `UpdatePassword{vault_id, entry_id, origin, username, password}` returns
`Updated`, `Refused` (no match), `NotFound` or `Changed` (another username); `SaveCredential`
returns `Saved{entry_id}` or `NotFound`; `OpenEntry` and `ShowApp` return `Done`. The extra
answers `Refused` and `NotFound` of R8 are valid for `GetCredential`, `UpdatePassword` and, for an
origin that does not parse, `ListMatching`, `CheckLogin` and `SaveCredential`; a store error in
`Status` gives `NotFound`, so that the extension does not delete its token. Passwords are hex
strings of their UTF-8 bytes on the wire, never JSON strings. A request carries `token` except
`Pair`, `Cancel` and `ShowApp` (optional); the locked answer is `Locked` (for `Status` the answer
above), a removed token gets `Unpaired`, and any request can get `ProtocolError`, which closes the
connection. Reads and writes check that the client has kind `Browser` (R4); a write checks in its
own transaction that the client still exists, has kind `Browser` and has the vault. An answer that
holds vault or entry data is checked again just before it is sent. Desktop → extension pushes:
`Locked`, `Unlocked`, `AclChanged`, `Unpaired`.

**CLI → desktop** (kind `Cli`, §9.7): `Pair{kind: Cli, label}` → client id +
token ·
`List{cursor: Option}` → `ListPage{items, next_cursor: Option}`, where each
item is vault id and name, entry id, folder name, title, kind and readable
field names (never values); items are ordered by `(vault_id, entry_id)`, the
cursor is the last item's pair, and the desktop puts items into a page only
while the serialized JSON frame, envelope and cursor included, stays
≤ 1 MiB. The name limits (§4.3) bound one item to well under 1 MiB even with
worst-case JSON escaping, so a page always holds at least one item; if one
does not fit anyway, the desktop answers `ProtocolError` (CLI exit `1`),
never an empty page. Each page is a new request:
token, ACL and lock are checked again, and an entry changed between pages
may be missing or new, but is never listed twice ·
`Read{vault: Selector, entry: Selector, field: String}` with
`Selector = Name(String) | Id(hex)` (the parsed reference components, §9.7;
the desktop never reclassifies a `Name` as an ID) →
one-shot value (`text`, or `bytes` as standard base64 in JSON) plus the
resolved `vault_id`, or an error: `NotFound`, `Ambiguous{ids}`,
`NotReadable` (kind or field not allowed), `Denied` (approval or confirm
declined or timed out), `Changed` (entry changed during a dialog), `Locked`,
`Unpaired` (unknown or revoked token), `Busy` (dialog limits, §9.7) ·
`Cancel{target_request_id}` ·
`GeneratePassword{options}`.

### 9.4 Components

Background service worker (owns the port, caches nothing secret); content
script (form detection, fill, submit capture, WebAuthn bridge); popup (React,
with its own components in `apps/extension`, not shared with the Slint
desktop app; state cleared on close and on `Locked`).


Amended 2026-11-19 (browser extension design §9, §11 layout): the popup has no React. It is
TypeScript without a UI framework, with no runtime npm dependencies, and the extension is
bundled with esbuild, not Vite (one bundle for each of the three MV3 entry points; dev
dependencies at exact versions, installed with `npm ci --ignore-scripts`). The manifest has the
permissions `nativeMessaging`, `storage` and `alarms` (the alarm expires a pending save). The
background service worker also owns the pending saves (at most one per tab, in
`chrome.storage.session`), the success sign, the badge and the epochs that drop stale answers.
**Success sign:** the background keeps for each tab the latest `PageState` of each frame, keyed
by Chrome's frame id, in `chrome.storage.session` (R15); a new top document clears the entries
of the other frames and the background broadcasts `ReportPageState`, which every content script
answers even if its state is unchanged; a content script also reports `PageState` false on
`pagehide`, so that a removed iframe is seen. A pending save becomes visible 15 s after the
capture, only when no frame of any origin shows a visible password field and that has held for 3 s.
**Badge** (R19): a pending save whose check is running shows no badge; the badge shows for `New`
and `Changed`, and for a save that waits only when the check cannot run now (port closed or
locked) or ended with no answer. Chrome clears a tab's badge at a navigation (R20): in 2a a page
with a content script gets its badge again at its next report, and a page with no content script
(`chrome://`, a PDF, `about:blank`) has no cue, but the popup still shows the prompt. The popup
texts the design does not give are `Open p2pass` (the button of the no-vaults state), the
placeholder `Search` and the accessible names `Search`, `Username` and `Vault` (R18).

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
for unlock instead, except `GeneratePassword`, which works while locked
(§9.7).

### 9.7 CLI (apps/cli)

A small Rust binary `p2pass`, phase 2 (ADR 0024). It is read-only and holds no
keys and no vault data; the desktop app does all resolution, authorization
and decryption.

**Commands**

- `p2pass read <ref>` prints one field to stdout exactly as stored: a `Text`
  value as-is, a `Bytes` value as raw bytes, with no added newline. If stdout
  is a terminal, `read` refuses a `Bytes` value (redirect it to a file).
  Nothing is printed unless the whole value was received; a failed write to
  stdout exits `1`.
- `p2pass list` prints one line per entry of the approved vaults, except
  `VaultMeta` and `Folder` entries. Columns, tab-separated: vault ID
  (`@<hex>`), vault name, entry ID (`@<hex>`), folder name (empty for "No
  folder"), title (`rp_id` for a Passkey), kind, readable field names
  (comma-separated). In every column, `\` is printed as `\\`, tab as `\t`,
  LF as `\n`, CR as `\r`, `,` as `\,`, and any other control character as
  `\u{XXXX}`, so one entry is always one line. `list` never prints values
  and never opens an approval, chooser or confirm dialog (it can need
  pairing and unlock, like every CLI request); unapproved vaults are not
  shown. If a later page
  fails (§9.3), `list` exits non-zero and its output is incomplete.
- `p2pass generate [options]` prints a password made by the desktop
  generator, with the same options (length, charsets, passphrase mode). It
  needs no vault access and is the one CLI request that works while the
  desktop is locked.

**Reference grammar** (folders are not part of a reference). Designer's
calls:

- A reference is `p2pass://` followed by exactly three components separated
  by `/`: vault, entry, field. The CLI uses its own parser, not a URL parser:
  no host rules, no case folding, no `.`/`..` handling. A component may not
  be empty and may not contain `?` or `#`; more or fewer than three
  components is a usage error.
- The split happens before decoding. Each raw component is then
  percent-decoded exactly once into UTF-8; a bad escape, invalid UTF-8 or a
  NUL is a usage error. So a `/` in a title is `%2F`, and a literal `%2F` in
  a title is `%252F`.
- A raw vault or entry component that starts with `@` is an ID: `@`
  followed by the lowercase hex of the `vault_id` (64 characters) or
  `entry_id` (32 characters). Any other component is a name; a name that
  starts with `@` is written `%40...`. The field component is always a name.
  The CLI sends each component tagged as `Name` or `Id` (§9.3).
- Names match exactly (case-sensitive, after decoding) against vault names,
  entry titles and field names.
- Readable fields: every field of a `Secret`, and `username`, `password` and
  `totp` (the current code, computed by core) of a Login; `totp` of a Login
  without a TOTP secret is `NotFound`. All other kinds are `NotReadable`,
  including SshKey private keys (the ssh-agent covers them, §10) and Passkey
  keys.

**Secret reads that wait** (`Read` from the CLI and `CopySecretField` from
the popup share this contract; `List` uses steps 1 and 2 and checks token,
ACL and lock again for each page):

1. **Authenticate.** A token of the wrong kind is refused before any lookup
   or prompt. For the CLI: no token in the Keychain, or `Unpaired` → the
   recovery under "Client identity" below.
2. **Unlock.** A browser request on a locked desktop gets `Locked` at once
   (§9.6). A CLI request waits: the desktop holds it and shows its unlock
   prompt (Touch ID or password).
3. **Resolve the vault, then check approval** (CLI `Read` only; a popup
   request names an `entry_id` and must be in an approved vault, otherwise
   `Denied`). The vault component is matched against all vaults on the
   device. Nothing about an unapproved vault — its ID, its entries, or
   whether a name matches more than one — is returned before the user
   grants access.
   - No vault matches → `NotFound`, with no dialog.
   - Exactly one match and it is approved → continue.
   - More than one match, all approved → `Ambiguous{ids}` (approved vault
     IDs only).
   - At least one match is unapproved → desktop dialog. For one match: "p2pass
     CLI wants access to vault *name*". For several: a chooser that shows,
     for each matching vault, its name, the first 8 hex characters of its
     ID, and its member device names (Settings → Devices), so vaults with
     the same name can be told apart; the user picks one or denies. Allow
     adds the picked vault to the client's ACL; there are no further
     prompts per call for that vault. Deny or timeout → `Denied`. The
     chooser opens again on each read while any vault that matches the name
     is unapproved; when all are approved, the result is `Ambiguous`. After
     a chooser, the CLI prints `hint: use p2pass://@<vault_id>/...` on
     stderr (never on stdout).
   A caller can learn that a name matches some vault only by causing a
   dialog the user sees.
4. **Resolve entry and field** inside the one approved vault: `NotFound`,
   `Ambiguous{ids}` (entry IDs, among non-deleted entries), or
   `NotReadable`. These errors are returned only after step 3.
5. **Confirm.** A `Secret` with `confirm_on_use` opens a confirm dialog for
   this read ("p2pass CLI wants to read *field* of *title*", or "Chrome
   (*profile*) wants to copy …"). Deny or timeout → `Denied`.
6. **Revalidate, then answer.** The request is bound to
   `(connection, request_id, client_id, vault_id, entry_id, field)` and to
   the entry version resolved in step 4. Immediately before the value is
   sent, the desktop checks again: the token is still valid, the vault is
   still in the client's ACL and on the device, the desktop is unlocked, and
   the entry's current version is still the bound one. A name is never
   resolved again after a dialog. If the entry changed while a dialog was
   open → `Changed` (run the command, or copy, again). Revoking the client,
   removing the vault from its ACL, or leaving the vault cancels its pending
   requests and closes their dialogs (`Unpaired` or `Denied`); a lock (§7)
   cancels them with `Locked`.

**Client identity** (designer's calls):

- One CLI client per macOS user account: every `p2pass` install and
  invocation shares one Keychain item, which holds the `client_id` and
  token. It is a generic password (service `p2pass-cli`, account `default`)
  in the user's **file-based login keychain**, not the data-protection
  keychain: a bare command-line binary cannot carry the
  `keychain-access-groups` entitlement that the data-protection keychain
  needs. File-based items never sync to iCloud Keychain. The item's access
  list trusts the CLI's designated code requirement, so another program
  that reads it gets a macOS prompt, and an update signed with the same
  Developer ID keeps access. `kSecUseDataProtectionKeychain`,
  `kSecAttrAccessible` and access groups are not used.
- Every Keychain change runs under one exclusive file lock
  (`$HOME/Library/Application Support/p2pass/cli-pair.lock`), as one
  transaction:
  - **No item**: take the lock, read the item again; if another invocation
    stored one meanwhile, use it. Otherwise pair, store, release.
  - **`Unpaired` for token T**: take the lock, read the item again. If it
    now holds a different token, release and retry the request once with
    it. If it still holds T, delete it, pair, store the new token, release,
    and retry once. So a late `Unpaired` for an old token never deletes a
    newer one.
  - At most one recovery per invocation: a second `Unpaired` exits `1`. A
    declined pairing exits `3`. If the Keychain is not accessible, the CLI
    exits `1`.
- The label is "p2pass CLI"; the pairing dialog shows the label and what is
  granted: "can ask for access to vaults; reads need your approval per
  vault".

**Dialogs, limits and deadlines** (designer's calls, enforced by the
desktop, not only by the CLI):

- Pairing, approval, chooser and confirm dialogs each belong to exactly one
  request on one connection. The desktop shows one of them at a time and
  queues the others.
- The unlock prompt is the exception: it is one UI task with a set of
  waiting CLI requests. A cancelled or expired request leaves the set; the
  prompt closes when the set is empty. Unlock ends the wait for all of them.
- Each request has one budget of 60 seconds, measured by the desktop from the
  moment it receives the request, for all steps that wait for the user.
  Expiry while waiting for unlock → `Locked`. Expiry while a dialog for the
  request is open or queued → `Denied`; an open dialog closes as declined,
  a queued one is removed.
- At most one pairing dialog is open or queued at a time; a second `Pair`
  gets `Busy`. Each client can have at most 8 requests waiting for the
  user; more get `Busy`. After a declined pairing, the desktop answers
  `Busy` to every CLI `Pair` for 30 seconds.
- If the connection closes, or the client sends `Cancel{target_request_id}`
  (§9.3), the desktop cancels the request and closes or removes its dialog.
  A late click on a cancelled dialog has no effect: no value is sent, no ACL
  entry is added, no token is minted. The extension background sends
  `Cancel` for a popup's pending requests when the popup closes, because
  the native connection stays open.
- If the socket does not answer, the CLI starts the desktop app by its
  bundle id (LaunchServices), as the native host does, and waits at most 60
  seconds for the socket. The CLI waits at most 65 seconds for an answer to
  a sent request, then sends `Cancel` and exits `1`.
- The answer is the commit point: once the desktop has written the value to
  the socket, a later lock or revoke cannot recall it (from the CLI, a
  socket buffer, or the consumer of stdout). Before that point, every
  cancellation rule above applies.

Amended 2026-11-20 (browser extension final review, R22): the native host does not start the app
by its bundle id; it starts the `.app` bundle that holds it (`open -g <bundle>`), because a start
by bundle id can start a development bundle against the real data directory, where a newer schema
migrates the database one way. "As the native host does" above no longer holds; how the CLI finds
the app is for phase 2 to decide.

**Exit codes** (designer's call): `0` success · `1` desktop unreachable or
no answer within 65 s, server check failed, Keychain not accessible, a
second `Unpaired`, `Busy`, protocol error (including bad base64), or failed
stdout write · `2` usage or reference error (`NotFound`, `Ambiguous`,
`NotReadable`, bad reference, bytes to a terminal) · `3` `Denied` or
`Changed` (including a dialog timeout and a declined pairing) · `4` `Locked`
(unlock timeout or lock during the request). Errors go to stderr; stdout
gets only the value.

**Names or IDs** (designer's call): both are valid in a reference, and the
examples use names because they are readable. The user docs recommend an
`@<id>` reference (shown by `list`) for configuration that must keep working
after a rename or when a second item gets the same name. A `Changed` or
`Locked` result is never retried by the CLI; the calling tool decides.

**Examples** (also in the user docs):

```sh
# sops: age identity from a Secret entry "sops-age" with a text field "key"
export SOPS_AGE_KEY_CMD="p2pass read p2pass://Dev/sops-age/key"
```

AWS `credential_process` (`~/.aws/config`:
`credential_process = /path/to/p2pass-aws-prod`). The recommended form keeps
the whole credential JSON in one `Text` field, so one read gives one
consistent version (two separate reads can see two versions of the entry if
it changes between them) and temporary credentials with `SessionToken` and
`Expiration` fit too:

```sh
#!/bin/sh
# field "credential_process" holds: {"Version":1,"AccessKeyId":"...","SecretAccessKey":"..."}
exec p2pass read 'p2pass://Dev/aws-prod/credential_process'
```

With two separate fields, each read is checked before any JSON is printed,
so a failed read makes the wrapper fail instead of printing empty keys:

```sh
#!/bin/sh
access_key_id=$(p2pass read 'p2pass://Dev/aws-prod/access_key_id') || exit "$?"
secret_access_key=$(p2pass read 'p2pass://Dev/aws-prod/secret_access_key') || exit "$?"
printf '{"Version":1,"AccessKeyId":"%s","SecretAccessKey":"%s"}' \
  "$access_key_id" "$secret_access_key"
```

The second form needs no JSON escaping only because AWS key values contain
only letters, digits, `+` and `/`; p2pass does not check that, so the values
must be pasted correctly. There is no AWS-specific command (ADR 0024).

**Not in this version**: write commands, vault administration (create,
invite, join, lock), a standalone/headless CLI, an MCP server,
`inject`/`run` templating, an AWS command, attachments.

## 10. Later phases (designed for, not built in v1)

- **Phase 3 — iOS**: Slint iOS app (Slint iOS is a tech preview; shares
  `.slint` components with desktop, phone layout list→detail; folders on the
  vault screen). **Before the iOS app work starts**, VoiceOver on iOS must
  pass on a Slint build (ADR 0025 gate, not tested yet); if it fails and
  cannot be fixed upstream, a SwiftUI shell over `crates/ffi` replaces the
  Slint iOS app. The iOS app is tested by hand for touch navigation,
  scrolling, keyboard avoidance and a Face ID match (§12). Plus a Swift
  `ASCredentialProviderViewController` extension (passwords + passkeys) linking `crates/ffi` as an XCFramework (a
  second target in the same Xcode project; it does not link Slint or Skia).
  SQLite file in an App Group container; local key in a shared Keychain access group, biometric-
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
  device — ADR 0023), the standalone (headless) binary is built as the
  backup node (phase 1.5, ADR 0026; `p2pass-headless`, no `read`); still later: `read` on the node
  (a second place where secrets are readable), the TPM / `systemd-creds` key store,
  `status --require DEVICE`, a macOS build of the node, `.deb` packages, CLI write
  commands and `inject`/`run` templating.


Amended 2026-11-19 (browser extension design §4.3): a later log compaction must keep the previous
password of a Login (the password of the newest older version that differs from the current one,
and the time of the version that changed it), which the desktop shows in the Login detail (§8).
This is one value, not the history UI, which stays a non-goal.

## 11. Repository layout

```
Cargo.toml              # workspace
LICENSE                 # GNU GPL version 3 text; p2pass is GPL-3.0-or-later (ADR 0025)
crates/core/            # p2pass-core: model, crypto, log, index, sync, Transport trait
crates/net-iroh/        # Transport impl on iroh
crates/ffi/             # uniffi bindings (phase 3)
apps/desktop/           # Slint + Rust desktop app
apps/headless/          # `p2pass-headless` backup node for Linux (phase 1.5, ADR 0026)
apps/mobile/            # Slint iOS app, XcodeGen project (phase 3)
apps/extension/         # Chrome MV3 (TypeScript, Vite)
apps/native-host/       # Native Messaging shim
apps/cli/               # `p2pass` read-only CLI (phase 2)
docs/
```


Amended 2026-11-19 (browser extension design §9): `apps/extension/` is Chrome MV3 in TypeScript
bundled with esbuild, not Vite.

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
  between each step, restart, assert state); index rebuild generations;
  (2026-11-01) parallel-edit detection and the lost-version warning, forked
  author on a `record_hash` mismatch, the own-author rule after a restore,
  `UnknownVaultKey` quarantine, the 5-minute re-check, and convergence by
  backfill alone when the sender skips the checkpoint.
- **net-iroh**: integration tests — two endpoints on localhost: create +
  invite + join + sync with the relay disabled; SAS derivation matches on both
  ends; and, with a local iroh relay running and direct paths blocked
  (firewalled UDP), `DirectOnly` refuses to sync and `AllowRelay` syncs — the
  relay's traffic log shows only ciphertext frames. Path-change during a
  session under `DirectOnly` closes the stream. (2026-11-01) The remote-input
  caps (2 relay URLs, 8 direct addresses, 4 in-flight inbound connections per
  source) hold.
- **desktop**: Rust-level tests of the UI-facing API against a temp SQLite,
  plus `Window::take_snapshot()` screenshot tests; manual checklist for
  Touch ID (including cancel), reboot invalidation, QR scan, join-confirm
  (including the disconnect-after-admit message), auto-lock, IME input
  (Ukrainian and Japanese: composition text inline, candidate window near
  the field), typing / paste / selection / the reveal button in the
  password field, and a VoiceOver smoke test (ADR 0025 gate items moved
  here); (2026-11-01) Local Network permission allowed and denied on the
  signed app (on macOS before 27.2 the permission cannot be reset, so test
  "denied" on a second macOS user account or in a VM), and a migration or
  restore of the device key to a second user account or a VM.
- **iOS app** (phase 3): before the work starts, VoiceOver on iOS (ADR 0025
  gate); manual checklist for touch navigation, scrolling, keyboard
  avoidance, Face ID match, and the desktop text-input items above.
- **extension**: Playwright against a fixture site (login form in top frame
  and cross-origin iframe, TOTP, WebAuthn virtual authenticator), using a mock
  native host; tests that a credential listed for `a.example` is refused for
  `b.example`, that a fill is dropped after navigation, and that an RP ID
  outside the origin is refused.
- **cli**: integration tests run the `p2pass` binary against a test desktop
  socket server over a temp SQLite:
  - authorization: an unapproved vault opens the approval dialog (allow →
    value, deny → exit `3`) and a second read does not prompt;
    `confirm_on_use` opens the confirm dialog on each CLI read and on each
    popup `CopySecretField`, also when the browser token is sent directly to
    the socket; a CLI token is refused for `ListMatching` / `GetCredential`
    / `PopupSearch`, and a browser token is refused for `Read` / `List`;
  - no leaks: a name that matches no vault gives `NotFound` with no dialog;
    a name that matches two unapproved vaults, or one approved and one
    unapproved vault, opens the chooser and returns no IDs before allow;
    entry and field errors in an unapproved vault are never returned;
  - lifecycle: revoking the client, removing the vault from its ACL,
    leaving the vault, or locking while a confirm dialog is open sends no
    value; an entry edit during the dialog gives `Changed`; killing the CLI
    during an approval dialog closes it, and a late allow adds no ACL entry;
    with no unlock the desktop answers `Locked` after 60 s (exit `4`), also
    for a raw socket client that never times out itself;
  - references: an ambiguous vault name or entry title exits `2` and prints
    approved IDs only, and the `@<id>` reference then resolves; a title that
    starts with `@` resolves as `%40...`; bad escapes, invalid UTF-8, NUL,
    empty, extra or missing components exit `2`; `read` of an SshKey or
    Passkey is `NotReadable`;
  - output: a `Text` value is printed byte-exact with no added newline; a
    `Bytes` value to a terminal is refused; `list` prints no values and no
    unapproved vaults, escapes tab, newline and control characters in names,
    and pages correctly through a list larger than 1 MiB;
  - client identity and limits: two concurrent first-use invocations open
    one pairing dialog; a revoked token leads to one new pairing; a late
    `Unpaired` for an old token does not delete a newer stored token; a
    second `Unpaired` exits `1`; a 9th waiting request and a second `Pair`
    get `Busy`; a server that does not match the desktop's code requirement
    gets no token; a request without a valid token never opens the unlock
    prompt; on a signed macOS build the Keychain item survives an update of
    the CLI;
  - dialogs: two requests wait for unlock and one is cancelled → the prompt
    stays for the other; a queued confirm that expires gives `Denied`;
    `Cancel` for an unknown target is ignored; a popup `CopySecretField`
    that waits for confirm gives `Changed` after an entry edit, nothing
    after its vault is unticked, and is cancelled when the popup closes;
  - limits: `PopupSearch` with long titles returns `truncated` within 1 MiB;
    a `List` item with maximum-length names and control characters fits one
    page; a name over its limit is refused by the editor and quarantined at
    ingest;
  - examples: both AWS wrappers exit non-zero and print nothing when a read
    is denied or locked; sops decrypts with `SOPS_AGE_KEY_CMD`.
  core unit tests cover `Secret` schema validation (duplicate or empty field
  name → quarantine) and the record limit at exactly 65,536 bytes (accepted)
  and 65,537 bytes (refused), with a `Records` frame of two 40 KiB records
  accepted.
- CI: `cargo test --workspace`, `cargo clippy -D warnings`, extension unit +
  Playwright, on macOS runners.

## 13. Phases

| Phase | Deliverable | Done when |
|---|---|---|
| 1 | core + net-iroh + macOS desktop | Two Macs create/join a vault via QR with SAS, CRUD all entry kinds (incl. `Secret` with text and bytes fields), sync over internet (direct) and LAN, correct pause + opt-in on relay-only paths, lock/unlock with Touch ID |
| 1.5 | headless backup node (ADR 0026) | The automated tests are green, `scripts/check.sh` passes, and the manual checks H1–H9 of `docs/testing/headless-manual.md` pass on a Debian host and a Mac: install with a 0700 data directory, join by paste with the SAS check, sync with `status` exit 0, stale-backup detection, the restore drill with the original laptop off ("admitted, synced"), reboot, no secrets in logs or argv, an interrupted session leaves the node locked, a relayed join and restore |
| 2 | Chrome extension + native host + CLI + connected-app ACL | Autofill, save-on-submit, popup search/copy, TOTP, passkeys with OS fallback, per-client vault access, origin binding and CLI tests green; sops decrypts with `SOPS_AGE_KEY_CMD` and the AWS CLI authenticates with the `credential_process` wrapper (§9.7) |
| 3 | iOS app + AutoFill/passkey extension | Phone joins a vault via QR, autofills in Safari/apps |
| 4 | ssh-agent | `ssh` uses a key from a vault with optional confirm |

Each phase gets its own implementation plan.


Amended 2026-11-19 (browser extension design §1): phase 2 splits. **Phase 2a** (the design above,
built 2026-11-19/20): the extension with pairing, popup fill, save and update on submit and popup
search, the native host, the `clients` table (schema version 2) and Settings → Connected apps; it is
done when the automated tests and `scripts/check.sh` pass and the manual run X1–X12 of
`docs/testing/extension-manual.md` passes on the user's Mac. **Phase 2b**: the in-page list, TOTP,
passkeys, copy from the popup (`CopySecretField`), the generator in the popup, and the CLI (§9.7).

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
- 2026-10-31: Codex review of the `Secret`/CLI change applied:
  `confirm_on_use` also covers popup copies (no unverifiable popup
  exception); vault approval before any entry lookup, with a chooser
  instead of returning unapproved IDs; pending requests bound to one entry
  version and revalidated before the answer; desktop-enforced 60 s budget,
  `request_id` and `Cancel`; paged `List`; checked AWS wrappers plus a
  one-field variant; strict reference grammar with `@<hex>` IDs; escaped
  `list` output with IDs; record size vs frame size; `PopupSearch` message.
- 2026-10-31: open questions of that review settled (designer's calls): one
  shared Keychain item per user with a pairing file lock; dialog queue and
  `Busy` limits; server code-signature check before the token is sent;
  names stay valid, `@<id>` recommended for durable config; `confirm_on_use`
  stays under whole-entry LWW; strict `Secret` validator; answer is the
  commit point.
- 2026-10-31: second Codex review applied: one waiting-read contract for
  CLI `Read` and popup `CopySecretField`; `request_id` on all connected-app
  messages and `Cancel{target_request_id}`; file-based login keychain item;
  stale-`Unpaired` recovery under the lock; name limits and a byte-bounded
  `PopupSearch`; shared unlock prompt with a waiter set and queued-dialog
  expiry; chooser shows ID prefixes and member devices; tagged reference
  selectors; server check by audit token and full code requirement; exit
  codes for the 65 s timeout and a second `Unpaired`.
- 2026-10-31: Slint replaces React + Tauri 2 for the desktop and iOS apps
  (ADR 0025, supersedes ADR 0018), after a Slint prototype on macOS and the
  iOS simulator: §2 (Frontend, Design), §3, §8, §9.4, §10, §11, §12. The
  extension popup stays React + TypeScript; `packages/ui` is dropped.
- 2026-10-31: p2pass is GPL-3.0-or-later (`LICENSE` with the GPLv3 text;
  ADR 0025). ADR 0025 gate results: macOS VoiceOver pass, iOS VoiceOver not
  tested (now required before phase-3 iOS app work), the other gate checks
  not run and moved to the test checklists: §10, §11, §12.
- 2026-11-01: comparison with Anytype any-sync. Adopted: `vault_key_gen` in
  every record header (§4.4, from `readKeyId`); `base` in every record header
  with parallel-edit detection and a lost-version warning (§4.4, ADR 0004);
  forked-author detection with `record_hash`, the own-author rule after a
  restore, and the keychain class for device keys (§4.1, §4.5, §5, ADR 0012);
  a periodic `VersionVector` re-check (§5); an optional checkpoint for the
  sender and the phase-3 note on `Storage` members (§4.2, §5); the macOS
  Local Network permission (§3.1, §8); limits on remote input (§3.1); notes
  for the revocation design (ADR 0008). Not adopted: the hash-range diff
  `ldiff` (the per-author version vector is exact, one number per device),
  consensus and coordinator nodes (they need servers; ADR 0001, 0002), and a
  per-object DAG with a CRDT (ADR 0004 reasons still hold; `base` gives the
  detection part).
- 2026-11-02: phase-1B execution, SQ38–SQ44 decided (the user delegated the
  choice): §4.1, §5 (steps 1, 2, 4, 5, 6, 8, the forked-author and own-author
  paragraphs), ADR 0012.
  - SQ38: the biometric cache item is deleted after the new generation is
    committed (§4.1 now follows §7).
  - SQ39: relay refusal is `Hello { vaults: [] }`; the dialer shows `Paused`;
    revisit with ADR 0008 member removal.
  - SQ40: changed; a forked author's records below the fork `seq` are
    exchanged (common prefix), the records at or above it are refused. Added
    with it (not in the decision): a side that does not know of the fork skips
    an author the peer's `Done` omits, if it holds no more of it than the
    peer's vector offered.
  - SQ41: a `Forked` for a non-member or a `seq` outside 1..=`i64::MAX` is a
    protocol error; proof-carrying `Forked` waits for ADR 0008.
  - SQ42: the checkpoint goes to a peer whose marks sum to at most 1.
  - SQ43: the own-author write block ends when the peer's `Done` passes the
    claim check; frame waits at most 30 s; an over-claiming re-check vector is
    a protocol error.
  - SQ44: `Members` is sent again on a member-set change and before every
    re-check `VersionVector`; a member change emits `VaultsChanged`.
