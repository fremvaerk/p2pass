# p2pass — Design Spec

Date: 2026-08-23
Status: approved design, pre-implementation
Source brief: `docs/project.md`

## 1. Goal

A peer-to-peer password manager. A user owns one or more **vaults**; each vault
is replicated directly between the user's devices with no server holding data.
Desktop (macOS first), mobile (iOS first), and a Chrome extension that is a thin
client of the desktop app.

Non-goals for v1: sharing vaults with other people, device revocation / key
rotation, import from other managers, secure notes, entry history UI,
Linux/Windows/Android builds, self-hosted relay tooling. All of these are
designed-for (the data model and abstractions leave room) but not built.

## 2. Decisions (from the grilling session)

| Topic | Decision |
|---|---|
| Sync model | Fully symmetric p2p; every device is a full replica. No hosted data store. |
| Reachability | Sync from anywhere on the internet. |
| Networking | **iroh**. Relay/DHT used only for discovery and hole-punch signaling; application data is never sent over a relay (connection fails rather than degrades). mDNS on LAN. Relays are open-source and self-hostable; documented as untrusted rendezvous infrastructure. |
| p2p swappability | Core depends on a `Transport` trait; iroh lives in its own crate. |
| Conflicts | Per-entry last-writer-wins on a hybrid logical clock (HLC), so newest wall-clock edit wins with deterministic tiebreakers. No user-facing conflict UI. |
| Vault scope | Single user, many devices. A vault is the unit of pairing — each vault is its own peer group. No global "my devices" concept. |
| Keys | Per-vault random symmetric key; wrapped on each device by a local key derived from that device's master password (Argon2id). Master password may differ per device. |
| Pairing | Per-vault invite as QR or string. Single-use, 10-minute expiry by local timer, burned on any failure. Vault key is sent only after the joiner proves the secret and the inviter **confirms a short authentication string (SAS) in a dialog** — so even a photographed/leaked invite cannot admit an attacker unnoticed. |
| Revocation | Out of scope for v1. Signed member list exists from day one so rotation can be added. |
| Locked sync | Yes — sync continues while locked; records are stored encrypted and indexed on unlock. |
| Biometrics | Release an OS-secure-storage-cached copy of the local key (Touch ID / Face ID / Keystore). Password required after reboot or repeated biometric failure. |
| Extension | Chrome MV3, thin client over Native Messaging. Desktop holds all keys and enforces a per-browser vault ACL. Extension never persists secrets. |
| Extension scope | Autofill, save-on-submit, popup search/copy, TOTP, passkeys (WebAuthn interception with "use browser/OS instead" fallback). |
| Entry types | Login, SshKey, Card, Identity, Passkey. |
| Extras | Password generator. |
| ssh-agent | Desktop app acts as an ssh-agent over a unix socket; keys never written to disk unencrypted. Phase 4. |
| iOS autofill | Native Swift Credential Provider extension linking the Rust core via uniffi; shared App Group + Keychain group. Phase 3. |
| Storage | Append-only encrypted record log + SQLite index (rusqlite). Log is source of truth; index is rebuildable. |
| Frontend | React + TypeScript + Tailwind inside Tauri 2. |
| Design | 1Password-like: polished, native-feeling, light and dark following the OS. |
| First usable milestone | Core + macOS app + Chrome extension. iOS after. |

### Why "no relays" is defined the way it is

Hole-punching between two NATed devices always requires a third party for
signaling (both sides must learn each other's public address and send
simultaneously). Pearpass/Hyperswarm uses DHT nodes for that role; iroh uses
relay servers (and optionally the Mainline DHT for address lookup). Neither
approach lets two devices behind home/CGNAT NATs connect with *zero* third
parties. The requirement is therefore interpreted as: **no third party ever
sees vault data**, and the rendezvous infrastructure must be open and
self-hostable. A strict "no relay" mode (`RelayMode::Disabled`: LAN, public
IP, or UPnP/NAT-PMP only) is a configuration option, not the default.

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
        ▲
 apps/extension (Chrome MV3, TypeScript) — thin client
```

Rules:

- Everything security-relevant lives in `core`. UIs call a narrow API
  (`vault.list()`, `entry.save()`, `invite.create()`, `invite.accept()`,
  `unlock(password)`, `lock()`) and never see keys or ciphertext.
- `core` has no UI, Tauri, or iroh dependency. It is unit-testable with an
  in-memory `Transport`.
- Keep it simple: no plugin systems, no generic event buses, no abstractions
  beyond `Transport` and the entry-type enum.

### 3.1 `Transport` trait (crates/core)

```rust
pub trait Transport: Send + Sync {
    /// Stable identity of this device; also the signing key id used in records.
    fn local_peer_id(&self) -> PeerId;
    /// Make this device discoverable for `topic` and learn peers announcing it.
    async fn join_topic(&self, topic: Topic) -> Result<()>;
    async fn leave_topic(&self, topic: Topic) -> Result<()>;
    /// Open a bidirectional, authenticated, encrypted stream to a peer.
    async fn connect(&self, peer: PeerId, addr_hint: Option<AddrHint>) -> Result<Box<dyn Stream>>;
    /// Next inbound stream (peer identity is verified by the transport).
    async fn accept(&self) -> Result<(PeerId, Box<dyn Stream>)>;
    /// Discovery events: peer seen for topic.
    fn events(&self) -> impl futures::Stream<Item = TransportEvent>;
}
```

`Topic = HMAC(topic_key, "p2pass/topic/v1")` where `topic_key` is a subkey
derived from the vault key. Rendezvous infrastructure never learns the vault
id, and — because the topic requires the vault key — non-members cannot even
test a guessed vault id against the DHT/relay. A joiner computes the topic
only after receiving the vault key; the invite's address hints cover discovery
during the join itself. `PeerId` is the device's Ed25519 public key; iroh's
endpoint id is the same key, so transport authentication and record signatures
share one identity.

`net-iroh` configuration: mDNS discovery on; DNS/pkarr + relay discovery on;
relay mode = signaling only (path selection rejects relayed data paths);
QUIC ALPN `p2pass/sync/1`.

## 4. Data model

### 4.1 Identity and keys

- **Device key**: Ed25519 keypair generated on first run, stored in the OS
  keychain, accessible while the app is locked (needed for sync).
- **Local key**: 32 bytes = Argon2id(master password, per-device salt).
  Parameters: m=64 MiB, t=3, p=4 (tunable, stored next to the salt).
- **Vault key**: 32 random bytes per vault. Stored on each member device
  wrapped with the local key (XChaCha20-Poly1305, AAD = vault_id).
- **Biometric cache**: the local key, stored in Keychain/Secure Enclave
  (macOS/iOS) gated by biometrics. Invalidated on reboot, on 5 failed attempts,
  on master-password change.

### 4.2 Vault

```
Vault {
  vault_id:   [u8; 32]   random
  name:       String     (stored inside an encrypted record, not plaintext)
  created_by: PeerId
}
Member record (signed by an existing member):
  { vault_id, member: PeerId, role: Full | Storage, added_by: PeerId, hlc, sig }
```

The member list is the set of all valid member records. v1 never removes
members; the record type exists so rotation/revocation can be added without a
format change. `role` is reserved: v1 only ever creates `Full` members. A
`Storage` member (deferred) is a device whose key is in the roster but which
never receives the vault key — it replicates and forwards signed ciphertext it
cannot read (a "blind peer" in PearPass terms, e.g. an always-on home server),
solving the "both devices must be online at once" gap without trusting anyone
with secrets.

### 4.3 Entries

```
Entry {
  entry_id: [u8;16]
  kind:     Login | SshKey | Card | Identity | Passkey
  fields:   per-kind struct (serde JSON inside the ciphertext)
  created_at, updated_at: u64 (unix ms, informational only)
  deleted:  bool   (tombstone)
}
Login    { title, username, password, urls: Vec<String>, totp_secret: Option<String>, notes }
SshKey   { title, private_key_pem, public_key, comment, confirm_on_use: bool }
Card     { title, holder, number, expiry, cvv, notes }
Identity { title, name fields, address fields, phone, email, notes }
Passkey  { rp_id, rp_name, user_handle, user_name, credential_id, private_key (COSE), counter, created_at }
```

### 4.4 Records (the sync unit)

```
Record {
  vault_id:  [u8;32]
  entry_id:  [u8;16]
  version:   HLC (wall_ms: u64, counter: u16, author: PeerId)  // total order: wall_ms, counter, author bytes
  ciphertext: Vec<u8>  // XChaCha20-Poly1305(vault_key, nonce, Entry JSON); AAD = vault_id||entry_id||version
  sig:       Ed25519 signature by author over all fields above
}
```

- Records are immutable and append-only. A write stamps a **hybrid logical
  clock**: `wall_ms = max(now_ms, highest wall_ms seen for vault)`; `counter`
  increments when `wall_ms` did not advance, else resets to 0. This keeps
  "newest edit wins" true for users even across devices with skewed clocks or
  long-offline edit sprees (a pure Lamport counter can let an old offline edit
  beat a newer one).
- **Current state** of an entry = the record with the highest `version`.
  Older records are retained (history is free; UI for it is deferred).
- Tombstone semantics are explicit: a delete is a stamped record like any
  other; an edit stamped **after** a delete undeletes the entry, and stale
  copies on other devices can never resurrect a deleted entry.
- A record is accepted only if `author` is in the vault's member list (or is
  the member record that introduces the author, signed by an existing member).

### 4.5 On-disk storage (SQLite, one file per device)

| table | content | protection |
|---|---|---|
| `devices` | own device key id, salt, Argon2 params | plaintext (no secrets) |
| `wrapped_keys` | vault_id → vault key wrapped with local key | wrapped |
| `records` | all records for all vaults, ciphertext | encrypted by vault key |
| `members` | member records | signed, plaintext PeerIds |
| `peers` | known peer ids + last-seen addr hints per vault | plaintext (ids only) |
| `entry_index` | entry_id, kind, searchable fields (title, username, urls, rp_id) | encrypted with local key, rebuilt from `records` on unlock if missing/stale |
| `browsers` | browser id, token hash, allowed vault ids | token hashed |

Nothing secret is ever written to disk in plaintext. Deleting the SQLite file
= leaving all vaults on this device.

## 5. Sync protocol

1. On connect (either direction), both sides send, per shared vault, a
   **version vector**: `{ author PeerId → highest HLC seen }`.
2. Each side streams records the other is missing (by per-author HLC gaps),
   then member records the other lacks. **Checkpoint order**: the current
   (latest-per-entry) records and tombstones are sent first, so a freshly
   joined device has a usable vault within seconds; superseded historical
   records stream lazily afterwards.
3. Receiver verifies signature + membership, inserts into `records`; if
   unlocked, decrypts and updates `entry_index`; if locked, marks the index
   stale for that vault.
4. Local writes are pushed immediately to all currently connected peers of
   that vault.

Triggers: app start, unlock, network-change event from transport, discovery
event for a known peer, local write. There is no periodic full-sync loop; iroh
keepalives maintain connections.

Wire format: length-prefixed CBOR messages over one QUIC stream per vault.
Message types: `Hello{vaults: [topic]}`, `VersionVector`, `Records`,
`Members`, `Done`.

## 6. Creating, joining, and leaving vaults

**Create** — any device. Generates `vault_id`, `vault_key`, a self-signed
member record, wraps the key, joins the topic.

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
2. Joiner sends `JoinRequest { vault_id, proof = HMAC(secret, inviter_id || joiner_id) , device_name }`.
3. Inviter verifies the proof and burns the secret. Both sides derive a
   **short authentication string**: 6 decimal digits =
   `HKDF(secret || transport session secret, inviter_id || joiner_id, "p2pass/sas/v1")`.
   The joiner displays it; the inviter's **confirm dialog** shows it too:
   "*device_name* wants to join *vault name*. Code: **123 456** — does the
   joining device show the same code? Allow?" — with a 2-minute timeout.
   Decline → `JoinRejected`, connection closed. Binding the SAS to the
   transport session means an attacker who photographed the invite QR cannot
   pass unnoticed: their session would show a different code on the inviter's
   screen than on the victim's.
4. On allow, inviter creates a member record for the joiner and sends
   `JoinAccepted { member_record, vault_key sealed to joiner's device key (X25519 derived from Ed25519) }`.
5. Joiner wraps the vault key with its local key, stores the member record,
   and starts a normal sync.

A proof that doesn't verify, a burned secret, or an expired invite all yield
the same `JoinRejected` (no oracle).

**Leave** — delete wrapped key, records, and index rows for that vault locally;
leave the topic. Other devices are not informed in v1.

## 7. Unlock and lock

- **First run**: set master password → derive local key → create device key →
  offer biometric enrolment.
- **Unlock**: password → Argon2id → local key in memory → unwrap vault keys →
  rebuild stale index rows. Or: biometric → OS releases cached local key.
- **Lock**: zeroize local key and vault keys in memory; `entry_index` stays on
  disk (encrypted). Auto-lock after N minutes idle (default 15), on system
  sleep, and on explicit lock. Sync and the ssh-agent socket keep running;
  the agent refuses to sign while locked (and prompts for unlock).
- Changing the master password rewraps local `wrapped_keys` and re-encrypts
  the index; nothing is sent to peers.

## 8. Desktop app (apps/desktop)

Tauri 2, React 19, TypeScript, Tailwind. Tauri commands are a thin layer over
the core API; no business logic in TypeScript.

Layout: three panes — vaults & entry kinds · entry list · entry detail.
⌘K search across permitted vaults. Light/dark follow the OS. Native macOS
window chrome, system font, native-feeling controls.

Screens (phase 1):
- Onboarding (master password, Touch ID enrolment)
- Vault list, create vault, invite (QR + copyable string), join (scan QR via
  camera or paste string), leave vault
- Entry list + detail + edit for all five kinds, password generator
  (length, charsets, passphrase mode)
- Lock screen
- Settings → Browsers (phase 2): list of paired browsers, per-browser vault
  checkboxes, revoke browser
- Settings → Devices: per-vault read-only list of member devices
- Join-confirm dialog with SAS code (modal, can appear while app is in background → system
  notification brings it forward)

## 9. Chrome extension (apps/extension, apps/native-host)

- **native-host**: tiny Rust binary registered as the Native Messaging host.
  It forwards stdin/stdout frames to the desktop app over a unix socket
  (`$HOME/Library/Application Support/p2pass/ext.sock`); holds no state. If the
  app isn't running it launches it.
- **Pairing**: first connection from a browser profile → desktop shows
  "Chrome (profile name) wants to connect" → on allow, desktop mints a
  `browser_id` + random token; extension stores both in `chrome.storage.local`.
  Every subsequent message carries the token; the desktop looks up the ACL.
- **ACL**: `browsers.allowed_vaults`. Enforced in the desktop process; the
  extension never receives data from other vaults.
- **Messages** (extension → desktop, CBOR/JSON over native messaging):
  `ListMatching{origin}` → titles/usernames/entry ids ·
  `GetCredential{entry_id}` → one-shot secret ·
  `SaveCredential{origin, username, password, vault_id}` ·
  `Totp{entry_id}` → code + ttl ·
  `PasskeyCreate{...}` / `PasskeyGet{...}` → WebAuthn responses signed in core ·
  `GeneratePassword{options}`.
- **Components**: background service worker (owns the port, caches nothing
  secret); content script (form detection, fill, submit capture, WebAuthn
  interception); popup (React, shares components with desktop via a workspace
  package; state cleared on close).
- **Passkeys**: page-context script wraps `navigator.credentials.create/get`.
  p2pass prompt lists matching passkeys from permitted vaults and has a
  "Use browser/OS instead" button that calls the original implementation.
  Optional per-site "always use OS" preference.
- **Locked desktop**: extension shows "Unlock p2pass" and a button that
  focuses the desktop app.

## 10. Later phases (designed for, not built in v1)

- **Phase 3 — iOS**: Tauri mobile app (same React UI, responsive list→detail)
  plus a Swift `ASCredentialProviderViewController` extension (passwords +
  passkeys) linking `crates/ffi` as an XCFramework. SQLite file in an App
  Group container; local key in a shared Keychain access group, biometric-
  gated. The extension only reads; sync runs in the main app. Android mirrors
  this with the Autofill Framework and Keystore.
- **Phase 4 — ssh-agent**: desktop listens on `$HOME/.p2pass/agent.sock`,
  implements the ssh-agent protocol (list identities, sign). Signing uses the
  decrypted `SshKey` entry in memory; `confirm_on_use` shows a dialog.
  Settings shows the `export SSH_AUTH_SOCK=...` line.
- **Later**: device revocation + vault key rotation (new `KeyRotation` record
  type), Linux/Windows builds, import (Bitwarden JSON, 1PUX, CSV), secure
  notes, history UI, self-hosted relay guide, strict no-relay mode UI toggle,
  optional Nostr-based discovery backend (publish encrypted address hints as
  ephemeral events to a topic-derived room on free public Nostr relays — a
  second, self-hostable rendezvous network and a proof of the
  swappable-transport abstraction; prior art: Bramble), storage-only members
  ("blind peers", see §4.2 — prior art: PearPass), local log compaction
  (LWW permits pruning superseded records once all members have them; decide
  jointly with the history UI, which wants them kept).

## 11. Repository layout

```
Cargo.toml              # workspace
crates/core/            # p2pass-core: model, crypto, log, index, sync, Transport trait
crates/net-iroh/        # Transport impl on iroh
crates/ffi/             # uniffi bindings (phase 3)
apps/desktop/           # Tauri 2 + React
apps/extension/         # Chrome MV3 (TypeScript, Vite)
apps/native-host/       # Native Messaging shim
packages/ui/            # shared React components (desktop + extension popup)
docs/
```

## 12. Testing

- **core**: unit tests for crypto (known-answer vectors), record signing /
  verification, LWW merge (property-based: merge is commutative, associative,
  idempotent), version-vector exchange with an in-memory `Transport` and
  simulated partitions, lock/unlock zeroization, index rebuild.
- **net-iroh**: integration test — two endpoints on localhost, create + invite
  + join + sync, with the relay disabled.
- **desktop**: Tauri command tests against a temp SQLite; manual checklist for
  Touch ID, QR scan, join-confirm, auto-lock.
- **extension**: Playwright against a fixture site (login form, TOTP, WebAuthn
  virtual authenticator), using a mock native host.
- CI: `cargo test --workspace`, `cargo clippy -D warnings`, extension unit +
  Playwright, on macOS runners.

## 13. Phases

| Phase | Deliverable | Done when |
|---|---|---|
| 1 | core + net-iroh + macOS desktop | Two Macs create/join a vault via QR, CRUD all entry kinds, sync over internet and LAN, lock/unlock with Touch ID |
| 2 | Chrome extension + native host + browser ACL | Autofill, save-on-submit, popup search/copy, TOTP, passkeys with OS fallback, per-browser vault access |
| 3 | iOS app + AutoFill/passkey extension | Phone joins a vault via QR, autofills in Safari/apps |
| 4 | ssh-agent | `ssh` uses a key from a vault with optional confirm |

Each phase gets its own implementation plan.
