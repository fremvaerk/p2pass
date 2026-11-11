# Architecture Decision Records

One file per decision. Format: Status · Date · Context · Options considered ·
Decision · Consequences. The coherent end-to-end design lives in
`docs/superpowers/specs/2026-08-23-p2pass-design.md`; ADRs record *why* each
choice was made and what was rejected. A superseded ADR is never edited —
a new one is added and the old one's status updated.

| # | Decision |
|---|---|
| [0001](0001-symmetric-p2p-sync-model.md) | Fully symmetric p2p: every device is a full replica |
| [0002](0002-networking-iroh-relay-policy.md) | iroh for networking; relays for signaling only, relayed data as per-vault opt-in |
| [0003](0003-transport-abstraction.md) | `Transport`/`Stream` traits isolate the p2p library |
| [0004](0004-conflicts-per-entry-lww-hlc.md) | Per-entry last-writer-wins on a hybrid logical clock |
| [0005](0005-vault-is-the-pairing-unit.md) | Single user; a vault is the unit of pairing |
| [0006](0006-key-model-per-vault-key-per-device-wrap.md) | Per-vault random key, wrapped per device by an Argon2id local key |
| [0007](0007-pairing-one-time-invite-sas-confirm.md) | Per-vault one-time invite + SAS + inviter confirm dialog |
| [0008](0008-revocation-deferred-signed-roster.md) | Revocation deferred; signed member list with reserved `role` from day one |
| [0009](0009-sync-while-locked.md) | Sync continues while locked; `topic_key` lives in the keychain |
| [0010](0010-biometrics-release-cached-local-key.md) | Biometrics release an OS-gated cached local key |
| [0011](0011-storage-record-log-plus-sqlite-index.md) | Append-only encrypted record log + per-row-encrypted SQLite index |
| [0012](0012-sync-protocol-per-author-seq-checkpoint.md) | Per-author `seq` reconciliation, members first, checkpoint-first transfer |
| [0013](0013-extension-thin-client-native-messaging.md) | Chrome extension is a thin client over Native Messaging with origin binding |
| [0014](0014-browser-acl-pair-once-per-vault.md) | Browsers pair once; per-browser vault checkboxes (extended to CLI clients by 0024) |
| [0015](0015-passkeys-intercept-with-os-fallback.md) | Passkeys intercepted with "use browser/OS instead"; counter always 0 |
| [0016](0016-ios-autofill-native-extension-uniffi.md) | iOS autofill via a Swift extension sharing the Rust core |
| [0017](0017-ssh-agent-in-app.md) | Desktop app acts as an ssh-agent |
| [0018](0018-frontend-react-tauri.md) | React + TypeScript + Tailwind inside Tauri 2; 1Password-like design (superseded by 0025) |
| [0019](0019-phasing-and-v1-scope.md) | Phase order and v1 non-goals (incl. no export/backup) |
| [0020](0020-crypto-primitives-and-encoding.md) | Crypto primitives, separate X25519 key, canonical CBOR; no post-quantum in v1 |
| [0021](0021-topic-derived-from-vault-key.md) | Discovery topic derived from a vault-key subkey |
| [0022](0022-folders-one-level-per-vault.md) | Folders: one level per vault in v1, nesting in v2; the vault stays the only boundary |
| [0023](0023-secret-entry-kind.md) | `Secret` entry kind: named text or bytes fields in one record (phase 1) |
| [0024](0024-cli-desktop-companion.md) | Read-only CLI as a companion of the desktop app; pair once, approve each vault once (phase 2) |
| [0025](0025-ui-slint-no-web-engine.md) | Slint for the desktop and iOS apps, no web engine (supersedes 0018); extension popup stays React |
| [0026](0026-headless-backup-node.md) | Headless backup node: a full member on Linux with a file key store; relayed joins (phase 1.5) |
