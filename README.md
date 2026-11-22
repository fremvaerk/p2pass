# p2pass

A peer-to-peer password manager. Each vault is replicated directly between the owner's devices;
no server holds vault data.

**Status: in development, not released.** There are no release builds and no security audit. The
macOS desktop app, a headless Linux backup node and a Chrome extension are built and tested by their
automated suites; their manual acceptance runs (`docs/testing/`) are still open.

## How it works

- **Vaults and keys.** Each vault has its own random key, wrapped on each device by a key derived
  from that device's master password (Argon2id). Entry kinds: Login, SSH key, Card, Identity,
  Passkey and Secret.
- **Sync.** Every device is a full replica. Devices connect with [iroh](https://www.iroh.computer/):
  mDNS on the LAN, hole punching across the internet. Sync uses direct connections only; a vault
  can opt in to relayed sync (still end-to-end encrypted). Conflicts resolve per entry,
  last writer wins on a hybrid logical clock.
- **Pairing.** A vault is shared to a new device with a single-use invite (QR code or text) and a
  short authentication string that the inviting device confirms.
- **Browser.** The Chrome extension is a thin client of the desktop app over native messaging: it
  stores only a pairing token, and the desktop app checks each request against the browser's
  allowed vaults and the page's origin.

The full design is in [`docs/superpowers/specs/2026-08-23-p2pass-design.md`](docs/superpowers/specs/2026-08-23-p2pass-design.md),
and every decision has an architecture decision record in [`docs/adr/`](docs/adr/README.md).

## Repository

| Path | What it is |
|---|---|
| `crates/core` | The core library: data model, encryption, record log and index, sync, pairing. |
| `crates/net-iroh` | The iroh transport for the core. |
| `apps/desktop` | The macOS desktop app (Slint), with the server for the browser extension. |
| `apps/native-host` | The native messaging host that Chrome starts; it connects to the desktop app. |
| `apps/headless` | A backup node for a Linux server: a full vault member with a file key store. |
| `apps/extension` | The Chrome extension (Manifest V3, TypeScript). See its [README](apps/extension/README.md). |
| `docs` | The design, the ADRs, the plans and the manual test procedures. |

## Build and test

Requirements: the Rust toolchain of `rust-toolchain.toml` (installed by `rustup`), and Node.js with
built-in TypeScript type stripping (Node 22.18 or later) for the extension. The desktop app builds
on macOS only.

```sh
scripts/check.sh
```

runs formatting, Clippy and every Rust test, then the extension's type check, unit tests, build
and end-to-end tests (Playwright; install its browser once with
`cd apps/extension && npx playwright install chromium`).

The desktop app bundle comes from `apps/desktop/bundle/make-app.sh`. A signed build (needed for the
Keychain and Touch ID) needs an Apple development identity and a provisioning profile; see
`docs/testing/desktop-manual.md`.

## License

GPL-3.0-or-later. See [`LICENSE`](LICENSE).
