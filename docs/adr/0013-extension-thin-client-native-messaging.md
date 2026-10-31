# 0013 — Chrome extension is a thin client over Native Messaging with origin binding

Status: accepted; the popup-only `PopupSearch` and `CopySecretField` messages carry no origin by design, and the socket is shared with the CLI (ADR 0023, 0024; spec §9.3) · Date: 2026-08-23, revised 2026-09-20 (origin binding)

## Context
The brief says the extension "can simply connect to the desktop app". A
browser cannot do UDP/QUIC p2p, has weak key storage, and cannot host an
ssh-agent — Bramble, which lives entirely in the browser, has to route
cross-network data through TURN.

## Options considered
1. **Thin client over Chrome Native Messaging**; a tiny shim forwards frames
   to the desktop app's unix socket; desktop holds all keys.
2. Thin client over a localhost WebSocket/HTTP port with a per-browser token.
   Easier to debug; must guard against other local processes.
3. Full peer via a WASM build of the core. Works without the desktop, but
   duplicates key storage and forces WebRTC + relayed data.
4. (After review) Origin handling: trust page-claimed origin vs **bind every
   credential request to the origin observed by the background worker from
   `chrome.runtime` sender metadata**, with registrable-domain matching and
   navigation invalidation.

## Decision
Options 1 + 4. Framing is Chrome's native-messaging format on both hops (no
translation in the shim). The extension persists exactly one item: its
authorization token.

## Consequences
- The extension holds no secrets at rest; lock on the desktop clears it.
- The local unix socket is the same trust boundary as the user's keychain;
  the pairing dialog is the only way to mint a token.
- Firefox/other browsers later need only their native-messaging manifest.
