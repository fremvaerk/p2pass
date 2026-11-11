# 0002 — iroh for networking; relays for signaling only, relayed data as per-vault opt-in

Status: accepted · Date: 2026-08-23, revised 2026-09-20, amended 2026-11-10 (relayed join)

## Context
Requirement: sync from anywhere on the internet, "preferably no relays", Rust
stack. Research established that hole-punching between two NATed devices
always needs a third party for signaling; Pearpass uses DHT nodes for this,
iroh uses relay servers. Hole-punching succeeds for roughly 90% of pairings;
the remainder (CGNAT, strict corporate NAT) can only be reached via a relay.

## Options considered
1. **iroh, relay used for signaling only; application data never relayed.**
   Rust-native, QUIC, mDNS + DNS/pkarr discovery, mobile-capable; relays are
   open-source and self-hostable.
2. **iroh with relay fully disabled** (DHT + mDNS + port mapping). Honest to
   the letter of "no relays", but works over the internet only when one side
   is reachable (public IP / UPnP).
3. **rust-libp2p** (Kademlia + DCUtR). Closest to Hyperswarm's model; heavier
   API, weaker mobile story, still involves third parties for the punch.
4. **Hyperswarm-compatible** (Pearpass' network). JavaScript-only; would mean
   embedding Bare/Node — conflicts with the Rust stack.
5. (Added after external review) For the ~10% where only a relayed path
   exists: strictly refuse, always relay, or per-vault opt-in.

## Decision
Option 1, with the strict rule as the default and a **per-vault opt-in
"Allow relayed sync (still end-to-end encrypted)"** toggle for peers that
are reachable only via relay. "No relays" is defined as: no third party ever
sees vault data, and rendezvous infrastructure must be open and self-hostable.
`RelayMode::Disabled` remains a configuration option.

## Consequences
- The `Transport` trait carries a `PathPolicy` and streams report their path;
  under `DirectOnly` a relayed path is treated as a disconnect.
- Sync UI must show "device X reachable only via relay — sync paused".
- iroh's public relays are free; self-hosting is documented later.
- A Nostr-based discovery backend (free public relays, ephemeral events —
  prior art: Bramble) is a possible later second rendezvous network.

## Amendment 2026-11-10 — a join may use a relay after consent on both sides
Part of ADR 0026 (the backup node), design §4.8. Until now every join needed a direct path (the
joiner always connected with `DirectOnly`). A restore from the backup node on a network without
a direct path needs a relayed join.

- The joiner connects `DirectOnly` first. If that fails with `RelayOnly` before any
  `JoinRequest` was sent, the join API returns `RelayConsentRequired`; the UI asks the joiner
  for consent and retries with `AllowRelay` and the same invite code. A `RelayOnly` after the
  request has left is a normal failure ("create a new invite").
- The inviter accepts a relayed join stream whatever its vault toggle says. The confirm dialog
  carries a relay line when the path is relayed; Allow on that dialog is the inviter's consent.
  A dialog that opened without the line stays direct-only: a move to a relay before the admit
  declines and burns the invite. Any Allow that admits nothing ends with `JoinConfirmClosed`.
- A relayed join turns on "Allow relayed sync" for the vault on the side that consented: the
  joiner if it gave its consent, the inviter if its user allowed a dialog with the relay line.
  The two sides can differ; a later relay-only sync then pauses and shows it.
- The SAS stays sound: the relay forwards one end-to-end QUIC/TLS session, and the SAS comes
  from its exported keying material. The cost is metadata (IP addresses, time, sizes). The wire
  messages, the invite format, the 10-minute single-use invite and the direct-only default of
  sync do not change.
