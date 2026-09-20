# 0002 — iroh for networking; relays for signaling only, relayed data as per-vault opt-in

Status: accepted · Date: 2026-08-23, revised 2026-09-20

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
