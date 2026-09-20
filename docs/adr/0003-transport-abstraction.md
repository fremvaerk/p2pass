# 0003 — `Transport`/`Stream` traits isolate the p2p library

Status: accepted · Date: 2026-08-23, revised 2026-09-20

## Context
The brief requires that the p2p library be "relatively simple to replace".
Bramble (WebRTC + Nostr signaling), PearPass (Hyperswarm) and iroh all expose
very different APIs; the core must not depend on any of them.

## Options considered
1. Core depends on iroh directly; swap = rewrite the sync engine.
2. A thin trait pair — `Transport` (identity, topics, connect/accept, events)
   and `Stream` (async read/write, peer, path kind, TLS keying-material
   exporter) — with iroh in its own crate.
3. A general plugin/event-bus framework. Rejected: overengineering.

## Decision
Option 2. `crates/core` has no iroh dependency and is tested against an
in-memory `Transport`. `crates/net-iroh` is the only implementation in v1.

## Consequences
- Sync, pairing, and SAS derivation are written once against the traits.
- The exporter method exists because SAS must be bound to the session (Codex
  finding #6); it is the only key material a transport may expose.
- The abstraction stays minimal by design: no discovery-plugin interface,
  no multi-transport routing.
