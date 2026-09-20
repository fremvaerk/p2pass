# 0005 — Single user; a vault is the unit of pairing

Status: accepted · Date: 2026-08-23

## Context
The brief mentions vaults shared between devices and a per-browser vault
ACL, implying subsets of data on subsets of devices.

## Options considered
1. **Single user, many devices; each vault is its own peer group** — a
   device joins vaults individually via an invite created on any member.
2. **Shareable with other people** (partner/team). Needs member management,
   per-member revocation, much larger scope.
3. **One vault per user, every device gets everything.** Simplest, but
   contradicts the browser-ACL requirement.
4. Pairing model: per-vault invite (chosen) vs. a global "my devices" set
   that all vaults follow.

## Decision
Option 1 with per-vault invites. There is no global device concept; a
device's membership is the set of vaults it has joined.

## Consequences
- "Work vault only on the laptop" is natural.
- Each vault carries its own member list and topic.
- Sharing with other people later is a data-model extension (members are
  already per-vault), not a redesign.
