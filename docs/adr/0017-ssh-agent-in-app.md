# 0017 — Desktop app acts as an ssh-agent

Status: accepted · Date: 2026-08-23

## Context
Requirement: integration with ssh-agent and ssh keys.

## Options considered
1. **App listens on a unix socket implementing the ssh-agent protocol; keys
   are vault entries; signing happens in-process; optional per-key confirm.**
   Like 1Password's agent.
2. Store keys, export to `~/.ssh` on demand. Leaks keys to disk.
3. Option 1 plus in-app key generation. Small addition; not in phase 4's
   minimum.

## Decision
Option 1 (phase 4, macOS first). The agent refuses to sign while locked and
prompts for unlock.

## Consequences
- `SshKey` is an entry kind from phase 1 so the data model does not change.
- Settings shows the `SSH_AUTH_SOCK` export line.
