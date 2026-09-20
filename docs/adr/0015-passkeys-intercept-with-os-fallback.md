# 0015 — Passkeys intercepted with "use browser/OS instead"; counter always 0

Status: accepted · Date: 2026-08-23, revised 2026-09-20 (authenticator model)

## Context
The author asked for WebAuthn/passkey support with the option to hand the
request to the OS "as Bitwarden does".

## Options considered
1. **Intercept `navigator.credentials` in page context; show a p2pass prompt
   listing matching passkeys with a "Use browser/OS instead" button that
   re-dispatches to the native implementation; optional per-site "always
   use OS".**
2. Global on/off toggle for interception.
3. Store passkey entries now, implement interception later.
4. Signature counter: replicate an incrementing counter (produces
   non-monotonic values across devices) vs **always 0 with BE/BS flags set**
   — the synced-authenticator model used by iCloud Keychain and Bitwarden.

## Decision
Options 1 + 4-zero. RP-ID scoping and `clientDataJSON` construction happen in
core from the observed origin; attestation `none`; ES256 keys.

## Consequences
- Multi-device sync of passkeys "just works" under LWW.
- Relying parties that insist on incrementing counters (rare) will not work;
  the OS fallback covers them.
