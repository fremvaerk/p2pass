# 0010 — Biometrics release an OS-gated cached local key

Status: accepted · Date: 2026-08-23, revised 2026-09-20 (lifecycle mechanics)

## Context
The master password derives the local key; Touch ID / Face ID must unlock
without the password on both desktop and mobile.

## Options considered
1. **Biometrics release a cached copy of the local key** from Keychain /
   Secure Enclave / Keystore, gated by `biometryCurrentSet`. Password still
   required after reboot, after the OS biometric lockout, and after a
   master-password change. Standard Bitwarden/1Password approach.
2. **Biometrics fully replace the password after setup.** Lock-out risk on
   that device if biometrics fail.

## Decision
Option 1. Failure counting is left to the OS (LAContext / BiometricPrompt);
reboot invalidation uses the recorded boot session; a `key_generation`
stamp rejects a cache from before a password change.

## Consequences
- No app-level attempt counter to get wrong.
- iOS autofill extension shares the same keychain item under the same rules.
