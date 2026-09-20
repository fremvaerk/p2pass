# 0016 — iOS autofill via a Swift extension sharing the Rust core

Status: accepted · Date: 2026-08-23, revised 2026-09-20 (extension may append)

## Context
iOS AutoFill (and passkey provider) runs as a separate extension process
with strict memory/time limits; Tauri does not support app extensions.

## Options considered
1. **Native Swift `ASCredentialProviderViewController` linking the core via
   uniffi as an XCFramework; SQLite in an App Group container; local key in a
   shared Keychain access group, biometric-gated.**
2. Extension holds only a mirrored username/domain index; full secret needs
   the main app. Worse UX.
3. Defer autofill.

## Decision
Option 1. The extension reads and may append records (passkey registration,
save-on-fill) under a file lock; sync and index rebuilds run only in the
main app.

## Consequences
- The core must compile for iOS as a static library from phase 1's design.
- Android mirrors this with the Autofill Framework + Keystore.
