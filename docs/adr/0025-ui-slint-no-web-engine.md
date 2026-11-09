# 0025 — Slint for the desktop and iOS apps; no web engine

Status: accepted, supersedes [0018](0018-frontend-react-tauri.md) · Date: 2026-10-31, revised 2026-10-31 (license GPL-3.0-or-later; acceptance gate results; no CLA)

## Context
ADR 0018 chose React + TypeScript + Tailwind inside Tauri 2 for the desktop
app, the extension popup and, later, the mobile app. The user now wants no
web engine in the apps: no HTML/CSS, no JavaScript runtime and no npm
dependency tree in the process that holds the vault keys.

A throwaway Slint prototype was built on 2026-10-31 to test this on macOS
and on the iOS simulator (lock screen, vault list, item detail, Touch ID /
Face ID, clipboard, a tokio thread feeding the UI, light/dark).

**Primary source**: branch `feat/slint-prototype`, commits
`102c11a..2c0b99c`, file `prototypes/slint/FINDINGS.md`
(`git show feat/slint-prototype:prototypes/slint/FINDINGS.md`). The branch
is throwaway and is not merged; this ADR repeats the key facts so it stays
readable if the branch is deleted.

Prototype environment:

| Item | Version |
|---|---|
| Slint | 1.18.1 (winit 0.30.13, accesskit 0.24.1, accesskit_macos 0.26.3, accesskit_ios 0.1.2; FemtoVG on macOS, Skia on iOS) |
| Rust | 1.99.1 |
| macOS / Xcode / iOS simulator | macOS 27.2 (Apple M3 Pro) / Xcode 27.2 / iOS 27.2, iPhone 18 Pro |
| XcodeGen | 2.46.0 |
| Other crates | robius-authentication 0.3.1 (objc2-local-authentication 0.3.2), tokio 1.54, arboard 3.7, objc2-ui-kit 0.3.2 |

Prototype results (FINDINGS checklist):

| Check | Result |
|---|---|
| macOS build with no web engine | pass |
| Touch ID (macOS) / Face ID (iOS sim) from Rust, result on the UI thread | pass |
| tokio thread -> UI updates | pass, macOS and iOS |
| Clipboard copy | pass, macOS and iOS |
| Dark mode, HiDPI, iOS safe area | pass, macOS and iOS |
| One `.slint` file + one `main.rs` for desktop and phone | pass |
| iOS simulator build / launch / render / keyboard opens / secure field | pass |
| Text input (typing, paste, selection, IME) | partial: needs a human |
| Accessibility / VoiceOver | partial: roles and labels set, VoiceOver not heard; later macOS pass (user, 2026-10-31), iOS not tested (see Acceptance gate) |
| Touch on the simulator | not tested (no Simulator window on this Xcode install) |

## Options considered
1. **Stay with React + TS + Tailwind in Tauri 2** (ADR 0018). Rejected: it
   keeps a web engine (WKWebView on macOS and iOS), which is the thing the
   user wants to remove.
2. **Slint** — chosen. Rust-native declarative UI, desktop and iOS (tech
   preview) from one code base; see Decision.
3. **Makepad**. Rejected without a prototype (the reasons come from
   research, not measurement): its own `cargo-makepad` packaging makes a
   second Swift target (the AutoFill extension, ADR 0016) harder; weaker
   text input / IME; no documented screen-reader support.
4. **Native shells** (SwiftUI on iOS/macOS) over the Rust core via UniFFI.
   Best platform fidelity, but one UI code base per OS. Not chosen for the
   default; kept as the named **fallback for iOS** (see Acceptance gate).

## Decision
Slint for the desktop app and the iOS app. Reasons, each backed by the
prototype:

- **No web engine.** `otool -L` on the macOS release binary lists no WebKit
  and no JavaScriptCore. The vault UI has no JS runtime, no HTML/CSS and no
  npm dependency tree, so there is no XSS-to-IPC class of bugs and a smaller
  supply-chain surface for a password manager.
- **One language from the UI to the core.** No JS<->Rust IPC or
  serialization layer; the UI calls the core API as Rust functions.
- **Native APIs are plain Rust calls**, proven on macOS and iOS: Touch ID /
  Face ID through robius-authentication 0.3.1 (over
  objc2-local-authentication), NSPasteboard through arboard, UIPasteboard
  through objc2-ui-kit. A tokio runtime runs on its own thread and delivers
  results to the UI with `slint::Weak::upgrade_in_event_loop`; the
  biometric callback (on a LocalAuthentication queue thread) uses the same
  hop.
- **One code base for desktop and phone.** One `.slint` file and one
  `main.rs` compiled unchanged for macOS and iOS; only `Cargo.toml` picks
  the renderer. About half the UI code (theme, lock screen, rows, fields) is
  shared; the rest is the expected desktop-vs-phone layout split (three
  panes vs a navigation stack and tab bar).
- **The iOS build is an ordinary Xcode project.** The official Slint iOS
  flow (XcodeGen `project.yml` + a cargo build script) worked on Xcode 27.2,
  so the Swift AutoFill extension (ADR 0016) can be a second target in the
  same project.

Measured numbers, untuned, recorded as facts only:

- macOS release binary: **13.6 MB** (stripped; FemtoVG, Slint default
  features incl. the software renderer and system-tray).
- iOS simulator binary: **17.5 MB** (Skia, release, stripped).
- macOS start to first frame: **~0.2 s** warm (180–295 ms; first run after
  build 455 ms). Measured in-process from `main()`, so process exec time is
  excluded; rough.
- macOS RSS: **~100 MB** (99–105 MB); FINDINGS calls this high for the UI
  and untuned.
- iOS start time and RSS: not measured (`set_rendering_notifier` never
  called back on iOS).
- **No Tauri baseline was measured.** This ADR makes no size or memory claim
  against Tauri; on macOS Tauri uses the system WKWebView, so a Tauri binary
  is usually a few MB.

### Technical decisions
- **Version**: Slint 1.18.x (the prototype version).
- **Renderer**: Skia (Metal) on macOS and iOS. FemtoVG, the macOS default,
  uses OpenGL, which Apple deprecated. Re-measure binary size and RSS with
  Skia on macOS during phase 1.
- **Biometrics**: robius-authentication, plus a direct objc2
  `LAContext.invalidate()` call so Lock / auto-lock can cancel an open
  Touch ID / Face ID prompt (spec §7: Lock fails every in-flight request;
  robius has no cancel handle). The prototype showed `invalidate()` returns
  `LAError.appCancel` (-9) to the pending reply.
- **Keychain (ADR 0010)**: the item with a `biometryCurrentSet` access
  control is unchanged and toolkit-independent (Security framework from
  Rust: `security-framework` crate or objc2). It needs a signed app with a
  Keychain entitlement. The iOS app and the AutoFill extension share the
  access group, so the Xcode project owns signing.
- **iOS project**: XcodeGen `project.yml`; the app target's binary is built
  by a cargo script phase. Set `basedOnDependencyAnalysis: false` on that
  script (otherwise Xcode skips it and installs a stale binary) and unset
  `SDKROOT` before cargo (so host build scripts do not link against the iOS
  SDK). The AutoFill extension target is Swift + the UniFFI XCFramework and
  must **not** link Slint or Skia (extension memory limit).
- **iOS text input**: keyboard avoidance through
  `Window.virtual-keyboard-position` / `virtual-keyboard-size`; safe area
  through `Window.safe-area-insets` (the latter verified in the prototype).
- **Desktop extras** (tray, menu bar, global hotkey): Slint `system-tray`
  feature and `MenuBar` element, `global-hotkey` crate. Untested in the
  prototype. Note (2026-11-07): the macOS tray is an `NSStatusItem` through
  objc2, not Slint's `SystemTrayIcon`: on macOS that item pops its menu on
  every left click, and the app needs left click = window, right click =
  menu (see the 1D execution notes).
- **Tests**: Rust-level tests on the UI-facing API, plus screenshot tests
  with `Window::take_snapshot()` (it worked in the prototype without the
  macOS Screen Recording permission).
- **No business logic in `.slint` files.** `.slint` holds layout, styling and
  bindings; Rust code calls the core API.
- **What stays not Slint**:
  - the Chrome extension popup and content script: web by nature,
    React + TypeScript (ADR 0013);
  - the iOS AutoFill extension: Swift (ADR 0016);
  - any future Android Autofill service: Kotlin.
- **Design reference**: the Claude Design canvas
  (https://claude.ai/artifact/X7qKR8CuGA5WpfDnNNhdeh, private) replaces
  ADR 0018's "1Password-like design" line. Look: "quiet native" — system
  font (Inter fallback), neutral greys, teal accent `#0E7C66` (dark
  `#3CCBA8`), no blur, light and dark following the OS; drawn to be
  buildable in Slint.

### Acceptance gate
Before phase-1 UI work starts, a human runs the FINDINGS §12 checks:

1. VoiceOver on macOS and on iOS (`accesskit_ios` is 0.1.x — the main open
   risk). A password manager that VoiceOver cannot use does not ship.
2. IME: Ukrainian and Japanese (composition text inline, candidate window
   near the field).
3. Typing, paste, selection, the reveal button in the password field.
4. Touch on the iOS simulator (navigation, scroll, keyboard behaviour).
5. Touch ID cancel on macOS; Face ID match on the simulator.

If iOS VoiceOver fails and cannot be fixed upstream in a reasonable time,
the fallback is a **SwiftUI shell over the Rust core via UniFFI, for iOS
only** — not Makepad. The desktop decision does not depend on the iOS
result.

**Result (2026-10-31)**:

- Item 1: VoiceOver on macOS **pass** (the user, on the Slint prototype).
  VoiceOver on iOS **not tested**; it is now the condition to start the
  phase-3 iOS app work. The SwiftUI-shell fallback rule above stays as
  written.
- Items 2–5: **not run**. The user chose to start phase-1 UI work without
  them. They are no longer a blocker; they move into the test checklists of
  the spec (§12 desktop manual checklist; §10 phase 3 and §12 for the iOS
  items).

### License: p2pass is GPL-3.0-or-later
Slint is offered under GPLv3, the Slint Royalty-free License 2.0 (allows
proprietary desktop and mobile apps, with a Slint attribution in the app,
for example the `AboutSlint` widget, or on the web / store page) or a
commercial license.

Decision (user, 2026-10-31): p2pass is licensed **GPL-3.0-or-later** (SPDX
id). The `LICENSE` file at the repository root holds the verbatim GNU GPL
version 3 text; the "or later" part is stated by the SPDX id, not by that
text. Slint is used under its GPLv3 option, which is GPL-3.0-only, so the
combined app is distributed under GPLv3 — compatible with p2pass's
or-later grant.

Conventions:

- Every crate's `Cargo.toml` sets `license = "GPL-3.0-or-later"`.
- Source files may carry `SPDX-License-Identifier: GPL-3.0-or-later`.

Revisit before the first iOS App Store release: GPL terms and the App Store
terms are widely seen as in conflict, and the Slint code is not ours to
relicense. If that blocks the iOS app, switch the iOS app (or all apps) to
the Royalty-free License 2.0 and add the attribution; check its exact terms
then. Without a contributor license agreement (CLA), an App Store
exception (or a relicense) for p2pass's own code needs the consent of every
contributor at that time; such an exception cannot cover Slint's code in
any case.

Decision (user, 2026-10-31): no CLA and no GPLv3 section 7 additional
permission. p2pass is open source; contributions are accepted under the
same license (GPL-3.0-or-later, inbound = outbound).

## Consequences
Remaining risks (FINDINGS §11):

- **VoiceOver**: verified on macOS (the user, 2026-10-31); iOS is open and
  must pass before phase-3 iOS app work starts. `accesskit_ios` 0.1.x is
  young. Gate above.
- **Lock must cancel an open biometric prompt**: needs the direct
  `LAContext.invalidate()` call (robius has no cancel handle), or a patch to
  the crate.
- **Keychain + `biometryCurrentSet` signing**: needs a signed app and
  entitlements; untested in the prototype (it ran unsigned).
- **iOS AutoFill extension target** in the same XcodeGen project: normal
  XcodeGen use, but untested.
- **iOS text input details**: keyboard avoidance (manual), autofill of the
  master password field, paste menu, dictation — untested.
- **macOS font fidelity**: with no `font-family` set, macOS text looked like
  Helvetica, not SF Pro (iOS looked like SF Pro). Check with a designer.
  *Closed 2026-11-09:* `AppWindow` sets `default-font-family: "System Font"` (SF with real
  weights) for the UI, and secrets use `"Menlo"`. Do not use `".SF NS Mono"`: it draws
  italic in Slint 1.18.1.
- **Logo, app icon and menu bar icon** (note, 2026-11-09): the p2pass logo (two rings) is the
  app icon and the menu bar icon. They are committed assets, `apps/desktop/bundle/AppIcon.icns`
  and `StatusIcon.pdf`, made by `apps/desktop/bundle/icon/make-icons.swift`; `make-app.sh`
  copies them into the bundle and does not run Swift. The menu bar icon is a template image.
- **Tray, menu bar, global hotkey**: untested.
- **Slint iOS is a tech preview**; expect API changes and smaller-community
  issues.
- **GPLv3 and the iOS App Store**: possible conflict; revisit the license
  choice before the first App Store release (see the license section).
- **Slint compiler reserved names** (for example a property `row`, a
  callback `hide`) collide with builtins; clear compiler messages, small
  cost.

What is lost:

- No shared React components between the desktop app and the extension
  popup; the popup keeps its own React components in `apps/extension`, and
  the shared `packages/ui` package is dropped. Keeping the two looks
  consistent is a design task (the canvas), not a code-sharing one.
- Contributors need Slint instead of React for the apps; Slint has a
  smaller ecosystem and fewer ready-made components.
- Tauri plugins (for example tray and global shortcut) are replaced by
  individual crates wired by hand.
