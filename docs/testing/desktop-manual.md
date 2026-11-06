# Desktop manual checks

Checks of the macOS app (`apps/desktop`) that the automated tests cannot do: they need the real
macOS accessibility tree, the WindowServer, Touch ID, a camera or two Macs. Plan 1D adds items
task by task; Task 13 runs the full §12 list (D1–D11) on the signed app.

Record each run on the item's result line: date, macOS version, build (commit and how it was
built) and the result (pass, or fail with what you saw).

## D8a — the lock-screen password field is not exposed to accessibility

Run after plan 1D Task 4 and before Task 5 starts. Task 13 (D8) repeats it on the signed app for
every `PasswordField`: lock, onboarding, change password, concealed edit fields.

What it checks: the headless test `password_field_hides_text_from_accessibility`
(`apps/desktop/tests/snapshots.rs`) proves that no Slint element exposes the typed text, but it
cannot see the tree that macOS gets from Slint's accesskit adapter. This check looks at that tree.

The pass/fail rule covers the **concealed** state only. A **revealed** password ("Show") is
exposed to accessibility like any visible text, by design: user decision 2026-11-04 (the macOS
secure-field convention; VoiceOver users can hear a password they chose to show).

Caution: the app uses its real data directory, `~/Library/Application Support/p2pass/`. If no
setup is stored there, the first screen is onboarding, and the password you set there becomes the
master password of this Mac's store. Use a throwaway password, and move the directory away
afterwards if you do not want to keep that store.

1. In the repository root, build the bundle: `apps/desktop/bundle/make-app.sh`. It prints the
   path of `p2pass.app`; open it (`open <path>`). An unsigned build can show a keychain prompt
   before the window; allow it.
2. If onboarding shows, set a throwaway master password, then click **Lock** on the main window
   (Task 4's placeholder). If the lock screen shows, go on.
3. On the lock screen, click the field and type `hunter2`. Do not press Return.
4. Open Accessibility Inspector (Xcode → Open Developer Tool → Accessibility Inspector). Choose
   the p2pass process as the target and point at the password field.
5. Check the field: its role is a secure text field (`AXTextField`, subrole
   `AXSecureTextField`), its label is "Master password", and its value is empty or only `●`
   characters. It must never show `hunter2` or any part of it.
6. In the hierarchy, open the field's children (the text runs) and check each one: no value,
   title or description shows `hunter2` or any part of it.
7. Click **Show**. The text is now on screen, and the field is a plain text field, so its value
   and children can show `hunter2`: expected, by design (user decision 2026-11-04, above).
8. Click **Hide**. Check that the subrole is `AXSecureTextField` again and the value is `●`
   characters again, with no part of `hunter2` in the field or its children.

Pass: steps 5, 6 and 8 show no part of `hunter2`, and step 8 shows `AXSecureTextField`.

| Date | macOS | Build | Result |
|------|-------|-------|--------|
| 2026-11-05 | 27.2 | `282b25c`, release bundle, ad-hoc signed | Pass: concealed before Show and after Hide, the field is `AXSecureTextField` with value `●●●●●●●`; its only child is the Show/Hide button (no value); no part of `hunter2` in the tree. Shown, the value can be `hunter2` (by design). Note: in the shown state the Inspector showed type and value out of step once (`text field` with dots, then `secure text field` with `hunter2`); the concealed state was consistent each time. Task 13 (D8) repeats on the signed app. |

## D3 — scan the invite QR code with the camera (to run by hand)

Added by plan 1D Task 10; Task 13 repeats it on the signed app (§12 D3). Not run yet: the
implementer did not open a camera.

What it checks: the automated tests use a fake camera (R107: no test opens a real camera), so they
cannot see AVFoundation, the macOS camera prompt, the conversion of the camera's frames (colours,
mirror) or a scan of a real screen. The app uses the system's default camera (the one FaceTime
uses unless you chose another) at 1280 × 720 when it can, with BGRA frames (R114). Task 9 also could not confirm that its invite QR code scans:
the sheet shows it at 220 pt, about 4.9 screen pixels a module on a 2× display. rqrr, the decoder,
misses some frames of a tilted code (Task 10 report); the scanner decodes about 10 frames a
second, so a held code should be found within a few seconds.

You need two Macs with p2pass (Mac A invites, Mac B has a camera and joins), or one Mac with a
camera and a printed screenshot of Mac A's invite sheet.

Caution: run the bundled app only. A `cargo run` binary has no `NSCameraUsageDescription`, and
macOS asks for the camera in the name of the terminal app instead. Caution: the app uses its real
data directory, as in D8a; use throwaway vaults.

1. On Mac B, build and open the bundle: `apps/desktop/bundle/make-app.sh`, then `open <path>`.
2. On Mac A, choose a vault's "…" menu → **Invite a device…**. The sheet shows the QR code.
3. On Mac B, choose "+" → **Join a vault…** → **Scan QR code**. On the first scan, macOS asks for
   the camera with the text "p2pass uses the camera to scan a vault invite QR code." Click
   **Allow**. Check that the preview shows the camera image mirrored (raise your right hand: it
   shows on the right) and in natural colours (blue and red swapped means a wrong channel order),
   that straight edges stay straight (a slanted, sheared image means a wrong row stride), and that
   the line under it says "Hold the invite QR code in front of the camera."
4. Hold Mac A's screen with the 220 pt QR code in front of Mac B's camera, 20 to 40 cm away. Pass:
   within a few seconds the camera view closes and the camera light goes off, the field shows the
   code, and the sheet shows "Code: … — check that the other Mac shows the same code". Mac A
   shows the join request with the same code. Click **Allow** on Mac A: Mac B shows "Joined" and
   the vault's name. Record the distance and about how long the scan took.
5. Do step 4 again with a printed screenshot of Mac A's invite sheet (a new invite: each one is
   single-use), or with a photo of it on a phone screen.
6. Show the camera a QR code with other content (for example a website's QR code on a phone).
   Pass: nothing happens, and the scan goes on.
7. Start a scan, then stop it in each of these ways: **Paste code**; **Cancel**; Escape; **Lock**;
   quit with ⌘Q. Pass: each time, the camera light (and the camera icon in the menu bar) goes off
   within about a second. After **Lock** and an unlock, no preview and no code show.
8. In System Settings → Privacy & Security → Camera, turn p2pass off. In the join sheet, choose
   **Scan QR code**. Pass: the sheet shows "Camera access is off. Allow it in System Settings →
   Privacy & Security → Camera, or paste the code.", and a paste into the field still works. Turn
   p2pass on again.
9. To see the first-time prompt again (step 3), reset the decision in Terminal:
   `tccutil reset Camera dk.fremvaerk.p2pass.desktop`.
10. During a scan, unplug a USB camera that the scan uses, or close the lid of a MacBook that
    uses its built-in camera (covering the camera is no test: a covered camera still sends dark
    frames). The sheet shows "The camera could not start. Paste the code." within about 3 s (R115:
    a camera that stops sending frames, or an interrupted capture, ends the scan).

Pass: steps 3 to 8 as described.

macOS 13: the app's `LSMinimumSystemVersion` is 13.0, and the capture uses only APIs that macOS 13
has, but nobody has run it there. If a Mac with macOS 13 exists, run steps 3, 4 and 7 on it once
and record the result; if none exists, record that the scan is untested on macOS 13.

| Date | macOS | Build | Result |
|------|-------|-------|--------|

## D5 — auto-lock after idle time, and lock on sleep (to run by hand)

Added by plan 1D Task 11; Task 13 repeats it on the signed app (§12 D5). Not run yet: the
implementer could not leave the Mac idle or close its lid.

What it checks: the automated tests call the controller's idle tick and sleep handler directly
(`apps/desktop/tests/controller.rs`) and test the will-sleep observer with a notification posted
in the test process (`platform::sleep`). They cannot see the real idle time of macOS
(`CGEventSourceSecondsSinceLastEventType`), the 15 s timer of the running app, a real sleep, or
the native "Vault" menu. Idle time counts keyboard, mouse and trackpad input anywhere on the Mac,
not only in p2pass. The idle check runs every 15 s, so a lock can come up to 15 s after the set
time.

Caution: the app uses its real data directory, as in D8a; use a throwaway master password.

1. Build and open the bundle: `apps/desktop/bundle/make-app.sh`, then `open <path>`. Unlock (or
   set up) p2pass so that the main window shows.
2. Open the menu bar's **Vault** menu. It shows **Lock** (⌘L) and **Settings…** (⌘,). The app
   menu (p2pass) still has **Quit p2pass** (⌘Q). There is no Edit menu.
3. Press ⌘, (or choose **Settings…**). The Settings sheet opens on **General**. Press ⌘, again:
   nothing changes (no second sheet).
4. In **Lock after**, choose **1 minute**. Click **Done**. Do not touch the keyboard, the mouse or
   the trackpad. Pass: the lock screen shows between 60 and 75 seconds later. Record the time.
5. Unlock. Open Settings again: **Lock after** still shows **1 minute**. Quit with ⌘Q, open the app
   again, and unlock: it still shows **1 minute**.
6. With **1 minute** set, keep moving the mouse slowly (or type in another app) for 2 minutes.
   Pass: p2pass does not lock (input anywhere on the Mac counts).
7. Choose **Never**. Leave the Mac idle for 2 minutes (with the display awake). Pass: no lock.
8. Set **15 minutes**. Close the lid of the MacBook (or choose Apple menu → **Sleep**), wait
   10 seconds, and wake the Mac. Pass: p2pass shows the lock screen after the wake.
9. On the lock screen, type a few characters into the password field, do not press Return, and
   put the Mac to sleep (Apple menu → **Sleep**); wake it. Pass: the lock screen shows, with no
   error text. Then type the password and press Return, and while it unlocks (the field is
   disabled), put the Mac to sleep again at once and wake it. Pass: after the wake the lock
   screen shows, with an empty field and no error text, and the same password unlocks (the sleep
   is ⌘L: it cancels the unlock in progress, R135; the main window never shows before the
   wake).
10. On the main window, press ⌘L. Pass: the lock screen shows at once. Press ⌘L on the lock
    screen while an unlock runs: the unlock is cancelled and the field is empty and enabled again
    (only an explicit lock does that).
11. Settings → General → **Change master password**: type the current password, a new one twice,
    and click **Change password**. Pass: "The master password was changed." shows, the three
    fields are empty, and after ⌘L only the new password unlocks. Change it back the same way.

Pass: steps 2 to 11 as described.

| Date | macOS | Build | Result |
|------|-------|-------|--------|

## T1–T7 — Touch ID unlock through the Keychain item (to run by hand)

Added by plan 1D Task 12 (ADR 0010, spec §4.1 and §7); Task 13 repeats it on the signed app (§12
D1, D2). Not run yet: each check needs a finger on the Touch ID sensor, and the implementer did not
start any step that waits for one (R143). What the implementer ran without a finger, from a signed
bundle, is in the Task 12 report: the Keychain probe (the item adds, not -34018; the status sees it
with no prompt; the delete removes it), `codesign --verify --strict`, the entitlements and the
profile of the signed app.

What it checks: the automated tests use a Touch ID double in the memory key store (no
LocalAuthentication, no keychain). They cannot see the macOS prompt, the keychain's
`biometryCurrentSet` rule, a reboot, a change of the enrolled fingers, or that the read with the
prompt's `LAContext` shows no second prompt.

The signing identity and the profile (the free Personal Team profile lasts 7 days; it expires
2026-11-08: renew it in Xcode first if the scripts say that it expired):

```sh
IDENTITY="Apple Development: anatolii.lapytskyi@gmail.com (MMF5SA93UV)"
PROFILE="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/118714f0-35cc-482a-bfbd-2cdc3bc89468.provisionprofile"
```

Caution: the app uses its real data directory, as in D8a; use a throwaway master password. The
probe and the app use the app's one Touch ID item (service `dk.fremvaerk.p2pass.desktop`, account
`biometric-local-key`); the probe refuses to run unless Touch ID can evaluate and that item does not
exist (turn Touch ID off in Settings first), and it deletes the signed `p2pass-probe.app` at the end.

1. **The probe's read (K0).** In the repository root:
   `apps/desktop/bundle/keychain-probe.sh --sign "$IDENTITY" --profile "$PROFILE" --read`. The
   Touch ID prompt shows ("p2pass" is trying to test the Touch ID item of p2pass). Touch the
   sensor. Pass: one prompt only, and the test ends `ok`. The probe deletes its item also when it
   fails; `--cleanup` instead of `--read` deletes the app's item (also a real enrolment). Read the
   line `keychain probe: the read answered …`:
   - `Ok(…)`: pass.
   - `Err(KeyStore("Touch ID keychain item: OSStatus -25308"))`: the keychain did not take the
     matched context without UI. The app then keeps the item and shows "Touch ID could not unlock
     p2pass. Use your password." on every attempt: report it.
   - `Err(BiometricInvalidated)` after a real match: the read was refused with -25293 (or
     -25300), and the app deletes the enrolment on every attempt: report it.
2. **The signed app launches (S).** `apps/desktop/bundle/make-app.sh --sign "$IDENTITY" --profile
   "$PROFILE"`, then `open` the path it prints. Pass: the window shows (no alert that the app is
   damaged or cannot be opened). Check also: `codesign -d --entitlements - <path>` lists
   `keychain-access-groups` with `FKCZ69Z8U6.dk.fremvaerk.p2pass.desktop`.
3. **T1 — enrol, lock, Touch ID unlocks.** Unlock (or set up: after the setup, "Use Touch ID to
   unlock" offers it; click **Use Touch ID**). Otherwise Settings → General → turn on **Unlock with
   Touch ID**. Press ⌘L. Click another app, then click p2pass: the prompt shows by itself (once per
   lock, on the app's activation). Touch the sensor. Pass: the main window shows, with one prompt
   only. Lock again and click **Unlock with Touch ID**: the same. Then:
   - **The launch order.** Quit p2pass with ⌘Q and open it again from Finder. Pass: the prompt
     shows by itself at the first launch (the activation observer exists before macOS posts the
     first `didBecomeActive`). If it does not, record it (the button still works).
   - **A sleep and a wake (R151).** Note `sysctl kern.bootsessionuuid`. Put the Mac to sleep
     (Apple menu → **Sleep**), wait a minute, wake it. Pass: `kern.bootsessionuuid` is the same,
     p2pass shows the lock screen (the sleep locks), and Touch ID unlocks (the enrolment survived
     the wake). If the automatic prompt does not show after the wake, click **Unlock with Touch
     ID** and record it.
4. **T2 — Cancel in the prompt.** Lock, start the prompt, click **Cancel** in it. Pass: the lock
   screen stays, with no text; the prompt does not come back when p2pass becomes active again; the
   password unlocks.
5. **T3 — ⌘L while the prompt is open.** Lock, start the prompt, and press ⌘L (or choose **Vault →
   Lock**) while it shows. Pass: the prompt closes at once, the lock screen shows with the field
   enabled and no text, and the password unlocks. (This meets the index acceptance phrase "lock
   while the Touch ID prompt is open closes it". A sleep is ⌘L too, R135.)
6. **T4 — reboot.** With Touch ID on, restart the Mac and open p2pass (`kern.bootsessionuuid` is
   new). Start Touch ID and touch the sensor. Pass: p2pass stays locked and says "Touch ID is no
   longer set up. Unlock with your password."; the password unlocks, and the main window offers
   "Use Touch ID to unlock" ("Touch ID was turned off for p2pass, so p2pass asked for the master
   password. …", R150); **Use Touch ID** turns it on, and T1 works again.
7. **T5 — change the master password.** With Touch ID on, Settings → General → **Change master
   password**. Pass: "The master password was changed.", and the offer "Use Touch ID to unlock"
   ("The master password changed, so Touch ID was turned off for p2pass. …") shows; **Not Now**
   closes it and the switch is off. Lock: no Touch ID button. Turn it on again: T1 works with the
   new password's key.
8. **T6 — add a fingerprint.** With Touch ID on, add a fingerprint in System Settings → Touch ID &
   Password. Lock p2pass, start Touch ID, touch the sensor. Pass: p2pass stays locked with "Touch
   ID is no longer set up. Unlock with your password." (`biometryCurrentSet` refuses the item; p2pass
   deletes it), the password unlocks, and the offer of T4 shows. Remove the extra fingerprint
   afterwards.
9. **T7 — the OS lockout (R149).** With Touch ID on, lock p2pass, start Touch ID and touch the
   sensor with a finger that is not enrolled. After 3 failures the prompt ends ("Touch ID could
   not unlock p2pass. Use your password."); click **Unlock with Touch ID** and fail again until
   macOS locks Touch ID out (5 failures in all). Pass: p2pass stays locked with "Touch ID is no
   longer set up. Unlock with your password."; the master password unlocks, and no offer shows
   while macOS still has Touch ID locked out. End the lockout with the Mac's login password (lock
   the screen with ⌃⌘Q and log in with the password). Lock p2pass again. Pass: no "Unlock with
   Touch ID" button and no automatic prompt (the lockout deleted the item: the Mac's password alone
   does not bring Touch ID back). Click another app and then p2pass (an activation reads the
   status), and unlock with the master password. Pass: the main window offers "Use Touch ID to
   unlock" with the text "Touch ID was turned off for p2pass, so p2pass asked for the master
   password. Unlock p2pass with your fingerprint again?" (R150, R159); **Use Touch ID** turns it on
   (Settings → General shows the switch on), and T1 works again.
10. At the end, turn **Unlock with Touch ID** off (or keep it, if you keep this store).

Pass: steps 1 to 9 as described.

| Date | macOS | Build | Result |
|------|-------|-------|--------|

## Step 1 — measurements (ADR 0025 asks for Skia numbers)

Added by plan 1D Task 13. The ADR 0025 prototype used FemtoVG (OpenGL) and the software renderer;
the app uses Skia (Metal): `slint` with `renderer-skia` and `backend-winit`, no default features
(`apps/desktop/Cargo.toml`). The numbers are for the record only. They set no limit.

**Release binary size.** Measured by the agent on 2026-11-06 from an unsigned release bundle
(`CARGO_INCREMENTAL=0 apps/desktop/bundle/make-app.sh`, build `463eccf` plus the
`measure-first-frame` feature code, which the default build does not compile):

```sh
stat -f %z /Users/ala/.tmp/cargo/p2pass.app/Contents/MacOS/p2pass-desktop
file /Users/ala/.tmp/cargo/p2pass.app/Contents/MacOS/p2pass-desktop
```

The binary is **not stripped**: the workspace `Cargo.toml` has no `[profile.release]`, so Cargo's
defaults apply (no `strip`, no `lto`, `opt-level` 3, `codegen-units` 16), and `nm` lists about
128,000 symbols. `strip` on a copy gives 42,496,776 bytes (about 40.5 MiB); nothing in the build
does that.

**First frame.** The feature `measure-first-frame` (off by default; `make-app.sh` and
`scripts/check.sh` do not use it) installs one `set_rendering_notifier` on the main window. After
the first rendered frame it prints once to stderr `p2pass-desktop: first frame after <n> ms`:
the time since the start of `main()`, the ADR 0025 method (process start and window server time
are not in it). Run it by hand:

1. In the repository root build the binary with the feature (not the bundle):
   `CARGO_INCREMENTAL=0 cargo build --release -p p2pass-desktop --features measure-first-frame`.
   The binary is `/Users/ala/.tmp/cargo/release/p2pass-desktop` (`cargo metadata` shows the target
   directory on another Mac).
2. In Terminal, **first run after the build** (record it apart: the ADR's first run was 455 ms):
   `/Users/ala/.tmp/cargo/release/p2pass-desktop 2>&1 >/dev/null | grep 'first frame'`. The window
   shows the lock screen (or onboarding); the line prints; quit with ⌘Q.
3. Run the same command 5 more times, quitting each time. Record the five numbers.
4. Afterwards build the bundle again without the feature (`make-app.sh`): the next default build
   replaces the feature binary.

Caution: the run reads the device keys in the login keychain. This binary is unsigned, so macOS
can show a keychain prompt before the window (allow it; the prompt time is in the number if it
shows before the notifier, so repeat the run after "Always Allow"). It uses the real data
directory, as in D8a. A Terminal run does not show the Local Network alert (D9 needs the signed
app), and it is not the signed app's number.

**RSS after 30 s on the main window.** With the **signed** app (S, below), unlocked, on page Main
(the list of the first vault), leave it 30 seconds without input, then in Terminal:

```sh
ps -o rss= -p $(pgrep -x p2pass-desktop)
```

The number is in KiB. ADR 0025: about 100 MB (99–105 MB) with FemtoVG.

| Measure | Date | macOS | Build | Mac | Value | ADR 0025 (FemtoVG) |
|---------|------|-------|-------|-----|-------|--------------------|
| Binary size (`stat -f %z`) | 2026-11-06 | 27.2 | `463eccf` + feature code, unsigned release, Skia, not stripped | this Mac (arm64) | 57,907,008 bytes (about 55.2 MiB; stripped copy 42,496,776) | 13.6 MB, stripped |
| First frame, first run after the build (ms) | | | | | | 455 |
| First frame, runs 2–6 (ms) | | | | | | 180–295 |
| RSS after 30 s on Main (KiB) | | | | | | about 100,000 |

## Known limits

The accepted limits of the "About sync" text (Task 5), from the 1C carry-forward. Neither is a bug;
all three come from iroh's discovery and relay limits (spec §6, ADR 0021):

- More than 4 member devices behind one public IP: sync may not find all of them.
- More than 32 vaults shared with one device: the extra vaults do not sync with that device.
- More than about 16 devices on one IPv6 /64: sync may not find all of them.

## Before an App Store build

iroh's default feature `fast-apple-datapath` uses a private XNU API (the fast UDP receive path of
Apple platforms). That is fine for a Developer ID build (outside the App Store). Before an App
Store build, check whether the App Store review accepts it, or turn the feature off and measure
the sync speed again.

## D1–D11 — §12 desktop checklist (to run by hand on the signed app)

Added by plan 1D Task 13 (the brief's Step 2). Nobody has run these on the signed app yet. The
agent prepared them and did not launch the app (R168). Run them on the signed build; record each
run on its result table: date, macOS version, build commit, Mac, pass / fail / blocked, evidence
(a screenshot path or a log line).

Signed build (the profile of the free Personal Team lasts 7 days and **expires 2026-11-08
07:55:21 UTC**; after that `make-app.sh` stops with "the provisioning profile expired at …:
renew it in Xcode", and the profile renewal is its own carried check below):

```sh
IDENTITY="Apple Development: anatolii.lapytskyi@gmail.com (MMF5SA93UV)"
PROFILE="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/118714f0-35cc-482a-bfbd-2cdc3bc89468.provisionprofile"
apps/desktop/bundle/make-app.sh --sign "$IDENTITY" --profile "$PROFILE"   # prints the path of p2pass.app
git rev-parse --short HEAD                                                 # the build commit
sw_vers -productVersion                                                    # the macOS version
```

Caution: the app uses its real data directory, `~/Library/Application Support/p2pass/`, as in
D8a; use throwaway master passwords and vaults. Caution: **the first launch of the signed app is
D9's**: do it first, so that the Local Network alert shows (once) to a person who reads it.

### D1 — Touch ID, including Cancel

This is T1–T7 (above): T1 (enrol, lock, unlock; the launch order; sleep and wake), T2 (Cancel in
the prompt), T3 (⌘L while the prompt is open), T5, T6, T7, with K0 (the probe's read) and S (the
signed launch) first. If the profile is unusable, D1 is "blocked" (fork b), not failed. Record the
run on the T1–T7 table and add one line here.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D2 — reboot invalidation

This is T4 (above). Record it on the T1–T7 table and here. R156: one extra Touch ID prompt after a
reboot is expected (the stale item is deleted at the first attempt after a finger, not at start);
note whether you saw it.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D3 — QR scan

This is the D3 section (above), steps 1 to 10, and the 220 pt invite QR scan of its step 4 and 5.
Needs a real camera (two Macs, or one Mac and a printed screenshot). Record it on the D3 table.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D4 — join-confirm, including disconnect-after-admit

Needs Macs A and B (or one Mac and the Linux host with `p2pass-node`). On A choose a vault's "…"
menu → **Invite a device…**; on B choose "+" → **Join a vault…** and paste (or scan) the code.

1. B shows a 6-digit code; A shows the join-confirm dialog with the same code. Pass: the codes are
   equal. Check that the app comes to the front on A when another app is active (see "Carried
   checks", attention).
2. Click **Allow** on A. Pass: B shows "Joined" and the vault's name; the vault appears in B's
   sidebar after the first sync.
3. Make a second invite and click **Decline** on A. Pass: B shows "Join was rejected".
4. Make a third invite. On B enter the code, and as soon as A shows the dialog click **Allow** and
   at once quit p2pass on B with ⌘Q (the joiner goes away right after the admit). Pass: A shows
   "*B's name* was added to *vault* but may not have received the key. If it doesn't appear in
   sync, create a new invite."
5. A second no-ack message while the first shows queues behind it (one message at a time). Click
   **OK**; the next one shows.
6. With the Mac B on another network or UDP blocked (`sudo scripts/block-udp.sh on`), a join shows
   "The other Mac is reachable only via relay — joining needs a direct connection" (a join never
   uses the relay). Turn the block off: `sudo scripts/block-udp.sh off`.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D5 — auto-lock and sleep

This is the D5 section (above), steps 1 to 11, with the carried VoiceOver check at the wrap stop of
a sheet (see D8 below): lock after 1 minute idle, the lid close, the native Vault → Lock (⌘L) menu
path. Record it on the D5 table.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D6 — input methods (IME)

1. Select the Ukrainian input source (menu bar → Input menu, or Globe key). In a text field (the
   vault name in "+" → **New vault…**, or a Login's name) type `пароль`. Pass: the letters show at
   once, with no stray Latin letters and no doubled characters.
2. Select Japanese (Hiragana). Type `pasuwa-do` (it becomes `ぱすわーど` in the composition), then
   press **Space**. Pass: the composition (underlined) shows inline in the field; the candidate
   window opens next to the field, not at a screen corner; Return takes the choice, and the field
   holds the chosen text. Press Escape during a composition: the composition ends and the sheet
   does not close (Escape goes to the input method first).
3. Do steps 1 and 2 in a search field and in a multiline field (a Secret's text field).
4. In a password field (Settings → Change master password, concealed) switch to the Ukrainian
   source and type: the macOS secure-input rules apply (the input method may switch to ABC);
   record what happens.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D7 — typing, paste, selection, reveal button, edit shortcuts

There is no Edit menu (Task 11), so the shortcuts work through the text field itself.

1. In a text field type `hello world`. Select a word by double click; select all with ⌘A; move
   with the arrow keys, ⌥ + arrows (by word), ⌘ + arrows (line start and end); extend with Shift.
2. ⌘C then ⌘V: the text is copied and pasted. ⌘X cuts it. ⌘Z undoes the last change. Record each.
3. Paste text from another app (copied there) into the field: it pastes as plain text.
4. In a password field type `hunter2`, click **Show**: the text shows; **Hide**: dots again; the
   cursor and selection stay sensible. ⌘C in a concealed password field: record whether anything
   copies (it must not copy the password out of a concealed field).
5. In a multiline field (a Secret's text field) press Return: a new line; Tab moves focus (and a
   sheet traps Tab inside, see "Carried checks").

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D8 — VoiceOver smoke test, and D8a repeated on the signed app

Turn VoiceOver on with ⌘F5 (or System Settings → Accessibility → VoiceOver). Navigate with
VO + arrow keys (VO = Control+Option).

1. **Lock screen.** VoiceOver reads the field as "Master password, secure text field" (or the
   equivalent) and does not read any typed character aloud; the **Show** / **Hide** button reads.
2. **Sidebar**: the vaults and folders are announced with their names. **List**: each row reads
   its name and subtitle. **Detail**: the fields read with their labels.
3. **Copy and Show buttons**: each reads its label ("Copy password", "Show", …) and presses with
   VO + Space. A concealed password field is **not read aloud** (no characters).
4. **Join-confirm dialog**: when a join request shows, VoiceOver moves to the dialog and reads
   its title and the 6-digit code.
5. **D8a repeat on the signed app, for every `PasswordField`**: do the 8 steps of D8a (above) on
   each of:
   - the lock screen,
   - onboarding (the new password and the confirmation; use a copy of the data directory moved
     away, or a second macOS user),
   - Settings → Change master password (the three fields),
   - the concealed field of an edit form (a Login's password; a Card's number or PIN, a Secret's
     concealed field).
6. **After Hide, point twice.** With Accessibility Inspector, point at the field after **Hide**,
   wait 3 seconds, and point again: the value must be dots on **both** reads, and the subrole
   `AXSecureTextField` (D8a saw once a shown-state read out of step; the concealed state must be
   steady).
7. **The wrap stop of a sheet.** Open a sheet (Settings) and press Tab until the focus wraps:
   VoiceOver reads the sheet's title as the sheet's role and label at the wrap stop (R131), and
   a focus ring shows on the card.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D9 — Local Network permission on the signed app

Terminal runs do not count (TN3179). Do not launch the signed app before this check: the alert
shows once, at the first launch (or after the decision is reset).

1. **First launch.** Open the signed `p2pass.app` from Finder. Pass: macOS shows the Local Network
   alert, it names p2pass, and it shows the text "p2pass finds and syncs with your other devices
   on this network." (`NSLocalNetworkUsageDescription`).
2. **Allow.** Click **Allow**. With A and B paired, unplug the router's uplink (the Mac stays on
   the LAN; do not use the network's internet) and edit an entry on A. Pass: it appears on B
   through mDNS (the status shows "In sync").
3. **Don't Allow.** Reset the decision (below) and launch again, click **Don't Allow**. Pass: the
   sidebar shows the banner "LAN sync is blocked by macOS settings. Allow p2pass in System
   Settings → Privacy & Security → Local Network." and sync over the internet (with the uplink
   plugged in) still works.

Reset the decision. Caution: on **macOS 27.2 and later** remove the entry with the **−** button in
System Settings → Privacy & Security → Local Network (TN3179, updated 2026-10-06). On **earlier
macOS** the decision cannot be reset: test "Don't Allow" on a second macOS user account or in a
VM. After the reset, quit p2pass and launch it again.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D10 — device-key migration (Open decision 2)

The device keys are generic passwords in the login keychain. Open decision 2 of the index assumes
that Migration Assistant or a Time Machine restore keeps them readable. Check it:

1. On Mac A note the device's `PeerId` (Settings → Devices, this device; copy the id, or `ls
   ~/Library/Application\ Support/p2pass/`). Quit p2pass.
2. Migrate or restore Mac A's user to a second macOS user account or a VM (Migration Assistant,
   or a Time Machine restore of the user's folder and keychain).
3. In the restored account open p2pass (a signed build). Unlock with the master password.
   Pass: the device key is readable (the app starts and shows the vault; no "cannot open the vault
   store" error) and the `PeerId` is **unchanged**.
4. If it fails (a new `PeerId`, or the key is unreadable), report it: the user reconsiders
   decision 2 (`ThisDeviceOnly` or the data-protection keychain). Do not run the original and the
   restored copy together beyond D11.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D11 — forked identity

Run the restored copy of D10 and the original against one vault, plus a third device C.

1. A (original) and the restored copy R share the same device identity. A third device C is a
   member of the same vault.
2. Run A and R, edit on each, and sync with C. Pass: the fork banner shows on C (a member's
   device marked as forked), and nothing loops in "syncing" on any device (the status ends at
   "In sync" or a stable pause).
3. On A or R (the forked device itself) open the edit form of an entry in that vault. Pass: it
   shows "This device identity is in use on two computers. Remove p2pass data on one of them and
   pair it again."
4. Remove p2pass data on R (`rm -r ~/Library/Application\ Support/p2pass` in R's account) and pair
   it again: the banner goes.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

## Carried checks

Every by-hand carry of plan 1D Tasks 1 to 12 that is not in a D-item above. The ledger line is in
`.superpowers/sdd/2026-10-31-phase-1d-desktop-slint/progress.md`. Record each on its line below.

1. **R20 — a second app launch (Task 2, ledger line 105).** With p2pass running (from Finder),
   run the bundled binary again in Terminal:
   `/Users/ala/.tmp/cargo/p2pass.app/Contents/MacOS/p2pass-desktop; echo exit=$?` (the signed
   bundle's path when you use the signed one).
   - **Activated:** the first instance comes to the front, the second process exits 0 at once.
   - **Refused:** if no running p2pass is found (an unbundled run, the owner exiting) it waits up
     to 2 s for the lock; when it does not get it, it prints `p2pass is already running.` to
     stderr and exits 0. To see it, run the second copy from `target/release/p2pass-desktop`
     (unbundled, no bundle id) while the bundled app runs.
2. **Quit clears the clipboard (R56; ledger lines 229, 241).** Copy a password with **Copy**, quit
   with ⌘Q within 90 seconds, and paste into a text editor. Pass: it is empty (our unchanged copy
   is cleared). Copy a password, then copy something else in another app, then quit: that other
   text stays. Note: when the controller is busy at quit (`WouldBlock`) the clear is skipped and
   stderr has "the clipboard was not cleared"; this is rare and expected.
3. **The file panels (rfd; Task 7, ledger lines 257, 264, 269).** In a Secret with a file field:
   - **Add file field…** and **Save to file** open the macOS open / save panel while the app runs
     (a nested run loop): sync, the idle timer and the clock keep running; a lock while a panel is
     open ends with the panel closing or the app locked behind it (record which).
   - A saved file has mode 0600: `stat -f %Lp <path>` prints `600`.
   - A symlink as the save target: make `ln -s /tmp/target-file /tmp/link-file`, save to
     `/tmp/link-file` and record whether the app follows it or refuses (it must not overwrite a file
     the user did not choose).
4. **Drag from a long scrolling list (Task 8, ledger lines 279, 296).** Create 40 or more entries
   so that the list scrolls. Drag a row from below the fold onto a folder in the sidebar (and to
   another vault). Pass: the drop moves that entry (not the entry at the same index of the
   unscrolled list) and the confirmation names the vault when it is a vault.
5. **Attention on a join request (Task 9, R91; ledger lines 307, 314, 338).** With p2pass in the
   background (another app in front) a join request comes in. Pass on macOS 14 and later: p2pass
   comes to the front (`activateIgnoringOtherApps` is deprecated there; record whether it works),
   the Dock icon bounces, and the dialog shows. Record the macOS version.
6. **The 220 pt invite QR (Task 9; ledger line 338).** This is D3 steps 4 and 5: the QR at 220 pt
   (about 4.9 pixels a module on a 2× display) scans from a screen and from a print.
7. **Tab traps inside a sheet (R126, R131, R138; ledger lines 374, 386, 399).** Open Settings;
   press Tab and Shift+Tab repeatedly: the focus never reaches the page behind the sheet; Escape
   closes the sheet after a wrap; it holds in a front dialog above a sheet (a join request over
   an open edit form). A typed password must never land in a field behind the scrim.
8. **The disabled Touch ID switch, light mode (Task 12; ledger line 455).** On a Mac where Touch ID
   is not available (or with the status Unavailable, for example the unsigned build), switch to
   light mode (System Settings → Appearance) and look at Settings → General: the **Unlock with
   Touch ID** switch is faint (50 % opacity). Pass: you can still see that it is off and that it is
   disabled. Record a screenshot.
9. **K0, S, T1–T7 and the default probe (Task 12; ledger line 455).** These are the
   T1–T7 section above. Also run once, with the Mac **unlocked**:
   `apps/desktop/bundle/keychain-probe.sh --sign "$IDENTITY" --profile "$PROFILE"` (no `--read`,
   no finger). Pass: the add succeeds (not -34018), the status sees the item with no prompt, and the
   delete removes it. Its round-1 re-run stopped at -25308 while the screen was locked; an
   unlocked screen is needed. Turn **Unlock with Touch ID** off first (the probe refuses when the
   app's item exists).
10. **R156 (ledger line 432).** The extra Touch ID prompt after a reboot is expected: T4.
11. **Concern 4 — no activation after a wake while frontmost (Task 12).** Put the Mac to sleep with
    p2pass frontmost and Touch ID on; wake it. The app locks, but macOS may not activate it again,
    so the automatic prompt may not show. Pass: **Unlock with Touch ID** (a click) starts the
    prompt and unlocks. Record whether the automatic prompt showed.
12. **Large list timing (R51, Task 6; ledger lines 220, 249).** With 1,000 or more entries in a
    vault (a `p2pass-node` bulk put, or the generator), select rows and scroll. Pass: a click on a
    row shows the detail with no visible lag (the budget is about 16 ms), and a sync that adds
    entries does not stall the window.
13. **Profile renewal (Task 12; ledger line 455).** After 2026-11-08 07:55 UTC `make-app.sh --sign`
    stops with "the provisioning profile expired at …: renew it in Xcode". Renew it in Xcode (the
    temporary project of index decision 1: rebuild it so that Xcode writes a new profile for
    `dk.fremvaerk.p2pass.desktop`), then run `make-app.sh --sign` again and check S. The agent
    does not do this.

| Carry | Date | macOS | Build | Result | Evidence |
|-------|------|-------|-------|--------|----------|

## Phase-1 end-to-end acceptance — record

Added by plan 1D Task 13 (the brief's Step 3). The checklist is the index's "Phase-1 end-to-end
acceptance checklist"
(`docs/superpowers/plans/2026-10-31-phase-1-index.md`, section of that name); this section does not
change it. It records one row per checklist row. Run it on two Apple Silicon Macs, A and B, with
the signed app. Phase 1 is not done until every row passes; a failed row opens a follow-up task in
the plan.

### Two-Mac part, step 0 — Mac B's own provisioning profile (R172)

The profile of this Mac (the free Personal Team profile
`118714f0-35cc-482a-bfbd-2cdc3bc89468.provisionprofile`) is for this Mac only, so Mac B cannot run
a build signed with it. On Mac B first make its own profile, with the steps of index decision 1:

1. Install Xcode on Mac B, sign in with the same Apple ID (Xcode → Settings → Accounts) so that
   the Personal Team exists, and install the Apple WWDR G3 intermediate certificate if
   `security find-identity -v -p codesigning` lists no valid identity after step 2.
2. Make a temporary Xcode project (macOS → App) with the bundle id `dk.fremvaerk.p2pass.desktop`
   and the Personal Team as its team. In **Signing & Capabilities** turn on **Automatically manage
   signing** and add the **Keychain Sharing** capability (the default group is enough:
   `keychain-access-groups` = `FKCZ69Z8U6.*`). Build the project once (⌘B) so that Xcode writes the
   profile to `~/Library/Developer/Xcode/UserData/Provisioning Profiles/`.
3. On Mac B list the profiles and note the new file name and its expiry (7 days):
   `ls -lt ~/Library/Developer/Xcode/UserData/Provisioning Profiles/`.
4. On Mac B, in a checkout of this repository at the same commit, build with its own identity and
   profile:
   `apps/desktop/bundle/make-app.sh --sign "<the identity of Mac B>" --profile "<the new .provisionprofile>"`.
   `security find-identity -v -p codesigning` gives the identity name. `make-app.sh` stops if the
   profile has expired.
5. Check with `codesign -d --entitlements - <path>` that `keychain-access-groups` lists
   `FKCZ69Z8U6.dk.fremvaerk.p2pass.desktop` (the Team ID of Mac B's profile may differ if it uses
   another Apple ID; then the group differs and the check is what the script prints). Do not
   launch it before D9 on Mac B (the Local Network alert).

Both Macs: record `git rev-parse --short HEAD`, `sw_vers -productVersion` and the networks used.

### Acceptance rows

Evidence is a screenshot path or a log line. Put screenshots in `docs/testing/evidence/` or
another path you name in the row; do not commit screenshots that show real secrets.

| # | §13 phrase | Check (from the index) | Date | macOS A / B | Build | Result | Evidence |
|---|------------|------------------------|------|-------------|-------|--------|----------|
| 1 | "Two Macs create/join a vault via QR" | A creates vault "Shared"; A shows invite QR; B scans it with the camera; B lists "Shared". | | | | | |
| 2 | "with SAS" | B shows a 6-digit code; A's confirm dialog shows the same code; Allow → join completes. Decline on a second invite → B shows "Join was rejected". | | | | | |
| 3 | "CRUD all entry kinds" | On A: create, edit, delete one Login, SshKey, Card, Identity, Secret, Folder; Passkey: view, edit display fields, delete (SQ12). Each change appears on B. | | | | | |
| 4 | "incl. `Secret` with text and bytes fields" | Secret with a multiline text field and a 20 KiB `.p12` bytes field; B "Save to file" gives byte-identical output: `shasum -a 256` of the source file and of the saved file are equal. | | | | | |
| 5 | "sync over internet (direct)" | A and B on different networks. B on a **second network without a symmetric NAT** (not the iPhone hotspot: it gave no direct path on 2026-11-03, `docs/testing/net-iroh-manual.md` L2). An edit on A shows on B. Evidence: the app's status "In sync" **and** the `p2pass-node` L2 log line with a direct `Ip(...)` path (`grep 'path::selected' "$D/iroh.log" \| tail -n 3` on the L2 run on the same two networks, relay byte counters below 100,000). If B's network hides the n0 relay, the status shows "No relay server is reachable from this network, …": record it and use another network (L2 shows the DNS fix). | | | | | |
| 6 | "and LAN" | Both on one LAN with the internet unplugged on the router; an edit syncs via mDNS. | | | | | |
| 7 | "correct pause + opt-in on relay-only paths" | On B run `sudo scripts/block-udp.sh on`. A (the side that dials) shows "*B* reachable only via relay — sync paused"; the other side can show "No other device online" until its own next dial. Turn on "Allow relayed sync" on both: sync resumes. `sudo scripts/block-udp.sh off` on B at the end (the script blocks DHCP and NTP too: keep it short). | | | | | |
| 8 | (2026-11-01) LAN with the signed app | This is D9: first launch of the signed app shows the Local Network alert; Allow → LAN sync works; Don't Allow → the LAN-blocked banner, internet sync still works. | | | | | |
| 9 | (2026-11-01) parallel edit visible | A and B edit one Login offline; after sync both show the lost-version notice; Dismiss clears it. | | | | | |
| 10 | "lock/unlock with Touch ID" | Lock (menu, auto-lock, sleep); unlock with Touch ID; lock while the Touch ID prompt is open closes it (T3); after a reboot the password is required (T4). Idle and sleep do not lock while locked (R16). | | | | | |

The net-iroh item L2 (relay→direct upgrade, relay byte counters at keep-alive level during a large
`DirectOnly` transfer) is also still open: run it on the same two networks as row 5 with
`p2pass-node` (`docs/testing/net-iroh-manual.md` L2) and record it in that file's Results table.
Note 1 of that file lists it open.

Relay-only (row 7) notes: the side that dials shows "*device* reachable only via relay — sync
paused"; the other side can show "No other device online" until its own next dial (1C manual
notes 4 and 5).
