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
