# Desktop manual checks

Checks of the macOS app (`apps/desktop`) that the automated tests cannot do: they need the real
macOS accessibility tree, the WindowServer, Touch ID, a camera or two Macs. Plan 1D adds items
task by task; Task 13 runs the full §12 list (D1–D11) on the signed app.

Record each run on the item's result line: date, macOS version, build (commit and how it was
built) and the result (pass, or fail with what you saw).

## Before the run (read this first)

Added by plan 1D Task 13 and fixed in its fix round 1 (R173). It fixes the order of the whole run
and the builds. Every item that needs Mac B points back here.

**Order of the run.**

1. Mac B's profile, code and toolchain (the last part of this section). Mac A's profile exists.
2. Build the signed bundle once per Mac (next part). Do not launch it.
3. **D9 is the first launch of the signed app on each Mac**: the macOS Local Network alert shows
   once, at the first launch, and the person who runs the check must read it. Everything that
   launches the signed app comes after it: S (T1–T7, step 2), the RSS row of Step 1, D1–D8, D10,
   D11, the carried checks and the acceptance rows. The probe (K0, T1–T7 step 1) is a different
   program (`p2pass-probe.app`) and may run before.
4. Step 1's first-frame run uses an unsigned binary in Terminal; it is not the signed app (see its
   caution).

**The signed bundle, built once per Mac.** The profile of the free Personal Team lasts 7 days and
**expires 2026-11-14 08:10:27 UTC** (renewed 2026-11-07); after that `make-app.sh` stops with "the provisioning profile
expired at …: renew it in Xcode" (carried check 14).

```sh
IDENTITY="Apple Development: anatolii.lapytskyi@gmail.com (MMF5SA93UV)"
PROFILE="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/6015e87e-f1f4-46ad-b591-d8fe00e3b9da.provisionprofile"
CARGO_INCREMENTAL=0 apps/desktop/bundle/make-app.sh --sign "$IDENTITY" --profile "$PROFILE"   # prints the path of p2pass.app
git rev-parse --short HEAD                                                 # the build commit
sw_vers -productVersion                                                    # the macOS version
```

Those two values are for Mac A. On Mac B use its own values (below).

Use this one bundle for every signed check. **No later step runs `make-app.sh` without `--sign`
and `--profile`**: an unsigned `make-app.sh` replaces the bundle and drops its profile and
entitlements. Any required rebuild is explicitly signed, with the command above. D3, D5 and D8
reference only their interaction and inspection steps, not the build steps of D3, D5 or D8a.

Caution: the app uses its real data directory, `~/Library/Application Support/p2pass/`, as in
D8a; use throwaway master passwords and vaults.

**Mac B (R172).** The profile above is for Mac A only, so Mac B cannot run a build signed with it.

1. Install Xcode on Mac B and sign in with the Apple ID of its Personal Team (Xcode → Settings →
   Accounts). If `security find-identity -v -p codesigning` lists no valid identity after step 2,
   install the Apple WWDR G3 intermediate certificate.
2. Make a temporary Xcode project (macOS → App) with the bundle id `dk.fremvaerk.p2pass.desktop`
   and the Personal Team as its team. In **Signing & Capabilities** turn on **Automatically manage
   signing** and add the **Keychain Sharing** capability. Build it once (⌘B) so that Xcode writes
   the profile to `~/Library/Developer/Xcode/UserData/Provisioning Profiles/`. Then select **Product → Clean Build Folder** (⇧⌘K): the stub app that Xcode built has the same bundle id as p2pass, and while it stays, macOS can apply the Local Network permission to the wrong app (2026-11-07: the LAN banner stayed after Allow). Then
   `ls -lt "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/"` shows the new file;
   it lasts 7 days.
3. Install the Rust toolchain on Mac B (`rustup`, with the version of `rust-toolchain.toml` or the
   workspace `rust-version`). The first build of the signed bundle downloads and builds Skia: it
   takes long and needs network and free disk (about 8 GiB for the target directory).
4. Get the code on Mac B at Mac A's commit (`git rev-parse --short HEAD` on Mac A). If that commit
   is on GitHub (on Mac A, `git fetch && git branch -r --contains <commit>` lists `origin/main`),
   on Mac B: `git clone https://github.com/fremvaerk/p2pass.git p2pass && cd p2pass && git checkout
   <commit>`. Otherwise move it with a bundle. On Mac A:
   `git bundle create "$HOME/p2pass.bundle" main`. Copy the file to Mac B (AirDrop or `scp`). On
   Mac B: `git clone "$HOME/p2pass.bundle" p2pass && cd p2pass && git checkout main`; the commit
   must equal Mac A's `git rev-parse --short HEAD` (a clone of a bundle of `main` has the same
   commits). If you changed the manual after the build, the commit differs; the build commit of
   the record is then the one `git rev-parse` prints on each Mac.
5. On Mac B, with B's own values:

   ```sh
   IDENTITY_B="<the name that security find-identity -v -p codesigning prints on Mac B>"
   PROFILE_B="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/<the new file>.provisionprofile"
   CARGO_INCREMENTAL=0 apps/desktop/bundle/make-app.sh --sign "$IDENTITY_B" --profile "$PROFILE_B"
   codesign -d --entitlements - <the path it prints>
   ```

   `make-app.sh` puts the Team ID of B's profile into the entitlements; the output of `codesign`
   must list `keychain-access-groups` with `<that Team ID>.dk.fremvaerk.p2pass.desktop` (it differs
   from `FKCZ69Z8U6` when B's Apple ID is another account; then K0 and S on B use B's group).
   `make-app.sh` stops if the profile has expired. Do not launch it before D9 on Mac B.
6. Every command of D3, D4, D9, D10, D11 and the acceptance rows that says `$IDENTITY` and
   `$PROFILE` uses `$IDENTITY_B` and `$PROFILE_B` on Mac B.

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
   before the window; allow it. (History: this step was the first, ad-hoc run of D8a. For the Task
   13 run on the signed app skip this step: do not build again, and use the one signed bundle of
   "Before the run", above; an unsigned `make-app.sh` would replace it.)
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
   (For the Task 13 run on the signed app skip this step: use the signed bundle of "Before the
   run", above, and follow steps 2 onward. Mac B needs its own profile and code from there.)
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

1. Build and open the bundle: `apps/desktop/bundle/make-app.sh`, then `open <path>`. (For the
   Task 13 run on the signed app skip the build: use the signed bundle of "Before the run", above.) Unlock (or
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
2026-11-14: renew it in Xcode first if the scripts say that it expired):

```sh
IDENTITY="Apple Development: anatolii.lapytskyi@gmail.com (MMF5SA93UV)"
PROFILE="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/6015e87e-f1f4-46ad-b591-d8fe00e3b9da.provisionprofile"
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
2. **The signed app launches (S).** This is not the first launch of the signed app: D9 comes first
   ("Before the run", at the top). Do not build again: `open` the path of the one signed bundle
   that "Before the run" built. Pass: the window shows (no alert that the app is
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

## M1–M20 — the menu bar icon and the close button (to run by hand)

Added with the menu bar icon (2026-11-07), corrected in its fix rounds 1 to 4; M20 added on
2026-11-13 (the window opens on the active Space and on the clicked display). Not run yet: the
implementer does not launch the app.

What it checks: the automated tests cover the setting (core), the controller's cache, its start
read and its switch (also a lock during a set), the Lock/Unlock item, the close action, the icon's
Lock, the stop of a scan when the window hides, the idle check (the cached auto-lock minutes and
their two writers, the start read and a set, in any order of completion and across a lock; the
on-time limit, a missed interval with its observation record, an event lag, the check before a
modal panel and its re-seed after it), the bridge's check before a panel and at the activation of
a shown window (its own handlers, with no real panel), the idle check before an explicit show, the
click decision (`platform::status_item::is_menu_click`), the hide state of the window (a late
activation does not reopen it), the App Nap activity's begin and end, the will-become-active
observer (a notification posted in the test process), and the place of the window
(`platform::window`: the centered origin on the clicked display's visible frame, the top-left
corner for a larger window, displays with negative coordinates, the screen under the mouse, the
display that a window is on, no move on the same display, `MoveToActiveSpace` added to the other
flags, and in `bridge/tray.rs` the move of a minimized window before its restore). They cannot see
the status item, the clicks, the menu, the Dock icon (the activation policy), the activation of the
app, the close button, App Nap, the camera light, a crash at quit, the real displays and Spaces, or
whether macOS moves the window and does not switch Spaces.

Caution: the app uses its real data directory, as in D8a; use a throwaway master password. Use the
signed bundle of "Before the run".

**Start states.** Each check starts from the state on its "Start:" line, not from the end of the
check before it.

- **A (open):** p2pass runs and is unlocked, the window is open on the main window, no sheet or
  dialog is open, **Keep running in the menu bar when the window closes** is on (Settings → General,
  the first switch; on is the default) and **Lock after** is **15 minutes**. To get there: if
  p2pass does not run, open it from Finder; if the window is hidden, click the icon; unlock; open
  Settings → General and set the switch on and **Lock after** to **15 minutes** if they differ;
  press Escape until no sheet shows.
- **B (hidden):** A, then click the window's close button (red).
- **Off:** p2pass does not run (quit it with ⌘Q if it runs).

**Crash check.** Before M1, run `ls -t ~/Library/Logs/DiagnosticReports | grep -i p2pass | head -1`
and note the newest entry (or "none"). After each quit below, run it again: it passes when it shows
the same entry, and no "p2pass quit unexpectedly" dialog showed.

1. **The icon.** Start: Off. Open p2pass from Finder. Pass: a key icon shows in the menu bar (top
   right) and follows the menu bar's light or dark look; the Dock icon and the window show. On the
   lock screen, a right click on the icon shows a menu with **Unlock** (and no **Lock**). Unlock:
   the menu now has **Lock** (and no **Unlock**).
2. **Left click.** Start: A. Put another app's window over the p2pass window, then click the icon
   with the left button. Pass: the p2pass window comes to the front and p2pass is the active app.
   Minimize the window (yellow button) and click the icon again: the window comes back from the
   Dock.
3. **Right click, and the three ways the menu closes.** Start: A. Put another app in front. Click
   the icon with the right button. Pass: a menu shows under the icon: **Open main window**,
   **Lock**, a separator, **Quit**; no window comes to the front, and the menu bar of the front app
   stays (a click on the icon does not activate p2pass). Then:
   - press Escape: the menu closes; click the icon with the left button: the window comes to the
     front (the menu did not stay on the icon);
   - put the other app in front, open the menu again and click outside it (on the desktop): the
     menu closes; a left click on the icon brings the window to the front;
   - put the other app in front, open the menu again and choose **Open main window**: the window
     comes to the front; put the other app in front again and click the icon with the left button:
     the window comes to the front (no menu).
4. **Control-click.** Start: A. Put another app in front. Hold Control and click the icon with the
   left button. Pass: the same menu as in M3. Choose **Open main window**: the window comes to the
   front.
5. **Lock and Unlock.** Start: A. Open the icon's menu. Pass: it has **Lock** and no **Unlock**.
   Choose **Lock**: p2pass locks as with ⌘L (the lock screen; the window does not come to the front
   by itself). Open the menu again: it has **Unlock** and no **Lock**. Put another app in front and
   choose **Unlock**: the window comes to the front on the lock screen (with Touch ID on, the prompt
   starts by itself, R145). Before the first setup (onboarding) the menu has neither item: check
   this only on a second macOS user account (a fresh data directory), or record "not run".
6. **Close, option on.** Start: A, with an item selected in the list. Click the window's close
   button (red). Pass: the window hides, the Dock icon goes, the menu bar shows the next app's
   menus, and the icon stays. p2pass still runs (`pgrep -x p2pass-desktop` prints a number) and
   syncs: change an item on Mac B, then click the icon and see the change. The close does not lock:
   the window opens on the main window, with the same item selected.
7. **Back from the icon.** Start: B. Click the icon with the left button. Pass: the window and the
   Dock icon show again, and the menu bar has p2pass's menus: the app menu (p2pass) and **Vault**.
   Press ⌘,: Settings opens. Press Escape, then ⌘L: p2pass locks (the menu bar works, not only its
   titles).
8. **A second start while hidden.** Start: B. Open p2pass from Finder (double-click the bundle).
   Pass: the window opens and comes to the front, with the Dock icon and the **Vault** menu (press
   ⌘,: Settings opens; press Escape). Repeat it three more times, each from state B (before each
   start, close the window with the close button): with Spotlight, with
   `open "<path of p2pass.app>"` in Terminal, and with a second process:
   `"<path of p2pass.app>/Contents/MacOS/p2pass-desktop"; echo exit=$?` (it prints only `exit=0`;
   R20). Record which ones open the window. Last, from state B again, start p2pass once more from
   Finder and close the window at once when it shows: it stays closed (a late activation does not
   reopen it).
9. **⌘Q while hidden.** Start: B. Click the desktop (Finder in front; Finder has no Quit) and press
   ⌘Q. Pass: p2pass keeps running (the icon stays). Click the icon with the left button (the window
   opens) and press ⌘Q: p2pass quits (the icon goes, `pgrep -x p2pass-desktop` prints nothing), and
   the crash check passes.
10. **Quit from the icon clears the clipboard (R56).** Start: A. Copy a password with **Copy**, and
    within 90 seconds choose **Quit** in the icon's menu. Pass: the icon and the Dock icon go, the
    process ends within about 6 seconds, a paste into a text editor gives nothing, and the crash
    check passes. Then the same with the window hidden: open p2pass from Finder and unlock (state
    A), copy a password, close the window (state B), and choose **Quit** in the icon's menu within
    90 seconds: the same results.
11. **Close, option off.** Start: A. Open Settings → General, turn **Keep running in the menu bar
    when the window closes** off, and press Escape. Copy a password with **Copy**. Click the
    window's close button. Pass: p2pass quits (the window, the Dock icon and the icon go; the
    process ends within about 6 seconds), the paste gives nothing, and the crash check passes. Open
    p2pass from Finder and unlock, and open Settings: the switch is still off. Turn it on, and press
    Escape.
12. **Auto-lock and sleep while hidden.** Start: A. Set **Lock after** to **1 minute**, press
    Escape, and close the window (state B). Do not touch the Mac for 2 minutes. Pass: the icon's
    menu shows **Unlock**, and **Open main window** shows the lock screen. Unlock, and close the
    window again. Put the Mac to sleep (Apple menu → **Sleep**) and wake it: the icon's menu shows
    **Unlock**. Then choose **Unlock**, unlock, set **Lock after** to **15 minutes**, and press
    Escape (state A).
13. **App Nap while hidden.** Start: A. Open Activity Monitor, the **Energy** tab, and show the
    **App Nap** column (View → Columns → **App Nap**). In p2pass set **Lock after** to **1 minute**,
    press Escape, and close the window (state B). Watch the App Nap column of p2pass for 2 minutes,
    and move the mouse every 20 seconds (so that p2pass stays unlocked). Pass: it stays **No**. Then do
    not touch the Mac for 3 minutes; move the mouse and at once click the icon: the window shows the
    lock screen, not the vault. (After the lock the column may show **Yes**.) Unlock, set **Lock
    after** to **15 minutes**, and press Escape (state A).
14. **Quit from the app menu clears the clipboard (R56).** Start: A. Copy a password with **Copy**,
    then choose **Quit p2pass** in the app menu (p2pass) within 90 seconds. Pass: p2pass quits, the
    paste gives nothing, and the crash check passes.
15. **A quit while a Settings set runs.** Start: Off. Open p2pass from Finder, unlock, and open
    Settings → General. Click **Keep running in the menu bar when the window closes** and press ⌘Q at
    once. Pass: p2pass quits and the crash check passes. Open p2pass from Finder, unlock, and open
    Settings: the switch shows on or off, never a broken state (the set is atomic). Record which
    value it shows; turn it on, and press Escape.
16. **The camera when the window hides (R109).** Start: A, on a Mac with a camera. Choose **Join a
    vault…**, then **Scan QR code** (the camera light comes on). Click the window's close button.
    Pass: the camera light goes off at once. Click the icon: the join sheet shows its paste view,
    not the camera. Press Escape (state A).
17. **A join request while hidden (R91).** Start: A on Mac A and on Mac B. On Mac A, make a new vault
    (**+**, name it "M17": Mac B is not a member), choose **Invite a device…** for it, and note the
    code. Close the window on Mac A (the invite stays open in the hidden window). On Mac B, choose
    **Join a vault…**, paste the code and click **Join**. Pass: Mac A's window opens with the join
    confirmation in front (on purpose: it needs the answer). Record what showed and whether macOS
    brought the window to the front. Click **Decline**.
18. **Full screen.** Start: A. Click the green button (full screen), then the close button. Record
    whether an empty full-screen Space stays. Click the icon: record whether the window opens in
    full screen or not. Leave full screen (green button) if it is in full screen.

19. **A long open panel does not lock an active user.** Start: A. Set **Lock after** to **1
    minute** and press Escape. Select a Secret, click **Edit**, and choose **Add file field…** (the
    open panel shows). Stay in the panel for 90 seconds and move the mouse in it all the time. Click
    **Cancel** in the panel, then **Cancel** in the edit form (a selection would close the form
    too), then keep working in p2pass (move the mouse, select items) for 30 seconds. Pass: p2pass
    stays unlocked. Set **Lock after** to **15 minutes** and press Escape (state A).

20. **The active Space and the clicked display.** Start: A, on a Mac with two displays (display 1
    and display 2), with **Displays have separate Spaces** on (System Settings → Desktop & Dock →
    Mission Control; on is the default) and two Spaces on display 1 (Mission Control: **+** at the
    top). Each part starts with the window not in full screen. The menu bar (with the icon) shows on
    each display.
    - (a) **The other display.** Move the window to display 1, then click another app's window on
      display 2. Click the icon in the menu bar of display 2 with the left button. Pass: the window
      comes to the front on display 2, centered in it (below its menu bar, above its Dock), with
      the same size. Then the same with the window hidden: move the window back to display 1,
      click the close button (state B), and click the icon on display 2. Pass: the window shows
      centered on display 2.
    - (b) **The other Space.** Move the window to display 1, Space 1. Go to Space 2 of display 1
      (Control-Right Arrow or Mission Control) and click another app's window there. Click the
      icon on display 1 with the left button. Pass: the window shows on Space 2, and macOS stays
      on Space 2 (no slide to Space 1). Go to Space 1: the window is no longer there. Then the same
      with the window hidden: close the window on Space 1 (state B), go to Space 2, and click the
      icon. Pass: the window shows on Space 2, and macOS does not switch Spaces.
    - (c) **The same display.** Move the window to the top-left area of display 2 and note its
      place. Click another app's window on display 2, then click the icon on display 2. Pass: the
      window comes to the front at the same place (it does not move to the center). Click the close
      button (state B) and click the icon on display 2 again: the window shows at the same place.
    - (d) **"Open main window" and "Unlock".** Move the window to display 1. Click the icon on
      display 2 with the right button and choose **Open main window**. Pass: as in (a), the window
      comes to the front centered on display 2. Then lock (⌘L), move the window to display 1, and
      choose **Unlock** in the icon's menu on display 2: the window shows the lock screen,
      centered on display 2.
    - (e) **The other shows keep the place.** Move the window to display 1 and close it (state B).
      With the mouse on display 2, open p2pass from Finder (a second start). Pass: the window
      shows on display 1, at its place (only a show from the icon moves it). Record what happens
      when the window was on another Space of display 1 (rule: it comes to the active Space).
    - (f) **Minimized.** Move the window to display 1 and minimize it (yellow button). Click the
      icon on display 2. Pass: the window comes back from the Dock onto display 2, centered, with
      no jump: the restore animation ends there, and the window does not show at its old place on
      display 1 first or move after the animation. Then minimize it on display 2 and click the icon
      on display 2: it comes back at the same place.

Pass: M1 to M16, M19 and M20 (a) to (d) and (f) as described (M5's onboarding part may be "not
run"); M17, M18 and M20 (e)'s Space record are records.

| Date | macOS | Build | Result |
|------|-------|-------|--------|

## V1–V4 — the visual restyle (to run by hand)

Added with the visual restyle (2026-11-09). Not run yet: the implementer does not launch the app.

What it checks: the snapshot goldens cover the layout at scale 2 in light and dark. They cannot see
the app icon (Dock, Finder, ⌘Tab, About), the menu bar icon, text at scale 1, or the VoiceOver
names. Use the signed bundle of "Before the run".

1. **The app icon.** Pass: the p2pass logo (white rings on a teal rounded square) shows in the
   Dock, in Finder (`p2pass.app`, Get Info), in the ⌘Tab switcher and in the About panel, in a
   light and in a dark appearance (System Settings → Appearance). macOS may draw this legacy
   `.icns` inside a grey tile in the Dock (spec C10): record it. It is not a failure.
2. **The menu bar icon.** Pass: the icon is the logo as a rounded square with the two rings cut
   out, and it follows the menu bar: dark on a light menu bar, white on a dark one (change the
   wallpaper or the appearance to see both). The VoiceOver name of the icon is "p2pass".
3. **Text at scale 1.** On a non-Retina display (or an Apple display set to a low-resolution
   mode), open the main window, an item and Settings. Pass: the text is readable, not blurred or
   cut, and the buttons and fields keep their size. The goldens do not cover scale 1.
4. **VoiceOver names of the icon buttons.** Turn VoiceOver on (⌘F5). Pass: VoiceOver says
   "Lock" (toolbar), "Unlock" (lock screen), "Settings", "Copy …" and "Show …" or "Hide …" on a
   field, and "Regenerate" in the generator; none says only "button".

| Date | macOS | Build | Result |
|------|-------|-------|--------|

## SD1 — Sync details: the Mac's fingerprint against the node's `status` (to run by hand)

Added by the sync details plan, Task 7 (design §5, 2026-11-13). Not run yet: the implementer does
not launch the app. It needs the backup node of `docs/testing/headless-manual.md` (H2 joined it to
a vault of this Mac; H3 is its sync check) and a signed build of this commit.

What it checks: the controller tests and the golden `sync_details_sheet` pin the texts and the
layout; only a real run shows that the Mac and the node print the same fingerprint for one set of
records.

1. On the Mac, open the vault row's "…" menu of the vault that the node holds. Pass: the menu has
   **Sync details…** after **Invite a device…**. Choose it. Pass: the sheet "Sync details" shows
   the vault's name, "This Mac" with `<n> records · <8 hex>`, and the node's name with two lines,
   "Last confirmed it had all records of this Mac: <time>" and "Last confirmed this Mac had all
   its records: <time>".
2. Wait until the vault's status line shows "In sync". On the host:
   `sudo -u p2pass p2pass-headless status; echo exit $?`. Pass: the node's vault line ends with
   `records <n> fingerprint <8 hex>`, and `<n>` and the 8 hex digits are the same as on the Mac
   (the sheet reads again on each sync event and once a minute; close and open it to read now).
3. Edit an item on the Mac (a save adds one record). Pass: after "In sync" again, close and open
   the sheet and run `status` again: both show the same new fingerprint, and `<n>` is one higher
   than in step 2. "Last confirmed it had all records of this Mac" moves only when a new vector of
   the node covers the edit (the next session, or the node's re-check after 6 idle minutes):
   record the time you saw.
4. Start a leave of the vault (**Leave vault…**, then **Leave**) and open the menu while the leave
   runs: **Sync details…** is disabled. (Use a throwaway vault: the leave deletes the Mac's copy.)

| Date | macOS | Build | Result |
|------|-------|-------|--------|

## Step 1 — measurements (ADR 0025 asks for Skia numbers)

Added by plan 1D Task 13. The ADR 0025 prototype used FemtoVG (OpenGL) and the software renderer;
the app uses Skia (Metal): `slint` with `renderer-skia` and `backend-winit`, no default features
(`apps/desktop/Cargo.toml`). The numbers are for the record only. They set no limit. Units: MB is
10^6 bytes, as in the ADR; bytes are given too.

**Release binary size.** Measured by the agent on 2026-11-06 from an unsigned release bundle
(`CARGO_INCREMENTAL=0 apps/desktop/bundle/make-app.sh`, build `463eccf` plus the
`measure-first-frame` feature code, which the default build does not compile):

```sh
stat -f %z /Users/ala/.tmp/cargo/p2pass.app/Contents/MacOS/p2pass-desktop
file /Users/ala/.tmp/cargo/p2pass.app/Contents/MacOS/p2pass-desktop
```

The binary is **not stripped**: the workspace `Cargo.toml` has no `[profile.release]`, so Cargo's
defaults apply (no `strip`, no `lto`), and `nm` lists about 128,000 symbols. `strip` on a copy
gives 42,496,776 bytes (42.5 MB); nothing in the build does that.

Caveats. The comparison with ADR 0025's 13.6 MB (stripped, FemtoVG) is not a Skia-only delta: the
app also holds iroh, p2pass-core, SQLite, tokio, objc2 and the camera code that the prototype did
not have. ADR 0025's iOS Skia figure, 17.5 MB stripped, is the closer reference for the renderer
alone.

**First frame.** The feature `measure-first-frame` (off by default; `make-app.sh` and the build of
the bundle do not use it; `scripts/check.sh` builds and tests it on its own) installs one
`set_rendering_notifier` on the main window. After the first rendered frame it prints once to
stderr `p2pass-desktop: first frame after <n> ms`: the time since the top of `main()`, the ADR
0025 method (process start is not in it). Caveat: in the app `run()` opens the store, builds the
window and binds the transport before the event loop starts, so the number includes work that the
prototype did not do; it is not like for like with the ADR's 180–295 ms (first run after a build
455 ms).

**Caution before the first command below.** The binary is **unsigned** and runs in Terminal. It
reads the device keys in the login keychain (macOS can show a keychain prompt before the window:
allow it; the time of the prompt is in the number if it shows before the notifier, so repeat the
run after "Always Allow"), and it uses the real data directory, as in D8a. A Terminal run shows
no Local Network alert (D9 needs the signed app) and it is not the signed app's number.

1. In the repository root build the binary with the feature (not the bundle):
   `CARGO_INCREMENTAL=0 cargo build --release -p p2pass-desktop --features measure-first-frame`.
   The binary is `/Users/ala/.tmp/cargo/release/p2pass-desktop` on this Mac (`cargo metadata`
   shows the target directory elsewhere).
2. In Terminal, the **first run after the build** (record it apart):
   `/Users/ala/.tmp/cargo/release/p2pass-desktop 2>&1 >/dev/null | grep 'first frame'`. The window
   shows the lock screen (or onboarding); the line prints; quit with ⌘Q.
3. Run the same command 5 more times, quitting each time. Record the five numbers.
4. No rebuild is needed afterwards: the signed bundle holds its own copy of the binary, and the
   feature build does not change it. (The feature binary replaces the default release binary at
   `/Users/ala/.tmp/cargo/release/p2pass-desktop`, which carried check 1 uses: build the default
   one again with `cargo build --release -p p2pass-desktop` before that check.)

**RSS after 30 s on the main window.** Only after D9 and S: with the **signed** app, unlocked, on
page Main (the list of the first vault), leave it 30 seconds without input, then in Terminal:

```sh
ps -o rss= -p $(pgrep -x p2pass-desktop)
```

The number is in KiB. ADR 0025: about 100 MB (99–105 MB) with FemtoVG.

| Measure | Date | macOS | Build | Mac | Value | ADR 0025 (FemtoVG) |
|---------|------|-------|-------|-----|-------|--------------------|
| Binary size (`stat -f %z`) | 2026-11-06 | 27.2 | `463eccf` + feature code, unsigned release, Skia, not stripped | this Mac (arm64) | 57,907,008 bytes (57.9 MB; stripped copy 42,496,776 bytes, 42.5 MB) | 13.6 MB, stripped |
| First frame, first run after the build (ms) | | | | | | 455 |
| First frame, runs 2–6 (ms) | | | | | | 180–295 |
| RSS after 30 s on Main (KiB) | | | | | | about 100,000 |

## Known limits

The brief's text, verbatim: ""Known limits" — the accepted limits of the Task 5 "About sync" text
(more than 4 member devices behind one public IP, more than 32 vaults shared with one device, more
than about 16 devices on one IPv6 /64)".

The app's text (`apps/desktop/ui/main.slint`, About sync): "Sync can be slow or fail for some
devices when more than 4 of your devices share one public IP address, when you share more than 32
vaults with one device, or when more than about 16 devices share one IPv6 network."

The causes, from the code (`crates/net-iroh/src/inbound.rs` header, 1C notes):

- The inbound caps per source (`inbound.rs`, header): 4 connections in flight and 8 open for each
  source. A LAN source (private IPv4, link-local, ULA, an IPv6 address in the /64 of the local
  address) is its full address with those 4 / 8 caps, plus an aggregate cap for its LAN IPv6 /64:
  16 in flight and 32 open (the "about 16 devices on one IPv6 network" limit). An internet source
  is a full IPv4 address, or an IPv6 /64 prefix with the 4 / 8 caps, plus a /48 bucket (8 / 16). A
  device over a cap is refused until a connection closes.
- The vault limit: one QUIC stream per shared vault (`conn.rs`, a stream window of 32), and the
  discovery record carries at most 27 topic tags (`discovery.rs`, `MAX_TAGS`). The exact source of
  "32 vaults" is the stream window; the 27-tag limit is stricter for discovery by tag. Recorded as
  found; not measured.

## Before an App Store build

The brief's text, verbatim: ""Before an App Store build" — iroh's default feature
`fast-apple-datapath` uses a private XNU API (fine for Developer ID)".

That is fine for a Developer ID build (outside the App Store). Before an App Store build, check
whether App Store review accepts it, or turn the feature off and measure the sync speed again.

## D1–D11 — §12 desktop checklist (to run by hand on the signed app)

Added by plan 1D Task 13 (the brief's Step 2). Nobody has run these on the signed app yet. The
agent prepared them and did not launch the app (R168). Read "Before the run" first. Run them on
the signed bundle of that section; record each run on its result table: date, macOS version,
build commit, Mac, pass / fail / blocked, evidence (a screenshot path or a log line). Two labels mark a
step whose result nobody has seen: "not run yet" (the source sets the behaviour, and the step
names it with its file and line; check that the run agrees) and "not established by source" (only
a run can tell: write down what you saw).

### D1 — Touch ID, including Cancel

> "D1 Touch ID incl. cancel (Task 12, or "blocked" under fork b)"

This is T1–T7 (above): T1 (enrol, lock, unlock; the launch order; sleep and wake), T2 (Cancel in
the prompt), T3 (⌘L while the prompt is open), T5, T6, T7, with K0 (the probe's read) and S (the
signed launch, after D9) first. If the profile is unusable, D1 is "blocked" (fork b), not failed.
Record the run on the T1–T7 table and add one line here.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D2 — reboot invalidation

> "D2 reboot invalidation"

This is T4 (above). Record it on the T1–T7 table and here. R156: one extra Touch ID prompt after a
reboot is expected (the stale item is deleted at the first attempt after a finger, not at start);
note whether you saw it.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D3 — QR scan

> "D3 QR scan"

This is the D3 section (above), steps 2 to 10 on the signed bundle (skip its step 1, the build; on
Mac B use B's bundle and profile from "Before the run"), including the 220 pt invite QR scan of its
steps 4 and 5. Needs a real camera (two Macs, or one Mac and a printed screenshot). Record it on the
D3 table.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D4 — join-confirm, including disconnect-after-admit

> "D4 join-confirm incl. disconnect-after-admit (quit the joiner right after Allow → the no-ack message)"

Needs Macs A and B (B's bundle from "Before the run"). On A choose a vault's "…" menu → **Invite a
device…**. On B choose "+" → **Join a vault…**, make sure **Paste code** is selected, paste the
code, and **click Join** (pasting alone does not submit; a scan submits by itself). Click **Join**
after each pasted code, in every variant below.

1. B shows a 6-digit code; A shows the join-confirm dialog with the same code. Pass: the codes are
   equal. Check that the app comes to the front on A when another app is active (carried check 5).
2. Click **Allow** on A. Pass: B shows "Joined" and the vault's name; the vault appears in B's
   sidebar after the first sync.
3. Make a second invite; paste, **Join**; click **Decline** on A. Pass: B shows "Join was
   rejected".
4. Make a third invite; paste the code on B and click **Join**; when A shows the dialog click
   **Allow** and at once quit p2pass on B with ⌘Q. Pass: A shows "*B's name* was added to *vault*
   but may not have received the key. If it doesn't appear in sync, create a new invite."
5. A second no-ack message while the first shows queues behind it (one at a time). Click **OK**;
   the next one shows.
6. Block UDP on B: `sudo scripts/block-udp.sh on`. Make an invite on A; on B paste, **Join**. Pass:
   B shows "Only a relayed path to the other Mac is available. Continue through a relay? …" with
   **Continue** and **Cancel** (design 2026-11-10 §4.8: a join uses a relay only after a consent on
   both sides). Click **Continue** on B. Pass: B shows a 6-digit code; A's join-confirm dialog
   shows the same code and the line "This join goes through a relay (end-to-end encrypted). Allow
   also turns on relayed sync for this vault on this Mac." Click **Decline** on A. Pass: B shows
   "Join was rejected"; "Allow relayed sync" is unchanged on both Macs (only an Allow turns it on).
   Then `sudo scripts/block-udp.sh off`. The successful relayed join is checked in
   `docs/testing/headless-manual.md`.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D5 — auto-lock and sleep

> "D5 auto-lock and sleep"

This is the D5 section (above), steps 2 to 11, on the signed bundle (skip its step 1, the build;
open the signed app and unlock): lock after 1 minute idle, the lid close, the native Vault → Lock
(⌘L) menu path, and the VoiceOver check at the wrap stop of a sheet (D8, step 7). Record it on the
D5 table.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D6 — input methods (IME)

> "D6 IME — Ukrainian `пароль` and Japanese `ぱすわーど` → Space: composition inline, candidate window near the field"

1. Select the Ukrainian input source (menu bar input menu, or the Globe key). In a text field (the
   vault name in "+" → **New vault…**, or a Login's name) type `пароль`. Pass: the letters show
   at once, with no stray Latin letters and no doubled characters.
2. Select Japanese (Hiragana). Type `pasuwa-do` (the composition becomes `ぱすわーど`), then press
   **Space**. Pass: the composition (underlined) shows inline in the field and the candidate window
   opens near the field. Not established by source (only a run can tell): where the candidate window
   opens, whether Return takes the choice and the field holds the chosen text, and whether Escape
   during a composition ends the composition without closing the sheet.
3. Do steps 1 and 2 in a search field and in a multiline field (a Secret's text field).
4. In a password field (Settings → General → Change master password) switch to the Ukrainian
   source and type. Not established by source: record what happens (macOS secure-input rules apply: the input
   method may switch to ABC).

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D7 — typing, paste, selection, reveal button, edit shortcuts

> "D7 typing, paste, selection, reveal button in the password field, and ⌘C, ⌘V, ⌘X, ⌘A, ⌘Z in a text field (there is no Edit menu, Task 11)"

1. In a text field type `hello world`. Select a word by double click; select all with ⌘A; move
   with the arrow keys, ⌥ + arrows (by word), ⌘ + arrows (line start and end); extend with Shift.
2. ⌘C then ⌘V: the text is copied and pasted. ⌘X cuts it. ⌘Z undoes the last change. Record each.
3. Paste text copied in another app into the field. Record what happens.
4. In a password field type `hunter2`, click **Show**: the text shows; **Hide**: dots again. The
   cursor and selection stay sensible (not established by source). Clipboard check, not run yet:
   ⌘C and ⌘X are refused in a password field, concealed and shown (`widgets/password_field.slint`
   ~178, R26). First copy a known value (type `known-value` in a text field, select it, ⌘C). Then
   in the password field select the text (⌘A) and try ⌘C and ⌘X, once concealed and once shown.
   Paste into a text editor: it must still show `known-value`, and the password field's text must
   still be there after ⌘X.
5. In a multiline field (a Secret's text field) press Return. Not run yet: it inserts a new line
   (`widgets/text_area.slint` ~56, `single-line: false`).

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D8 — VoiceOver smoke test, and D8a repeated on the signed app

> "D8 VoiceOver smoke test (lock screen, sidebar, list, detail, Copy / Show buttons, join-confirm dialog; a password field must not be read aloud; D8a — run by the user after Task 4, before Task 5 — is repeated here on the signed app for every `PasswordField`: lock, onboarding, change password, concealed edit fields)"

Turn VoiceOver on with ⌘F5 (or System Settings → Accessibility → VoiceOver). VO = Control+Option.

1. **Lock screen.** VoiceOver reads the field "Master password" as a secure text field and does not
   read any typed character aloud; the **Show** / **Hide** button reads.
2. **Sidebar**: vaults and folders are announced with their names. **List**: each row reads its
   name and subtitle. **Detail**: the fields read with their labels.
3. **Copy and Show buttons**: each reads its label and presses with VO + Space. A concealed
   password field is **not read aloud** (no characters).
4. **Join-confirm dialog**: when a join request shows, VoiceOver moves to the dialog and reads its
   title and the 6-digit code.
5. **D8a on the signed app, for every `PasswordField`.** Open Accessibility Inspector (Xcode →
   Open Developer Tool → Accessibility Inspector), choose the p2pass process, and apply D8a's
   steps 3 to 8 to each field below **in place** (type `hunter2` in the field, do not submit,
   point at the field, check the role `AXSecureTextField`, label and value dots only; open its
   children; **Show**; **Hide**; check again). Do not go back to the lock screen between fields.
   The real fields (from `apps/desktop/ui/`):
   - Lock screen: **Master password** (`lock.slint`).
   - Onboarding (use a second macOS user, or move the data directory away first): **Master
     password** and **Confirm master password** (`onboarding.slint`).
   - Settings → General → Change master password: **Current master password**, **New master
     password**, **Confirm new master password** (`settings.slint`).
   - Login edit form: **Password** and **One-time code secret** (`edit.slint`).
   - SSH key edit form: **Private key**.
   - Card edit form: **Number** and **Security code** (there is no PIN field).
   - Secret edit form: a concealed text field, labelled **Field n value** (`secret_edit.slint`):
     add a text field and mark it concealed.
6. **After Hide, point twice.** With Accessibility Inspector, point at the field after **Hide**,
   wait 3 seconds, and point again: the value must be dots on **both** reads (D8a once saw a
   shown-state read out of step; the concealed state must be steady).
7. **The wrap stop of a sheet.** Open Settings and press Tab until the focus wraps: VoiceOver
   reads the sheet's title as the sheet's role and label at the wrap stop (R131), and a focus ring
   shows on the card.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D9 — Local Network permission on the signed app

> "D9 Local Network permission on the **signed** app (Terminal runs do not count, TN3179): first launch → the macOS alert names p2pass with the `NSLocalNetworkUsageDescription` text; "Allow" → LAN sync works with the router uplink unplugged; "Don't Allow" → the LAN-blocked banner appears and internet sync still works. Caution: on macOS 27.2 and later, reset the decision with the remove (−) button in System Settings → Privacy & Security → Local Network (TN3179, updated 2026-10-06); on earlier macOS the decision cannot be reset, so test "denied" on a second macOS user account or in a VM"

This is the first launch of the signed app on each Mac ("Before the run"); Mac B uses its own
bundle and profile. Do not launch the signed app before this check.

**Caution before step 3.** To test "Don't Allow" you must reset the decision. On **macOS 27.2 and
later** remove the p2pass entry with the **−** button in System Settings → Privacy & Security →
Local Network (TN3179, updated 2026-10-06). On **earlier macOS** the decision cannot be reset:
test "denied" on a second macOS user account or in a VM, and run steps 1 and 3 there.

1. **First launch.** Open the signed `p2pass.app` from Finder. Pass: macOS shows the Local Network
   alert, it names p2pass, and it shows the text "p2pass finds and syncs with your other devices
   on this network." (`NSLocalNetworkUsageDescription`).
2. **Allow.** Click **Allow**. With A and B paired, unplug the router's uplink (both Macs stay on
   the LAN) and edit an entry on A. Pass: it appears on B through mDNS (the status shows "In
   sync").
3. **Don't Allow.** After the reset above, quit and launch p2pass again, click **Don't Allow**.
   Pass: the banner "LAN sync is blocked by macOS settings. Allow p2pass in System Settings →
   Privacy & Security → Local Network." shows, and sync over the internet (uplink plugged in) still
   works.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D10 — device-key migration (Open decision 2)

> "D10 device-key migration (Open decision 2): migrate or restore the device to a second macOS user account or a VM (Migration Assistant or a Time Machine restore); confirm the device key is readable and the `PeerId` is unchanged; if not, the user reconsiders decision 2"

The app does not show the full `PeerId` (Settings → Devices shows a name or an 8-character
fallback). Read it from the database with the app **quit**. The peer id is the `peer_id` column of
the row `id = 1` of the table `devices` in `p2pass.sqlite3`
(`crates/core/src/store/schema.sql`, `store/mod.rs`). This command is read-only:

```sh
sqlite3 -readonly "$HOME/Library/Application Support/p2pass/p2pass.sqlite3" \
  'SELECT lower(hex(peer_id)) FROM devices WHERE id = 1;'
```

The 64 hex characters are the 32 bytes of the peer id in the form `PeerId::to_hex` prints
(`crates/core/src/ids.rs` ~35, ~82), the same form as the `device <hex>` line of `p2pass-node init`
(`p2pass-node.rs` ~335). Not run yet: the query shows the same form.

1. On Mac A, quit p2pass. Run the command. Record the full value (**before**).
2. Migrate or restore Mac A's user to a second macOS user account or a VM (Migration Assistant, or
   a Time Machine restore of the user's folder and keychain).
3. In the restored account, with p2pass quit, run the same command. Record the full value
   (**after**). Pass: equal to **before**.
4. Open the signed p2pass in the restored account and unlock. Pass: it starts and shows the vault
   (no "cannot open the vault store" error: `load_identity` stops with "device identity missing or
   changed in the keychain" when the keychain item did not come across).
5. If it fails (another value, or the key is unreadable), report it: the user reconsiders
   decision 2 (`ThisDeviceOnly` or the data-protection keychain).

Keep the restored account or VM for D11.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

### D11 — forked identity

> "D11 forked identity: run the restored copy and the original against one vault → the fork banner appears on the third device and nothing loops in "syncing""

A: the original; R: the restored copy; C: a third device, a member of the same vault. **The banner
check needs the signed desktop app on C** (Mac B, with its own bundle from "Before the run").
`p2pass-node` on C is supplementary evidence only: when it sees the fork it prints
`p2pass-node: device <short id> is forked in vault <vault id>` (`p2pass-node.rs` ~723); that line
does not replace the banner.

How the source detects a fork (read before the steps). Records are named by `(author, seq)`
(spec §5, "Forked author"). A fork shows only when a record arrives whose `(vault, author, seq)`
is already held with another hash (`ingest.rs` ~259–266, then `Forked` in `session.rs` ~733–735).
A session sends a record only in three ways: the checkpoint for a fresh peer (`session.rs` ~572),
the backfill from the peer's mark **plus one** (`session.rs` ~633), or a live push of a record
written while the session is open (`session.rs` ~186, `core.rs` ~691 `local_writes`: only local
writes). The core test `forked_vault` (`session.rs` ~2173–2245) is the pattern: C' (the clone)
has a **complete session open** with B; B gets X from C in another session; C' then writes Y at
the same `seq` and pushes it live; B holds X at that `seq`, so B answers `Forked`. Therefore
**the clone must write while its session with C is open, after C holds the original's record**.

**An ordering that stays undetected (code follow-up, not a fault of the steps).** If A and R each
write offline at the same next `seq` and then sync with C, the version vectors are equal, so
nothing is backfilled (`session.rs` ~633) and `on_done` finds the vectors equal (`session.rs`
~787): both sides report "In sync" with different records at one `(author, seq)`. A fork
stays undetected until a record at an already held `seq` is sent live. Do not use this ordering
for D11. If you did it by accident, record "no banner" and the statuses; that is the code
follow-up, not a pass.

**Steps 2–5 are blocked in the app (R176).** Record steps 2–4 as "blocked in the app" with this
reason, and step 5 with them (it needs the fork of step 4); do not look for another route (no
route with more devices is established by source). Steps 2–3 need an open R–C session and an
open A–C session at the same time. A and R are one device identity (one `PeerId`), and C keeps at
most one session per vault and `PeerId`: a new session of that peer replaces the old one
(`crates/core/src/sync/manager.rs` ~29–30, ~560, ~1474–1479). So R's live push of step 3 cannot
meet A's record on C in an open session, and offline writes at an equal `seq` are not exchanged
(the paragraph above: `sync/session.rs` ~633, ~787; `ingest.rs` ~259–266). The open spec question (R181): spec
§5 "Forked author" (`docs/superpowers/specs/2026-08-23-p2pass-design.md` ~477; §4.5 ~190 says a
clone "is caught by fork detection") — must the divergence of a cloned identity be detected before
both sides show "In sync"? D11 stays blocked until core changes. Steps 1 and 6 still apply.

1. Make a **new snapshot** after the join and the sync: C is a member of the vault **and** A and C
   have finished syncing ("In sync" on both). Do not restore an older backup. Take the snapshot of
   A's account or Mac (D10's method: Migration Assistant or a Time Machine restore) and restore R
   from it. Neither A nor R writes anything between the snapshot and step 3. Keep R's
   machine on its own network address: R on another Mac or in a VM with a bridged network. Two
   macOS users on **one** Mac with one network identity: blocked (not established by source; both
   would run one endpoint identity on one machine at once, which step 3 needs).
2. **Blocked in the app** (see above). Bring R online with C and wait until R and C show "In
   sync" (the R–C session is now open). A is online and "In sync" with C too. Leave all three
   running.
3. **Blocked in the app** (see above). On A add an entry "from A". Wait until it shows on C (A
   and C "In sync"). Do not touch R and do not restart it: restarting opens a new session and R
   would receive "from A". Its own-author rule blocks its writes only during that catch-up
   (`session.rs` ~596–612; the block ends when the peer's `Done` passes, ~774–775); after it, R
   writes above A's `seq` and no fork shows. If "from A" already shows on R, C forwarded it and
   no fork can follow: record that.
   Then, at once, on R add an entry "from R" (R's next `seq` is A's: the same `(author, seq)`).
   R pushes it live; C holds A's record at that `seq`, so C answers `Forked`.
   The one-account-at-a-time variant (A quits before R starts) is **blocked**: R either writes
   offline at the same `seq` (the undetected ordering above) or connects first and receives A's
   record; its own-author rule then blocks its writes during the catch-up only (`session.rs`
   ~596–612, ~774–775), and after it R writes above A's `seq`, so no fork shows.
4. **Blocked in the app** (see above). Pass on C: the banner "This device identity is in use on
   two computers. Remove p2pass data on one of them and pair it again." shows above the list of
   that vault (one banner per vault, with
   the forked device's name; `controller/vaults.rs`), and no device loops in "syncing": record the
   final status of each (an "In sync" or a stable pause).
5. **Blocked in the app** (it needs the fork of step 4). On A or R open the edit form of an entry
   in that vault. Pass: the form shows "Changes saved on this Mac do not sync while its device
   identity is in use on two computers."
   (`controller/forms.rs`).
6. Cleanup: do **not** delete the database to reset the identity. The device identity is an item
   of the login keychain that `Core::open` adopts again (`core.rs`, `load_identity`: "an item, no
   row peer id: the item is adopted"), so removing the data does not give a new identity. Keep
   the evidence (screenshots, statuses) and dispose of the restored account or VM.

| Date | macOS | Build | Mac | Result | Evidence |
|------|-------|-------|-----|--------|----------|

## Carried checks

Every by-hand carry of plan 1D Tasks 1 to 12 that is not in a D-item above. Each ruling (Rxx) is in
`docs/superpowers/plans/2026-11-04-phase-1d-execution-notes.md`; the "ledger line" numbers name lines
of the SDD ledger, which was deleted after the plan finished. Record each on the table below.
All of them run after D9, on the signed bundle, unless they say otherwise.

1. **R20 — a second app launch (Task 2, ledger line 105).** `main.rs` `single_instance` has three
   outcomes when the lock is taken (`platform::activate_other_instance`):
   - **Activated:** the bundled app runs (opened from Finder). In Terminal run the signed
     bundle's binary a second time:
     `"<path of p2pass.app>/Contents/MacOS/p2pass-desktop"; echo exit=$?`. Pass: the first
     window comes to the front, the second process ends at once with `exit=0` and prints nothing.
   - **Refused:** another app with the bundle id is found but macOS refuses to activate it; the
     second process prints `p2pass is already running; macOS did not bring it to the front.` and
     exits 0. This cannot be induced by hand (macOS refuses an activation only in rare cases):
     record "blocked: not reachable by hand" unless you see the line.
   - **NotFound:** no app with the bundle id runs but the lock is held, for example by an
     unbundled copy. Quit the bundled app. Caution: the unbundled binary is unsigned and can
     show a keychain prompt, and it uses the real data directory. In one Terminal run
     `/Users/ala/.tmp/cargo/release/p2pass-desktop` (this Mac's release binary: build it with the
     default `cargo build --release -p p2pass-desktop`, not the feature build). In a second
     Terminal run the same command. Pass: after about 2 seconds (`LOCK_RETRY`) the second prints
     `p2pass is already running.` and ends with `exit=0` (`; echo exit=$?`).
2. **Quit clears the clipboard (R56; ledger lines 229, 241).** Copy a password with **Copy**, quit
   with ⌘Q within 90 seconds, and paste into a text editor. Pass: it is empty (our unchanged copy
   is cleared). Copy a password, then copy something else in another app, then quit: that other
   text stays. When the controller is busy at quit (`WouldBlock`) the clear is skipped and stderr
   has "the clipboard was not cleared"; this is rare and expected.
3. **The file panels (rfd; Task 7, ledger lines 257, 264, 269).** In a Secret with a file field:
   - **Add file field…** and **Save to file** open the macOS open / save panel while the app runs
     (a nested run loop): sync, the idle timer and the clock keep running; a lock while a panel
     is open: record what happens (panel closed, or the app locked behind it).
   - A saved file has mode 0600: `stat -f %Lp "<saved path>"` prints `600`.
   - **A symlink as the save target.** In Terminal:

     ```sh
     T=$(mktemp -d); echo sentinel > "$T/target"; shasum -a 256 "$T/target"; ln -s "$T/target" "$T/link"
     ```

     Save the file through **Save to file**, choosing `$T/link` in the panel (type the path with
     ⇧⌘G). Then `shasum -a 256 "$T/target"`: pass when the value is **unchanged** (the save never
     follows the link), and `ls -l "$T/link"` shows a regular file with the exported bytes (the
     save replaces the chosen path by an atomic rename; `controller/secret.rs`, `write_file`).
4. **Drag from a long scrolling list (Task 8, ledger lines 279, 296).** Create 40 or more entries
   so that the list scrolls. Drag a row from below the fold onto a folder in the sidebar (and to
   another vault). Pass: the drop moves that entry (not the entry at the same index of the
   unscrolled list) and the confirmation names the vault when it is a vault.
5. **Attention on a join request (Task 9, R91; ledger lines 307, 314, 338).** With p2pass in the
   background a join request comes in. Pass on macOS 14 and later: p2pass comes to the front
   (`activateIgnoringOtherApps` is deprecated there; record whether it works), the Dock icon
   bounces, and the dialog shows. Record the macOS version.
6. **The 220 pt invite QR (Task 9; ledger line 338).** This is D3 steps 4 and 5.
7. **Tab traps inside a sheet (R126, R131, R138; ledger lines 374, 386, 399).** Open Settings;
   press Tab and Shift+Tab repeatedly: the focus never reaches the page behind the sheet; Escape
   closes the sheet after a wrap; it holds in a front dialog above a sheet (a join request over
   an open edit form). A typed password must never land in a field behind the scrim.
8. **The disabled Touch ID switch, light mode (Task 12; ledger line 455).** On a Mac where Touch ID
   is not available (or with the status Unavailable, for example an unsigned build), switch to
   light mode (System Settings → Appearance) and look at Settings → General: the **Unlock with
   Touch ID** switch is faint (50 % opacity). Pass: you can still see that it is off and disabled.
   Record a screenshot.
9. **K0, S, T1–T7 and the default probe (Task 12; ledger line 455).** These are the T1–T7 section
   above. The default probe once, with the Mac **unlocked**. **Caution first:** turn **Unlock with
   Touch ID** off in Settings (the probe refuses when the app's Touch ID item exists). Then:
   `apps/desktop/bundle/keychain-probe.sh --sign "$IDENTITY" --profile "$PROFILE"` (no `--read`,
   no finger). Pass: the add succeeds (not -34018), the status sees the item with no prompt, and
   the delete removes it. Its round-1 re-run stopped at -25308 while the screen was locked.
10. **R156 (ledger line 432).** The extra Touch ID prompt after a reboot is expected: T4 and D2.
11. **Concern 4 — no activation after a wake while frontmost (Task 12).** Put the Mac to sleep with
    p2pass frontmost and Touch ID on; wake it. The app locks, but macOS may not activate it again,
    so the automatic prompt may not show. Pass: **Unlock with Touch ID** (a click) starts the
    prompt and unlocks. Record whether the automatic prompt showed.
12. **Release timings: reveal / copy / hide, and 10,000 rows (R51, m13; ledger lines 220, 233,
    249; `task-6-fix-round-1.md` m13).** The carry asks for release timings of reveal, copy and
    hide renders, and of a select or an entries render with 10,000 rows (the debug-test budget
    was about 16 ms). The app has no timing output, so by hand this is only a by-eye check.
    - **Fixture.** `p2pass-node` has `put-login VAULT_ID TITLE USERNAME PW` and no bulk
      command; no fixture fills the app's vault with 10,000 rows in reasonable time (one process
      per row). Pair `p2pass-node` as a member of a throwaway vault (the app's **Invite a device…**,
      then `"$P" --dir "$D" "${F[@]}" join <code>`, as in `docs/testing/net-iroh-manual.md` L1, in
      Apple Terminal; `$P`, `$D` and `$V` as in that manual. L1 uses `F=(--relay disabled)` (mDNS
      only, one LAN) and L2 uses `F=(--relay default)`; either works here, but use the same `F`
      in `join`, `put-login` and `serve`). `join` ends
      its node before it returns, and `put-login` only saves to the node's own store, so the rows
      reach the app only through a running `serve`. In order:
      1. Fill the node's store (the loop takes a while; record how long):
         `for i in $(seq 1 1000); do "$P" --dir "$D" "${F[@]}" put-login "$V" "row-$i" alice "pw-$i" >/dev/null || break; done`.
      2. Keep the app online and unlocked, with that vault selected, and start the node:
         `"$P" --dir "$D" "${F[@]}" serve` (it runs until Ctrl-C; `serve --seconds N` stops by
         itself).
      3. Wait until the app's status line of the vault shows "In sync" (it shows "Syncing…"
         while the rows arrive; the node prints `status <vault id> InSync`).
      4. Before recording any result, check the app's real row count: the count in the list's
         header. Select the vault with the folder **All items**, no kind filter and the search box
         empty (a kind filter shows `Kind · {n} items` and counts only that kind; a folder counts
         only its rows; a query shows its results, `{n} in all vaults`;
         `controller/vaults.rs` ~672–696). With those choices it reads `{n} items` with no
         thousands separator: `1000 items` or more, the node's rows on top of the vault's own. If the count is lower, wait for the next
         sync session and look again.
      5. Stop the node with Ctrl-C when the checks below are done.
    - **By eye, with 1,000 rows:** select rows, scroll, and **Show** / **Copy** / **Hide** a
      password on one row. Not established by source: whether there is a visible lag; record what
      you saw.
    - **10,000 rows and millisecond timings: blocked without a fixture.** Listed in the report's
      code follow-ups (a timing hook or a seeding tool).
13. **The Login "L" glyph (ledger line 237, R61).** Open a Login's detail in dark mode and in
    light mode. Pass: the header tile shows the letter "L" (the goldens showed it; look at the
    real app).
14. **Profile renewal (Task 12; ledger line 455).** After 2026-11-14 08:10 UTC `make-app.sh --sign`
    stops with "the provisioning profile expired at …: renew it in Xcode". Renew it in Xcode (the
    temporary project `p2pass-signing`, bundle id `dk.fremvaerk.p2pass.desktop` with Keychain
    Sharing; Xcode reuses a profile that is still valid, so to renew one before it expires, move the old file out of `~/Library/Developer/Xcode/UserData/Provisioning Profiles/`, then Clean Build Folder (⇧⌘K) and Build (⌘B) in the temporary project `p2pass-signing`, then Clean Build Folder again (the stub app has p2pass's bundle id)), put the new file name into `PROFILE`, then run the signed `make-app.sh` again and check S. The agent
    does not do this.

| Carry | Date | macOS | Build | Result | Evidence |
|-------|------|-------|-------|--------|----------|

## Phase-1 end-to-end acceptance — record

Added by plan 1D Task 13 (the brief's Step 3). The checklist is the index's "Phase-1 end-to-end
acceptance checklist"
(`docs/superpowers/plans/2026-10-31-phase-1-index.md`, section of that name); this section does not
change it. It records one row per checklist row. Run it on two Apple Silicon Macs, A and B, with
the signed app, after "Before the run" (Mac B's profile, code and bundle are there). Phase 1 is
not done until every row passes; a failed row opens a follow-up task in the plan.

Both Macs: record `git rev-parse --short HEAD`, `sw_vers -productVersion` and the networks used.

Evidence is a screenshot path or a log line. Put screenshots in a path you name in the row; do not
commit screenshots that show real secrets.

| # | §13 phrase | Check (from the index) | Date | macOS A / B | Build | Result | Evidence |
|---|------------|------------------------|------|-------------|-------|--------|----------|
| 1 | "Two Macs create/join a vault via QR" | A creates vault "Shared"; A shows invite QR; B scans it with the camera; B lists "Shared". | | | | | |
| 2 | "with SAS" | B shows a 6-digit code; A's confirm dialog shows the same code; Allow → join completes. Decline on a second invite → B shows "Join was rejected". (By paste: click **Join** after the code.) | | | | | |
| 3 | "CRUD all entry kinds" | On A: create, edit, delete one Login, SshKey, Card, Identity, Secret, Folder; each change appears on B. **Passkey: blocked without a fixture.** A passkey is created by WebAuthn in phase 2 (SQ12: phase 1 has no "New passkey" form), and neither the app nor `p2pass-node` creates one; view / edit display fields / delete need an existing one (code follow-up: a test fixture). | | | | | |
| 4 | "incl. `Secret` with text and bytes fields" | Secret with a multiline text field and a 20 KiB `.p12` bytes field. On A: `head -c 20480 /dev/urandom > "$TMPDIR/test.p12"`, add it with **Add file field…**. On B: **Save to file** to `$TMPDIR/saved.p12`; then `shasum -a 256 "$TMPDIR/test.p12"` on A and `shasum -a 256 "$TMPDIR/saved.p12"` on B: equal (copy the source file to B to compare, or compare the printed values). | | | | | |
| 5 | "sync over internet (direct)" | A and B on different networks. B on a **second network without a symmetric NAT** (not the iPhone hotspot: it gave no direct path on 2026-11-03, `docs/testing/net-iroh-manual.md` L2). An edit on A shows on B. Evidence: the app's status "In sync" **and** the `p2pass-node` L2 log line with a direct `Ip(...)` path (`grep 'path::selected' "$D/iroh.log" \| tail -n 3` on the L2 run on the same two networks; relay byte counters below 100,000). If B's network hides the n0 relay, the status shows "No relay server is reachable from this network, …": record it and use another network (L2 shows the DNS fix). | | | | | |
| 6 | "and LAN" | Both on one LAN with the internet unplugged on the router; an edit syncs via mDNS. | | | | | |
| 7 | "correct pause + opt-in on relay-only paths" | On B run `sudo scripts/block-udp.sh on`. The side that dials (A) shows "*B* reachable only via relay — sync paused"; the other side can show "No other device online" until its own next dial. Turn on "Allow relayed sync" on both: sync resumes. `sudo scripts/block-udp.sh off` on B at the end (the script blocks DHCP and NTP too: keep it short). | | | | | |
| 8 | (2026-11-01) LAN with the signed app | This is D9: first launch of the signed app shows the Local Network alert; Allow → LAN sync works; Don't Allow → the LAN-blocked banner, internet sync still works. | | | | | |
| 9 | (2026-11-01) parallel edit visible | A and B edit one Login offline; after sync both show the lost-version notice; Dismiss clears it. | | | | | |
| 10 | "lock/unlock with Touch ID" | Lock (menu, auto-lock, sleep); unlock with Touch ID; lock while the Touch ID prompt is open closes it (T3); after a reboot the password is required (T4). Idle and sleep do not lock while locked (R16). | | | | | |

The net-iroh item L2 (relay→direct upgrade, relay byte counters at keep-alive level during a large
`DirectOnly` transfer) is also still open: run it on the same two networks as row 5 with
`p2pass-node` (`docs/testing/net-iroh-manual.md` L2) and record it in that file's Results table.

Relay-only (row 7) notes: the side that dials shows "*device* reachable only via relay — sync
paused"; the other side can show "No other device online" until its own next dial (1C manual
notes 4 and 5).
