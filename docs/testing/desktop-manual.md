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
