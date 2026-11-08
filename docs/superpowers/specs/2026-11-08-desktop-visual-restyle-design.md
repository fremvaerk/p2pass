# Desktop visual restyle to the design mockups — design

Date: 2026-11-08. Status: draft, waits for the user's approval.
Companion file: `2026-11-08-desktop-visual-restyle-recon.md` (the recon): the mockup-vs-app
measurements, with mockup and app line references. This document decides; the recon measures.

## 1. Intent

The user, after using the desktop app (2026-11-08): "can you make the app to look like it is on
mockups? It seems that spaces, fonts, icons etc are wrong. Also the mockup also has logo which is
not used anywhere". Scope, in the user's words: "yes, only look changes for now".

The mockups are the design canvas that ADR 0025 names as the design reference ("quiet native":
system font with an Inter fallback, neutral greys, teal accent). ADR 0025 also recorded the open
risk that macOS text looked like Helvetica, not SF Pro. The app was built from the canvas, but by
eye: the font is wrong (Helvetica, so every semibold draws as Bold), there is no monospace, there
are almost no icons (text glyphs and text buttons instead), the logo is used nowhere (no Dock
icon, a key symbol in the menu bar), and many sizes, paddings and some dark colours differ.

Success: put the app next to the mockups and it reads as the same design — SF text with real
medium and semibold weights, secrets in a monospace font, the mockups' line icons, the logo in
the toolbar, on the lock screen, in onboarding, in the Dock and in the menu bar, and the mockups'
spacing, sizes and colours. What the app does does not change.

## 2. Sources

- **Mockups**: `docs/design/desktop-mockups/` — a byte copy (2026-11-08) of the design canvas
  `https://claude.ai/artifact/X7qKR8CuGA5WpfDnNNhdeh`: `Main.dc.html` (vault window, light),
  `Desktop-Dark.dc.html` (dark, sync paused), `Desktop-Lock.dc.html`, `Desktop-Edit.dc.html`
  (edit + generator), `Desktop-Pairing.dc.html` (invite + SAS), `Desktop-Settings.dc.html`
  (Settings › Browsers), `canvas.json`. They are HTML with inline styles: read them as specs. The
  drawn window frame (traffic lights, outer shadow, the page padding around the window) is the
  macOS chrome, not app content. The mockups load Inter and JetBrains Mono from Google Fonts as a
  web stand-in for SF and SF Mono; the app does not.
- **Measurements**: the recon, §1–§6 (layout, type, colours, shapes, icons, logo).
- **Mockup-less screens**: the recon §8 says which mockup rules apply to them.

## 3. Goals

- G1. Text in the macOS system font (SF) with real weights; secrets and codes in a monospace font.
- G2. The mockups' type scale, spacing, radii and colours, light and dark.
- G3. The mockups' line icons in place of the text glyphs and of the text buttons that the
  mockups draw as icons.
- G4. The logo: toolbar, lock screen, onboarding, an app icon (Dock, Finder, ⌘Tab, About), and a
  monochrome menu bar icon in place of `key.fill`.
- G5. Each screen that has a mockup matches it within the non-goals below; each screen with no
  mockup follows the mockup rules of the recon §8.

## 4. Non-goals (features the mockups draw that the app does not have)

These stay out. A builder who meets one of them leaves the area as the app has it now, restyled.

- Categories combined with a vault selection, and an "All items" row.
- The sort control ("Name ▾") in the list header.
- The sync status of every vault in its sidebar row, and device names in the list subtitle
  ("in sync with iPhone and Mac mini").
- This Mac's model name ("MacBook Pro") in the sidebar footer: the app does not know it.
- The vault › folder breadcrumb in the detail subtitle.
- The password length hint ("20 characters").
- Website match rules ("Base domain / Exact host", "+ Add website", the "Fills on …" hint).
- The open-website button.
- Item metadata ("Changed … on <device> · Created …").
- The vault picker and "New folder…" in the edit form.
- TOTP QR scan ("Add TOTP secret or scan QR code").
- SSH key extras: key type, fingerprint, Export…, the detail's "Ask before each use" toggle, the
  ssh-agent line, Settings › SSH agent.
- Passkey creation.
- A separate Settings window, and the Settings tabs Security, Browsers and SSH agent.
- Pairing extras: "Works once", the device-type icon from real data, the SAS request countdown.
- The lock screen's restart hint and its "Sync continues while p2pass is locked" footer: both
  are claims about behaviour, not look.
- Coloured digits and symbols in the generator value.

## 5. Anti-goals

- A behaviour change. Every action, shortcut, enable rule, focus order and message stays as it
  is. The only controller changes allowed are the display data in §7.6 and §8.1 (the tile letter
  and colour, the footer line).
- A lost accessible name or role. The harness finds elements by them (`tests/snapshots.rs`), and
  VoiceOver users depend on them. An icon-only button carries the accessible label that its text
  button had.
- Colour literals in screens. Colours come from `Theme` tokens (the tile palette is the one list
  of literals, as now).
- A new crate dependency.

## 6. Decisions

Taken with the user on 2026-11-08 (proposed by me, accepted with "just go on"):

- D1. **Font**: the macOS system font, as in the mockups, and a system monospace font for
  secrets. (The spike decided the names: §11.)
- D2. **Item tiles**: the first letter of the item's title, with a colour from the fixed palette,
  as in the mockups.
- D3. **Window size**: the default stays 1100×700 (minimum 860×520). The sidebar and the list
  take the mockup widths; the detail pane stretches.
- D4. **Sync status**: the selected vault's status goes under the list title, as the mockup's
  list subtitle ("8 items · In sync"), with the "?" About sync button next to it. The paused
  warning (with the relay switch) stays a banner across the list and the detail, drawn as the
  dark mockup's banner.
- D5. **Settings**: stays a sheet over the window, restyled: navigation with icons, a large
  title with a description, uppercase section heads and cards.
- D6. **Gear button**: replaced by the mockup's "This Mac" footer at the foot of the sidebar. A
  click on the footer opens Settings; ⌘, keeps working.

My calls (the user can reverse any of them; each is cheap to undo):

- C1. **Look-only boundary for layout moves**. The mockups move some controls. These moves are
  in scope because the action stays the same and only its place or its drawing changes:
  - "New item" moves from the list header "+" to the toolbar (primary button with a plus icon);
    it opens the same kinds menu with the same enable rule.
  - "Lock" becomes a 32×32 bordered icon button in the toolbar.
  - The detail's "Move to vault…" and "Delete" go into a "⋯" More menu next to "Edit" (the
    app's existing menu pattern, as the vault rows' "…"). At the 1100 default width, three text
    buttons crowd the title, and the mockup draws the menu.
  - The edit form's Cancel and Save move to the top right of the form, next to its title.
  - The lock screen's full-width "Unlock" button becomes the 36×36 arrow button next to the
    password field (Return still submits). Touch ID becomes the full-width 40 px button under an
    "or" divider.
- C2. **The generator stays inline** in the edit form, restyled as the mockup's card (title,
  segmented control, mono value box with the refresh button, length slider, the 2-column
  character sets, a full-width "Use password"). The mockup's popover to the right of a 560 px
  form does not fit the ~546 px detail pane of the 1100 px window.
- C3. **Wording stays the app's**, except the new text that §8 names. For example "Kinds" stays
  (not "Categories"), and the generator's "Characters / Words" stays (not "Random /
  Passphrase").
- C4. **Mono font: Menlo**, and **UI font: "System Font"** (§11 says why).
- C5. **Tile colour rule**: palette index = the Unicode scalar value of the title's first letter
  or digit, upper-cased, mod 6, over
  the mockup palette `#2F6FDE #7A4FD0 #3A3A3C #B4461B #0E7C66 #A3367A`. The same title gets the
  same tile on every device. If the title has no letter or digit, the tile shows the kind's
  letter of today.
- C6. **The "This Mac" footer line** is "Auto-lock after N min" (or "Auto-lock off" for Never),
  from the auto-lock value that the controller already holds. It follows a change in Settings.
- C7. **Dark form-label colour** (no dark form mockup): `#D1D1D6`.
- C8. **Danger colour** stays the app's (`#D93025` / `#FF6B60`, contrast checked in 1D); the
  mockups' `#C0362C` belongs to a Revoke button that is a non-goal.
- C9. **App icon art** follows Apple's macOS grid (1024 canvas, 824 body, ~22.5 % corner
  radius); the in-app logo keeps the mockup's rx 6/24. The menu bar icon is a template image:
  a 16 pt rounded square with the two rings cut out, in an 18 pt box.
- C10. **Icon assets are committed**: `AppIcon.icns` and `StatusIcon.pdf` with the Swift
  generator script that makes them. `make-app.sh` copies them and does not run Swift.

## 7. The design

### 7.1 Colour tokens (`ui/theme.slint`)

Changed dark values: `sidebar #232326`, `card #252528`, `accent-text #7FE0C6`,
`accent-soft #173A33`, `warning-bg #3A2A10`, `border #3A3A3D`, `border-strong #48484C`.

New tokens (light / dark):

| Token | Light | Dark | Use |
|---|---|---|---|
| `divider` | `#ECECF0` | `#303033` | rows inside a card, the list header line |
| `label` | `#3A3A3C` | `#D1D1D6` (C7) | form labels |
| `field-bg` | `#FFFFFF` | `#1C1C1E` | inputs, the search field |
| `control-border` | `#D9D9DE` | `#48484C` | the search field, toolbar icon buttons, kbd |
| `button-bg` | `#FFFFFF` | `#2C2C2F` | secondary buttons (now transparent) |
| `fill-subtle` | `#F5F5F7` | `#2C2C2F` | generator value, invite code, SAS code box |
| `segment-track` | `#EDEDF0` | `#2A2A2D` | segmented controls |
| `focus-halo` | `#0E7C6638` | `#3CCBA838` | the 3 px ring around a focused input |
| `warning-border` | `#F0D9A8` | `#5C4317` | banner bottom line |
| `warning-body` | `#5C3A0A` | `#EDE3D0` | banner body text |

The light values that the mockups do not draw (`warning-border`, `warning-body`, the dark
`fill-subtle` and `segment-track`) are my values; the builder may tune them for contrast
(text ≥ 4.5:1 on its background, WCAG AA). The tile blue becomes `#2F6FDE` (`rows.slint:18`).

### 7.2 Type

- `AppWindow` sets `default-font-family: "System Font"` and keeps `default-font-size: 13px`.
- Mono text sets `font-family: "Menlo"`: revealed and concealed password and secret values, the
  one-time code, the SAS code, the invite code, the generator value, private keys.
- One global (for example `Type`) holds the sizes and the mono family, so screens do not repeat
  numbers. The scale, from the recon §2:

| Role | Size / weight |
|---|---|
| Detail title, lock and onboarding title | 22 / 600 |
| Edit title, Settings H1 | 20 / 600 |
| List title, dialog title | 18 / 600 |
| Brand next to the logo | 14 / 600 |
| Values, inputs, notes (line height 1.5 where Slint supports it) | 14 / 400 |
| Body, row titles (600), vault rows (500), buttons (primary 600, secondary 500) | 13 |
| Form labels | 12 / 500, colour `label` |
| Captions, help, list subtitle | 12 / 400 secondary |
| Detail field labels, sidebar section labels (uppercase, 0.44 px tracking) | 11 |
| Settings section heads (uppercase, 0.48 px tracking) | 12 / 600 secondary |
| Password value | Menlo 14, 0.28 px tracking |
| One-time code | Menlo 20 / 600, 1.6 px tracking, `accent-text` |
| SAS code | Menlo 40 / 700, 4.8 px tracking |
| Generator value | Menlo 16 / 500, 0.48 px tracking |
| Invite code | Menlo 13 |

Letter spacing is a length in Slint: the values above are the mockups' em values converted.

SF text is taller than Helvetica text at the same size (§11). Where the mockup gives a height by
padding, the padding is the target, not the old height.

### 7.3 Icons

- A new `ui/widgets/icons.slint` draws the mockup icons with Slint `Path` (24-unit viewbox,
  `fill: transparent`, round caps and joins), colour from a `Theme` token. Circles and rounded
  rectangles become path data (arcs). The stroke width is the mockup's stroke × size / 24 in
  logical px. The ⋯ More icon is filled.
- The set, with the recon §5 path data: search, plus, lock, vault, folder, the kinds (login,
  passkey, card, identity, SSH key, secret), check / pause / sync (status), chevron down, more,
  copy, eye, eye-off, arrow right, Touch ID, timer, phone, warning, up, down, remove, and the
  two Settings sections (General, Devices). The recon has no path for Secret, General, Devices,
  warning, up, down or remove:
  the builder takes them from `Main.dc.html` / `Desktop-Settings.dc.html` where they exist, or
  draws a matching 24-unit stroke icon.
- Text glyphs become icons: the sidebar "+", the vault rows' "…", the pickers' "▾", the status
  dot, the banners' "!".
- Text buttons become icon buttons where the mockups draw icons: the detail's Copy / Show /
  Hide (30×30, radius 7, borderless), the password field's Show / Hide (eye), the toolbar Lock,
  the edit form's "Generate…" (34×34, `accent-soft`, the sync icon in `accent-text`), the
  generator's Regenerate (30×30 refresh), the invite's Copy (28×28). "Save to file…" stays a
  text button (no mockup).

### 7.4 Logo, app icon, menu bar icon

- A new `ui/widgets/logo.slint`: a square of side S, radius S/4, `Theme.accent`, with the two
  rings (r 4 at x 9.5 and 14.5, y 12 in 24 units) stroked in `Theme.on-accent`, stroke 2 units
  (1.8 at 64 px). This matches both mockup modes (white rings on light, `#062A22` on dark).
- Toolbar: logo 22 + "p2pass" 14/600, gap 8. Lock screen and onboarding: logo 64 in place of
  the text wordmark. `widgets/wordmark.slint` goes.
- App icon: `apps/desktop/bundle/AppIcon.icns`, made by `apps/desktop/bundle/icon/make-icons.swift`
  (CoreGraphics; the 10 iconset PNGs, then `iconutil -c icns`). `Info.plist` gets
  `CFBundleIconFile = AppIcon`. `make-app.sh` creates `Contents/Resources` and copies the icon
  and the menu bar image there **before** `codesign`.
- Menu bar: `apps/desktop/bundle/StatusIcon.pdf` (C9), loaded in `src/platform/status_item.rs`
  with `NSImage imageNamed:` as a template image with the accessibility description "p2pass".
  With no bundle (`cargo run`), the image is not found: `key.fill` stays the fallback.

### 7.5 Shapes and controls

- Radii: toolbar controls 8, list rows 8, sidebar rows 7, field icon buttons 7, cards 10,
  detail tile 12, dialogs 14, popovers and menus 12 (menus 8 if the builder finds 12 too round
  for a 28 px row list), kbd 4, small "+" 6.
- Buttons take their width from the content (padding 0 12–16) instead of fixed widths.
  Primary: `accent`, 600. Secondary: `button-bg`, 1 px `border-strong`, 500. Heights per
  context (30 detail and edit header, 32 toolbar and dialogs, 34 form, 36 lock and SAS).
- Inputs: 34 high in forms, 36 on the lock screen, 32 in the toolbar; radius 8; 1 px
  `border-strong`; `field-bg`; 14 px text. Focus: 1 px `accent` border plus a 3 px `focus-halo`
  ring outside it.
- Shadows (`drop-shadow-*`, the app's Skia renderer only): dialogs `0 24 64 #00000047`,
  popovers and menus `0 12 32 #14141E29`, the selected segment `0 1 2 #0000001F`, the switch
  knob `0 1 2 #00000066`. The goldens do not show shadows.
- Segmented control: track `segment-track`, radius 8, padding 2; segments 28 high, radius 6;
  the selected one `card` + shadow, 600.
- **Checkbox and slider**: the Cupertino ones take the system accent (blue), so the generator
  gets its own `widgets/checkbox.slint` (15 px, `accent`) and `widgets/slider.slint` (teal
  track). Both keep the role, the label, the value and the keyboard of the Cupertino ones
  (Space toggles; arrows, Page Up/Down, Home/End move the slider).

### 7.6 Screens

**Main window** (`main.slint`, `widgets/rows.slint`, `widgets/status_line.slint`,
`widgets/banner.slint`):

- Toolbar: padding 10 16, gap 12; logo + brand left; the search field centred, flexible,
  max 460, with the search icon and the ⌘K hint; at the right "New item" and the Lock icon
  button (C1).
- Sidebar: 232 wide, padding 14 10, 22 between sections, 2 between rows. Section labels with
  their 22×22 plus icon. Vault rows: padding 7 8, a 16 px vault icon, name 13/500, the count
  as now. Folder rows: a 16 px folder icon, left padding 30. Kind rows: a 16 px kind icon in
  `accent`. The footer (D6): a top line, padding 10 8 2, "This Mac" 13/500 and the C6 line 12
  secondary; the whole footer is one button with the accessible label "Settings".
- List: 320 wide; header padding 16 16 12, title 18/600, under it the subtitle line (D4):
  "N items · <status>" 12 secondary (status in `accent-text` when in sync), then the "?" About
  sync button. The `divider` line under the header. Rows: tile 32 radius 8 with the C5 letter
  and colour (14/600 white), row padding 8, pitch about 50.
- The status `detail` line (relay and slow-sync explanations, R34) goes under the subtitle as
  12 secondary text that wraps. The paused state shows the banner (D4): padding 12 18, the 18 px
  pause icon, the device names + text as a 600 title in `warning-text`, the detail as the body
  in `warning-body`, the relay label and switch at the right, a `warning-border` bottom line.
  The paused devices keep their R39 rule (names elide, the sentence does not).
- The other banners (LAN blocked, fork, damage, diagnostics) take the same banner drawing with
  the warning icon.

**Detail** (`detail.slint`): padding 28 36, gap 18. Header: tile 52 radius 12 (letter 22/600),
title 22/600, subtitle 12 secondary, gap 14; at the right "Edit" (secondary, 30 high) and the
⋯ More button (C1). The fields go into cards as in the mockup: the credentials (username,
password, one-time code and its secret), the website(s), the notes; other kinds keep one card
per the same rule (the builder groups by the `field` key). Field rows: padding 12 16, label 11
secondary, value 14 (mono where §7.2 says), 30×30 icon actions, `divider` lines. One-time
code: §7.2 style, with the mockup's 22 px countdown ring if `Path` can follow the seconds;
otherwise the seconds text stays. The lost-version notice becomes a warning card.

**Edit and secret edit** (`edit.slint`, `secret_edit.slint`, `generator.slint`, the input
widgets): padding 32 36, form max width 560, gap 16; title 20/600 with Cancel (30, 500) and
Save (30, 600) at the top right (C1); labels 12/500 `label` above the inputs, gap 5; inputs per
§7.5; the password field with the 34×34 generator button; the generator inline as the mockup's
card (C2): title "Password generator" 14/600, the segmented control full width, the value box
(`fill-subtle`, radius 8, padding 12, Menlo 16/500) with a 30×30 refresh button, the length
label and value above the teal slider, the character sets in 2 columns with the teal
checkboxes, "Use password" full width 34 high. The secret edit's Up / Down / Remove become icon
buttons with the same accessible labels.

**Lock and onboarding** (`lock.slint`, `onboarding.slint`, `widgets/password_field.slint`):
background `detail-bg`; a 360 px column, gap 16, centred; logo 64; title 22/600 and a 13
secondary subtitle (lock: "Enter the master password for this Mac."); the label "Master
password" 12/500 above the 36 px field with the 36×36 arrow button (C1); the error message 12 in
`danger` under the field; "or" between two lines; Touch ID full width, 40 high, `field-bg`, 1 px
`border-strong`, the fingerprint icon 18 in `accent`, text 500. Onboarding takes the same
layout for its fields and its full-width primary button (36 high).

**Sheets and dialogs** (`widgets/sheet.slint`, `invite.slint`, `join.slint`,
`join_confirm.slint`, `dialogs.slint`): radius 14, no border, the dialog shadow, padding 28,
title 18/600, description 13 secondary (line height 1.5 where supported). Buttons right-aligned,
32 high; a two-choice decision (SAS) uses full-width 36 px buttons. Invite: 560 wide, the QR 188
at the left (padding 10, 1 px `border`, radius 10), the right column with the description, the
code label 12/500, the code box (`fill-subtle`, radius 8, padding 10 12, Menlo 13, a fixed
height with a scroll, because the real code is much longer than the mockup's) with the copy
icon button, and the timer icon + "Expires in m:ss" (the value 600). The footer button keeps the
app's label and action. SAS confirm: 440 wide, centred, the 48 px phone tile in `accent-soft`,
the title, the code box with the "CODE" label 11/600 uppercase and the Menlo 40/700 code, the
warning line 12, the app's Decline / Allow full width. Join: the segmented control of §7.5, the
code line as the SAS code.

**Settings** (`settings.slint`, `widgets/choice_list.slint`): the sheet widens to fit a 200 px
navigation (rows padding 7 8, radius 7, 16 px icons in `accent`, the selected row
`sidebar-selected` + 600) and the content (padding 28 32, gap 18; H1 20/600 + description 13
secondary; section heads 12/600 uppercase; groups in cards, padding 16, radius 10, 1 px
`border`; switches at the right of their rows). The popup menus and pickers: `card`, 1 px
`border-strong`, radius 8, the popover shadow, rows 28 radius 6.

Toasts stay as they are. Long names keep their elide behaviour.

### 7.7 Window

`app.slint` keeps 1100×700 preferred and 860×520 minimum (D3). The goldens stay 1100×700.

## 8. Display data (the only controller changes)

8.1 **Tile**: the row and detail view models get the C5 letter and palette index (or the
colour) in place of today's kind letter. Display only; the kind still drives everything else.

8.2 **Footer line** (C6): the main view model gets the "This Mac" footer line from the
controller's auto-lock value, and it updates when Settings changes the value.

## 9. Constraints

- Slint 1.18.1 with the `cupertino` style; the app renders with Skia, the goldens with the
  software renderer at scale 2 (no `drop-shadow`, rounded clips drawn square).
- macOS only. The goldens belong to this Mac's fonts (already true): after a macOS font update
  they are regenerated.
- objc2 / objc2-app-kit as they are; `NSImage` is already enabled.
- The look-only scope (§5): behaviour, shortcuts, accessible names and roles do not change.
- The repository's rules: work on `main`, conventional commits, no AI co-author lines, no push;
  each task reviewed by a Claude reviewer and by Codex; `check.sh` green after each task.

## 10. Work order, tests and goldens

The recon §9 groups, in this order, each one or more plan tasks:

1. B — font family and type scale (all 72 goldens change).
2. A — colour tokens.
3. C — the icon set and the glyph and text-button replacements.
4. D — logo, app icon, menu bar icon (the bundle files and `status_item.rs`).
5. E1 main window, E2 detail, E3 edit and generator, E4 lock and onboarding, E5 sheets and
   dialogs, E6 settings.

For each task: the goldens it changes are regenerated with `P2PASS_UPDATE_SNAPSHOTS=1`, and the
new PNGs are looked at against the mockups before the commit. The code probes in
`tests/snapshots.rs` (element sizes and pixel probes, for example around lines 4675, 5199 and
6200) change with the layout, each with a reason; a probe is never deleted to make a test pass.
Tests that click a control that moved (the ⋯ menu, the toolbar New item, the footer) open it the
new way. The controller tests cover §8.

## 11. Spike results (2026-11-08, Darwin 27.2, Slint 1.18.1, fontique 0.11.1)

- fontique sees these families: `"System Font"` and `".SF NS"` (variable, with a weight axis),
  `".SF NS Mono"` (variable, default weight 295), `"Menlo"` (static 400 and 700). There is no
  family "SF Pro", "SF Pro Text", "SF Mono" or "Inter". With no family set, Slint asks for
  `[SansSerif, SystemUi]`, and SansSerif is Helvetica: this is the bug.
- Slint passes `font-family` as a named family, then falls back to Helvetica and the system font.
  `SLINT_DEFAULT_FONT` takes a file path, so it is not the way.
- `default-font-family: "System Font"` on `AppWindow`, rendered through the snapshot harness:
  SF glyphs, and 600 draws as semibold (visibly lighter than today's Bold). Both renderers apply
  the variable weight (Skia `font_cache.rs` variation settings, the software renderer's
  normalized coordinates). SF lines are taller: the detail's field rows grew by a few px.
- `font-family: ".SF NS Mono"` drew italic glyphs (the family has an italic file, and the match
  took it). So the mono family is Menlo (C4).
- A CoreGraphics Swift script drew the mark; `iconutil` built a valid `AppIcon.icns`, and
  `CGPath.subtracting` (macOS 13+) made the template PDF with the rings cut out.
- The spike changed no repository file.

## 12. Left to the builder

- The component APIs (`Icon`, `Logo`, the type global) and how the icon paths are stored.
- The stroke compensation (Slint fits the viewbox into size − stroke).
- Whether `Path` commands can bind to a computed string (for the OTP ring); the fallback is in
  §7.6.
- The internals of the checkbox, the slider and the segmented control.
- How the detail groups the fields into cards (§7.6 gives the rule).
- The plan's task split inside each group, and which goldens each task regenerates.

## 13. Checks for the user after install

- The app icon in the Dock, Finder, ⌘Tab and the About panel, light and dark. macOS may draw a
  legacy `.icns` inside its own squircle.
- The menu bar icon in a light and a dark menu bar.
- Text on a non-Retina display (scale 1), which the goldens do not cover.
- VoiceOver names of the new icon buttons.

The plan adds these as manual checks to `docs/testing/desktop-manual.md`.

## 14. Records

- ADR 0025 gets a note: the font risk is closed ("System Font" for the UI, Menlo for secrets),
  and the logo is the app icon.
- The execution notes of this work record the rulings, as for phase 1D.
