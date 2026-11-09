# Desktop visual restyle to the design mockups — design

Date: 2026-11-08. Status: approved by the user on 2026-11-09 ("I just want it to look like on
mockups, so go on"); plan `docs/superpowers/plans/2026-11-09-desktop-visual-restyle.md`.
Amended during execution (C12 header rule, §7.2 detail labels, §7.5 icon-button keyboard and slider keys,
§7.6 Settings padding, C3 "Characters"): see "Spec amendments these rulings make" in
`docs/superpowers/plans/2026-11-09-desktop-visual-restyle-execution-notes.md`.
Companion file: `2026-11-08-desktop-visual-restyle-recon.md` (the recon): the mockup-vs-app
measurements, with mockup and app line references. This document decides; the recon measures.
Revision 2: after a builder check and a Codex review of revision 1 (433cdae).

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

Where this document departs from a mockup, it says so and why (§6).

## 3. Goals

- G1. Text in the macOS system font (SF) with real weights; secrets and codes in a monospace font.
- G2. The mockups' type scale, spacing, radii and colours, light and dark.
- G3. The mockups' line icons in place of the text glyphs and of the text buttons that the
  mockups draw as icons.
- G4. The logo: toolbar, lock screen, onboarding, an app icon (Dock, Finder, ⌘Tab, About), and a
  monochrome menu bar icon in place of `key.fill`.
- G5. Each screen that has a mockup matches it within §4–§6; each screen with no mockup follows
  the mockup rules of the recon §8.

## 4. Non-goals

Features the mockups draw that the app does not have. They stay out; a builder who meets one
leaves the area as the app has it now, restyled.

- An "All items" kind row. (The kind filter on top of a vault or folder exists already and stays:
  `src/controller/vaults.rs:669`, `:677`, `:878`. The recon §7 is wrong on this point.)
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
- The one-time code's countdown ring: the view has the seconds as text only ("21 s"), not the
  period (`src/bridge/mod.rs:1539`). The seconds text stays.
- SSH key extras: key type, fingerprint, Export…, the detail's "Ask before each use" toggle, the
  ssh-agent line, Settings › SSH agent.
- Passkey creation.
- A separate Settings window, and the Settings tabs Security, Browsers and SSH agent.
- Pairing extras: "Works once", the device-type icon from real data, the SAS request countdown, a
  bold value inside "Expires in m:ss" (one controller string), and a big code on the joining side
  (the join code line is one controller sentence, `src/controller/join.rs:812`).
- The paused banner's body sentence (`Desktop-Dark.dc.html:94`): the app has no such text, and
  its status detail is always empty while paused (`src/controller/vaults.rs:476-495`).
- The lock screen's restart hint and its "Sync continues while p2pass is locked" footer: both
  are claims about behaviour, not look.
- Coloured digits and symbols in the generator value.

## 5. Anti-goals

- A behaviour change. Every action, shortcut, show and enable rule, focus return (R86, R113,
  R131), dismissal and message stays as it is. Focus order stays, with two exceptions:
  - "New item" moves to the toolbar (C1), so its Tab position follows the toolbar;
  - while a vault that is not paused shows the relay switch, the switch (in the sync strip)
    now comes before "?" (in the list header); today "?" comes first;
  - the generator's Regenerate moves with the value box above the length slider (as in the
    mockup), so it comes after Close and before Length; today it comes after the character
    sets. (Added with the plan, 2026-11-09.)
  The plan adds keyboard checks for the three.
- A lost accessible name or role. The harness finds elements by them (`tests/snapshots.rs`), and
  VoiceOver users depend on them. An icon-only button carries the accessible label that its text
  button had.
- Colour literals in screens. Colours come from `Theme` tokens (the tile palette is the one list
  of literals, as now).
- A new crate dependency.
- Display data beyond §8. No controller string is split or reworded for the restyle.

## 6. Decisions

Taken with the user on 2026-11-08 (proposed by me, accepted with "just go on"):

- D1. **Font**: the macOS system font, as in the mockups, and a system monospace font for
  secrets. (The spike decided the names: §11.)
- D2. **Item tiles**: the first letter of the item's title, with a colour from the fixed palette,
  as in the mockups.
- D3. **Window size**: the default stays 1100×700 (minimum 860×520). The sidebar and the list
  take the mockup widths; the detail pane stretches.
- D4. **Sync status**: the selected vault's status goes under the list title, with the "?" About
  sync button next to it. The paused warning (with the relay switch) stays a banner across the
  list and the detail, drawn as the dark mockup's banner. (§7.6 gives the full rule.)
- D5. **Settings**: stays a sheet over the window, restyled: navigation with icons, a large
  title, uppercase section heads and cards.
- D6. **Gear button**: replaced by the mockup's "This Mac" footer at the foot of the sidebar. A
  click on the footer opens Settings; ⌘, keeps working.

My calls (the user can reverse any of them; each is cheap to undo):

- C1. **Moved controls.** In scope, because the action stays the same and only its place or its
  drawing changes:
  - "New item" moves from the list header "+" to the toolbar (primary button with a plus icon,
    the label "New item"). It keeps its show rule (absent when `can-create` is false), its kinds
    menu and its R113 rule. Its Tab position follows the toolbar (§5).
  - "Lock" becomes a 32×32 bordered icon button in the toolbar (accessible label "Lock").
  - The lock screen's full-width "Unlock" button becomes the 36×36 arrow button next to the
    password field (accessible label "Unlock"; Return still submits; it comes after the field in
    the Tab order, as now). Touch ID becomes the full-width 40 px button under an "or" divider.
- C2. **Departures from the mockups that keep behaviour:**
  - No "⋯" More menu in the detail. "Edit", "Move to vault…" and "Delete" stay buttons
    (secondary, 30 high, width from the text), because a menu would break R86 (Cancel or Escape
    in the move picker gives the keyboard back to "Move to vault…", and Space opens the picker
    again).
  - The edit form's Cancel and Save stay in the footer, with the Secret size meter, the
    own-identity fork warning ("over Save", SQ40) and the save error. A header placement would
    separate the warning from Save and change the Tab order.
  - The generator stays inline in the edit form, restyled as the mockup's card. The mockup's
    popover to the right of a 560 px form does not fit the ~546 px detail pane of the 1100 px
    window. The card keeps "Close" and the button label "Use" (`generator_use_fills_password`
    finds it by that name), and the Words-mode controls.
- C3. **Wording stays the app's.** "Kinds" stays (not "Categories"); "Characters / Words"
  stays (not "Random / Passphrase"); "Decline / Allow" stays. The only new texts are static
  labels with no claim about behaviour:
  - lock: the subtitle "Enter the master password for this Mac.", the field label
    "Master password", "or";
  - onboarding: field labels above its fields, taken from their placeholders or accessible
    labels today;
  - edit: the generator card title "Password generator";
  - SAS confirm: the code box label "Code";
  - invite: the code label "Or send this invite code";
  - the sidebar footer line (C6).
  Settings sections get their name as the H1 and no description (the mockup has a description
  only for Browsers, a non-goal).
- C4. **Mono font: Menlo**, and **UI font: "System Font"** (§11 says why).
- C5. **Tile rule** (an adaptation of the mockup, which picks colours by hand):
  - letter: the first character of the title that is a letter or a digit
    (`char::is_alphanumeric`), upper-cased, and of the upper-case form only its first character
    ("ß" gives "S");
  - colour: FNV-1a (32 bit) over the title's UTF-8 bytes, mod 6, into the mockup palette
    `#2F6FDE #7A4FD0 #3A3A3C #B4461B #0E7C66 #A3367A`, so "GitHub" and "Google" can differ and
    every device draws the same tile;
  - a title with no letter or digit: today's kind letter, and the colour by the same hash.
- C6. **The "This Mac" footer line** is "Auto-lock after N min" (or "Auto-lock off" for Never),
  from the auto-lock value that the controller already holds. It follows a change in Settings.
- C7. **Dark form-label colour** (no dark form mockup): `#D1D1D6`.
- C8. **Danger colour**: light becomes the mockups' `#C0362C` (5.5:1 on white, 5.1:1 on
  `fill-subtle`, where the generator shows its error; the old `#D93025` is 4.4:1 there). Dark
  stays `#FF6B60`.
- C9. **App icon art** follows Apple's macOS grid (1024 canvas, 824 body, ~22.5 % corner
  radius); the in-app logo keeps the mockup's rx 6/24. The menu bar icon is a template image:
  a 16 pt rounded square with the two rings cut out, in an 18 pt box.
- C10. **Icon assets are committed**: `AppIcon.icns` and `StatusIcon.pdf` with the Swift
  generator script that makes them. `make-app.sh` copies them and does not run Swift. If macOS
  draws the legacy `.icns` inside a grey tile in the Dock (§13), a later change can add an Icon
  Composer icon; that needs Xcode's `actool` in the bundle script, so it is not in this work.
- C11. **Input borders keep the mockups' values** (`#D4D4DA` / `#D9D9DE` light, `#48484C`
  dark), as the app has now. They are below the 3:1 of WCAG 1.4.11 against white; every input
  also has a visible label or placeholder and its own fill. Recorded as a residual, not changed,
  because a darker border departs from the mockups.
- C12. **Narrow panes**: forms stay one column. The detail and edit panes use the mockup's 36 px
  side padding when the pane is at least 480 px wide, and 20 px below that (the 860 px minimum
  window leaves a ~306 px pane). Below 480 px the detail header's buttons go on a row under the
  tile and the title, in the same order, with the same rules.

## 7. The design

### 7.1 Colour tokens (`ui/theme.slint`)

Changed values: dark `sidebar #232326`, `card #252528`, `accent-text #7FE0C6`,
`accent-soft #173A33`, `warning-bg #3A2A10`, `border #3A3A3D`, `border-strong #48484C`; light
`danger #C0362C` (C8).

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
| `warning-body` | `#5C3A0A` | `#EDE3D0` | banner body text (the non-paused banners) |

The values the mockups do not draw (light `warning-border` and `warning-body`, dark
`fill-subtle` and `segment-track`) are mine; the builder may tune them, keeping text at ≥ 4.5:1
on its background (WCAG AA). The tile blue becomes `#2F6FDE` (`rows.slint:18`); white on it is
4.7:1.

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
| Values, single-line inputs, notes | 14 / 400 |
| Body, row titles (600), vault rows (500), buttons (primary 600, secondary 500) | 13 |
| Form labels | 12 / 500, colour `label` |
| Captions, help, list subtitle | 12 / 400 secondary |
| Detail field labels, sidebar section labels (uppercase, 0.44 px tracking) | 11 |
| Settings section heads (uppercase, 0.48 px tracking) | 12 / 600 secondary |
| Password value | Menlo 14, 0.28 px tracking |
| One-time code | Menlo 20 / 600, 1.6 px tracking, `accent-text` |
| SAS code (confirm side) | Menlo 40 / 700, 4.8 px tracking |
| Generator value | Menlo 16 / 500, 0.48 px tracking |
| Invite code | Menlo 13 |

- Letter spacing is a length in Slint: the values above are the mockups' em values converted.
- Paragraphs (notes, dialog descriptions, wrapped help) set `line-height-factor: 1.25`. Slint
  multiplies the font's natural line height (about 1.2 × the size for SF), so 1.25 gives the
  mockups' 1.5 × the size; the builder checks the result in a golden.
- SF text is taller than Helvetica text at the same size (§11). Where the mockup gives a height
  by padding, the padding is the target, not the old height.

### 7.3 Icons

- A new `ui/widgets/icons.slint` draws the mockup icons with Slint `Path` (24-unit viewbox,
  `fill: transparent`, round caps and joins), colour from a `Theme` token. Circles and rounded
  rectangles become path data (arcs). The stroke width is the mockup's stroke × size / 24 in
  logical px. The "more" icon is filled. `Path` accepts a computed `commands` string
  (`i-slint-compiler-1.18.1/passes/compile_paths.rs:63`), so one component can take the icon
  as a property.
- The set, with the recon §5 path data: search, plus, lock, vault, folder, the kinds (login,
  passkey, card, identity, SSH key, secret), check / pause / sync (status), chevron down, more,
  copy, eye, eye-off, arrow right, Touch ID, timer, phone, warning, up, down, remove, and the two
  Settings sections (General, Devices). The recon has no path for secret, warning, up, down,
  remove, General or Devices: the builder takes them from the mockups where they exist, or
  draws a matching 24-unit stroke icon.
- Text glyphs become icons: the sidebar "+", the vault rows' "…" (more), the pickers' "▾", the
  status dot, the banners' "!".
- Text buttons become icon buttons where the mockups draw icons: the detail's Copy / Show /
  Hide (30×30, radius 7, borderless), the password field's Show / Hide (eye / eye-off), the
  toolbar Lock, the edit form's "Generate…" (34×34, `accent-soft`, the sync icon in
  `accent-text`), the generator's Regenerate (30×30 sync icon), the invite's Copy (28×28), the
  secret edit's Up / Down / Remove. "Save to file…" stays a text button (no mockup).

### 7.4 Logo, app icon, menu bar icon

- A new `ui/widgets/logo.slint`: a square of side S, radius S/4, `Theme.accent`, with the two
  rings (r 4 at x 9.5 and 14.5, y 12 in 24 units) stroked in `Theme.on-accent`, stroke 2 units
  (1.8 at 64 px). This matches both mockup modes (white rings on light, `#062A22` on dark).
- Toolbar: logo 22 + "p2pass" 14/600, gap 8. Lock screen and onboarding: logo 64 in place of
  the text wordmark. `widgets/wordmark.slint` goes.
- App icon: `apps/desktop/bundle/AppIcon.icns`, made by
  `apps/desktop/bundle/icon/make-icons.swift` (CoreGraphics; the 10 iconset PNGs, then
  `iconutil -c icns`). `Info.plist` gets `CFBundleIconFile = AppIcon`. `make-app.sh` creates
  `Contents/Resources` and copies the icon and the menu bar image there **before** `codesign`.
- Menu bar: `apps/desktop/bundle/StatusIcon.pdf` (C9), loaded in `src/platform/status_item.rs`
  with `NSImage imageNamed:` as a template image with the accessibility description "p2pass".
  With no bundle (`cargo run`), the image is not found: `key.fill` stays the fallback.

### 7.5 Shapes and controls

- Radii: toolbar controls 8, list rows 8, sidebar rows 7, field icon buttons 7, cards 10,
  detail tile 12, dialogs 14, menus 8, kbd 4, small "+" 6.
- Buttons take their width from the content (padding 0 12–16) instead of fixed widths.
  Primary: `accent`, 600. Secondary: `button-bg`, 1 px `border-strong`, 500. Heights per
  context (30 detail header, 32 toolbar, dialogs and edit footer, 34 form, 36 lock and SAS).
- Single-line inputs: 34 high in forms, 36 on the lock screen, 32 in the toolbar; radius 8;
  1 px `border-strong`; `field-bg`; 14 px text. Multi-line controls keep their heights (text
  areas 76, a revealed multi-line password field 120). Focus: 1 px `accent` border plus a 3 px
  `focus-halo` ring outside it.
- Sheets and dialogs: no resting border; the R131 focus ring stays (2 px `accent` on the card
  while a wrap stop has the keyboard, `ui/widgets/sheet.slint:138-143`, tested by `ring_shows`).
- Shadows (`drop-shadow-*`, the app's Skia renderer only): dialogs `0 24 64 #00000047`, menus
  `0 12 32 #14141E29`, the selected segment `0 1 2 #0000001F`, the switch knob `0 1 2 #00000066`.
  The goldens do not show shadows.
- Segmented control: track `segment-track`, radius 8, padding 2; segments 28 high, radius 6;
  the selected one `card` + shadow, 600.
- **Checkbox and slider**: the Cupertino ones take the system accent (blue), so the generator
  gets its own `widgets/checkbox.slint` (15 px, `accent`) and `widgets/slider.slint` (teal
  track). Each keeps exactly the Cupertino contract of Slint 1.18.1: the checkbox toggles on
  Space and Return (`cupertino/checkbox.slint:148`); the slider moves with the arrow keys of its
  orientation and Home / End (`common/slider-base.slint:78-95`), not Page Up / Down; both keep
  their accessible role, label and value, and the slider its minimum, maximum, step and its
  set / increment / decrement accessibility actions (`cupertino/slider.slint:23`), and the same
  callbacks the generator uses now.

### 7.6 Screens

**Main window** (`main.slint`, `widgets/rows.slint`, `widgets/status_line.slint`,
`widgets/banner.slint`):

- Toolbar: padding 10 16, gap 12; logo + brand left; the search field centred, flexible,
  max 460, with the search icon and the ⌘K hint; at the right "New item" and the Lock icon
  button (C1).
- Sidebar: 232 wide, padding 14 10, 22 between sections, 2 between rows. Section labels with
  their 22×22 plus icon. Vault rows: padding 7 8, a 16 px vault icon, name 13/500, the count
  as now. Folder rows: a 16 px folder icon, left padding 30. Kind rows: a 16 px kind icon in
  `accent`. A vault (or folder) row and a kind row can both show selected, as now. The footer
  (D6): a top line, padding 10 8 2, "This Mac" 13/500 and the C6 line 12 secondary; the whole
  footer is one button with the accessible label "Settings".
- List header: padding 16 16 12; the title 18/600; under it the app's line of today
  (`list_place` and `list_count`: folder, kind filter, count, or "N items in all vaults"; R42:
  the folder elides, the filter and the count do not), 12 secondary; then the status row (D4)
  while the selected vault is not paused: the status icon (check in `accent-text` while in
  sync; no icon in the other states, because the view has no flag for "syncing" and §5 adds no
  display data; the text names the state — amended with the plan, 2026-11-09), the status text
  12 (in sync: `accent-text`, else `secondary`), and the 22×22 "?" About sync button. The `divider`
  line under the header.
- Sync strip: pinned where the status line is now (across the list and the detail, outside the
  banners' scroll area), shown when the vault is paused, or has a status detail (R34), or shows
  the relay switch (`show-toggle`: paused, or relayed sync on, `vaults.rs:516`).
  - Paused: the dark mockup's banner: `warning-bg`, padding 12 18, the 18 px pause icon in
    `warning-text`, the paused text as the title 600 `warning-text` (R39: the device names
    elide, the sentence does not), the "?" button, the relay label and switch at the right, a
    `warning-border` bottom line. The list header has no status row then.
  - Not paused: a neutral strip (`bg`, `divider` bottom line, padding 8 18) with the detail
    text 12 secondary that wraps, and the relay label and switch at the right when shown.
  So "?" exists once at a time, and the relay switch keeps every state it has now.
- The other banners (LAN blocked, fork, damage, diagnostics) take the banner drawing (warning
  icon 18, text in `warning-text` / `warning-body`, `warning-border` line) in their scroll area.
- List rows: tile 32 radius 8 with the C5 letter and colour (14/600 white), row padding 8, pitch
  about 50.

**Detail** (`detail.slint`): padding 28 36 (C12), gap 18. Header: tile 52 radius 12 (letter
22/600), title 22/600, subtitle 12 secondary, gap 14; at the right "Edit", "Move to vault…" and
"Delete" as secondary buttons, 30 high (C2), with today's show and enable rules (Delete also
for an unreadable item, R11). The rows go into cards, by the row's `field` key:

| Card | Rows |
|---|---|
| 1 (main) | every row that is not in card 2 or 3, in today's order |
| 2 (websites) | `url:*` (logins) |
| 3 (notes) | `notes` |

So a login has up to three cards, as in the mockup; a card, an identity or a Secret has the
main card and its notes; an SSH key or a passkey has one card. A card with no rows is not drawn.
The UI groups by the key; no bridge change. Field rows: padding 12 16, label 11 secondary,
value 14 (Menlo where §7.2 says), 30×30 icon actions, `divider` lines. The one-time code: §7.2
style with today's seconds text. The lost-version notice becomes a warning card.

**Edit and secret edit** (`edit.slint`, `secret_edit.slint`, `generator.slint`, the input
widgets): padding 32 36 (C12), form max width 560, gap 16; the title 20/600 at the top left;
labels 12/500 `label` above the inputs, gap 5; inputs per §7.5; the password field with the
34×34 generator button; the footer as now (C2), restyled. The generator card (C2): `card`,
1 px `border-strong`, radius 12, padding 18; the title "Password generator" 14/600; under it
the segmented control with "Close" at the right of the same row (so Close stays after the
segments in the Tab order, as now); the value box (`fill-subtle`, radius 8,
padding 12, Menlo 16/500; an error in `danger`) with the 30×30 Regenerate button; the length
label and value above the teal slider; the character sets in 2 columns with the teal checkboxes;
the Words-mode controls in the same style; "Use" full width, 34 high, primary.

**Lock and onboarding** (`lock.slint`, `onboarding.slint`, `widgets/password_field.slint`):
background `detail-bg`; a column at most 360 px wide, gap 16, centred; logo 64; title 22/600 and
the 13 secondary subtitle (C3); the label 12/500 above the 36 px field with the 36×36 arrow
button (C1); the error message 12 in `danger` under the field; "or" between two `border` lines;
Touch ID full width, 40 high, `field-bg`, 1 px `border-strong`, the fingerprint icon 18 in
`accent`, text 500. Onboarding takes the same layout for its fields and its full-width primary
button (36 high).

**Sheets and dialogs** (`widgets/sheet.slint`, `invite.slint`, `join.slint`,
`join_confirm.slint`, `dialogs.slint`): radius 14, no resting border (§7.5), the dialog shadow,
padding 28, title 18/600, description 13 secondary (`line-height-factor` 1.25). Buttons
right-aligned, 32 high; a two-choice decision (SAS) uses full-width 36 px buttons.
- Invite: 560 wide, the QR 188 at the left (padding 10, 1 px `border`, radius 10); the right
  column with the vault line, the code label (C3), the code box (`fill-subtle`, radius 8,
  padding 10 12, Menlo 13, a fixed height with a scroll, because the real code is much longer
  than the mockup's) with the copy icon button, and the timer icon with today's
  "Expires in m:ss" 12 secondary. The footer button keeps the app's label and action.
- SAS confirm: 440 wide, centred, the 48 px phone tile in `accent-soft`, the title, the code box
  with the label "Code" 11/600 uppercase and the Menlo 40/700 code, today's question line 12,
  Decline / Allow full width.
- Join: the segmented control of §7.5; the code line stays one sentence, 13.

**Settings** (`settings.slint`, `widgets/choice_list.slint`): the sheet widens to fit a 200 px
navigation (rows padding 7 8, radius 7, 16 px icons in `accent`, the selected row
`sidebar-selected` + 600) and the content (padding 28 32, gap 18; the section name as H1 20/600;
section heads 12/600 uppercase; groups in cards, padding 16, radius 10, 1 px `border`; switches
at the right of their rows). The popup menus and pickers: `card`, 1 px `border-strong`,
radius 8, the menu shadow, rows 28 radius 6.

Toasts stay as they are. Long names keep their elide behaviour.

### 7.7 Window

`app.slint` keeps 1100×700 preferred and 860×520 minimum (D3). The goldens stay 1100×700.

## 8. Display data (the only changes outside the UI files)

8.1 **Tile** (C5): the bridge makes the tile today (`src/bridge/mod.rs:1476` detail, `:1961`
rows, `:1980` `kind_letter`). It changes to one pure function of (title, kind) → (letter,
palette index), with unit tests for the C5 cases (ASCII, digits first, "ß", emoji-only, empty).
The entry and detail Slint structs get the letter and the colour from it. `shows()`
(`src/bridge/mod.rs:1889`) already compares the title and the kind, so it needs no change.

8.2 **Footer line** (C6): the main view model gets the "This Mac" footer line from the
controller's auto-lock value; it updates when Settings changes the value. Controller tests cover
it (15 min, 1 min, Never, after a set).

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
new PNGs are looked at against the mockups before the commit. Rules for the tests:

- The code probes in `tests/snapshots.rs` (element sizes and pixel probes, for example around
  lines 4675, 5199 and 6200) change with the layout, each with a reason; a probe is never
  deleted to make a test pass.
- `comparison_self_test` (`tests/snapshots.rs:562-617`, R19) finds the wordmark's accent bar in
  `lock-light.png` and needs pixels above it. Task D removes the wordmark, so D redesigns the
  test on the new lock screen and keeps its purpose: it proves that the comparison sees a lost
  element.
- `ring_shows` (R131), `move_picker_gives_the_focus_back` (R86) and
  `generator_use_fills_password` keep their assertions.
- Tests that click a control that moved (the toolbar "New item", the sidebar footer) open it
  the new way.
- §8.1 has bridge unit tests; §8.2 has controller tests.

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
- `Text` has `line-height-factor` (relative to the natural line height, not the size).
- The spike changed no repository file.

## 12. Left to the builder

- The component APIs (`Icon`, `Logo`, the type global) and how the icon paths are stored.
- The stroke compensation (Slint fits the viewbox into size − stroke).
- The internals of the checkbox, the slider and the segmented control, within §7.5.
- The plan's task split inside each group, and which goldens each task regenerates.

## 13. Checks for the user after install

- The app icon in the Dock, Finder, ⌘Tab and the About panel, light and dark. macOS may draw a
  legacy `.icns` inside a grey tile (C10).
- The menu bar icon in a light and a dark menu bar.
- Text on a non-Retina display (scale 1), which the goldens do not cover.
- VoiceOver names of the new icon buttons.

The plan adds these as manual checks to `docs/testing/desktop-manual.md`.

## 14. Records

- ADR 0025 gets a note: the font risk is closed ("System Font" for the UI, Menlo for secrets),
  and the logo is the app icon.
- The execution notes of this work record the rulings, as for phase 1D.

## 15. Residuals

- Input borders below WCAG 1.4.11's 3:1 (C11), as today.
- The legacy `.icns` in a possible grey Dock tile (C10).
- The goldens do not show shadows or Skia text; the real app does.
