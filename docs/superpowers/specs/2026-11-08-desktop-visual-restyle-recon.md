# p2pass desktop: app vs. design mockups (read-only recon, 2026-11-08)

Reference measurements for `2026-11-08-desktop-visual-restyle-design.md`: the mockups against the app at 9f8c0f4, written before the change.

Sources. Mockups: `docs/design/desktop-mockups/*.dc.html` (a copy of the design canvas, cited as `Main:NN`, `Dark:NN`, `Lock:NN`, `Edit:NN`, `Pairing:NN`, `Settings:NN`; NN = raw file line). App: `apps/desktop/ui/**.slint` at 9f8c0f4 (cited as `file:line`). Goldens looked at: `detail-login-light`, `main-paused-dark`, `lock-touch-id-light`, `edit-login-generator-light`, `invite-sheet-light`, `join-confirm-light`, `settings-general-light` (all 2200×1400 = 1100×700 @2x).

The design document decides what changes; where it and this file differ, the design document wins. The font findings in §0 and §2 were checked by a spike after this file was written: see the design document, "Spike results".

---

## 0. Headline findings

1. **Font: the app renders in Helvetica, not SF Pro.** No `.slint` file sets `font-family` or `default-font-family` (`app.slint:41-48` sets only `default-font-size: 13px`). With no family, Slint 1.18.1 asks parley/fontique for `FALLBACK_FAMILIES = [SansSerif, SystemUi]` (`i-slint-common-1.18.1/sharedfontique.rs:188-192`, used in `i-slint-core-1.18.1/textlayout/sharedparley/shaping.rs:85-108`). On macOS, fontique maps `SansSerif → "Helvetica"` and `SystemUi → "System Font" / ".SF NS"` (`fontique-0.11.1/src/backend/coretext.rs:26-35`). So Helvetica wins, and SF is only a per-glyph fallback. The goldens show Helvetica glyphs. Helvetica has no 500/600 faces, so every `font-weight: 600` draws as Bold (titles look heavier than the design's semibold), and 500 draws as Regular.
2. **No monospace anywhere.** The mockups use `ui-monospace, 'SF Mono', …, Menlo` for passwords, OTP, SAS code, invite code, generator output, keys. The app draws all of them in the proportional default font.
3. **Icons: the app has almost none.** It draws one `Path` (the gear, `widgets/buttons.slint:115-126`); every other "icon" is a text glyph (`+`, `…`, `?`, `!`, `▾`) or a text button (`Copy`, `Show`, `Hide`, `Lock`). The mockups draw about 30 different 24×24 stroke icons.
4. **Logo: the app uses none.** The toolbar shows the text "p2pass" (`main.slint:169-176`). Lock and onboarding show a text wordmark with an accent bar (`widgets/wordmark.slint:5-26`). The bundle has no app icon (no `CFBundleIconFile` in `bundle/Info.plist`, no `Contents/Resources` in `bundle/make-app.sh:82-88`), and the menu bar shows the SF Symbol `key.fill` (`src/platform/status_item.rs:34`, `:226-234`).
5. **Structure differs in the main window.** These are the differences:
   - The mockup has "New item" (primary, with a plus icon) and an icon-only Lock in the toolbar. The app has a "+" in the list header and a "Lock" text button.
   - The mockup shows the sync status of each vault in its sidebar row. The app shows a full-width status line (`● In sync ?`) over the list and the detail.
   - The mockup groups the detail into separate cards and has a "⋯" More menu. The app uses one card, and the Edit, Move to vault… and Delete buttons are in a row.
   - The mockup has a "This Mac" footer in the sidebar. The app has a gear button there.
6. **Correction to the brief's feature list.** The app already has the ⌘K search hint (`main.slint:184-192`, `text_field.slint:107-121`) and the sync-paused bar with the relay switch (`widgets/status_line.slint:79-100`, golden `main-paused-dark`). These are visual differences, not missing features.
7. **The real app renders the same family and sizes as the goldens.** Both renderers use the same parley + fontique path: Skia pulls `i-slint-core` with `shared-parley` (`i-slint-renderer-skia-1.18.1/Cargo.toml:103-111`), and the software renderer's default `std` feature turns on `systemfonts` (`shared-fontique` + `shared-parley`) (`i-slint-renderer-software-1.18.1/Cargo.toml:49-67`). The remaining differences:
   - The glyph rasteriser differs (swash in the goldens, Skia in the app), so the anti-aliasing and the hinting differ.
   - The goldens draw no `drop-shadow` and clip rounded rectangles square (`tests/snapshots.rs:4-8`).
   - The goldens use scale 2 (`snapshots.rs:79-82`). On a non-Retina display (scale 1), the text renders differently.
   - The `SLINT_DEFAULT_FONT` / `SLINT_FONT_PATH` environment variables would override both (`sharedfontique.rs:81-127`). I found no place where the app sets them in the files that I read.

---

## 1. Layout and spacing

### 1.1 Main window (Main / Dark mockups vs. `main.slint`, `widgets/rows.slint`, `detail.slint`)

The mockup's window is 1384 px wide. The app's preferred size is **1100×700** (min 860×520, `app.slint:43-46`), and the goldens are fixed at 1100×700 (`snapshots.rs:80-81`). At 1100 the detail pane gets about 546 px, against about 830 px in the mockup, so the goldens will look tighter than the mockup even after the change.

| Element | Mockup | App (file:line) |
|---|---|---|
| Toolbar height | 10 + 32 + 10 + 1 px border = 53 (`Main:23`) | 52 incl. 1 px line (`main.slint:161`, `:216-220`) |
| Toolbar padding / gap | 10 16 / 12 (`Main:23`) | 16 left/right / 12 (`main.slint:165-167`) |
| Brand | 22 px logo + "p2pass" 14/600, gap 8 (`Main:29-32`) | text "p2pass" 15/600 in a fixed 200 px box, no logo (`main.slint:169-176`) |
| Search | centred, flex basis 320, **max 460**, h 32, pad 0 10, r 8, search icon 15 px, gap 8, ⌘K kbd (`Main:33-38`) | fixed **420** wide, h 32, no icon, ⌘K hint (`main.slint:184-192`, `text_field.slint:43-56`) |
| Placeholder | "Search Personal, Work and Servers" (aria "Search all vaults") (`Main:36`) | "Search all vaults" (`main.slint:186`) |
| Right side | **"New item"** primary h 32 pad 0 12 r 8 + plus icon 14 + gap 6; **Lock icon button** 32×32 r 8 bordered (`Main:40-46`) | fixed 200 px box; **"Lock" text** secondary button 72×32 (`main.slint:199-213`); New item is a "+" in the list header (`main.slint:440-456`) |
| Sidebar width / bg | 232 (flex basis) / `#F3F3F5` (`Main:51`) | 232 / `Theme.sidebar` (`main.slint:226-227`) ✓ |
| Sidebar padding / section gap | 14 10 / **22** between sections, 2 between rows (`Main:51-52`) | 14 10 / **18** spacer (`main.slint:237-241`, `:328-330`), 2 ✓ |
| Section heading | padding 0 8 6, "Vaults"/"Categories" uppercase via CSS (`Main:53-54`, `:72`) | padding-left 8, bottom 4; literal "VAULTS"/"KINDS" (`main.slint:243-249`, `:332-339`) |
| Section "+" button | 22×22 r 6, plus icon 14 stroke 2.2 (`Main:55-57`) | 22×22 r 6, glyph "+" 15/600 (`buttons.slint:74-77`, `:104-112`) |
| Vault row | padding 7 8, r 7, gap 8, **16 px icon**, name 13/500, status icon 12 + text 11 in status colour, so height ≈ 30 (`Main:60-66`) | **28** high, r 7, no icon, name 13/500, count 12 secondary (`rows.slint:80-132`) |
| Folder row indent | left padding **30** (folder icon under the vault name) (`Main:208-210`) | 8 + depth × 16 = **24**, no icon (`rows.slint:111`) |
| Category row | padding 6 8 (h ≈ 28), 16 px icon in accent, count 12 secondary (`Main:74-78`) | 28, no icon, count 12 ✓ (`rows.slint:80`, `:124-132`) |
| Sidebar foot | top border, padding 10 8 2: "This Mac" 13/500 + "MacBook Pro · auto-lock after 15 min" 12 secondary (`Main:82-85`) | 1 px border + 40 px row with the gear `IconButton` (`main.slint:350-371`) |
| Status of the vault | per vault row in the sidebar (In sync ✓ icon `#0B5E4E`, Paused `#92400E`, Syncing secondary) (`Main:207-212`) + in the list subtitle (`Main:97`) | `StatusLine` across list + detail: 8 px dot, 13/500 text, "?" button, padding 8 16 (`main.slint:402-410`, `status_line.slint:18-73`) |
| List width | flex basis 320 (`Main:88`) | 320 fixed (`main.slint:417`) ✓ |
| List header | padding **16 16 12**, gap 4, title 18/600, "Name ▾" sort at right, subtitle 12 secondary, border-bottom `#ECECF0` (`Main:89-97`) | padding **14 16 10**, spacing 3, title 18/600 ✓, "+" at right, subtitle 12 ✓, divider `Theme.border` `#E3E3E8` (`main.slint:421-438`, `:520-523`) |
| List rows | container padding 8, gap 2; row padding 8, gap 10, tile 32, text gap 2, so the row is about 48-49 high and the pitch is about 50 (`Main:99-105`) | slot **54**, row **52** at x 8, y 1; padding 8, spacing 10 ✓, text spacing 2 ✓ (`main.slint:562-575`, `rows.slint:221`, `:239-251`) |
| Selected list row | `#E3F3EE` light / `#173A33` dark, r 8 (`Main:225`, `Dark:226`) | `Theme.accent-soft`, r 8 ✓ (`rows.slint:222-223`) |
| Detail pane | padding **28 36**, gap **18**, bg `#FAFAFB` (`Main:112`) | padding **24**, spacing **16**, `Theme.detail-bg` ✓ (`detail.slint:208-212`) |
| Detail header | gap 14; tile **52** r 12, letter 22/600; title **22**/600; subtitle 12, gap 3; Edit h 30 pad 0 14 + **"⋯" More** 30×30 (`Main:113-122`) | spacing 12; tile **44** (r 11, letter 19.25 px); title **20**/600; subtitle 12, spacing 2; **Edit 72 / Move to vault… 128 / Delete 72**, all h 32 (`detail.slint:215-297`) |
| Field cards | **3 cards**: credentials (username, password, OTP), website (+ hint line), notes; gap 18 (`Main:125-177`) | **one card** with all rows (`detail.slint:341-353`) |
| Field row | padding **12 16**, gap 10, label → value gap 3, actions 30×30 icon buttons, divider `#ECECF0` (`Main:126-160`) | padding **8 14 / right 8**, spacing 6, gap 2, actions are text `RowButton`s h 24, divider `Theme.border` (`detail.slint:85-179`, `buttons.slint:137-139`) |
| Meta line | "Changed 12 Oct 2026 on MacBook Pro · Created 3 Mar 2025" 12 secondary (`Main:179`) | none |
| Paused banner (dark) | padding 12 18, gap 12/16, 18 px pause icon, title + body lines, relay label + switch at right, border-bottom `#5C4317` (`Dark:90-102`) | `StatusLine` with a warning bg: dot, one line "Mac mini reachable only via relay — sync paused", "?", relay label + toggle (`status_line.slint:16-115`) |

### 1.2 Lock screen (`Lock` vs. `lock.slint`, `wordmark.slint`)

| Element | Mockup | App |
|---|---|---|
| Background | `#FAFAFB` (`Lock:19`) | `Theme.bg` `#FFFFFF` (`lock.slint:25`) |
| Form | width **360**, items centred, gap 16 (`Lock:29`) | column spacing 12, controls **280** wide (`lock.slint:45-47`, `:65`, `:90`) |
| Head | **logo 64** (`Lock:30`) | text wordmark "p2pass" 28/600 + 48×3 accent bar (`wordmark.slint:8-24`) |
| Title | "p2pass is locked" **22/600** text colour + subtitle "Enter the master password for this Mac." 13 secondary, gap 6 (`Lock:31-34`) | "p2pass is locked" **13 secondary** only (`lock.slint:51-56`) |
| Field | label above "Master password" 12/500 `#3A3A3C`, gap 6, margin-top 8; input **h 36**, pad 0 12, r 8, 14 px; focus border accent + 3 px halo (`Lock:36-39`) | placeholder only, **h 32**, r 7, 13 px, inline "Show"; focus 2 px accent border (`password_field.slint:100-105`, `:208-239`) |
| Submit | **36×36 accent icon button (arrow)** next to the field (`Lock:40-42`) | full-width "Unlock" primary 280×32 below a 16 px message row (`lock.slint:76-97`) |
| Divider | "or" between two 1 px `#E3E3E8` lines, 12 secondary (`Lock:46-50`) | none |
| Touch ID | full width **h 40**, r 8, border `#D4D4DA`, white bg, fingerprint icon 18 in accent, text 500 (`Lock:52-55`) | secondary `PrimaryButton` 280×32, text 600, transparent bg, no icon (`lock.slint:99-110`) |
| Hint | "After a restart, enter the password once before Touch ID works again." 12 secondary, lh 1.5 (`Lock:57`) | none |
| Footer | top border `#ECECF0`, padding 14 16, sync icon 14 accent + "Sync continues while p2pass is locked…" 12 secondary (`Lock:61-64`) | none |

### 1.3 Edit item + generator (`Edit` vs. `edit.slint`, `generator.slint`)

| Element | Mockup | App |
|---|---|---|
| Container | padding **32 36**, form width **560**, gap **16** (`Edit:19-21`) | pane padding 24 (`edit.slint:240-266`), form full width, spacing **10** |
| Header | "Edit login" **20**/600 + **Cancel (h 30, pad 0 14, 500) + Save (h 30, pad 0 16, 600) at the top right** (`Edit:22-26`) | heading **18**/600 at top-left (`edit.slint:246-252`); **Cancel / Save 96×32 at the bottom right** (`edit.slint:623-647`) |
| Field label | 12/**500** `#3A3A3C`, gap **5** (`Edit:29`) | `Caption` 11/**600** secondary, spacing **4** (`edit.slint:106-123`) |
| Inputs | **h 34**, pad 0 10, r 8, border `#D4D4DA`, bg white, **14 px** (`Edit:30`) | **h 32**, r 8 (password r 7), **13 px** (`text_field.slint:43-48`, `:82`; `password_field.slint:100-105`, `:156`) |
| Vault / Folder | two selects side by side (grid 2 cols, gap 12) + help line 12 secondary (`Edit:33-53`) | Folder picker only, full width, "▾" glyph (`edit.slint:128-203`, `:292-295`) |
| Password | mono input + **34×34 generator icon button** (accent-soft bg, accent-text refresh icon 17) (`Edit:60-68`) | `PasswordField` + **"Generate…" secondary text button 104×32** (`edit.slint:306-324`) |
| Website | input + match select "Base domain/Exact host" + "+ Add website" link 12/500 accent-text (`Edit:70-80`) | `TextArea` "Websites (one per line)" h 76 (`edit.slint:342-348`, `text_area.slint:26-31`) |
| OTP | dashed button "Add TOTP secret or scan QR code" h 30 (`Edit:82-85`) | `PasswordField` "One-time code secret" (`edit.slint:350-356`) |
| Notes | textarea pad 8 10, 3 rows, 14 px (`Edit:87-90`) | `TextArea` h 76, 13 px (`text_area.slint:27`, `:57`) |
| Generator placement | **popover** 360 wide to the right of the form, padding 18, r 12, border `#D4D4DA`, shadow 0 12 32 `rgba(20,20,30,.16)`, 12 px arrow, gap 16 (`Edit:93-94`) | **inline panel** in the form, r 10, border `Theme.border`, padding 12, spacing 10 (`generator.slint:75-84`) |
| Generator head | title "Password generator" 14/600 (`Edit:95`) | none (Close button 72 at the right, `generator.slint:125-132`) |
| Mode switch | full width, track `#EDEDF0` r 8 pad 2; segments **h 28** r 6; selected white + shadow 0 1 2, 600; "Random / Passphrase" (`Edit:97-100`) | content width, track `Theme.sidebar` h 28; segments **h 24**, selected card bg + 1 px border; "Characters / Words" (`generator.slint:25-60`, `:89-119`) |
| Value box | pad 12, r 8, bg `#F5F5F7`, **mono 16/500**, 0.03em, digits `#2F6FDE`, symbols `#B4461B`, refresh icon button 30×30 (`Edit:102-109`) | pad 10/8, r 6, `Theme.sidebar`, **13/400 proportional**, one colour (`generator.slint:283-303`) |
| Length | label 12/500 + value 12/600 above a full-width teal slider (`Edit:111-117`) | "Length" 12 + **Cupertino `Slider` (system accent, blue in the golden)** + value (`generator.slint:135-168`) |
| Character sets | legend "Characters" 12/500; **2-column grid**, gap 10, 15 px teal checkboxes; "A–Z", "a–z", "0–9 digits", "!#- symbols" (`Edit:119-125`) | **Cupertino `CheckBox` (blue)** in one row: "a–z A–Z 0–9 !#$%" (`generator.slint:170-216`) |
| Action | "Use password" full width, h 34 primary (`Edit:127`) | "Regenerate" 104 + "Use" 72 (`generator.slint:305-327`) |

The style is `cupertino` (`build.rs:6`). Its `accentify()` takes the system accent colour (`i-slint-compiler-1.18.1/widgets/cupertino/styling.slint:61-69`, `:78`), so the checkboxes and the slider never get the teal of the theme.

### 1.4 Invite + SAS (`Pairing` vs. `invite.slint`, `join_confirm.slint`, `widgets/sheet.slint`)

| Element | Mockup | App |
|---|---|---|
| Dialog card | r **14**, **no border**, shadow 0 24 64 `rgba(0,0,0,.28)`, padding **28** (`Pairing:20`, `:51`) | `Sheet`: r **12**, 1 px `border-strong`, no shadow, padding **20**, spacing 12 (`sheet.slint:138-147`) |
| Title | 18/600 (`Pairing:22`, `:56`) | 15/600 (`sheet.slint:149-154`) |
| Invite width / layout | 560; **QR 188 left** (pad 10, border `#E3E3E8`, r 10) + right column gap 10 (`Pairing:20-43`) | 460; **QR 220 centred**, then hint, code box, countdown row (`invite.slint:37-143`) |
| Invite title | "Invite a device to Personal" (`Pairing:22`) + description 13 lh 1.5 | "Invite a device" + vault name on its own line 13 secondary (`invite.slint:37`, `:50-54`) |
| Code | label "Or send this invite code" 12/500; box bg `#F5F5F7` r 8, pad 10 12, **mono 13 lh 1.6**, copy icon 28×28 (`Pairing:31-37`) | bordered box bg `Theme.bg`, **12 px proportional**; "Copy" text button below (`invite.slint:89-143`) |
| Expiry | timer icon 14 + "Works once · expires in **9:41**" (bold value) (`Pairing:38-41`) | "Expires in 9:41" 12 secondary (`invite.slint:125-130`) |
| Footer | top border `#ECECF0`, "Cancel invite" secondary h 32 (`Pairing:46-48`) | "Close" **primary** 96×32 (`invite.slint:39`, `sheet.slint:185-192`) |
| SAS card | 440, everything centred; 48 px icon tile (accent-soft, phone icon); title "iPhone 16 wants to join Personal"; description; **code box** bg `#F5F5F7` r 10 pad 16 with "CODE" label 11/600 uppercase + **mono 40/700, 0.12em**; warning line 12; **Deny / Allow full width, h 36, 600**; "This request closes in 1:52" (`Pairing:51-68`) | sentence parts left-aligned 13 px; "Code:" + **22/700 proportional**; "— does the joining device show the same code? Allow?"; **Decline / Allow 96×32 right-aligned** (`join_confirm.slint:65-156`) |

The real invite code is much longer than the mockup's 40 characters. The golden shows about 13 lines at 460 px. In the mockup's right column (about 320 px), it would be about 20 lines. The two-column layout needs a test with the real code length (for example a fixed-height scroll box).

### 1.5 Settings (`Settings` vs. `settings.slint`)

| Element | Mockup | App |
|---|---|---|
| Container | a **separate window** 1040 wide, header bar "Settings" 600 on toolbar bg, padding 12 16 (`Settings:19-27`) | a **sheet** 620 wide in the main window, title 15/600 (`settings.slint:460-463`, `sheet.slint`) |
| Nav | 200 basis, bg `#F3F3F5`, padding 14 10, rows pad 7 8 r 7 with **16 px icons in accent**, selected `#E1E1E6` + 600 (`Settings:30-36`) | 150 wide, `Theme.sidebar` r 8, `ChoiceList` rows 28 h, r 6, no icons, checked 600, focused `accent-soft` (`settings.slint:479-499`, `choice_list.slint:21-22`, `:84`) |
| Content | padding 28 32, gap 18; **H1 20/600** + description 13 lh 1.5 secondary max 620 (`Settings:39-43`) | no section heading; `PartTitle` 13/600 per part (`settings.slint:100-104`) |
| Groups | cards pad 16 r 10 border `#E3E3E8`; section heads **12/600 uppercase 0.04em** secondary (`Settings:65-68`) | no cards; 8 px spacers (`settings.slint:270-272`, …) |

---

## 2. Typography

**Family.**

| | Mockup | App now | What to set |
|---|---|---|---|
| UI text | `-apple-system, BlinkMacSystemFont, 'SF Pro Text', Inter, system-ui` at **13 px** (`Main:20`) | **Helvetica** (Slint default, see §0.1); 13 px default ✓ (`app.slint:48`) | `default-font-family` on `AppWindow`. Candidates: `"System Font"` or `".SF NS"`, the names fontique itself uses for `SystemUi` (`coretext.rs:32`); **unverified**, check one golden. Option B: bundle Inter (OFL) with `import "…/Inter.ttf";`, which also makes the goldens independent of macOS font updates (`snapshots.rs:12-14`). |
| Secrets, codes | `ui-monospace, 'SF Mono', 'JetBrains Mono', Menlo` (`Main:16`) | none | `font-family: "Menlo"` is safe (always installed). For "SF Mono", check whether fontique finds it (`/System/Library/Fonts/SFNSMono.ttf`, family name unverified). Do **not** use the generic `monospace`, because fontique maps it to Courier (`coretext.rs:29`). |

If the family is set on `AppWindow`, check that `PopupWindow` content (the menus and pickers) inherits it (unverified).

**Scale by role** (size/weight; mockup → app):

| Role | Mockup | App (file:line) | Δ |
|---|---|---|---|
| Brand in toolbar | 14/600 (`Main:29`) | 15/600 (`main.slint:173-174`) | −1 |
| Lock title | 22/600 text (`Lock:32`) | 13/400 secondary (`lock.slint:53-54`) + wordmark 28/600 | role change |
| List title | 18/600 (`Main:91`) | 18/600 (`main.slint:436-437`) | ✓ |
| Detail title | **22**/600 (`Main:116`) | **20**/600 (`detail.slint:236-237`) | +2 |
| Edit title | **20**/600 (`Edit:23`) | **18**/600 (`edit.slint:249-250`) | +2 |
| Dialog title | **18**/600 (`Pairing:22`) | **15**/600 (`sheet.slint:152-153`) | +3 |
| Settings H1 | 20/600 (`Settings:41`) | none | new |
| Sidebar section label | 11/600, uppercase, 0.04em = 0.44 px (`Main:54`) | 11/600, 0.4 px, literal caps (`main.slint:30-36`) | ≈ |
| Settings section h2 | 12/600 uppercase 0.04em (`Settings:65`) | 13/600 mixed case (`settings.slint:100-104`) | |
| Vault / folder row | 13/500, 13/400 (`Main:62`, `:207-212`) | 13/500, 13/400 (`rows.slint:120-121`) | ✓ |
| Vault status | 11 in status colour (`Main:63`) | count 12 secondary (`rows.slint:124-127`) | |
| Row title / subtitle | 13/600, 12 secondary (`Main:104-105`) | 13/600, 12 secondary (`rows.slint:261-262`, `:288-289`) | ✓ |
| Detail field label | **11** secondary, **lower case** ("username") (`Main:128`) | 11 secondary, label from the controller ("Username") (`detail.slint:98-102`) | case only |
| Detail value | **14** (`Main:129`) | **13** (`detail.slint:126`, `:134`) | +1 |
| Password value | **mono 14**, 0.02em (`Main:138`) | "••••••" 13 proportional (`detail.slint:130-135`) | mono |
| OTP | **mono 20/600, 0.08em, accent-text** (`Main:151`) | 15/600 text colour (`detail.slint:106-111`) | |
| Notes | 14, line-height 1.5 (`Main:176`) | 13, Slint default line height (`detail.slint:123-128`) | |
| Form label | **12/500 `#3A3A3C`** (`Edit:29`) | **11/600 secondary** (`edit.slint:106-112`) | |
| Input text | **14** (`Edit:30`) | **13** (`text_field.slint:82`, `password_field.slint:156`, `text_area.slint:57`) | +1 |
| Help / caption | 12 secondary (`Edit:41`, `Main:179`) | 12 secondary (e.g. `settings.slint:296-300`) | ✓ |
| Primary button | 13/**600** (`Main:40`) | 13/600 (`buttons.slint:53-54`) | ✓ |
| Secondary button | 13/**500** (`Main:119`) | 13/**600** (same component) | −100 |
| SAS code | **mono 40/700, 0.12em** (`Pairing:61`) | 22/700 proportional (`join_confirm.slint:136-143`) | |
| Generator value | **mono 16/500, 0.03em** (`Edit:103`) | 13/400 (`generator.slint:294-298`) | |
| Invite code | **mono 13, lh 1.6** (`Pairing:33`) | 12 proportional (`invite.slint:105-114`) | |
| kbd ⌘K | 11 (`Main:37`) | 11 (`text_field.slint:113-117`) | ✓ |

Letter spacing in Slint is a length, so convert em to px: 0.04em @ 11 = 0.44 px, @ 12 = 0.48 px. 0.02em @ 14 = 0.28 px. 0.08em @ 20 = 1.6 px. 0.12em @ 40 = 4.8 px. 0.03em @ 16 = 0.48 px. 0.12em @ 13 = 1.56 px (dark private-key dots).

Line height: the mockups use 1.5 for paragraphs. I did not confirm a `line-height` property on `Text` in 1.18.1. The core has a `FontRequest.line_height_factor` (`i-slint-core-1.18.1/graphics.rs` ~120), so check the docs before relying on it.

---

## 3. Colours (mockup vs. `Theme`, `theme.slint:7-35`)

| Role | Mockup light | Theme light | Mockup dark | Theme dark | Note |
|---|---|---|---|---|---|
| Window / list bg | `#FFFFFF` (`Main:21`) | `bg #FFFFFF` ✓ | `#1C1C1E` (`Dark:21`) | `bg #1C1C1E` ✓ | |
| Toolbar | `#F7F7F9` | `toolbar` ✓ | `#242427` | `toolbar` ✓ | |
| Sidebar | `#F3F3F5` | `sidebar` ✓ | **`#232326`** (`Dark:51`) | **`#252527`** | change |
| Sidebar selected | `#E1E1E6` | `sidebar-selected` ✓ | `#343438` | ✓ | |
| Detail bg | `#FAFAFB` | `detail-bg` ✓ | `#19191B` | ✓ | |
| Lock screen bg | **`#FAFAFB`** (`Lock:19`) | uses `bg #FFFFFF` (`lock.slint:25`) | n/a | | use `detail-bg` |
| Card | `#FFFFFF` | `card` ✓ | **`#252528`** (`Dark:145`) | **`#2C2C2E`** | change |
| Border | `#E3E3E8` | `border` ✓ | `#3A3A3D` | `#3A3A3C` | ≈ |
| Border strong | `#D4D4DA` | ✓ | **`#48484C`** | `#48484A` | ≈ |
| Inner divider (card rows, list header) | **`#ECECF0`** (`Main:89`, `:126`) | none: uses `border` | **`#303033`** (`Dark:146`) | none | **new token** |
| Control border (search, lock button, kbd) | **`#D9D9DE`** (`Main:34`) | `border-strong #D4D4DA` | `#48484C` | `#48484A` | ≈ / optional token |
| Search field bg | `#FFFFFF` | `card` ✓ | **`#1C1C1E`** (`Dark:34`) | `card #2C2C2E` | change (field bg ≠ card in dark) |
| Secondary button bg | `#FFFFFF` (`Main:119`) | **transparent** (`buttons.slint:14-15`) | **`#2C2C2F`** (`Dark:139`) | transparent | **new token** / fill |
| Text | `#1D1D1F` | ✓ | `#F5F5F7` | ✓ | |
| Secondary text | `#636366` | ✓ | `#A1A1A6` | ✓ | |
| Form label text | **`#3A3A3C`** (`Edit:29`) | none | n/a (no dark form mockup) | none | **new token** (dark value to choose) |
| Accent | `#0E7C66` | ✓ | `#3CCBA8` | ✓ | |
| On-accent | `#FFFFFF` | ✓ | `#062A22` | ✓ | |
| Accent text / link / "In sync" | `#0B5E4E` | ✓ | **`#7FE0C6`** (`Dark:17`, `:209`) | **`#3CCBA8`** | change |
| Accent soft (selected row, generator button) | `#E3F3EE` | ✓ | **`#173A33`** (`Dark:226`) | `#17352E` | ≈ |
| Selection (text) | n/a | `selection` | n/a | | keep |
| Warning text | `#92400E` (`Main:211`) | ✓ | `#F5C26B` | ✓ | |
| Warning bg | n/a in light mockups | `#FDF0D5` | **`#3A2A10`** (`Dark:90`) | **`#3A2E14`** | change |
| Warning border | n/a | none | **`#5C4317`** | none | new |
| Warning body text | n/a | none (uses warning-text) | **`#EDE3D0`** (`Dark:94`) | none | new |
| Danger | `#C0362C` (Revoke, `Settings:77`), border `#E8C4C0` | `#D93025` | n/a | `#FF6B60` | different red |
| Subtle fill (generator value, invite code, SAS box) | **`#F5F5F7`** (`Edit:102`) | uses `sidebar #F3F3F5` | n/a | | ≈ / token |
| Segmented track | **`#EDEDF0`** (`Edit:97`) | uses `sidebar` | n/a | | ≈ (= `row-hover` light) |
| Dashed border | `#B8B8C0` (`Edit:84`) | none | | | see §4 |
| Focus halo | 3 px `rgba(14,124,102,.22)` (`Lock:39`) | none (2 px accent border) | | | new |
| Request card | bg `#F1FAF7`, icon border `#CFE7DF`, deny border `#B9D9CF` (`Settings:45-54`) | none | | | feature only |
| Switch off | n/a light | `#D4D4DA` | `#5A5A5E` | ✓ | |
| Switch knob | `#FFFFFF` + shadow 0 1 2 `rgba(0,0,0,.4)` (`Dark:179`), off knob `#F5F5F7` (`Dark:99`) | `#FFFFFF`, no shadow (`toggle.slint:50-58`) | | | |
| Checkbox / slider | teal accent (`Edit:116`, `:121`) | Cupertino: **system accent (blue)** | | | custom widgets needed |
| Tile palette | `#2F6FDE #7A4FD0 #3A3A3C #B4461B #0E7C66 #A3367A` (`Main:223-230`) | same, but card blue **`#2F63C8`** (`rows.slint:18`) | dark tiles use the same palette (`Dark:224-229`) | same | ≈ |
| Generator digits / symbols | `#2F6FDE` / `#B4461B` (`Edit:138-139`) | none | | | |
| OTP ring | track `#E3E3E8`, arc accent (`Main:154`) | none | | | |

**Tile rule** (not a colour token). In the mockup, the tile letter is the **title's** first letter and the colour varies per item: logins have different colours, the SSH key and the identity are teal. In the app, the letter and the colour come from the **kind** (`rows.slint:9-28`). The letter is set by the controller: for example, every login shows "L" in the goldens. The fix is in the Rust controller, not in the ui. This needs a user decision.

---

## 4. Shapes

| Item | Mockup | App |
|---|---|---|
| Corner radii | toolbar controls 8, list rows 8, sidebar rows 7, field icon buttons 7, cards 10, detail tile 12, dialogs 14, popover 12, kbd 4, small "+" 6 | buttons 8 ✓, list rows 8 ✓, sidebar rows 7 ✓, RowButton 6, cards 10 ✓, detail tile 11, **sheets 12**, PasswordField **7** (others 8), kbd 4 ✓, IconButton 6 ✓ |
| Shadows | dialogs `0 24 64 rgba(0,0,0,.28)`; popover `0 12 32 rgba(20,20,30,.16)`; segmented selected `0 1 2 rgba(0,0,0,.12)`; switch knob `0 1 2 rgba(0,0,0,.4)` | none anywhere. Slint `drop-shadow-*` on `Rectangle` works in Skia; the goldens will not show it (`snapshots.rs:6-7`) |
| Tiles | 32 r 8, letter 14/600 white; 52 r 12, letter 22/600; SSH key detail tile shows a terminal **icon** (`Dark:132-134`) | `KindTile` r = size/4, letter size × 0.4375 (`rows.slint:31-51`); 32 ✓; detail 44 |
| Primary button | h 30/32/34/36 by context, **padding** 0 12-16 (width from content), r 8 | **fixed widths** (72-176), h 32, `min-width: 120px` (`buttons.slint:11-13`) |
| Secondary button | h 30, pad 0 14, border `#D4D4DA`, **filled white** (dark `#2C2C2F`), 500 | transparent, hover `Theme.border`, 600 (`buttons.slint:14-18`) |
| Icon buttons | 30×30 r 7 borderless (field actions); 32×32 r 8 bordered (Lock); 22×22 r 6 (section +); 34×34 accent-soft (generator); 36×36 accent (unlock) | only 22×22 `IconButton` with a glyph (`buttons.slint:66-127`) |
| Inputs | h 34 (form) / 36 (lock) / 32 (search), r 8, 1 px border, focus = **accent border 1 px + 3 px translucent halo** | h 32, focus = **2 px accent border** (`text_field.slint:43-47`) |
| Switch | 38×22 r 11, knob 18 + shadow | 38×22 r 11, knob 18 ✓ no shadow (`toggle.slint:13-58`) |
| Segmented control | track r 8 pad 2, segments h 28 r 6 | track h 28, segments h 24 r 6 (`generator.slint:30-34`, `join.slint:67-72`) |
| Checkbox | 15×15 native, teal | Cupertino `CheckBox` |
| Dashed border | 1 px dashed (`Edit:84`) | Slint 1.18.1 has no dashed border and `Path` has no dash array (`items/path.rs:44-63`); only for the TOTP-add button (a feature) |

---

## 5. Icons

**Drawn by the mockups** (all 24×24 viewBox, `fill="none"`, `stroke="currentColor"`, round cap and join unless noted):

| Icon | Size / stroke | Path data (mockup) |
|---|---|---|
| Logo | 22 / 64 px; rings stroke 2 (1.8 on lock) | `rect 24×24 rx 6` fill accent + `circle(9.5,12,4)` + `circle(14.5,12,4)` stroke on-accent (`Main:30`, `Dark:30`, `Lock:30`) |
| Search | 15 / 2 | `circle(11,11,7)` + `m20 20-3.5-3.5` (`Main:35`) |
| Plus | 14 / 2.4 (toolbar), 2.2 (sidebar) | `M12 5v14M5 12h14` (`Main:41`, `:56`) |
| Lock | 16 / 2 | `rect x5 y11 w14 h10 rx2` + `M8 11V7a4 4 0 0 1 8 0v4` (`Main:45`) |
| Vault | 16 / 1.9 | `VAULT` (`Main:196`) |
| Folder | 16 / 1.9 | `FOLDER` (`Main:197`) |
| In sync / Paused / Syncing | 12 / 2.4 | `CHECK`, `PAUSE`, `SYNC` (`Main:193-195`) |
| Chevron down | 12 / 2.4 | `m6 9 6 6 6-6` (`Main:94`) |
| Categories: All, Logins, Passkeys, Cards, Identities, SSH keys | 16 / 1.9, stroke accent | `Main:215-220` |
| More (⋯) | 16, **fill** | three `circle r1.8` at x 5/12/19 (`Main:121`) |
| Copy | 16 / 2 | `rect x9 y9 w11 h11 rx2` + `M5 15V6a2 2 0 0 1 2-2h8` (`Main:132`) |
| Eye / Eye-off | 16 / 2 | `EYE`, `EYE_OFF` (`Main:198-199`) |
| Open link | 16 / 2 | `M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5` (`Main:170`) |
| OTP countdown ring | 22 / 3 | two circles r 9, arc with `stroke-dasharray` (`Main:154`) |
| Arrow right (unlock) | 16 / 2.4 | `M5 12h14M13 6l6 6-6 6` (`Lock:41`) |
| Touch ID | 18 / 1.8, accent | fingerprint path (`Lock:53`) |
| Sync (lock footer, generator, refresh) | 14-17 / 2-2.2 | `SYNC` (`Lock:62`, `Edit:65`, `:107`) |
| Pause banner | 18 / 2.2 | `circle r9` + `M10 9v6M14 9v6` (`Dark:91`) |
| SSH key tile | 26 / 1.9 | `rect x3 y4 w18 h16 rx2` + `m7 9 3 3-3 3M13 15h4` (`Dark:133`) |
| Timer | 14 / 2.2 | `circle(12,13,8)` + `M12 9v4l2.5 2M9 2h6` (`Pairing:39`) |
| Phone (SAS) | 26 / 1.9 | `rect x7 y2 w10 h20 rx2.5` + `M11 18h2` (`Pairing:53`) |
| Browser | 20 / 1.9 | `Pairing`-style circles + spokes (`Settings:48`) |
| Settings tabs: General, Security, Browsers, Devices, SSH agent | 16 / 1.9, accent | `Settings:105-109` |

**Drawn by the app now:**

- The gear: a filled `Path` with `evenodd` (`buttons.slint:115-126`). It is the only vector icon, and it has no mockup equivalent.
- Text glyphs: `+` (sidebar `main.slint:250-263`, list `:443-455`), `…` (row actions `rows.slint:136-152`), `?` (`status_line.slint:66-72`), `!` (banner `banner.slint:26-42`, lost version `rows.slint:265-282`), `▾` (`edit.slint:196-202`, `settings.slint:185-191`), the status dot (`status_line.slint:31-36`).
- Text buttons in place of icons: `Copy`, `Show`, `Hide`, `Save to file…` (`detail.slint:138-173`), `Show`/`Hide` in fields (`password_field.slint:208-239`), `Lock` (`main.slint:204-211`), `Generate…` (`edit.slint:315-323`), `Regenerate` (`generator.slint:309-317`).
- Images: only the QR (`invite.slint:69-77`) and the camera preview (`join.slint:219-226`).

**How to draw the mockup icons in Slint 1.18.1.**

- **`Path` (recommended).** `Path` has `commands`, `fill`, `stroke`, `stroke-width`, `stroke-line-cap`, `stroke-line-join`, `viewbox-x/y/width/height` and `fit` (`i-slint-core-1.18.1/items/path.rs:44-63`). SVG path syntax with arcs works (the gear uses `A`). Advantages: the colour binds to `Theme.*` (dark mode for free), the stroke width is set per size, there are no asset files, and it is consistent with the gear. Points to know:
  - `stroke-width` is in **logical px**, not viewbox units. A 16 px icon with an SVG stroke of 2 needs `stroke-width: 1.33px` (2 × 16/24), a 12 px icon with 2.4 needs 1.2 px, and so on.
  - Slint fits the viewbox into (size − stroke-width), offset by stroke/2 (`path.rs:163-195`). So the glyph draws about 8 % smaller than in a browser. To match exactly, make the `Path` box size + stroke and move it by −stroke/2, or accept the difference.
  - `<circle>` and `<rect rx>` are not path data. Convert them to arcs (`M cx-r cy a r r 0 1 0 2r 0 a r r 0 1 0 -2r 0`) and rounded-rect paths. The `VAULT`, `CHECK` and similar paths already use this form.
  - Filled icons (⋯) use `fill`. Multi-colour items (logo, OTP ring) are a `Rectangle` + `Path`s.
  - The OTP ring needs an arc whose end point follows the seconds. Slint has no dash array, so use `Path` sub-elements (`MoveTo`/`ArcTo` with bound `x`/`y`), or check that `commands` accepts a non-literal string binding (unverified).
  - Plan: one `widgets/icons.slint` file with an `Icon` component (size, colour, stroke) and the path strings as named constants or components.
- **`@image-url("icons/x.svg")` + `Image { colorize: … }`.** This also works (the Skia renderer pulls `i-slint-core` with `svg`, `i-slint-renderer-skia-1.18.1/Cargo.toml:105-111`). The SVG files can be copied unchanged. Disadvantages: the image URLs are compile-time literals, `colorize` gives one colour only (not the logo), and there are extra asset files. Use SVG files only as the **source** for the app icon and the menu bar template image (§6), not in the UI.

Accessibility: today the text buttons carry the accessible labels ("Copy Username", "Show password", …). Icon buttons must keep these exact `accessible-label` values. `tests/snapshots.rs` finds elements through the accessibility tree, so changed labels break tests.

---

## 6. The logo

**The mark** (`Main:30`, `Dark:30`, `Lock:30`): a 24×24 rounded square (rx 6) in the accent, with two rings r 4 at x 9.5 and 14.5, y 12, stroke 2 (1.8 at 64 px). The ring colour is white on light, `#062A22` on dark. These are exactly `Theme.accent` + `Theme.on-accent` in both modes (`theme.slint:15`, `:23`), so a Slint `Logo` component with only theme bindings matches both mockups.

Slint drawing: `Rectangle { width/height: S; border-radius: S/4; background: Theme.accent; Path { viewbox 24×24; commands: two circle arcs; stroke: Theme.on-accent; stroke-width: S × 2/24; fill: transparent } }`.

| Place | Mockup | App now | Change |
|---|---|---|---|
| Toolbar | 22 px + "p2pass" 14/600, gap 8 (`Main:29-32`) | text only (`main.slint:169-176`) | add `Logo { size: 22px }` |
| Lock screen | 64 px, ring stroke 1.8 (`Lock:30`) | `Wordmark` (`lock.slint:49`) | replace |
| Onboarding | no mockup | `Wordmark` (`onboarding.slint:45`) | replace with the lock-screen head |
| `wordmark.slint` | n/a | used only by lock and onboarding | remove after the change |
| App icon (Dock, Finder, About panel, ⌘Tab) | n/a | **none**: no `CFBundleIconFile` (`bundle/Info.plist:4-35`); `make-app.sh` creates only `Contents/MacOS` and `Info.plist` (`make-app.sh:82-88`) | add `bundle/AppIcon.icns` (made once from an SVG of the mark: an iconset 16…1024 with `iconutil`, the macOS icon grid of 824 px art in a 1024 canvas), copy it to `Contents/Resources/` in `make-app.sh`, add `CFBundleIconFile = AppIcon` to `Info.plist` |
| Menu bar | n/a | SF Symbol `key.fill` as a template image (`status_item.rs:33-35`, `:187-191`, `:226-234`) | a **template** image of the mark (monochrome; for example the two rings only, or the square with the rings cut out, about 18 pt). Either ship a PDF/PNG in `Contents/Resources` and load it with `NSImage`, or draw it with `NSBezierPath` (this needs more `objc2-app-kit` features in `apps/desktop/Cargo.toml`). Keep `setTemplate(true)` and the accessibility description "p2pass". Without a bundle (`cargo run`), a resource file is not found: keep `key.fill` as the fallback. |
| Window icon | n/a | none | not needed on macOS (the Dock uses the bundle icon) |

---

## 7. Mockup features that the app does not have (leave out of the visual change)

- **Categories filter combined with a vault.** In the mockup, "Personal" and "All items" are both selected (`Main:207`, `:215`). The app has one selection: a vault, a folder or a kind (`main.slint:300-346`). The name "Categories" vs. "Kinds" and the icons are visual. "All items" is a new row.
- **Sort control** "Name ▾" in the list header (`Main:92-95`).
- **Sync status of every vault** in its sidebar row (In sync / Paused / Syncing) and **device names in the list subtitle** ("in sync with iPhone and Mac mini", "last sync with iPhone 2 h ago"). The app has the status of the selected vault only. This needs controller data.
- **"This Mac" footer** with the device name and the auto-lock time (`Main:82-85`). The data exists elsewhere (Settings › Devices, auto-lock); it is a small feature.
- **Vault › folder breadcrumb** in the detail subtitle ("Login · Personal › Dev"). The app shows "Login · Dev" (data).
- **Password length hint** "20 characters" (`Main:140`).
- **Website match rules**: the hint "Fills on github.com and its subdomains", the select "Base domain / Exact host", "+ Add website" (`Main:167`, `Edit:74-79`).
- **Open website** button (`Main:169-171`).
- **Item metadata** "Changed … on <device> · Created …" (`Main:179`, `Dark:189`).
- **More (⋯) menu** in place of the Move/Delete buttons. This is an IA change, small.
- **Vault picker in the edit form** (`Edit:34-42`). The app moves items with "Move to vault…".
- **"New folder…" in the folder picker** (`Edit:50`).
- **TOTP: scan a QR code** ("Add TOTP secret or scan QR code", `Edit:84`). The app has the one-time code and its secret, so this is a visual difference except the QR scan.
- **SSH keys extras**: key type (ED25519), fingerprint, "Export…" of the private key, "Ask before each use" toggle in the detail, the **ssh-agent** line and Settings › SSH agent (`Dark:145-187`, `Settings:109`). The app has the SSH key kind and confirm-on-use (edit toggle, detail line).
- **Passkeys as a category with real items** (the app has the passkey kind but cannot create one, SQ12).
- **Separate Settings window** with the tabs **Security**, **Browsers** (browser connection requests, Allow/Deny, per-browser vault access, Revoke) and **SSH agent** (`Settings:*`).
- **Pairing extras**: "Works once" copy, the device-type icon (phone), the SAS request countdown "This request closes in 1:52" (`Pairing:38-41`, `:52-54`, `:68`).
- **Lock screen extras**: the "or" divider, the restart hint and the sync footer. These are text only; they are visual and can be added cheaply.
- Not missing (correction to the brief): the **⌘K search hint** and the **sync-paused bar with the relay switch** are in the app already. Only their look differs (§1.1).

---

## 8. App screens with no mockup, and the mockup rules for them

| App screen (golden) | Rules to apply |
|---|---|
| Onboarding (`onboarding-*`) | the lock-screen layout: 64 px logo, title 22/600, subtitle 13 secondary, form 360 wide, labels above fields 12/500, inputs 36 high 14 px with focus halo, primary full width h 36-40, `detail-bg` background |
| Lock states: wrong password, toast, typing, Touch ID wait (`lock-*`) | as above; the error message 12 in `danger` under the field |
| Main empty, no vault, create vault (`main-empty-*`, `main-create-vault-*`) | empty state centred in the pane, 13 secondary, buttons: primary "New vault" + secondary "Join a vault" with mockup button shapes |
| Status line in sync; banners LAN-blocked, forked, diagnostics (`main-two-vaults-*`, `main-lan-blocked-*`, `main-forked-*`, `main-diagnostics-*`) | dark paused-banner rules (`Dark:90-102`): 18 px icon, title 600 in warning text, body 12, border-bottom. The light values are not in the mockups: derive them from `warning-bg`/`warning-text`. "In sync" moves to the sidebar row |
| Detail of card, identity, secret, lost version, revealed (`detail-*`, `secret-detail-*`) | detail-card rules: padding 12 16, label 11, value 14, mono for secrets, 30×30 icon buttons, divider `#ECECF0`; group the fields into cards; lost-version notice as a warning card |
| Secret edit, over-limit (`secret-edit-*`) | edit-form rules: labels 12/500, inputs 34/14, field cards r 10; the Up/Down/Remove text buttons become icon buttons or a ⋯ menu |
| Edit forms of SSH key, card, identity, passkey | edit-form rules; two-column grids gap 12 |
| Sheets: create vault, folder, move to vault, confirm delete/move, Touch ID offer, About sync (`main-create-vault-*`, `move-to-vault-*`, `delete-confirm-*`, `touch-id-offer-*`) | dialog rules: r 14, padding 28, shadow, title 18/600, description 13 lh 1.5 secondary; buttons right-aligned h 32 (or full width h 36 for a two-choice decision as in SAS) |
| Join sheet: paste, scan, camera off, waiting (`join-*`) | dialog rules; the segmented control per `Edit:97-100`; the code line as SAS (mono, big) |
| No-ack dialog | dialog rules |
| Settings General / Devices (`settings-general-*`, `settings-devices-*`) | settings rules: nav with icons, H1 20/600 + description, uppercase 12/600 section heads, cards pad 16 r 10, toggles at the right of rows (as `Dark:173-180`) |
| Popup menus and pickers (`ChoiceList`) | no mockup: card bg, border-strong, r 8 + a popover shadow; rows 28, r 6 |
| Toast (`main.slint:724-750`) | no mockup; keep |
| Long names (`long_names_elide-*`) | unchanged behaviour |

---

## 9. Size of the work (change groups)

There are 36 snapshot cases × light/dark = **72 goldens** (`tests/snapshots/*.png`). A font-family change alone changes **all 72**. Several cases also check pixels or sizes in code (for example `snapshots.rs:4675-4681` element heights, `:5199-5200`, `:6200-6201` pixel probes), so the layout changes must re-run them, not only re-write the goldens.

| # | Group | Files | Goldens |
|---|---|---|---|
| A | **Theme tokens**. Dark: `sidebar #232326`, `card #252528`, `accent-text #7FE0C6`, `accent-soft #173A33`, `warning-bg #3A2A10`, borders ≈. New: `divider` (#ECECF0 / #303033), `label` (#3A3A3C / dark to choose), `field-bg` (#FFFFFF / #1C1C1E), `button-bg` (#FFFFFF / #2C2C2F), `fill-subtle` (#F5F5F7), `segment-track` (#EDEDF0), `warning-border`, `warning-body`, `focus-halo`; tile blue `#2F6FDE`. | `theme.slint`, `widgets/rows.slint:18`, the users of the new tokens | dark goldens mostly (≈ 36); light where dividers and button fills change |
| B | **Font family + type scale**. `default-font-family` on `AppWindow` (SF via "System Font", or a bundled Inter); a mono family (Menlo / SF Mono) for secrets and codes; sizes and weights per §2 (values 14, inputs 14, titles 22/20/18, secondary buttons 500, form labels 12/500). A small `Type` global avoids repeating the numbers. | `app.slint`; nearly every `ui/*.slint` and `widgets/*.slint` (about 20 files) | **all 72** |
| C | **Icon set**. New `widgets/icons.slint` (`Icon` + about 30 path strings). Replace the glyphs and text buttons: `buttons.slint` (IconButton, RowButton), `rows.slint` (sidebar icons, `…`), `main.slint` (toolbar, `+`), `detail.slint` (copy, eye, open-link, ⋯), `password_field.slint` (eye), `edit.slint` + `settings.slint` (chevron), `status_line.slint` + `banner.slint` (status and pause icons), `invite.slint` (copy, timer), `join_confirm.slint` (phone), `lock.slint` (arrow, fingerprint, sync). Keep the accessible labels. | about 13 files | nearly all |
| D | **Logo, app icon, menu bar icon**. New `widgets/logo.slint`; toolbar, lock, onboarding; delete `wordmark.slint`; `bundle/AppIcon.icns` (+ its SVG source); `bundle/Info.plist` (`CFBundleIconFile`); `bundle/make-app.sh` (copy to `Contents/Resources`); `src/platform/status_item.rs` (template image in place of `key.fill`), maybe `apps/desktop/Cargo.toml` (AppKit features). | 5-7 files + 1-2 assets | all main-window goldens (toolbar), `lock-*` (10), `onboarding-*` (2) |
| E1 | **Main window layout**: toolbar (New item + icon Lock, search 460 max, logo), sidebar (row 30, indent 30, icons, section gap 22, "Categories" label, footer), list (header paddings, row pitch 50, divider), status line → sidebar status + paused-only banner (an IA change; the "?" About sync needs a new home). | `main.slint`, `widgets/rows.slint`, `widgets/status_line.slint`, `widgets/banner.slint`, `main_model.slint` (if the per-vault status is added: also the controller) | all main-window goldens |
| E2 | **Detail**: padding 28/36, gap 18, header 52/22, ⋯ menu for Move/Delete, cards grouped, field rows 12/16, OTP style + ring. | `detail.slint` (+ controller if the cards are grouped by field type) | `detail-*`, `secret-detail-*`, `long_names_elide-*`, `main-*` with a selection |
| E3 | **Edit + generator**: header with Cancel/Save at the top, labels/inputs per §1.3, focus halo, generator icon button, generator as a popover with shadow, own segmented control, **custom checkbox and slider** (Cupertino ones stay blue), mono coloured value. Coloured digits and symbols need per-character runs (Slint has no simple rich text for this; optional). | `edit.slint`, `generator.slint`, `widgets/text_field.slint`, `widgets/password_field.slint`, `widgets/text_area.slint`, new `widgets/checkbox.slint` + `widgets/slider.slint`, `secret_edit.slint` | `edit-login-generator-*`, `secret-edit-*`, `join-confirm-*` (shows the edit form behind) |
| E4 | **Lock + onboarding**: per §1.2 and §8. | `lock.slint`, `onboarding.slint`, `widgets/password_field.slint` (label above, 36 high, arrow button) | `lock-*` (10), `onboarding-*` (2) |
| E5 | **Sheets and dialogs**: radius 14, padding 28, shadow, title 18; invite two-column (test with the real code length); SAS centred with mono code box and full-width buttons. | `widgets/sheet.slint`, `invite.slint`, `join_confirm.slint`, `join.slint`, `dialogs.slint` | `invite-sheet-*`, `join-*`, `move-to-vault-*`, `delete-confirm-*`, `touch-id-offer-*`, `main-create-vault-*`, `settings-*` |
| E6 | **Settings**: nav with icons, H1 + description, uppercase section heads, cards. A separate window (as in the mockup) is a larger change than restyling the sheet. | `settings.slint`, `widgets/choice_list.slint` (or a new nav list) | `settings-*` (6) |
| F | **Window size** (decision): 1100×700 now vs. a 1384-wide mockup. Changing the preferred size does not change the goldens (fixed 1100×700 in `snapshots.rs:80-81`). | `app.slint:43-46` | none |

Suggested order: B first (font, because it changes every golden), then A and C, then D, then E1-E6 screen by screen, with one golden update for each step.

The decisions this file left open are taken in the design document.
