# Desktop visual restyle Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The desktop app reads as the same design as the mockups (SF text, Menlo secrets, line
icons, the logo, the mockups' spacing, sizes and colours), with no behaviour change.

**Architecture:** Slint markup changes in `apps/desktop/ui/`, on top of three shared layers made
first (type and colour tokens, the icon set and buttons, the logo). Two small data additions
(the item tile in the bridge, the "This Mac" footer line in the controller). The app icon and the
menu bar icon are committed assets that `make-app.sh` copies into the bundle.

**Tech Stack:** Rust, Slint 1.18.1 (`cupertino` style, Skia in the app, the software renderer
in the goldens), objc2-app-kit, CoreGraphics (Swift script, run by hand, not in the build).

**Spec:** `docs/superpowers/specs/2026-11-08-desktop-visual-restyle-design.md` (the design, the
binding authority) and `docs/superpowers/specs/2026-11-08-desktop-visual-restyle-recon.md` (the
measurements and the mockup line numbers). Each task names the spec sections it implements;
the values are in those sections, and the implementer reads them there.

## Global Constraints

- Look only (spec §5): every action, shortcut, show and enable rule, focus return (R86, R113,
  R131), dismissal and message stays. Focus order stays, except the three exceptions of spec §5
  ("New item" in the toolbar; the relay switch before "?"; the generator's Regenerate before
  Length).
- No lost accessible name or role. An icon-only button carries, as its accessible label, the
  text that the text button had (also its busy variant, for example "Unlocking…"). Text drawn in
  upper case keeps today's text as its accessible label.
- Wording stays the app's; the only new texts are the ones that spec C3 lists.
- Screens with no mockup (the empty window, the create-vault, folder, move and confirm sheets,
  Settings → General and Devices, join) follow the recon §8 rules.
- Colours only from `Theme` tokens; the one list of literals is the tile palette (`TilePalette`,
  Task 5). No new crate. No controller string is split or reworded.
- Fonts: `default-font-family: "System Font"`; mono `"Menlo"` (never `".SF NS Mono"`: it draws
  italic).
- Window 1100×700 preferred, 860×520 minimum; the goldens stay 1100×700 at scale 2.
- Build: `CARGO_INCREMENTAL=0`; the cargo target is `/Users/ala/.tmp/cargo`. If the target dir
  is missing, the first build downloads the Skia prebuilt from GitHub: run that build with the
  sandbox disabled (it gets HTTP 503 inside it). Snapshot tests run in debug builds only
  (`build.rs` adds the debug info that the element search needs); never `--release`.
- Work on `main`; conventional commits (`feat(desktop): …`, `test(desktop): …`, `docs: …`); no AI
  co-author line; no push.
- Never launch the app, never touch the real clipboard, never run `security`,
  `keychain-probe.sh` or `sqlite3` on user data, never lock or sleep the Mac.
- **The golden routine** (each task that changes the look runs it before its commit):
  1. `P2PASS_UPDATE_SNAPSHOTS=1 CARGO_INCREMENTAL=0 cargo test -p p2pass-desktop --test snapshots`
  2. `git status --short apps/desktop/tests/snapshots`: each changed golden must be one that the
     task means to change; any other is a defect to fix, not to commit.
  3. Read each changed golden next to the mockup render of its screen (the controller gives the
     folder of PNG renders of `docs/design/desktop-mockups/*.dc.html`). Fix what differs from
     the spec. List in the report which goldens changed and what each now shows.
  4. `CARGO_INCREMENTAL=0 cargo test -p p2pass-desktop --test snapshots` passes with no
     variable set.
  5. `scripts/check.sh` passes.
  The goldens are committed in the task's commit (the gate `cargo test --workspace` compares
  them).
- A code probe in `tests/snapshots.rs` (sizes, pixel probes) that a layout change breaks gets new
  values with a one-line reason in its comment; a probe is never deleted, and an assertion of
  `ring_shows`, `move_picker_gives_the_focus_back` or `generator_use_fills_password` never
  changes.
- Each new harness check is added to the `check(...)` list in `main()` of `tests/snapshots.rs`;
  each new snapshot case to the `snapshot(...)` list.

## Review Focus

1. The 860×520 window: the detail pane is about 306 px wide; the header buttons must go under
   the title (C12) and stay inside the pane. Pinned by Task 8 (`detail-login-narrow` and
   `narrow_detail_keeps_its_buttons_in_the_pane`).
2. A vault in sync over a relay (not paused, relayed sync on): the neutral strip shows the
   switch, and "?" shows once. Pinned by Task 7 (`main-relay-on`,
   `relay_switch_comes_before_about_sync`).
3. Settings at the minimum window: the wider sheet (200 px navigation) must keep "Done" and its
   content inside 860×520. Pinned by Task 13 (`settings_fits_the_smallest_window`).
4. The invite sheet with a real-length code (568 characters): the code box scrolls and the
   footer button stays inside the window. Pinned by Task 12
   (`invite_code_box_keeps_the_sheet_in_the_window`).
5. A new or changed token pair under 4.5:1 in dark mode (the values the mockups do not draw are
   mine). Pinned by Task 1 (`theme_text_pairs_keep_contrast`).

## Before Task 1 (the controller, not a task)

- If `/Users/ala/.tmp/cargo` has no debug build, build once:
  `CARGO_INCREMENTAL=0 cargo build -p p2pass-desktop --tests` with the sandbox disabled.
- Render each `docs/design/desktop-mockups/*.dc.html` to a PNG (headless browser, 1440 wide,
  full page) into the plan workspace folder `mockups/`, and give that path in each dispatch.
- Record in the ledger: each task commits its goldens (about 10 MB for a full set); the churn is
  accepted (no history rewrite, the user's rule is no force operations).

---

### Task 1: Font, type tokens and colour tokens

Spec: §7.1, §7.2, C4, C7, C8, §11, §14 (font part).

**Files:**
- Modify: `apps/desktop/ui/theme.slint`, `apps/desktop/ui/app.slint`
- Modify (mono family only): `ui/detail.slint`, `ui/widgets/password_field.slint`,
  `ui/generator.slint`, `ui/join_confirm.slint`, `ui/invite.slint`, `ui/secret_edit.slint`
- Modify: `docs/adr/0025-ui-slint-no-web-engine.md`
- Test: `apps/desktop/tests/snapshots.rs`; all 72 goldens

**Interfaces:**
- Produces: in `theme.slint`, the new `Theme` tokens of §7.1 with these names: `divider`,
  `label`, `field-bg`, `control-border`, `button-bg`, `fill-subtle`, `segment-track`,
  `focus-halo`, `warning-border`, `warning-body`; the shadow colours of §7.5 as tokens (the same
  in both modes): `shadow-dialog #00000047`, `shadow-menu #14141E29`, `shadow-segment #0000001F`,
  `shadow-knob #00000066`; and

  ```slint
  export global TypeScale {
      out property <string> mono: "Menlo";
      out property <length> title-large: 22px;   // detail, lock, onboarding titles (600)
      out property <length> title: 20px;         // edit title, Settings H1 (600)
      out property <length> heading: 18px;       // list title, dialog title (600)
      out property <length> brand: 14px;         // "p2pass" next to the logo (600)
      out property <length> value: 14px;         // values, single-line inputs, notes
      out property <length> body: 13px;          // body, rows, buttons
      out property <length> caption: 12px;       // form labels (500), captions, help
      out property <length> small: 11px;         // field labels, sidebar section labels
      out property <length> small-tracking: 0.44px;
      out property <length> section-tracking: 0.48px;   // Settings section heads, 12/600
      out property <length> password-tracking: 0.28px;  // Menlo 14
      out property <length> code: 20px;                 // one-time code, Menlo 600
      out property <length> code-tracking: 1.6px;
      out property <length> sas: 40px;                  // SAS code, Menlo 700
      out property <length> sas-tracking: 4.8px;
      out property <length> generator: 16px;            // generator value, Menlo 500
      out property <length> generator-tracking: 0.48px;
      out property <float> paragraph: 1.25;             // line-height-factor of paragraphs
  }
  ```
- Produces: `Theme` exported from `app.slint` (`export { Theme }`), so tests read tokens with
  `app.global::<Theme>()`.

- [ ] **Step 1: Write the failing test `theme_text_pairs_keep_contrast`** (in `tests/snapshots.rs`,
  added to the `check` list). For light (`app.invoke_set_dark(false)`) and dark
  (`invoke_set_dark(true)`), read the tokens through `app.global::<Theme>()` and assert, with
  the existing `contrast` helper, at least 4.5 for each pair (text, background): `text`/`bg`,
  `text`/`card`, `text`/`field-bg`, `secondary`/`bg`, `secondary`/`sidebar`,
  `secondary`/`detail-bg`, `secondary`/`card`, `secondary`/`fill-subtle`, `secondary`/`toolbar`,
  `label`/`bg`, `label`/`card`, `warning-text`/`warning-bg`, `warning-body`/`warning-bg`,
  `danger`/`bg`, `danger`/`fill-subtle`, `danger`/`detail-bg`, `accent-text`/`accent-soft`,
  `accent-text`/`bg`, `accent-text`/`detail-bg`, `on-accent`/`accent`. The error names the pair,
  the mode and the ratio.
- [ ] **Step 2: Run it:** `CARGO_INCREMENTAL=0 cargo test -p p2pass-desktop --test snapshots theme_text_pairs_keep_contrast`.
  Expected: a compile error (no `Theme` export, no new tokens).
- [ ] **Step 3: Implement** the §7.1 values (changed and new tokens, light `danger #C0362C`),
  `TypeScale`, the export, and on `AppWindow` `default-font-family: "System Font"` (keep
  `default-font-size: 13px`). Set `font-family: TypeScale.mono` on the mono roles of §7.2: a
  detail row value when `concealed || is-code || wrap-anywhere`, the password field's text, the
  generator value, the SAS code, the invite code, a Secret's revealed values. Sizes stay as they
  are in this task (the screen tasks apply the scale).
- [ ] **Step 4: Run the test again.** Expected: PASS (the spec values give 4.99 to 16.8).
- [ ] **Step 5: ADR note.** Add to ADR 0025 a dated note: the font risk is closed —
  `"System Font"` (SF with real weights) for the UI, Menlo for secrets; `".SF NS Mono"` draws
  italic in Slint 1.18.1.
- [ ] **Step 6: Golden routine** (all 72 goldens change: SF text, the dark tokens).
- [ ] **Step 7: Commit** `feat(desktop): SF system font, Menlo for secrets, restyle colour tokens`.

### Task 2: The icon set and the buttons

Spec: §7.3 (the set, the glyph conversions), §7.5 (radii, buttons), the recon §5 (path data).

**Files:**
- Create: `apps/desktop/ui/widgets/icons.slint`
- Modify: `ui/widgets/buttons.slint`, `ui/widgets/rows.slint` (vault and folder row "…" → `more`;
  the lost-version "!" → `warning`), `ui/main.slint` (sidebar "+", the list header "+"),
  `ui/widgets/status_line.slint` (the dot → the status icon), `ui/widgets/banner.slint` ("!" →
  `warning`), `ui/edit.slint` and `ui/settings.slint` ("▾" → `chevron-down`)
- Test: goldens of the main window, the detail, the edit form and Settings

**Interfaces:**
- Produces, in `icons.slint`:

  ```slint
  // SVG path data in a 24-unit box (circles and rounded rectangles as arcs), from the recon §5.
  export global Icons {
      out property <string> search; plus; lock; vault; folder; login; passkey; card; identity;
      ssh-key; secret; check; pause; sync; chevron-down; more; copy; eye; eye-off; arrow-right;
      touch-id; timer; phone; warning; up; down; remove; general; devices;
  }
  // One icon of side `size`. `stroke` is the mockup's stroke in 24 units; the drawn width is
  // stroke × size / 24 px. `filled`: drawn filled, no stroke (`more`).
  export component Icon inherits Rectangle {
      in property <string> commands;
      in property <length> size: 16px;
      in property <color> tint: Theme.secondary;
      in property <float> stroke: 2;
      in property <bool> filled: false;
  }
  ```
  (The `Icons` block above lists names; each is one `out property <string>`.) `Icon` holds one
  `Path` (`viewbox` 24×24, round cap and join, `fill: transparent` unless `filled`,
  `accessible-role: none`). Stroke compensation: the `Path` box is `size + w` square at
  `(-w/2, -w/2)` with `w = stroke * size / 24`, so the glyph has the browser's size (recon §5).
  The recon has no path for `secret`, `warning`, `up`, `down`, `remove`, `general`, `devices`:
  take them from the mockups where they exist, else draw a matching 24-unit stroke icon.
- Produces, in `buttons.slint`:
  - `IconButton`: new `in property <string> icon` (an `Icons.*` value; empty: it draws `text`),
    `in property <length> size: 22px`, `in property <length> icon-size: 14px`,
    `in property <float> stroke: 2`, `in property <length> radius: 6px`,
    `in property <bool> bordered: false` (1 px `control-border`, `button-bg`),
    `in property <bool> soft: false` (`accent-soft` background),
    `in property <bool> primary: false` (`accent` background, `on-accent` icon; pressed: as
    `PrimaryButton`), `in property <bool> enabled: true`
    (opacity 0.4, `accessible-enabled`, no click while disabled). It keeps `text`, `label`,
    `tint`, `has-focus`, `clicked`, the Space/Return keys and the focus on click (R82). `gear`
    stays until Task 6.
  - `PrimaryButton`: `min-width: 120px` goes; minimum width = caption + 24 px, preferred =
    caption + 28 px; primary 600, secondary 500 on `button-bg` with 1 px `border-strong`
    (hover: `row-hover`); new `in property <string> icon` (a 14 px icon before the caption,
    gap 6, stroke 2.4). Call sites set `height` (§7.5) and stretch where the spec says "full
    width". `RowButton` stays for the text buttons that stay ("Save to file…", "Load from file…").

- [ ] **Step 1: Implement** `icons.slint` and the button changes.
- [ ] **Step 2: Convert the glyphs** of the Files list. Sizes and strokes from the recon §5
  table. Status icon (spec §7.6 as amended): `check` in `accent-text` while `in-sync`, nothing
  in the other not-paused states, `pause` in `warning-text` while `warning`.
- [ ] **Step 3: Run** `CARGO_INCREMENTAL=0 cargo test -p p2pass-desktop --test snapshots` without
  update: every non-golden check passes (the accessible labels did not change); only golden
  comparisons fail.
- [ ] **Step 4: Golden routine.** In the report, name for each icon used so far the golden that
  shows it (an icon with a broken path draws nothing and fails no test).
- [ ] **Step 5: Commit** `feat(desktop): line icons and restyled buttons`.

### Task 3: The logo in the app

Spec: §7.4 (first two bullets), §10 (`comparison_self_test`).

**Files:**
- Create: `apps/desktop/ui/widgets/logo.slint`
- Modify: `ui/lock.slint`, `ui/onboarding.slint`, `ui/main.slint` (toolbar, left)
- Delete: `ui/widgets/wordmark.slint`
- Test: `tests/snapshots.rs` (`comparison_self_test`); goldens of lock, onboarding, main window

**Interfaces:**
- Produces: `export component Logo inherits Rectangle { in property <length> size: 22px; in property <bool> labelled: false; }`
  — side `size`, radius `size / 4`, `Theme.accent`; the two rings (r 4 at x 9.5 and 14.5, y 12)
  stroked in `Theme.on-accent`, stroke 2 units (1.8 when `size >= 64px`). `labelled`: role
  `image` with the label "p2pass" (lock and onboarding, where the wordmark text was the name);
  else role `none` (the toolbar, where the brand text next to it is the name).

- [ ] **Step 1: Rewrite `comparison_self_test`** (same purpose, R19: the comparison sees a lost
  element), on `lock-light`:
  1. the golden differs from itself in 0 pixels;
  2. the background is the golden's pixel (0, 0); the logo is the first run of rows that hold an
     accent pixel (`#0E7C66`, within `CHANNEL_TOLERANCE`);
  3. the logo's accent pixels recoloured to `#FF0000`: more than `MAX_DIFFERING_PIXELS` differ;
  4. the title ("p2pass is locked") is the first run of rows under the logo that hold a pixel
     that is not the background; those rows set to the background: more than
     `MAX_DIFFERING_PIXELS` differ (only the title is in those rows);
  5. the note gives the logo rows, the title rows and both counts.
  The doc comment says what changed and why (the wordmark is gone).
- [ ] **Step 2: Implement** `Logo`; the toolbar gets logo 22 + "p2pass" (14/600, gap 8) at the
  left; lock and onboarding get `Logo { size: 64px; labelled: true; }` where `Wordmark` was.
  Delete `wordmark.slint`.
- [ ] **Step 3: Golden routine**, then run
  `CARGO_INCREMENTAL=0 cargo test -p p2pass-desktop --test snapshots comparison_self_test`.
  Expected: PASS, with the new note.
- [ ] **Step 4: Commit** `feat(desktop): the p2pass logo in the toolbar, lock and onboarding`.

### Task 4: App icon and menu bar icon

Spec: §7.4 (last three bullets), C9, C10, §13, §14 (logo part).

**Files:**
- Create: `apps/desktop/bundle/icon/make-icons.swift` (from the spike script
  `<scratchpad>/icon-spike/make-icons.swift`, the controller gives the path),
  `apps/desktop/bundle/AppIcon.icns`, `apps/desktop/bundle/StatusIcon.pdf`
- Modify: `apps/desktop/bundle/Info.plist`, `apps/desktop/bundle/make-app.sh`,
  `apps/desktop/src/platform/status_item.rs`, `docs/testing/desktop-manual.md`,
  `docs/adr/0025-ui-slint-no-web-engine.md`

**Interfaces:**
- Produces: `swift apps/desktop/bundle/icon/make-icons.swift <dir>` writes `<dir>/AppIcon.icns`
  (the 10 iconset PNGs in a temporary folder, then `/usr/bin/iconutil -c icns`) and
  `<dir>/StatusIcon.pdf`; no preview files. The art: C9 (Apple grid 1024/824, radius 185,
  light-mode accent `#0E7C66`, white rings; the template: 16 pt rounded square, rings cut out
  with `CGPath.subtracting`, in an 18 pt box).
- Produces: in `status_item.rs`, `fn status_image() -> Option<Retained<NSImage>>`: the bundle's
  `NSImage::imageNamed("StatusIcon")`, as a template image, with the accessibility description
  `NAME`; when it is not found (`cargo run`, tests), `key_image()` as now. The status item uses
  `status_image()` where it uses `key_image()` today.

- [ ] **Step 1: Move the script** into the bundle folder, cut it to the Interfaces contract, and
  run it: `swift apps/desktop/bundle/icon/make-icons.swift apps/desktop/bundle`.
- [ ] **Step 2: Check the files:** `file apps/desktop/bundle/AppIcon.icns` says "Mac OS X icon";
  `iconutil -c iconset apps/desktop/bundle/AppIcon.icns -o <tmp>/check.iconset` gives 10 PNGs;
  Read `icon_512x512@2x.png` and `StatusIcon.pdf` (as an image) and compare them with the
  mockup logo.
- [ ] **Step 3: Bundle.** `Info.plist`: `CFBundleIconFile` = `AppIcon`. `make-app.sh`: after the
  executable copy and **before** the `codesign` block, `mkdir -p "$app/Contents/Resources"` and
  copy `AppIcon.icns` and `StatusIcon.pdf` there. Check: `bash -n apps/desktop/bundle/make-app.sh`
  and `plutil -lint apps/desktop/bundle/Info.plist` pass. Do not run `make-app.sh` (the controller
  builds the signed bundle once, at the end).
- [ ] **Step 4: Implement `status_image()`** and use it. `cargo clippy -p p2pass-desktop --all-targets -- -D warnings` passes.
- [ ] **Step 5: Docs.** In `desktop-manual.md`, a new section "V1–V4 — the visual restyle (to
  run by hand)" with the four checks of spec §13 (app icon in the Dock, Finder, ⌘Tab and About,
  light and dark, with the possible grey tile of C10; the menu bar icon in a light and a dark
  menu bar; text at scale 1; the VoiceOver names of the icon buttons: "Lock", "Unlock",
  "Settings", "Copy …", "Show …", "Hide …", "Regenerate"). ADR 0025: a note that the logo is
  the app icon and the menu bar icon (committed assets, made by the script).
- [ ] **Step 6: `scripts/check.sh` passes.**
- [ ] **Step 7: Commit** `feat(desktop): app icon and menu bar icon from the logo`.

### Task 5: Item tiles

Spec: C5, §8.1, §7.6 (the tile sizes).

**Files:**
- Create: `apps/desktop/src/bridge/tile.rs`
- Modify: `src/bridge/mod.rs` (`mod tile;`, `entry_item`, `render_detail`; `kind_letter` stays,
  as the fallback), `ui/main_model.slint` (`EntryItem`), `ui/detail.slint` (`DetailState`, the
  header tile), `ui/widgets/rows.slint` (palette, tile, list row tile)
- Test: `src/bridge/tile.rs` unit tests; goldens with tiles

**Interfaces:**
- Produces (Rust, `tile.rs`):

  ```rust
  /// An item's tile (spec C5): its letter and its index into `TilePalette` (0..6).
  pub(super) struct Tile { pub letter: String, pub colour: i32 }
  pub(super) fn tile(title: &str, kind: Kind) -> Tile;
  /// FNV-1a, 32 bit: offset 0x811C9DC5, prime 0x01000193, xor then multiply per byte.
  fn fnv1a(bytes: &[u8]) -> u32;
  ```
  The letter: the first `char` of `title` with `is_alphanumeric()`, then the first `char` of its
  `to_uppercase()`; with none, `kind_letter(kind)`. The colour: `fnv1a(title.as_bytes()) % 6`.
- Produces (Slint): `EntryItem.tile: int` and `DetailState` `in property <int> tile` (both from
  `Tile.colour`; `letter` from `Tile.letter`). In `rows.slint`, `KindColours` and `KindTile` are
  replaced by `export global TilePalette { public pure function colour(index: int) -> color }`
  (index 0..5: `#2F6FDE #7A4FD0 #3A3A3C #B4461B #0E7C66 #A3367A`) and
  `export component ItemTile inherits Rectangle { in property <int> colour; in property <string> letter; in property <length> size: 32px; in property <length> radius: 8px; }`
  (letter white, 600, `size * 0.4375`, role `none`). `shows()` does not change (it compares the
  title and the kind, and the tile is a function of both).

- [ ] **Step 1: Write the failing unit tests** in `tile.rs`:

  ```rust
  assert_eq!(fnv1a(b""), 0x811C_9DC5);
  assert_eq!(fnv1a(b"GitHub"), 0xB22D_D5F2);
  // (title, kind) → (letter, colour)
  ("GitHub", Kind::Login) → ("G", 0);   ("Bank", Kind::Login) → ("B", 1);
  ("1Password", Kind::Login) → ("1", 3); ("ßtraße", Kind::Secret) → ("S", 5);
  ("Яндекс", Kind::Identity) → ("Я", 4); ("🔑", Kind::Login) → ("L", 1);
  ("", Kind::Secret) → ("S", 1);         ("Visa", Kind::Card) → ("V", 2);
  ```
- [ ] **Step 2: Run** `CARGO_INCREMENTAL=0 cargo test -p p2pass-desktop --lib bridge::tile`.
  Expected: FAIL (no `tile`).
- [ ] **Step 3: Implement** `tile.rs`, then the bridge and Slint changes. List tile: 32, radius 8,
  letter 14/600. Detail tile: 52, radius 12, letter 22/600 (the header layout is Task 8).
- [ ] **Step 4: Run the unit tests.** Expected: PASS.
- [ ] **Step 5: Golden routine.**
- [ ] **Step 6: Commit** `feat(desktop): item tiles with the title letter and a palette colour`.

### Task 6: Toolbar, sidebar and the "This Mac" footer

Spec: §7.6 Main window (toolbar, sidebar), C1 (first two bullets), D6, C6, §8.2, §5 (exception 1).

**Files:**
- Modify: `apps/desktop/src/controller/vaults.rs` (`MainVm`, `main_vm`), `src/bridge/mod.rs`
  (`render_main`), `ui/main_model.slint` (`MainState`), `ui/main.slint`, `ui/widgets/rows.slint`,
  `ui/widgets/buttons.slint` (remove `gear`)
- Test: `apps/desktop/tests/controller.rs`, `apps/desktop/tests/snapshots.rs`; main-window goldens

**Interfaces:**
- Produces (Rust): `MainVm.auto_lock_line: String`, from `fn auto_lock_line(minutes: u32) -> String`
  in `vaults.rs` (0: `"Auto-lock off"`, n: `format!("Auto-lock after {n} min")`), with
  `self.auto_lock_minutes` (`controller/mod.rs:221`; `main_vm` is on the controller, so no new
  plumbing). The snapshot fixtures (`empty_vm`, `two_vaults_vm`, …) set
  `"Auto-lock after 15 min"`.
- Produces (Slint): `MainState` `in property <string> auto-lock-line`.
- Produces (test helper, used by Tasks 7 and 10):

  ```rust
  /// For n in 1..=max: a fresh window from `make`, then `start`, n Tabs and one Space; what
  /// `observe` saw after the Space. Entry n−1 is the n-th Tab stop after the start.
  fn tab_stops(
      make: &dyn Fn() -> (AppWindow, Calls),
      start: &dyn Fn(&AppWindow),
      observe: &dyn Fn(&AppWindow, &Calls) -> Vec<String>,
      max: usize,
  ) -> Vec<Vec<String>>
  ```

- [ ] **Step 1: Write the failing controller tests** (follow the existing auto-lock tests of
  `tests/controller.rs`): `auto_lock_line_shows_the_default` (an unlocked controller:
  `"Auto-lock after 15 min"`); `auto_lock_line_follows_a_set` (after `set_auto_lock` 1:
  `"Auto-lock after 1 min"`, then 60: `"Auto-lock after 60 min"`);
  `auto_lock_line_says_off_for_never` (after a set of 0: `"Auto-lock off"`).
- [ ] **Step 2: Write the failing harness check** `toolbar_keeps_the_tab_order`, with
  `tab_stops`: the window `with_detail(…)` ("New item" shows), start ⌘K (the search field has the
  keyboard); stop 1: the new-item menu opens (a "New Login" button exists); stop 2: the window's
  `lock` callback runs once. Then: the window from `two_vaults_vm` with `can_create` false: no
  element is labelled "New item", and stop 1 is the `lock` callback.
- [ ] **Step 3: Run both.** Expected: the controller tests do not compile (no field); the
  harness check fails (stop 1 is Lock today).
- [ ] **Step 4: Implement.** Toolbar per §7.6: padding 10 16, gap 12; logo and brand (Task 3)
  left; the search field centred, flexible, max 460, 32 high, `field-bg`, 1 px
  `control-border`, radius 8, the `search` icon, the existing ⌘K hint as a kbd (radius 4);
  at the right `PrimaryButton { icon: Icons.plus; text: "New item"; }` (32 high; the kinds menu,
  the show rule and R113 move with it from the list header) and
  `IconButton { icon: Icons.lock; label: "Lock"; size: 32px; icon-size: 16px; radius: 8px; bordered: true; }`.
  Sidebar per §7.6 (232 wide, padding 14 10, 22 between sections, 2 between rows; section
  labels 11 uppercase with `small-tracking`, their 22×22 plus button; vault, folder and kind
  rows with their 16 px icons, the kind icon in `accent`; radius 7). The footer: a top
  `divider` line, padding 10 8 2, "This Mac" 13/500 and `MainState.auto-lock-line` 12
  `secondary`; the whole footer is one focusable button (role button, label "Settings",
  Space/Return and a click run `open-settings`, the focus on click as R82), in the place of the
  gear in the Tab order. Remove `gear` from `IconButton`.
- [ ] **Step 5: Run the tests of Steps 1–2.** Expected: PASS. Tests that open Settings with
  `one_button(&app, "Settings")` pass unchanged (exactly one button has that label).
- [ ] **Step 6: Golden routine.**
- [ ] **Step 7: Commit** `feat(desktop): toolbar with New item and Lock, sidebar and This Mac footer`.

### Task 7: List header, sync strip, banners and list rows

Spec: §7.6 Main window (list header, sync strip, other banners, list rows), D4, §5 (exception 2).

**Files:**
- Modify: `ui/main.slint`, `ui/widgets/status_line.slint`, `ui/widgets/banner.slint`,
  `ui/widgets/rows.slint`, `ui/widgets/toggle.slint` (the knob's `shadow-knob` shadow, §7.5)
- Test: `tests/snapshots.rs` (new fixture, case and check); main-window goldens

**Interfaces:**
- Consumes: `tab_stops` (Task 6), `Icon`/`Icons`, `IconButton` (Task 2).
- Produces: fixture `fn relay_on_vm() -> MainVm`: `two_vaults_vm()` with
  `status: Some(VaultStatusVm { show_relay_toggle: true, allow_relay: true, ..status("In sync") })`;
  snapshot case `main-relay-on`.

- [ ] **Step 1: Write the failing check** `relay_switch_comes_before_about_sync`: with
  `relay_on_vm()`, start ⌘K, `tab_stops` up to 60; observe the `set-allow-relay` callback and
  "About sync" open (a "Done" button exists). Assert: the stop of `set-allow-relay` comes
  directly before the stop of "About sync"; exactly one element is labelled "About sync". With
  `paused_vm()`: "?" comes directly before the switch (today's order in the banner).
- [ ] **Step 2: Run it.** Expected: FAIL (today "?" comes first in the not-paused line).
- [ ] **Step 3: Implement** §7.6: the list header (padding 16 16 12; title 18/600; today's
  `list-place` / `list-count` line 12 `secondary`, R42 elide rules; the status row while
  `status.shown && !status.warning`: the Task 2 status icon, the text 12 (`accent-text` in sync,
  else `secondary`), the 22×22 "?" button; the `divider` line under the header). The sync strip,
  pinned where `StatusLine` is now (outside the banners' scroll area), shown when
  `status.warning`, or `status.detail != ""`, or `status.show-toggle`: paused → the dark
  mockup's banner (`warning-bg`, padding 12 18, `pause` 18 in `warning-text`, the devices and
  sentence as the 600 title with R39 elide, "?", the relay label and switch at the right,
  `warning-border` bottom line); not paused → the neutral strip (`bg`, `divider` bottom line,
  padding 8 18, the detail 12 `secondary` that wraps, the switch at the right when shown). The
  other banners: the `warning` icon 18, text in `warning-text` / `warning-body`,
  `warning-border` line, in their scroll area. List rows: tile 32 (Task 5), padding 8, pitch
  about 50, radius 8.
- [ ] **Step 4: Run the check.** Expected: PASS.
- [ ] **Step 5: Golden routine** (with the new `main-relay-on` pair).
- [ ] **Step 6: Commit** `feat(desktop): list header with the sync status, sync strip and banners`.

### Task 8: Detail pane

Spec: §7.6 Detail, C2 (first bullet), C12, §7.2 (mono roles, the one-time code).

**Files:**
- Modify: `ui/detail.slint`, `ui/widgets/buttons.slint` only if a variant is missing
- Test: `tests/snapshots.rs` (sized snapshot helper, new case and check); detail goldens

**Interfaces:**
- Produces: `fn snapshot_sized(name: &str, width: f32, height: f32, setup: impl FnOnce(&AppWindow))`
  (as `snapshot`, with that logical size; `snapshot_checked` takes the size as a parameter, the
  existing callers pass `WIDTH`, `HEIGHT`); case `detail-login-narrow` at 860×520 with the
  `detail-login` setup; and `fn sized_window(page: Page, width: f32, height: f32) -> AppWindow`
  (as `shown_window`, at that logical size) for checks at 860×520 (Tasks 12 and 13 use it).

- [ ] **Step 1: Write the failing check** `narrow_detail_keeps_its_buttons_in_the_pane`: at
  860×520 with the login detail, the buttons labelled "Edit", "Move to vault…" and "Delete" each
  lie inside the window, do not overlap each other, and their top is below the bottom of the
  detail title (the element labelled with the item's title in the header).
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement** §7.6 Detail: padding 28 36 (20 at a pane width under 480), gap 18;
  header: tile 52 (Task 5), title 22/600, subtitle 12 `secondary`, gap 14; at the right "Edit",
  "Move to vault…", "Delete" as secondary `PrimaryButton`s, 30 high, today's show and enable
  rules (Delete also for an unreadable item, R11); under 480 px they go on a row under the tile
  and the title, same order. The cards by `field` key (card 1: the rest, card 2: `url:*`,
  card 3: `notes`; an empty card is not drawn; today's row order): `card`, radius 10, 1 px
  `border`; rows padding 12 16, label 11 `secondary` upper case (`small-tracking`), value 14
  (Menlo per Task 1), `divider` lines; Copy, Show and Hide as
  `IconButton { size: 30px; icon-size: 16px; radius: 7px; }` with `Icons.copy`, `eye`,
  `eye-off` and today's accessible labels; "Save to file…" stays a `RowButton`. The one-time
  code: Menlo 20/600, `code-tracking`, `accent-text`, with today's seconds text. The lost-version
  notice as a warning card (`warning-bg`, `warning-border`, the `warning` icon).
- [ ] **Step 4: Run the check**, then `move_picker_gives_the_focus_back` and
  `actions_reach_their_callbacks`. Expected: PASS.
- [ ] **Step 5: Golden routine** (with the new `detail-login-narrow` pair).
- [ ] **Step 6: Commit** `feat(desktop): detail pane with cards, icon actions and a narrow header`.

### Task 9: Inputs and the edit forms

Spec: §7.5 (inputs), §7.6 Edit and secret edit (all but the generator card), §7.3 (Generate…,
the field eye, the secret edit's Up/Down/Remove).

**Files:**
- Modify: `ui/widgets/text_field.slint`, `ui/widgets/text_area.slint`,
  `ui/widgets/password_field.slint`, `ui/edit.slint`, `ui/secret_edit.slint`
- Test: edit and secret-edit goldens, the lock and onboarding goldens (shared inputs)

- [ ] **Step 1: Implement** the inputs: 34 high in forms (the lock screen's 36 is Task 11),
  radius 8, 1 px `border-strong`, `field-bg`, 14 px text; focus: 1 px `accent` border and a 3 px
  `focus-halo` ring outside it; text areas 76 and a revealed multi-line password field 120 as
  now. The password field's Show/Hide become `IconButton`s with `Icons.eye` / `eye-off` and the
  labels "Show password" / "Hide password". The edit forms: padding 32 36 (20 under 480), form
  max width 560, gap 16, the title 20/600 top left, labels 12/500 `label` above the inputs
  (gap 5); "Generate…" becomes `IconButton { icon: Icons.sync; label: "Generate…"; size: 34px; icon-size: 16px; radius: 8px; soft: true; tint: Theme.accent-text; }`
  next to the password field; the footer as now (C2), restyled; the secret edit's Up, Down,
  Remove become `IconButton`s with `up`, `down`, `remove` and today's labels.
- [ ] **Step 2: Run** the field checks: `password_field_hides_text_from_accessibility`,
  `password_field_refuses_copy`, `text_cursor_is_visible`, `form_hides_the_detail_secrets`,
  `edit_form_keeps_typing_across_renders`, `secret_actions_reach_their_callbacks`. Expected: PASS.
- [ ] **Step 3: Golden routine.**
- [ ] **Step 4: Commit** `feat(desktop): restyled inputs and edit forms`.

### Task 10: The generator card

Spec: §7.6 Edit (the generator card), C2 (third bullet), §7.5 (segmented control, checkbox,
slider), §5 (exception 3).

**Files:**
- Create: `ui/widgets/segmented.slint`, `ui/widgets/checkbox.slint`, `ui/widgets/slider.slint`
- Modify: `ui/generator.slint`
- Test: `tests/snapshots.rs`; `edit-login-generator` goldens

**Interfaces:**
- Produces: `segmented.slint`: `export component SegmentTrack inherits Rectangle` (the track:
  `segment-track`, radius 8, padding 2, a `HorizontalLayout` for its children) and
  `export component SegmentFace inherits Rectangle { in property <string> text; in property <bool> selected; }`
  (28 high, radius 6, selected: `card`, 600 and the `shadow-segment` shadow; the look only, no input: each switch keeps its
  own input, accessibility and focus code). Task 12 uses both for the join switch.
- Produces: `checkbox.slint`:
  `export component Checkbox inherits Rectangle { in property <string> text; in property <bool> enabled: true; in-out property <bool> checked; callback toggled(); }`
  (15 px box, `accent`; Space **and** Return toggle; role checkbox, label `text`, checked state).
  `slider.slint`:
  `export component Slider inherits Rectangle { in property <float> minimum; in property <float> maximum; in property <float> step: 1; in-out property <float> value; in property <bool> enabled: true; callback changed(float); }`
  (teal track; Left/Right and Up/Down by `step`, Home/End to the ends, no Page Up/Down; role
  slider with value, minimum, maximum and the set/increment/decrement actions, as
  `cupertino/slider.slint:23` and `common/slider-base.slint:78-95` of Slint 1.18.1). Both
  replace the `std-widgets` `CheckBox` and `Slider` imports in `generator.slint` with the same
  call sites (`text`, `checked`, `toggled`; `minimum`, `maximum`, `step`, `value`, `changed`,
  and the `accessible-label` they set).

- [ ] **Step 1: Write the failing check** `generator_keeps_the_tab_order`, with `tab_stops` from
  Task 6: the edit form `login_form_with_generator()`, start a click in the Title field; observe
  the generator's `close`, `use-value` and `changed` callbacks (log `changed` with its options);
  `tab_stops` up to 60.
  Assert the order of the first stops: Close; Regenerate (`changed` with unchanged options);
  Length (Space does nothing); the character sets (`changed` with one set toggled), …; "Use"
  last of the card.
- [ ] **Step 2: Run it.** Expected: FAIL (Regenerate comes after the character sets today).
- [ ] **Step 3: Implement** the widgets and the card: `card`, 1 px `border-strong`, radius 12,
  padding 18; "Password generator" 14/600; the segmented row ("Characters" / "Words", with
  "Close" at its right); the value box (`fill-subtle`, radius 8, padding 12, Menlo 16/500 with
  `generator-tracking`; an error in `danger`) with
  `IconButton { icon: Icons.sync; label: "Regenerate"; size: 30px; icon-size: 16px; radius: 7px; }`;
  the length label and value above the slider; the character sets in 2 columns; the Words-mode
  controls in the same style; "Use" full width, 34 high, primary.
- [ ] **Step 4: Run** the new check, `generator_use_fills_password` and
  `popups_work_with_the_keyboard`. Expected: PASS.
- [ ] **Step 5: Golden routine.**
- [ ] **Step 6: Commit** `feat(desktop): generator card with teal controls`.

### Task 11: Lock and onboarding

Spec: §7.6 Lock and onboarding, C1 (third bullet), C3 (lock and onboarding labels).

**Files:**
- Modify: `ui/lock.slint`, `ui/onboarding.slint`, `ui/widgets/password_field.slint` (the
  36 px variant only)
- Test: lock, onboarding and Touch ID goldens; `comparison_self_test` must still pass

- [ ] **Step 1: Implement:** background `detail-bg`; a centred column, max 360, gap 16; logo 64
  (Task 3); "p2pass is locked" 22/600 and the subtitle "Enter the master password for this
  Mac." 13 `secondary`; the label "Master password" 12/500 above the 36 px field; next to it
  `IconButton { icon: Icons.arrow-right; label: root.busy ? "Unlocking…" : "Unlock"; size: 36px; icon-size: 16px; stroke: 2.4; radius: 8px; primary: true; }`
  (after the field in the Tab order; Return still
  submits; disabled exactly when the Unlock button is disabled today); the error 12 `danger`
  under the field; "or" between two `border` lines; the Touch ID button full width, 40 high,
  `field-bg`, 1 px `border-strong`, `touch-id` 18 in `accent`, text 500, today's labels and
  rules. Onboarding: the same layout; field labels from today's placeholders or accessible
  labels (C3); its primary button full width, 36 high.
- [ ] **Step 2: Run** `comparison_self_test`, `password_field_hides_text_from_accessibility`,
  `touch_id_controls_reach_their_callbacks`. Expected: PASS (if the self-test's title rows now
  include the subtitle, the test still holds: say so in the report).
- [ ] **Step 3: Golden routine.**
- [ ] **Step 4: Commit** `feat(desktop): lock and onboarding screens as in the mockup`.

### Task 12: Sheets and dialogs

Spec: §7.5 (sheets, shadows), §7.6 Sheets and dialogs (invite, SAS confirm, join), C3 (invite and
SAS labels).

**Files:**
- Modify: `ui/widgets/sheet.slint`, `ui/dialogs.slint`, `ui/invite.slint`,
  `ui/join_confirm.slint`, `ui/join.slint`
- Test: `tests/snapshots.rs` (new check); sheet, dialog, invite and join goldens

- [ ] **Step 1: Write the failing check** `invite_code_box_keeps_the_sheet_in_the_window`: the
  invite sheet with `invite_vm()` (its code is 568 characters) at 1100×700 and at 860×520: the
  sheet card and its footer button lie inside the window, and the code's box is at most 120 px
  high.
- [ ] **Step 2: Run it.** Expected: FAIL (no box today).
- [ ] **Step 3: Implement** the sheet: radius 14, no resting border, the 2 px `accent` ring of
  R131 unchanged (`sheet.slint:138-143`), the dialog shadow, padding 28, title 18/600,
  description 13 `secondary` with `line-height-factor: TypeScale.paragraph`, buttons right, 32
  high. Invite: 560 wide, the QR 188 left (padding 10, 1 px `border`, radius 10); right: the
  vault line, "Or send this invite code" 12/500, the code box (`fill-subtle`, radius 8,
  padding 10 12, Menlo 13, fixed height ≤ 120 with a scroll) with the copy `IconButton`
  (28×28, today's label), the `timer` icon and today's "Expires in m:ss" 12 `secondary`; the
  footer button as now. SAS confirm: 440 wide, centred; the 48 px `phone` tile on `accent-soft`;
  the title; the code box with "Code" 11/600 upper case and the code Menlo 40/700
  `sas-tracking`; today's question line 12; Decline / Allow full width, 36 high. Join: its
  `ModeButton`s draw a `SegmentFace` in a `SegmentTrack` (Task 10) and keep their own
  FocusScope and keys; the code line stays one sentence, 13.
- [ ] **Step 4: Run** the new check, `ring_shows` users (`sheets_keep_tab_inside`,
  `tab_reversals_stay_in_the_sheet`), `the_switch_action_keeps_escape_for_the_sheet`,
  `long_names_keep_sheet_buttons_in_the_window`, `joined_name_elides`. Expected: PASS.
- [ ] **Step 5: Golden routine.**
- [ ] **Step 6: Commit** `feat(desktop): restyled sheets, invite and SAS dialogs`.

### Task 13: Settings, menus and pickers

Spec: §7.6 Settings, D5, §7.5 (menus).

**Files:**
- Modify: `ui/settings.slint`, `ui/widgets/choice_list.slint`
- Test: `tests/snapshots.rs` (new check); Settings goldens, goldens with an open menu or picker

- [ ] **Step 1: Write the failing check** `settings_fits_the_smallest_window`: at 860×520,
  Settings → General and Settings → Devices: the sheet card, "Done" and each element of the
  section lie inside the window, and the navigation is 200 px wide.
- [ ] **Step 2: Run it.** Expected: FAIL (the navigation is not 200 px today).
- [ ] **Step 3: Implement:** the sheet widens for the 200 px navigation (rows padding 7 8,
  radius 7, 16 px `general` / `devices` icons in `accent`, selected `sidebar-selected` and 600);
  the content padding 28 32, gap 18; the section name as H1 20/600 (no description, C3);
  section heads 12/600 upper case with `section-tracking` (today's text as the accessible
  label); groups in cards (padding 16, radius 10, 1 px `border`); switches at the right of their
  rows. Popup menus and pickers: `card`, 1 px `border-strong`, radius 8, the menu shadow, rows 28
  radius 6.
- [ ] **Step 4: Run** the new check, `auto_lock_picker_works_with_the_keyboard`,
  `menu_actions_reach_their_callbacks`, `popups_work_with_the_keyboard`,
  `keep_running_switch_reaches_its_callback`. Expected: PASS.
- [ ] **Step 5: Golden routine.**
- [ ] **Step 6: Commit** `feat(desktop): restyled Settings, menus and pickers`.

## After the last task (the controller)

- The final whole-branch review (Claude on the most capable model, and Codex).
- The execution notes `docs/superpowers/plans/2026-11-09-desktop-visual-restyle-execution-notes.md`
  (the rulings, as for phase 1D).
- The signed build with `apps/desktop/bundle/make-app.sh` (a full release build; the Skia
  download needs the sandbox off), then the install flow (memory `install-flow.md`): ask the user
  to quit the app if it runs; the user runs the app and does the V1–V4 checks.
