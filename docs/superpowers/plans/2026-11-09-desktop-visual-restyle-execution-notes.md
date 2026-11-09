# Desktop visual restyle — execution notes (rulings and carry-forward)

Plan: `docs/superpowers/plans/2026-11-09-desktop-visual-restyle.md`. Spec: `docs/superpowers/specs/2026-11-08-desktop-visual-restyle-design.md` (approved by the user 2026-11-09: "I just want it to look like on mockups, so go on"). Branch: `main` (no branch, no worktree; the user's standing rule). Range `c1d71cd..57b63d3`, 20 commits, not pushed. Executed 2026-11-09 subagent-driven: Tasks 1–13, each with a Claude task review and a Codex review (the user's rule "Every task + final"), with up to one fix round per task (Tasks 1, 2, 8, 9, 10, 11, 13). The final whole-branch review (Claude opus + Codex) said "with fixes"; one fix wave (F1–F10) followed, with one scoped re-review (Claude + Codex): Claude found F1–F10 addressed; Codex found F2–F10 addressed and F1's check incomplete (R19 adjudicates it); neither found new breakage. There was no second fix wave.

Result at `57b63d3`: `CARGO_INCREMENTAL=0 scripts/check.sh` exit 0; `snapshots` 159 cases (goldens and checks), 0 failures. The mockups were rendered to PNG once (the canvas runtime served locally, R4) and every task read its changed goldens next to them.

| Task | Content | Commits |
|---|---|---|
| 1 | "System Font", Menlo for secrets, colour tokens, `TypeScale`; fix round 1 (Secret values mono, full golden look check) | `c1d71cd..0e9894f` |
| 2 | icon set (`Icons`, `Icon`), `IconButton` / `PrimaryButton` restyle, glyph conversions; fix round 1 (look check only) | `0e9894f..287cc46` |
| 3 | `Logo` in the toolbar, lock and onboarding; wordmark removed; `comparison_self_test` redesigned | `287cc46..0efb0f0` |
| 4 | `AppIcon.icns`, `StatusIcon.pdf`, `make-icons.swift`, Info.plist, make-app.sh, `status_image()`; manual checks V1–V4 | `0efb0f0..d99d22e` |
| 5 | item tiles: `bridge::tile` (title letter, FNV-1a palette index) with unit tests | `d99d22e..3065f59` |
| 6 | toolbar (New item, Lock), sidebar, "This Mac" footer (`auto_lock_line`), `tab_stops` helper | `3065f59..6d65b7a` |
| 7 | list header with the status row, sync strip, banners, list rows (+ Task 6 minors, R9) | `6d65b7a..be3d1ad` |
| 8 | detail pane: cards, icon actions, content-based narrow header (R10), `IconButton.keyboard` (R11); fix round 1 | `be3d1ad..367de22` |
| 9 | inputs and edit forms, `IconButton.focus-on-click`; fix round 1 (narrow Secret form) | `367de22..83922de` |
| 10 | generator card, `Checkbox`, `Slider` (R12), `SegmentTrack` / `SegmentFace`; fix round 1 (Cupertino click mapping, narrow row) | `83922de..d08efdf` |
| 11 | lock and onboarding layout, arrow Unlock (R11); fix round 1 (focus check, divider gap) | `d08efdf..7322b47` |
| 12 | sheets, invite, SAS confirm, join segments, dark selected segment | `7322b47..645e6f7` |
| 13 | Settings navigation and cards, menus and pickers (+ Task 12 minors, R13); fix round 1 (clipped RTL vault heads) | `645e6f7..ced0c78` |
| final wave | F1 Card/Identity narrow rows, F2 Settings General fits 1100×700, F3 Lock focus, F4 detail labels (R15), F5 New item menu position, F6 SAS title balance, F7 auto-lock picker style, F8–F9 single accessible nodes, F10 About sync paragraphs | `57b63d3` |

## Rulings made during execution

Each line: what was decided — why — cost if wrong. Copied from the SDD ledger, in ledger order.

- R1: Task 4 gets no automated test for `status_image()` — `NSImage imageNamed:` finds the image only inside a bundle; the manual check V2 covers it — if wrong, a broken lookup silently shows `key.fill` until the user checks the menu bar.
- R2: Task 2 converts the list-header "+" although Task 6 moves "New item" — the plan keeps every glyph conversion in one task; the cost is one throw-away hunk — cost if wrong: a few lines of churn.
- R3: each task commits its goldens (≈10 MB for a full set), no history rewrite — the gate compares goldens per commit and the user forbids force operations — cost: repository growth of some tens of MB.
- R4: the mockup renders use the canvas runtime (`artifact-type/dc-runtime.js` of the user's design artifact, saved as `support.js` in the scratchpad, served on localhost) — the committed copy lacks `support.js`, so lists rendered as `{{templates}}` — nothing is committed; cost if wrong: none for the code.
- R5: work on `main` without a worktree — the user's standing rule (memory dev-on-main) — cost: none.
- R6: the tile blue `#2F6FDE` (spec §7.1) is done in Task 5 with the palette, not in Task 1 — Task 5 replaces `KindColours` — cost if wrong: none.
- R7: I2 is fixed by reading the light variant of all 36 cases at half size (sips -Z 1100 copies in the scratchpad), one line per golden on clipping/overlap/italic/font — dark variants share the geometry, and full-size reads of 72 images do not fit one context — cost if wrong: a dark-only defect is seen only in a later task.
- R8: the detail tile letter (22.75 px from size*0.4375, plan-internal conflict with spec §7.6 22/600) is fixed in Task 8: add `ItemTile.letter-size` (default size*0.4375) and set 22px in the detail header — Task 8 regenerates the detail goldens anyway — cost if wrong: 0.75 px in the goldens until Task 8.
- R9: Task 6 minors m1 + m2 are carried into the Task 7 dispatch (Task 7 regenerates the main-window goldens anyway) — cost if wrong: one more small diff in Task 7.
- R10: (I1) the detail header puts its buttons on a row under the tile and title whenever the title would otherwise get less than 200 px (content-based, binding-loop free), replacing the fixed 480 px pane rule of spec C12 — C12's intent is a readable title; the 480 value was my estimate before the three buttons were measured — cost if wrong: at the default window a movable item shows a two-row header, unlike the mockup's one row (the mockup has only Edit + ⋯). Spec C12 is amended in the execution notes / final docs commit.
- R11: an icon button keeps the keyboard behaviour of the control it replaces (a replaced RowButton stays out of the Tab order and takes no focus on click) — §5 focus order; applies to Tasks 8, 9 (password field Show/Hide, secret edit Up/Down/Remove), 12 (invite Copy) — cost if wrong: none (behaviour as before).
- R11 (extended): an IconButton replacing a PrimaryButton keeps the Tab stop and takes no focus on click (IconButton.focus-on-click, added in Task 9 if needed): Generate… (T9), Regenerate (T10), Unlock arrow (T11). 
- R12: the custom Slider follows spec §7.5 and Slint 1.18.1 common/slider-base.slint:82-95 (horizontal: Left/Right only, Home/End) — the plan's Task 10 text "Left/Right and Up/Down" is a plan error; the spec and today's behaviour win — cost if wrong: none (behaviour as before).
- R13: Task 12 minors m1 + m2 are carried into the Task 13 dispatch (Task 13 regenerates the sheet goldens anyway) — cost if wrong: one more small diff in Task 13.
- R14: the Settings content keeps the sheet's 28 px inset plus the navigation gap as its padding (no extra 28/32) — Settings is a sheet (D5) that already pads 28 on every side; §7.6's 28/32 is the mockup's window content padding; more padding makes General scroll more at 1100×700 and 860×520 — cost if wrong: the content sits a few px tighter than the mockup.
- R15: detail field labels follow the mockup (app's own label text, no upper-case transform, no tracking, 11 px secondary 400) — spec §7.2 grouped them with the sidebar labels by mistake; the user asked for the mockup look — cost if wrong: one line to restore.
- R16: "?" as two instances (list header / paused banner) is accepted — focus loss needs a pause or resume while "?" has the keyboard (rare network event) — cost if wrong: the keyboard focus resets once in that rare case.
- R17: concealed Menlo dots stay (spec §7.2); the user judges them in the after-install look check — cost if wrong: a one-line font change later.
- R18: the generator's "Characters" label stays (the app's own word) with accessible-role none (no duplicate accessible name) — cost if wrong: none.
- R19: the final wave's F1 stays as built although its containment check covers only the multi-input rows (Expiry/Security code; First/Middle/Last), not every Card/Identity input — the single inputs stretch to the pane width and cannot overflow, and the new edit-card-narrow / edit-identity-narrow goldens pin the whole forms — cost if wrong: a later overflow of a single-input row is caught only by its golden.

## Spec amendments these rulings make

- C12 (R10): the detail header puts its buttons on a row under the tile and title whenever the title would otherwise get less than 200 px (content-based), not at a fixed 480 px pane width. At the default 1100×700 window, an item that can move (three buttons) shows the two-row header.
- §7.2 (R15): detail field labels are 11 px `secondary` 400 in the app's own text, with no upper case and no tracking (as the mockup draws them). Only the sidebar section labels and the Settings section heads are upper case.
- §7.5 (R11): an icon button keeps the keyboard behaviour of the control it replaces (`IconButton.keyboard`, `IconButton.focus-on-click`).
- §7.5 (R12): the slider's keys follow Slint 1.18.1 `common/slider-base.slint`: a horizontal slider uses Left/Right and Home/End only.
- §7.6 Settings (R14): the sheet's own 28 px inset is the content padding.
- §7.6 status row: the status icon shows only while in sync (amended with the plan, c1d71cd).
- C3 (R18): the generator card shows the app's own word "Characters" above the character sets (no accessible node of its own).

## Known residuals

- C10: macOS may draw the legacy `.icns` in a grey Dock tile; check V1 after install.
- C11: input borders stay below WCAG 1.4.11's 3:1 (mockup values), as before the restyle.
- The goldens show neither shadows nor Skia text; the real app does (V1–V4).
- R16: "?" (About sync) exists as two instances (list header / paused banner); a pause or resume while it has the keyboard drops the focus.
- R17: concealed values draw Menlo's large dots; the mockups draw smaller ones. The user judges this after install.
- The flaky controller test `reveal_is_one_shot_and_cleared_on_selection_change` (a 5 s timing) failed once under heavy swap and passed on the rerun; not related to the restyle.
- Deferred minors (cosmetic or test hardening, triaged "leave" by both final reviewers): stale contrast numbers in a `theme.slint` comment; a long comment line in `main_model.slint`; the footer's `padding-bottom` comment; `IconButton` fills `more` by a string compare; `down` duplicates `chevron-down`; the `Logo` labelled rectangle has no explicit size; `comparison_self_test` could assert a minimum title run; the Edit/Move/Delete order is not pinned by a Tab check; no golden for the generator's Words mode (check it once after install); the slider would divide by zero for an empty range (not reachable); the invite code box shows no scroll cue; 53 literal `font-size` values remain beside `TypeScale` (no visual change).

## Manual checks for the user (after install)

`docs/testing/desktop-manual.md` → "V1–V4 — the visual restyle": the app icon (Dock, Finder, ⌘Tab, About; light and dark), the menu bar icon (light and dark menu bar), text at scale 1, VoiceOver names of the icon buttons. Also look at the generator in Words mode once, and at the concealed dots (R17).

## Plan text corrections

- Task 10 said the slider moves with "Left/Right and Up/Down"; Slint's horizontal slider uses Left/Right only (R12).
- Task 8 said the detail labels are upper case; the mockup draws them in the label's own case (R15).
- Task 5's `size * 0.4375` letter gave 22.75 px on the 52 px detail tile; `ItemTile.letter-size` sets 22 px (R8).

## Environment notes

- Disk: the Mac ran out of space once (ENOSPC in Task 5; the user freed space). Later the free space fell again because macOS swap grew to 23 GB on the same disk under memory pressure. The cargo target (`~/.tmp/cargo`, about 14 GB) was kept small by running every build with `CARGO_INCREMENTAL=0` and by deleting the debugger-only `*.rcgu.o` files (macOS unpacked debug info) between tasks.
- One Codex review run hung (its log stopped for over an hour); it was stopped and re-run; later runs used `timeout 1800`.
- A secret-guard hook masks some long icon path strings in tool output; the files are intact.
