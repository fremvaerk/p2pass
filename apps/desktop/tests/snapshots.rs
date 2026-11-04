//! Headless snapshot tests (R5). `harness = false`: one process sets the Slint platform once,
//! then runs every case in turn.
//!
//! The platform is headless (no winit, no WindowServer): a `MinimalSoftwareWindow` with the
//! software renderer at scale factor 2, so a 1100×700 window gives a 2200×1400 snapshot. The
//! goldens show layout, not the Skia pixels of the app: the software renderer draws no
//! `drop-shadow` and clips rounded rectangles as plain rectangles. Cases set properties
//! directly; nothing here uses `invoke_from_event_loop`.
//!
//! Rule (R19): a snapshot passes when at most 100 pixels differ from the golden by more than 8
//! in a channel. The renderer and the test clock make the drawing the same on every run on one
//! machine, so a small absolute budget sees a lost icon, badge or short label. The goldens
//! belong to this Mac: text comes from the system fonts, so after a macOS (font) update
//! regenerate them with `P2PASS_UPDATE_SNAPSHOTS=1` and look at the new PNGs.
//!
//! `P2PASS_UPDATE_SNAPSHOTS=1 cargo test -p p2pass-desktop --test snapshots` rewrites the
//! goldens in `tests/snapshots/`. A failed case writes what it drew and a diff (differing pixels
//! red) to `$CARGO_TARGET_TMPDIR/snapshots/`. The libtest options apply: case-name filters,
//! `--exact`, `--skip <name>`, `--list`; the options that take a value (`--test-threads`,
//! `--logfile`, `--format`, `--color`, `--shuffle-seed`, `-Z`, also joined as `-Z<value>`) are
//! read and ignored, and so are
//! the other libtest flags (`--nocapture`, `--quiet`, …). As in libtest (R21), filters that select
//! no case print "0 passed; N filtered out" and pass (`cargo test -p p2pass-desktop <name of a
//! controller test>` runs this binary too); an unknown option, or a run with no case at all,
//! fails.
//!
//! Besides the snapshots, the checks of `PasswordField` run here (R8, spec §12 D8): the element
//! search of `i-slint-backend-testing` (it needs the debug info that `build.rs` turns on in debug
//! builds) and key events typed into the headless window.

use std::cell::RefCell;
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementRoot};
use p2pass_desktop::{AppWindow, Page, Session};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{
    Clipboard, Key, Platform, PlatformError, PointerEventButton, WindowAdapter, WindowEvent,
};
use slint::{ComponentHandle, LogicalPosition, Rgba8Pixel, SharedPixelBuffer, SharedString};

/// Logical window size and scale: the snapshot is 2200×1400 pixels.
const WIDTH: f32 = 1100.0;
const HEIGHT: f32 = 700.0;
const SCALE: f32 = 2.0;
/// A pixel differs when a channel differs by more than this.
const CHANNEL_TOLERANCE: u8 = 8;
/// A snapshot passes when at most this many pixels differ (R19).
const MAX_DIFFERING_PIXELS: usize = 100;

/// The animation clock of the headless platform, in ms. Before each snapshot it moves on by
/// `SETTLE`, so animations and timers have ended and every run draws the same frame.
static CLOCK_MS: AtomicU64 = AtomicU64::new(0);
const SETTLE: Duration = Duration::from_secs(60);

/// The clipboard of the headless platform: what a copy or a cut put there.
static CLIPBOARD: Mutex<Option<String>> = Mutex::new(None);

struct Headless;

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
    }

    fn duration_since_start(&self) -> Duration {
        Duration::from_millis(CLOCK_MS.load(Ordering::Relaxed))
    }

    /// No blink: a focused field draws its text cursor in every snapshot, whatever the clock.
    fn cursor_flash_cycle(&self) -> Duration {
        Duration::ZERO
    }

    fn set_clipboard_text(&self, text: &str, clipboard: Clipboard) {
        if clipboard == Clipboard::DefaultClipboard {
            *clipboard_slot() = Some(text.to_owned());
        }
    }

    fn clipboard_text(&self, clipboard: Clipboard) -> Option<String> {
        (clipboard == Clipboard::DefaultClipboard)
            .then(|| clipboard_slot().clone())
            .flatten()
    }
}

fn clipboard_slot() -> std::sync::MutexGuard<'static, Option<String>> {
    CLIPBOARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn main() {
    let options = Options::parse(std::env::args().skip(1)).unwrap_or_else(|e| {
        eprintln!("snapshots: {e}");
        std::process::exit(2);
    });
    if options.help {
        println!("snapshots [FILTER…] [--exact] [--skip FILTER] [--list] (libtest options)");
        return;
    }
    OPTIONS.set(options).expect("options are set once");
    slint::platform::set_platform(Box::new(Headless)).expect("the Slint platform is set once");

    // The main window's placeholder until Task 5 (the self-test below reads its golden).
    snapshot("empty_window", |app| app.set_page(Page::Main));
    snapshot("onboarding", |app| app.set_page(Page::Onboarding));
    snapshot("lock", |app| app.set_page(Page::Lock));
    snapshot("lock-wrong-password", |app| {
        app.set_page(Page::Lock);
        app.set_lock_error("Wrong password".into());
    });
    // A toast with no field error (review m4): in the message row, the field border stays grey.
    snapshot("lock-toast", |app| {
        app.set_page(Page::Lock);
        app.set_toast("Something went wrong. Try again.".into());
    });
    // The concealment itself (review m2): `hunter2` typed, drawn as seven dots.
    snapshot_with(
        "lock-typed-concealed",
        |app| app.set_page(Page::Lock),
        |app| {
            click(app, &one_field(app, "Master password")?);
            type_text(app, SECRET);
            Ok(())
        },
    );

    check("comparison_self_test", comparison_self_test);
    check(
        "password_field_hides_text_from_accessibility",
        password_field_hides_text_from_accessibility,
    );
    check("password_field_refuses_copy", password_field_refuses_copy);
    check(
        "password_field_clears_on_new_session",
        password_field_clears_on_new_session,
    );
    finish();
}

/// R19: the comparison sees small content of `empty_window-light`: its accent bar (96×6 pixels)
/// recoloured, and the text of its wordmark removed (only the rows above the bar change: the
/// wordmark is the only thing there, so the check is about removed text alone).
fn comparison_self_test() -> Result<String, String> {
    let (width, height, golden) = read_png(&golden_path("empty_window-light"))?;
    let accent = [0x0E, 0x7C, 0x66];
    let background = [0xFF, 0xFF, 0xFF];
    let near = |px: &[u8; 4], rgb: [u8; 3]| {
        px.iter()
            .zip(rgb)
            .all(|(a, b)| a.abs_diff(b) <= CHANNEL_TOLERANCE)
    };

    let same = differing_pixels(&golden, &golden);
    if same != 0 {
        return Err(format!("the golden differs from itself in {same} pixels"));
    }

    let mut recoloured = golden.clone();
    let mut accent_pixels = 0;
    for px in recoloured.as_chunks_mut::<4>().0 {
        if near(px, accent) {
            px[..3].copy_from_slice(&[0xFF, 0x00, 0x00]);
            accent_pixels += 1;
        }
    }
    let bar = differing_pixels(&golden, &recoloured);
    if accent_pixels <= MAX_DIFFERING_PIXELS || bar <= MAX_DIFFERING_PIXELS {
        return Err(format!(
            "a recoloured accent bar ({accent_pixels} pixels) passes: {bar} differ"
        ));
    }

    let row = width as usize * 4;
    let Some(bar_top) = golden
        .chunks(row)
        .position(|line| line.as_chunks::<4>().0.iter().any(|px| near(px, accent)))
    else {
        return Err("the golden has no accent bar".into());
    };
    let mut no_text = golden.clone();
    for px in no_text[..bar_top * row].as_chunks_mut::<4>().0 {
        if !near(px, background) {
            px[..3].copy_from_slice(&background);
        }
    }
    let text = differing_pixels(&golden, &no_text);
    if text <= MAX_DIFFERING_PIXELS {
        return Err(format!("a removed wordmark text passes: {text} differ"));
    }
    Ok(format!(
        " ({width}x{height} golden: recoloured accent bar {bar} pixels, removed wordmark text \
         above row {bar_top} {text} pixels > {MAX_DIFFERING_PIXELS})"
    ))
}

// ------------------------------------------------------------------------ PasswordField

/// The typed text of the `PasswordField` checks.
const SECRET: &str = "hunter2";

/// R8, spec §12 D8 "a password field must not be read aloud". `hunter2` is typed into each
/// `PasswordField` of the lock and onboarding screens, concealed and revealed; then no element
/// of the window exposes it: not the field's `accessible-value` (`search_api.rs:638`), and no
/// value, label, description or placeholder of any element, the inner `TextInput` among them.
/// Return then hands the typed text to the window's callback: the typing reached the field, so
/// the checks above see a field that holds the text. The macOS tree (the adapter's text runs) is
/// the manual check D8a.
fn password_field_hides_text_from_accessibility() -> Result<String, String> {
    let mut notes = Vec::new();

    let app = shown_window(Page::Lock);
    let unlocks = Rc::new(RefCell::new(Vec::<String>::new()));
    app.on_unlock_password({
        let unlocks = Rc::clone(&unlocks);
        move |password| unlocks.borrow_mut().push(password.into())
    });
    let field = one_field(&app, "Master password")?;
    click(&app, &field);
    type_text(&app, SECRET);
    notes.push(format!("lock: {}", assert_hidden(&app, &[&field])?));
    reveal(&app, &field)?;
    notes.push(format!(
        "lock revealed: {}",
        assert_hidden(&app, &[&field])?
    ));
    press(&app, Key::Return);
    if *unlocks.borrow() != [SECRET] {
        return Err(format!(
            "Return sent {:?}, not the typed text: the typing did not reach the field",
            unlocks.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;

    let app = shown_window(Page::Onboarding);
    let setups = Rc::new(RefCell::new(Vec::<(String, String)>::new()));
    app.on_setup({
        let setups = Rc::clone(&setups);
        move |password, confirm| setups.borrow_mut().push((password.into(), confirm.into()))
    });
    let first = one_field(&app, "Master password")?;
    let second = one_field(&app, "Confirm master password")?;
    click(&app, &first);
    type_text(&app, SECRET);
    // Return in the first field moves to the confirmation.
    press(&app, Key::Return);
    type_text(&app, SECRET);
    notes.push(format!(
        "onboarding: {}",
        assert_hidden(&app, &[&first, &second])?
    ));
    press(&app, Key::Return);
    if *setups.borrow() != [(SECRET.to_owned(), SECRET.to_owned())] {
        return Err(format!(
            "Return sent {:?}, not the typed pair: the typing did not reach both fields",
            setups.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(format!(" ({})", notes.join("; ")))
}

/// R26: a `PasswordField` refuses ⌘C and ⌘X, concealed and revealed (the Slint `TextInput`
/// copies the plain text of a password input too, `items/text.rs` `copy_clipboard`); copying a
/// secret goes only through the controller's Copy action. The control case: ⌘V (the same ⌘ key
/// path) pastes into the field, so the refusal is the field's; Return then sends the whole
/// text, so ⌘X cut nothing.
fn password_field_refuses_copy() -> Result<String, String> {
    let app = shown_window(Page::Lock);
    let unlocks = Rc::new(RefCell::new(Vec::<String>::new()));
    app.on_unlock_password({
        let unlocks = Rc::clone(&unlocks);
        move |password| unlocks.borrow_mut().push(password.into())
    });
    let field = one_field(&app, "Master password")?;
    click(&app, &field);
    type_text(&app, SECRET);
    *clipboard_slot() = Some("-pasted".into());
    command(&app, "v");
    for state in ["concealed", "revealed"] {
        if state == "revealed" {
            reveal(&app, &field)?;
        }
        for key in ["c", "x"] {
            *clipboard_slot() = None;
            command(&app, "a");
            command(&app, key);
            if let Some(copied) = clipboard_slot().take() {
                return Err(format!("{state}, ⌘{key} put {copied:?} on the clipboard"));
            }
        }
    }
    press(&app, Key::Return);
    let expected = format!("{SECRET}-pasted");
    if *unlocks.borrow() != [expected.as_str()] {
        return Err(format!(
            "Return sent {:?}, not {expected:?}: ⌘V did not reach the field (then the refusal \
             proves nothing), or ⌘X cut text",
            unlocks.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (⌘V pastes; concealed and revealed: ⌘C and ⌘X copy nothing)".into())
}

/// R25: a new session (a lock) empties and conceals every mounted `PasswordField`, also when the
/// page stays the same. The bridge renders the session (the controller's epoch) into the
/// `Session` global; the field clears itself on its change.
fn password_field_clears_on_new_session() -> Result<String, String> {
    let app = shown_window(Page::Lock);
    let unlocks = Rc::new(RefCell::new(Vec::<String>::new()));
    app.on_unlock_password({
        let unlocks = Rc::clone(&unlocks);
        move |password| unlocks.borrow_mut().push(password.into())
    });
    let field = one_field(&app, "Master password")?;
    click(&app, &field);
    type_text(&app, SECRET);
    reveal(&app, &field)?;

    // What `render` does after `new_session()` (the page stays Lock).
    let session = app.global::<Session>();
    session.set_epoch(session.get_epoch() + 1);
    settle();

    let concealed = ElementHandle::find_by_accessible_label(&app, "Show password").count();
    if concealed != 1 {
        return Err(format!(
            "after the new session {concealed} \"Show password\" buttons: still revealed"
        ));
    }
    press(&app, Key::Return);
    if *unlocks.borrow() != [""] {
        return Err(format!(
            "after the new session Return sent {:?}: the field kept text",
            unlocks.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (typed and revealed, then a new session: empty and concealed)".into())
}

/// A shown window of the snapshot size on `page`, in light mode, settled.
fn shown_window(page: Page) -> AppWindow {
    let app = AppWindow::new().expect("AppWindow::new");
    app.window()
        .dispatch_event(WindowEvent::ScaleFactorChanged {
            scale_factor: SCALE,
        });
    app.window()
        .set_size(slint::LogicalSize::new(WIDTH, HEIGHT));
    app.set_page(page);
    app.invoke_set_dark(false);
    app.show().expect("show the headless window");
    settle();
    app
}

/// The one element labelled `label`; it must be a text input.
fn one_field(app: &AppWindow, label: &str) -> Result<ElementHandle, String> {
    let found: Vec<_> = ElementHandle::find_by_accessible_label(app, label).collect();
    let [field] = found.as_slice() else {
        return Err(format!(
            "{} elements are labelled {label:?}, expected one (no element at all: was the UI \
             built with the debug info of build.rs?)",
            found.len()
        ));
    };
    if field.accessible_role() != Some(AccessibleRole::TextInput) {
        return Err(format!(
            "{label:?} has the role {:?}, not a text input",
            field.accessible_role()
        ));
    }
    Ok(field.clone())
}

/// No element of `app` exposes `SECRET`; each of `fields` has a value without it. Returns a
/// note: the value of each field, and what the inner `TextInput`s expose.
fn assert_hidden(app: &AppWindow, fields: &[&ElementHandle]) -> Result<String, String> {
    let mut values = Vec::new();
    for field in fields {
        let value = field.accessible_value();
        if value.as_deref() == Some(SECRET) || value.as_ref().is_some_and(|v| v.contains(SECRET)) {
            return Err(format!(
                "the accessible value of {:?} is {value:?}",
                field.accessible_label()
            ));
        }
        values.push(format!("{:?}", value.as_deref()));
    }
    let elements = app.root_element().query_descendants().find_all();
    for element in &elements {
        let exposed = [
            ("value", element.accessible_value()),
            ("label", element.accessible_label()),
            ("description", element.accessible_description()),
            ("placeholder", element.accessible_placeholder_text()),
        ];
        for (what, text) in exposed {
            if text.as_ref().is_some_and(|t| t.contains(SECRET)) {
                return Err(format!(
                    "the accessible {what} of element {:?} ({:?}) holds the typed text",
                    element.id(),
                    element.type_name()
                ));
            }
        }
    }
    let inputs: Vec<_> = ElementHandle::find_by_element_type_name(app, "TextInput").collect();
    if inputs.len() != fields.len() {
        return Err(format!(
            "{} TextInput elements for {} fields",
            inputs.len(),
            fields.len()
        ));
    }
    for input in &inputs {
        if input.accessible_role() != Some(AccessibleRole::None)
            || input.accessible_value().is_some()
        {
            return Err(format!(
                "an inner TextInput is accessible itself: role {:?}, value {:?}",
                input.accessible_role(),
                input.accessible_value()
            ));
        }
    }
    Ok(format!(
        "field values {}, {} elements without the text, {} inner TextInput with role none and \
         no value",
        values.join(" "),
        elements.len(),
        inputs.len()
    ))
}

/// Clicks the reveal button of `field` ("Show password", its accessible default action), then
/// checks that it now reads "Hide password".
fn reveal(app: &AppWindow, field: &ElementHandle) -> Result<(), String> {
    let show: Vec<_> = field
        .query_descendants()
        .match_predicate(|e| e.accessible_label().as_deref() == Some("Show password"))
        .find_all();
    let [show] = show.as_slice() else {
        return Err(format!(
            "{} \"Show password\" buttons in the field",
            show.len()
        ));
    };
    show.invoke_accessible_default_action();
    settle();
    let hide = ElementHandle::find_by_accessible_label(app, "Hide password").count();
    if hide != 1 {
        return Err(format!("{hide} \"Hide password\" buttons after the click"));
    }
    Ok(())
}

/// A left click 12 px inside the left edge of `element`, at half its height.
fn click(app: &AppWindow, element: &ElementHandle) {
    let at = element.absolute_position();
    let position = LogicalPosition::new(at.x + 12.0, at.y + element.size().height / 2.0);
    let button = PointerEventButton::Left;
    let window = app.window();
    window.dispatch_event(WindowEvent::PointerMoved { position });
    window.dispatch_event(WindowEvent::PointerPressed { position, button });
    window.dispatch_event(WindowEvent::PointerReleased { position, button });
    settle();
}

fn key(app: &AppWindow, text: impl Into<SharedString>) {
    let text = text.into();
    app.window()
        .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    app.window()
        .dispatch_event(WindowEvent::KeyReleased { text });
}

fn type_text(app: &AppWindow, text: &str) {
    for c in text.chars() {
        key(app, SharedString::from(c.to_string()));
    }
    settle();
}

fn press(app: &AppWindow, k: Key) {
    key(app, k);
    settle();
}

/// ⌘ + `letter`: Slint's `control` modifier is ⌘ on macOS (the winit backend swaps them).
fn command(app: &AppWindow, letter: &str) {
    let window = app.window();
    window.dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    key(app, letter);
    window.dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    settle();
}

// ---------------------------------------------------------------------------------- harness

static OPTIONS: OnceLock<Options> = OnceLock::new();

thread_local! {
    static RESULTS: RefCell<Results> = RefCell::new(Results::default());
}

#[derive(Default)]
struct Results {
    selected: usize,
    /// Cases that the filters left out.
    filtered: usize,
    passed: usize,
    failed: Vec<String>,
}

/// The libtest options that matter here.
#[derive(Default, Debug)]
struct Options {
    filters: Vec<String>,
    skips: Vec<String>,
    exact: bool,
    list: bool,
    help: bool,
}

impl Options {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
        let mut options = Options::default();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((flag, value)) if flag.starts_with('-') => {
                    (flag.to_owned(), Some(value.to_owned()))
                }
                _ => (arg.clone(), None),
            };
            let mut value = || {
                inline
                    .clone()
                    .or_else(|| args.next())
                    .ok_or_else(|| format!("{flag} needs a value"))
            };
            match flag.as_str() {
                "--skip" => options.skips.push(value()?),
                "--test-threads" | "--logfile" | "--format" | "--color" | "--shuffle-seed"
                | "-Z" => {
                    value()?;
                }
                // `-Z<value>`, joined (`-Zunstable-options`).
                f if f.starts_with("-Z") => {}
                "--exact" => options.exact = true,
                "--list" => options.list = true,
                "-h" | "--help" => options.help = true,
                // The other libtest flags change nothing here.
                "--include-ignored"
                | "--ignored"
                | "--force-run-in-process"
                | "--exclude-should-panic"
                | "--test"
                | "--bench"
                | "--nocapture"
                | "--no-capture"
                | "--show-output"
                | "-q"
                | "--quiet"
                | "--report-time"
                | "--ensure-time"
                | "--shuffle"
                | "--fail-fast" => {}
                f if f.starts_with('-') => return Err(format!("unknown option {f}")),
                _ => options.filters.push(arg),
            }
        }
        Ok(options)
    }

    fn selects(&self, name: &str) -> bool {
        let hit = |pattern: &String| {
            if self.exact {
                name == pattern
            } else {
                name.contains(pattern.as_str())
            }
        };
        (self.filters.is_empty() || self.filters.iter().any(hit)) && !self.skips.iter().any(hit)
    }
}

fn options() -> &'static Options {
    OPTIONS.get().expect("main sets the options")
}

/// Runs one named check if the options select it, and records the outcome. `Ok` carries a note
/// for the log line.
fn check(name: &str, run: impl FnOnce() -> Result<String, String>) {
    if select(name) {
        record(name, run());
    }
}

/// True when the options select `name` and the run is not `--list`; counts the selection, or
/// the case as filtered out.
fn select(name: &str) -> bool {
    if !options().selects(name) {
        RESULTS.with_borrow_mut(|r| r.filtered += 1);
        return false;
    }
    RESULTS.with_borrow_mut(|r| r.selected += 1);
    if options().list {
        println!("{name}: test");
        return false;
    }
    true
}

fn record(name: &str, outcome: Result<String, String>) {
    RESULTS.with_borrow_mut(|r| match outcome {
        Ok(note) => {
            println!("{name} ... ok{note}");
            r.passed += 1;
        }
        Err(why) => {
            println!("{name} ... FAILED: {why}");
            r.failed.push(name.to_owned());
        }
    });
}

/// Draws a new window after `setup`, light and then dark, and compares each with
/// `tests/snapshots/<name>-{light,dark}.png`. `setup` runs once; the dark snapshot is of the
/// same window after `set-dark(true)` and `settle()`, so colour animations have ended.
fn snapshot(name: &str, setup: impl FnOnce(&AppWindow)) {
    snapshot_with(name, setup, |_| Ok(()));
}

/// `snapshot`, with `shown` run once after the window is shown (for input: clicks, typing). An
/// `Err` of `shown` fails both variants.
fn snapshot_with(
    name: &str,
    setup: impl FnOnce(&AppWindow),
    shown: impl FnOnce(&AppWindow) -> Result<(), String>,
) {
    if !select(name) {
        return;
    }
    let app = AppWindow::new().expect("AppWindow::new");
    // The scale factor first: `set_size` turns the logical size into pixels with it.
    app.window()
        .dispatch_event(WindowEvent::ScaleFactorChanged {
            scale_factor: SCALE,
        });
    app.window()
        .set_size(slint::LogicalSize::new(WIDTH, HEIGHT));
    setup(&app);
    app.invoke_set_dark(false);
    app.show().expect("show the headless window");
    if let Err(why) = shown(&app) {
        for variant in ["light", "dark"] {
            record(&format!("{name}-{variant}"), Err(why.clone()));
        }
        app.hide().expect("hide the headless window");
        return;
    }
    for (variant, dark) in [("light", false), ("dark", true)] {
        let file = format!("{name}-{variant}");
        app.invoke_set_dark(dark);
        settle();
        let outcome = app
            .window()
            .take_snapshot()
            .map_err(|e| format!("take_snapshot failed: {e}"))
            .and_then(|shot| compare(&file, &shot));
        record(&file, outcome);
    }
    app.hide().expect("hide the headless window");
}

fn finish() {
    RESULTS.with_borrow(|r| {
        if r.selected + r.filtered == 0 {
            println!("snapshots: no case to run");
            std::process::exit(1);
        }
        if options().list {
            return;
        }
        if r.selected == 0 {
            // R21: as libtest, filters that select no case pass.
            println!("\nsnapshots: 0 passed; {} filtered out", r.filtered);
            return;
        }
        println!(
            "\nsnapshots: {} passed, {} failed; {} filtered out",
            r.passed,
            r.failed.len(),
            r.filtered
        );
        if !r.failed.is_empty() {
            println!("failed: {}", r.failed.join(", "));
            std::process::exit(1);
        }
    });
}

fn settle() {
    CLOCK_MS.fetch_add(SETTLE.as_millis() as u64, Ordering::Relaxed);
    slint::platform::update_timers_and_animations();
}

fn update_mode() -> bool {
    std::env::var_os("P2PASS_UPDATE_SNAPSHOTS").is_some_and(|v| v == "1")
}

fn golden_path(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(format!("{file}.png"))
}

/// Pixels of two RGBA8 buffers of one size that differ by more than `CHANNEL_TOLERANCE` in a
/// channel.
fn differing_pixels(expected: &[u8], actual: &[u8]) -> usize {
    expected
        .as_chunks::<4>()
        .0
        .iter()
        .zip(actual.as_chunks::<4>().0)
        .filter(|(a, b)| {
            a.iter()
                .zip(b.iter())
                .any(|(x, y)| x.abs_diff(*y) > CHANNEL_TOLERANCE)
        })
        .count()
}

/// `Ok` carries a note for the log line.
fn compare(file: &str, shot: &SharedPixelBuffer<Rgba8Pixel>) -> Result<String, String> {
    let (width, height) = (shot.width(), shot.height());
    let expected = ((WIDTH * SCALE) as u32, (HEIGHT * SCALE) as u32);
    if (width, height) != expected {
        return Err(format!(
            "snapshot is {width}x{height}, expected {}x{}; {}",
            expected.0,
            expected.1,
            write_debug(file, shot, None)
        ));
    }
    let golden = golden_path(file);
    if update_mode() {
        write_png(&golden, width, height, shot.as_bytes())?;
        return Ok(format!(" (golden written: {})", golden.display()));
    }
    let (golden_width, golden_height, pixels) = read_png(&golden)
        .map_err(|e| format!("{e}; run with P2PASS_UPDATE_SNAPSHOTS=1 to create the golden"))?;
    if (golden_width, golden_height) != (width, height) {
        return Err(format!(
            "golden is {golden_width}x{golden_height}, snapshot is {width}x{height}; {}",
            write_debug(file, shot, None)
        ));
    }
    let count = differing_pixels(&pixels, shot.as_bytes());
    if count <= MAX_DIFFERING_PIXELS {
        return Ok(String::new());
    }
    Err(format!(
        "{count} pixels differ by more than {CHANNEL_TOLERANCE} in a channel (at most \
         {MAX_DIFFERING_PIXELS} may); {}",
        write_debug(file, shot, Some(&pixels))
    ))
}

/// Writes the drawing, and with the golden a diff (differing pixels red, the rest faded), to
/// `$CARGO_TARGET_TMPDIR/snapshots/`. Returns their paths, or why one was not written, for the
/// failure message.
fn write_debug(file: &str, shot: &SharedPixelBuffer<Rgba8Pixel>, golden: Option<&[u8]>) -> String {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("snapshots");
    let (width, height) = (shot.width(), shot.height());
    let mut notes = Vec::new();
    let actual = dir.join(format!("{file}.png"));
    notes.push(match write_png(&actual, width, height, shot.as_bytes()) {
        Ok(()) => format!("actual: {}", actual.display()),
        Err(e) => format!("actual not written ({e})"),
    });
    if let Some(golden) = golden {
        let mut diff = Vec::with_capacity(golden.len());
        for (g, s) in golden
            .as_chunks::<4>()
            .0
            .iter()
            .zip(shot.as_bytes().as_chunks::<4>().0)
        {
            if g.iter()
                .zip(s)
                .any(|(x, y)| x.abs_diff(*y) > CHANNEL_TOLERANCE)
            {
                diff.extend_from_slice(&[0xFF, 0x00, 0x00, 0xFF]);
            } else {
                diff.extend(g[..3].iter().map(|c| 0xC0 + c / 4));
                diff.push(0xFF);
            }
        }
        let path = dir.join(format!("{file}.diff.png"));
        notes.push(match write_png(&path, width, height, &diff) {
            Ok(()) => format!("diff: {}", path.display()),
            Err(e) => format!("diff not written ({e})"),
        });
    }
    notes.join("; ")
}

fn write_png(path: &Path, width: u32, height: u32, rgba: &[u8]) -> Result<(), String> {
    let fail = |e: &dyn std::fmt::Display| format!("write {}: {e}", path.display());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| fail(&e))?;
    }
    let file = File::create(path).map_err(|e| fail(&e))?;
    let mut encoder = png::Encoder::new(BufWriter::new(file), width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| fail(&e))?;
    writer.write_image_data(rgba).map_err(|e| fail(&e))?;
    writer.finish().map_err(|e| fail(&e))
}

/// Width, height and RGBA8 bytes.
fn read_png(path: &Path) -> Result<(u32, u32, Vec<u8>), String> {
    let fail = |e: &dyn std::fmt::Display| format!("read {}: {e}", path.display());
    let file = File::open(path).map_err(|e| fail(&e))?;
    let mut reader = png::Decoder::new(BufReader::new(file))
        .read_info()
        .map_err(|e| fail(&e))?;
    let size = reader
        .output_buffer_size()
        .ok_or_else(|| fail(&"the golden is too large"))?;
    let mut pixels = vec![0; size];
    let info = reader.next_frame(&mut pixels).map_err(|e| fail(&e))?;
    if (info.color_type, info.bit_depth) != (png::ColorType::Rgba, png::BitDepth::Eight) {
        return Err(fail(&"the golden is not 8-bit RGBA"));
    }
    pixels.truncate(info.buffer_size());
    Ok((info.width, info.height, pixels))
}
