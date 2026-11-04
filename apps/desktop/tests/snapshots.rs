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
//! `--logfile`, `--format`, `--color`, `--shuffle-seed`, `-Z`) are read and ignored. Filters that
//! select no case fail the run.

use std::cell::RefCell;
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use p2pass_desktop::AppWindow;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PlatformError, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, Rgba8Pixel, SharedPixelBuffer};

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

struct Headless;

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
    }

    fn duration_since_start(&self) -> Duration {
        Duration::from_millis(CLOCK_MS.load(Ordering::Relaxed))
    }
}

fn main() {
    let options = Options::parse(std::env::args().skip(1)).unwrap_or_else(|e| {
        eprintln!("snapshots: {e}");
        std::process::exit(2);
    });
    OPTIONS.set(options).expect("options are set once");
    slint::platform::set_platform(Box::new(Headless)).expect("the Slint platform is set once");

    snapshot("empty_window", |_| {});

    check("comparison_self_test", comparison_self_test);
    finish();
}

/// R19: the comparison sees small content of `empty_window-light`: its accent bar (96×6 pixels)
/// recoloured, and its wordmark removed.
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

    let mut no_wordmark = golden.clone();
    for px in no_wordmark.as_chunks_mut::<4>().0 {
        if !near(px, background) && !near(px, accent) {
            px[..3].copy_from_slice(&background);
        }
    }
    let wordmark = differing_pixels(&golden, &no_wordmark);
    if wordmark <= MAX_DIFFERING_PIXELS {
        return Err(format!("a removed wordmark passes: {wordmark} differ"));
    }
    Ok(format!(
        " ({width}x{height} golden: recoloured accent bar {bar} pixels, removed wordmark \
         {wordmark} pixels > {MAX_DIFFERING_PIXELS})"
    ))
}

// ---------------------------------------------------------------------------------- harness

static OPTIONS: OnceLock<Options> = OnceLock::new();

thread_local! {
    static RESULTS: RefCell<Results> = RefCell::new(Results::default());
}

#[derive(Default)]
struct Results {
    selected: usize,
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
                "--exact" => options.exact = true,
                "--list" => options.list = true,
                // Other libtest flags (`--nocapture`, `--quiet`, `--ignored`, …) change
                // nothing here.
                f if f.starts_with('-') => {}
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

/// True when the options select `name` and the run is not `--list`; counts the selection.
fn select(name: &str) -> bool {
    if !options().selects(name) {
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
        if r.selected == 0 {
            println!("snapshots: no case matches the filters {:?}", options());
            std::process::exit(1);
        }
        if options().list {
            return;
        }
        println!(
            "\nsnapshots: {} passed, {} failed",
            r.passed,
            r.failed.len()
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
