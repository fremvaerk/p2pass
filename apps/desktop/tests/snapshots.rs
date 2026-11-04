//! Headless snapshot tests (R5). `harness = false`: one process sets the Slint platform once,
//! then runs every case in turn.
//!
//! The platform is headless (no winit, no WindowServer): a `MinimalSoftwareWindow` with the
//! software renderer at scale factor 2, so a 1100×700 window gives a 2200×1400 snapshot. The
//! goldens show layout, not the Skia pixels of the app: the software renderer draws no
//! `drop-shadow` and clips rounded rectangles as plain rectangles. Cases set properties
//! directly; nothing here uses `invoke_from_event_loop`.
//!
//! `P2PASS_UPDATE_SNAPSHOTS=1 cargo test -p p2pass-desktop --test snapshots` rewrites the
//! goldens in `tests/snapshots/`. Extra arguments that do not start with `-` select cases by
//! name (substring). A failed case writes what it drew to `$CARGO_TARGET_TMPDIR/snapshots/`.

use std::cell::RefCell;
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::rc::Rc;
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
/// A pixel matches when no channel differs by more than this.
const CHANNEL_TOLERANCE: u8 = 8;
/// A snapshot passes when at least 995 of 1000 pixels match (99.5 %).
const MIN_MATCH_PER_MILLE: usize = 995;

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
    slint::platform::set_platform(Box::new(Headless)).expect("the Slint platform is set once");

    snapshot("empty_window", |_| {});

    finish();
}

// ---------------------------------------------------------------------------------- harness

thread_local! {
    static RESULTS: RefCell<Results> = RefCell::new(Results::default());
}

#[derive(Default)]
struct Results {
    passed: usize,
    failed: Vec<String>,
}

/// Draws a new window after `setup`, light and then dark, and compares each with
/// `tests/snapshots/<name>-{light,dark}.png`. `setup` runs once; the dark snapshot is of the
/// same window after `set-dark(true)` and `settle()`, so colour animations have ended.
fn snapshot(name: &str, setup: impl FnOnce(&AppWindow)) {
    if !selected(name) {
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
        RESULTS.with_borrow_mut(|r| match outcome {
            Ok(note) => {
                println!("snapshot {file} ... ok{note}");
                r.passed += 1;
            }
            Err(why) => {
                println!("snapshot {file} ... FAILED: {why}");
                r.failed.push(file);
            }
        });
    }
    app.hide().expect("hide the headless window");
}

fn finish() {
    RESULTS.with_borrow(|r| {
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

fn selected(name: &str) -> bool {
    let filters: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str()))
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

/// `Ok` carries a note for the log line.
fn compare(file: &str, shot: &SharedPixelBuffer<Rgba8Pixel>) -> Result<String, String> {
    let expected = ((WIDTH * SCALE) as u32, (HEIGHT * SCALE) as u32);
    if (shot.width(), shot.height()) != expected {
        return Err(format!(
            "snapshot is {}x{}, expected {}x{}",
            shot.width(),
            shot.height(),
            expected.0,
            expected.1
        ));
    }
    let golden = golden_path(file);
    if update_mode() {
        write_png(&golden, shot)?;
        return Ok(format!(" (golden written: {})", golden.display()));
    }
    let (width, height, pixels) = read_png(&golden)
        .map_err(|e| format!("{e}; run with P2PASS_UPDATE_SNAPSHOTS=1 to create the golden"))?;
    let result = if (width, height) != (shot.width(), shot.height()) {
        Err(format!(
            "golden is {width}x{height}, snapshot is {}x{}",
            shot.width(),
            shot.height()
        ))
    } else {
        let (golden_px, _) = pixels.as_chunks::<4>();
        let (shot_px, _) = shot.as_bytes().as_chunks::<4>();
        let total = golden_px.len();
        let matching = golden_px
            .iter()
            .zip(shot_px)
            .filter(|(a, b)| {
                a.iter()
                    .zip(b.iter())
                    .all(|(x, y)| x.abs_diff(*y) <= CHANNEL_TOLERANCE)
            })
            .count();
        if matching * 1000 >= total * MIN_MATCH_PER_MILLE {
            return Ok(String::new());
        }
        Err(format!(
            "{} of {total} pixels differ by more than {CHANNEL_TOLERANCE} per channel",
            total - matching
        ))
    };
    let actual = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("snapshots")
        .join(format!("{file}.png"));
    write_png(&actual, shot)?;
    result.map_err(|e| format!("{e}; drawn: {}", actual.display()))
}

fn write_png(path: &Path, shot: &SharedPixelBuffer<Rgba8Pixel>) -> Result<(), String> {
    let fail = |e: &dyn std::fmt::Display| format!("write {}: {e}", path.display());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| fail(&e))?;
    }
    let file = File::create(path).map_err(|e| fail(&e))?;
    let mut encoder = png::Encoder::new(BufWriter::new(file), shot.width(), shot.height());
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| fail(&e))?;
    writer
        .write_image_data(shot.as_bytes())
        .map_err(|e| fail(&e))?;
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
