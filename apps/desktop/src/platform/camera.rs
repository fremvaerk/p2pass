//! The camera of the join sheet's "Scan QR" (Task 10; spec §8: "join (scan QR via camera …)"):
//! AVFoundation through nokhwa, and the macOS camera permission. Nothing here knows about the
//! controller: the bridge wires a [`Scanner`] to the window and the controller (R107).
//!
//! Threads (R108). A scanner has one worker thread, `p2pass-camera`. It opens the camera
//! (nokhwa's AVFoundation objects never leave that thread), reads the frames, makes a preview of
//! each (RGB, scaled down, mirrored as a mirror shows the user) and reads the luma of about 10
//! frames a second for an invite code (`qr::decode`). Both callbacks run on that thread. The first
//! invite code goes to `on_code`, and the worker decodes no more frames; a QR code with other text
//! is ignored, and the scan goes on.
//!
//! Stop (R109). `stop()` and `Drop` close a gate that every callback passes under a lock: when
//! either returns, no callback runs any more. Then they wait at most [`STOP_WAIT`] for the worker
//! to stop the camera and end. nokhwa's frame read has no timeout: a camera that sends no more
//! frames keeps the worker in it, the wait ends at the bound, and the worker stops the camera
//! when the read returns. A camera frame comes every 33 ms or so, so the wait is about one frame:
//! call `stop()` off the UI thread all the same (the bridge does).
//!
//! The code is a secret (R111): it goes to `on_code` in a `Zeroizing` string, and nothing here
//! logs it or puts it in an error. The frames show the QR code: their buffers are not wiped (Slint
//! and nokhwa own them).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use image::{GrayImage, Luma};
use nokhwa::Camera;
use nokhwa::pixel_format::RgbFormat;
use nokhwa::utils::{
    ApiBackend, CameraFormat, CameraIndex, FrameFormat, RequestedFormat, RequestedFormatType,
};
use nokhwa_bindings_macos::{AVAuthorizationStatus, AVCaptureDevice};
use slint::{Rgb8Pixel, SharedPixelBuffer};
use zeroize::Zeroizing;

/// The camera format the scanner asks for (the brief: "1280×720 or the nearest").
const WANTED: (u32, u32, u32) = (1280, 720, 30);
/// The luma of one frame in this time goes to `qr::decode` (about 10 a second).
const DECODE_EVERY: Duration = Duration::from_millis(100);
/// The widest preview: a frame wider than this is scaled down by a whole factor.
const PREVIEW_WIDTH: usize = 640;
/// How long `start` waits for the camera to run.
const START_WAIT: Duration = Duration::from_secs(10);
/// How long `stop` waits for the worker to stop the camera (about 15 frames).
pub const STOP_WAIT: Duration = Duration::from_millis(500);
/// The pause after a failed frame read, before the next one.
const READ_RETRY: Duration = Duration::from_millis(100);

/// The camera permission of the app (`AVCaptureDevice authorizationStatusForMediaType:`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CameraAccess {
    /// macOS has not asked the user yet: [`request_access`] shows its prompt.
    NotDetermined,
    /// The user turned it off (System Settings → Privacy & Security → Camera).
    Denied,
    /// A policy (parental controls, a profile) does not allow it.
    Restricted,
    Authorized,
}

/// Why a scanner did not start. It holds no OS or nokhwa text (R85, R110).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StartError {
    /// The camera permission is not given.
    Denied,
    /// macOS lists no camera.
    NoCamera,
    /// Any other failure: the camera could not open or start.
    Failed,
}

/// The camera permission now. A quick read; any thread.
pub fn access() -> CameraAccess {
    match nokhwa_bindings_macos::current_authorization_status() {
        AVAuthorizationStatus::NotDetermined => CameraAccess::NotDetermined,
        AVAuthorizationStatus::Denied => CameraAccess::Denied,
        AVAuthorizationStatus::Restricted => CameraAccess::Restricted,
        AVAuthorizationStatus::Authorized => CameraAccess::Authorized,
    }
}

/// Shows the macOS camera prompt (`requestAccessForMediaType:completionHandler:`); `done(granted)`
/// runs once, on a queue of macOS. The bundle needs `NSCameraUsageDescription` (Info.plist).
pub fn request_access(done: impl FnOnce(bool) + Send + 'static) {
    let done = Mutex::new(Some(done));
    nokhwa_bindings_macos::request_permission_with_callback(move |granted| {
        if let Some(done) = lock(&done).take() {
            done(granted);
        }
    });
}

/// A running camera scan. Dropping it stops it, as [`Scanner::stop`] does.
pub struct Scanner {
    gate: Arc<Gate>,
    /// Disconnects when the worker ends (the camera is stopped then).
    ended: mpsc::Receiver<()>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Scanner {
    /// Opens the first camera at the format nearest 1280 × 720 and starts it; returns once it
    /// runs, or why it could not (it waits for the camera, at most [`START_WAIT`]: call it off the
    /// UI thread). From then on, on the worker thread: each frame's preview to `on_frame`, and the
    /// first invite code to `on_code`.
    pub fn start(
        on_frame: impl Fn(SharedPixelBuffer<Rgb8Pixel>) + Send + 'static,
        on_code: impl FnOnce(Zeroizing<String>) + Send + 'static,
    ) -> Result<Scanner, StartError> {
        let gate = Arc::new(Gate::default());
        let (opened_tx, opened) = mpsc::sync_channel(1);
        let (ended_tx, ended) = mpsc::channel::<()>();
        let worker = thread::Builder::new()
            .name("p2pass-camera".into())
            .spawn({
                let gate = Arc::clone(&gate);
                move || {
                    // Dropped last, when the thread ends: `stop` waits for that.
                    let _ended = ended_tx;
                    let camera = match open() {
                        Ok(camera) => camera,
                        Err(e) => {
                            let _ = opened_tx.send(Err(e));
                            return;
                        }
                    };
                    let _ = opened_tx.send(Ok(()));
                    run(camera, &gate, Frames::new(on_frame, on_code, DECODE_EVERY));
                }
            })
            .map_err(|_| StartError::Failed)?;
        let scanner = Scanner {
            gate,
            ended,
            worker: Some(worker),
        };
        // On an error the scanner drops: the worker has ended, or ends at the closed gate.
        match opened.recv_timeout(START_WAIT) {
            Ok(Ok(())) => Ok(scanner),
            Ok(Err(e)) => Err(e),
            // No answer in time, or the worker panicked.
            Err(_) => Err(StartError::Failed),
        }
    }

    /// Stops the scan: no callback runs once this returns; the camera stops within about one
    /// frame (at most [`STOP_WAIT`] is waited for it).
    pub fn stop(mut self) {
        self.end();
    }

    fn end(&mut self) {
        self.gate.close();
        let Some(worker) = self.worker.take() else {
            return;
        };
        match self.ended.recv_timeout(STOP_WAIT) {
            // The worker has stopped the camera and returns now.
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = worker.join();
            }
            // It waits in a frame read: it stops the camera when the read returns.
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        self.end();
    }
}

/// The camera at `CameraIndex::Index(0)` (the first that AVFoundation lists), running.
fn open() -> Result<Camera, StartError> {
    if access() != CameraAccess::Authorized {
        return Err(StartError::Denied);
    }
    let cameras = nokhwa::query(ApiBackend::AVFoundation).map_err(|_| StartError::Failed)?;
    if cameras.is_empty() {
        return Err(StartError::NoCamera);
    }
    let index = CameraIndex::Index(0);
    // nokhwa's own `Closest` request fails when the camera has no format of exactly the wanted
    // size, and its format list of a `Camera` filters the wrong way: the device's list is read here.
    let formats = AVCaptureDevice::new(&index)
        .and_then(|device| device.supported_formats())
        .map_err(|_| StartError::Failed)?;
    let format = nearest_format(&formats).ok_or(StartError::Failed)?;
    let request = RequestedFormat::new::<RgbFormat>(RequestedFormatType::Exact(format));
    let mut camera = Camera::with_backend(index, request, ApiBackend::AVFoundation)
        .map_err(|_| StartError::Failed)?;
    camera.open_stream().map_err(|_| StartError::Failed)?;
    Ok(camera)
}

/// The worker's loop: each frame to `frames` until the gate closes, then the camera stops (its
/// drop stops the stream).
fn run<F, C>(mut camera: Camera, gate: &Gate, mut frames: Frames<F, C>)
where
    F: Fn(SharedPixelBuffer<Rgb8Pixel>),
    C: FnOnce(Zeroizing<String>),
{
    while !gate.is_closed() {
        let buffer = match camera.frame() {
            Ok(buffer) => buffer,
            Err(_) => {
                thread::sleep(READ_RETRY);
                continue;
            }
        };
        let size = buffer.resolution();
        let Some(frame) = Yuyv::new(
            buffer.buffer(),
            size.width() as usize,
            size.height() as usize,
        ) else {
            continue;
        };
        if !frames.frame(gate, &frame) {
            break;
        }
    }
    let _ = camera.stop_stream();
}

/// The YUYV format nearest the wanted size (the distance of the sizes), then the frame rate
/// nearest 30. nokhwa calls every 8-bit YCbCr format of AVFoundation YUYV, and the output asks for
/// `yuvs`, which AVFoundation converts to.
fn nearest_format(formats: &[CameraFormat]) -> Option<CameraFormat> {
    let (width, height, rate) = WANTED;
    formats
        .iter()
        .filter(|f| f.format() == FrameFormat::YUYV)
        .min_by_key(|f| {
            let dx = i64::from(f.width()) - i64::from(width);
            let dy = i64::from(f.height()) - i64::from(height);
            (
                dx * dx + dy * dy,
                (i64::from(f.frame_rate()) - i64::from(rate)).abs(),
            )
        })
        .copied()
}

/// What the worker does with each frame (R108): the preview to `on_frame`, and, at most once per
/// `decode_every` and until the first invite code, the luma to `qr::decode`.
struct Frames<F, C> {
    on_frame: F,
    on_code: Option<C>,
    decode_every: Duration,
    last_decode: Option<Instant>,
}

impl<F, C> Frames<F, C>
where
    F: Fn(SharedPixelBuffer<Rgb8Pixel>),
    C: FnOnce(Zeroizing<String>),
{
    fn new(on_frame: F, on_code: C, decode_every: Duration) -> Self {
        Frames {
            on_frame,
            on_code: Some(on_code),
            decode_every,
            last_decode: None,
        }
    }

    /// One frame. False once the gate is closed: the worker then ends.
    fn frame(&mut self, gate: &Gate, frame: &Yuyv<'_>) -> bool {
        let preview = frame.preview();
        if !gate.pass(|| (self.on_frame)(preview)) {
            return false;
        }
        let due = self
            .last_decode
            .is_none_or(|last| last.elapsed() >= self.decode_every);
        if self.on_code.is_none() || !due {
            return true;
        }
        self.last_decode = Some(Instant::now());
        let Some(code) = crate::qr::decode(&frame.luma()).map(Zeroizing::new) else {
            return true;
        };
        // The first code wins: no frame is decoded after it.
        let Some(on_code) = self.on_code.take() else {
            return true;
        };
        gate.pass(|| on_code(code))
    }
}

/// The callbacks pass it under its lock; `close` waits for a callback that runs, and after it no
/// callback runs (R109).
#[derive(Default)]
struct Gate(Mutex<bool>);

impl Gate {
    /// Runs `f` unless the gate is closed; false when it is.
    fn pass(&self, f: impl FnOnce()) -> bool {
        let closed = lock(&self.0);
        if *closed {
            return false;
        }
        f();
        true
    }

    fn close(&self) {
        *lock(&self.0) = true;
    }

    fn is_closed(&self) -> bool {
        *lock(&self.0)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One frame in `yuvs` order (Y0 Cb Y1 Cr for each two pixels), as nokhwa's AVFoundation output
/// gives it: `stride` bytes a row, the length over the height (CoreVideo can pad the rows).
struct Yuyv<'a> {
    data: &'a [u8],
    width: usize,
    height: usize,
    stride: usize,
}

impl<'a> Yuyv<'a> {
    /// `None` for a size that the data does not hold, or an odd width.
    fn new(data: &'a [u8], width: usize, height: usize) -> Option<Self> {
        if width < 2 || !width.is_multiple_of(2) || height == 0 {
            return None;
        }
        let stride = data.len() / height;
        (stride >= width * 2).then_some(Yuyv {
            data,
            width,
            height,
            stride,
        })
    }

    /// The Y channel: what `qr::decode` reads (not mirrored).
    fn luma(&self) -> GrayImage {
        GrayImage::from_fn(self.width as u32, self.height as u32, |x, y| {
            Luma([self.data[y as usize * self.stride + 2 * x as usize]])
        })
    }

    /// The preview: RGB (BT.601, video range), scaled down by a whole factor to at most
    /// `PREVIEW_WIDTH` pixels wide, and mirrored left to right.
    fn preview(&self) -> SharedPixelBuffer<Rgb8Pixel> {
        let step = (self.width / PREVIEW_WIDTH).max(1);
        let (width, height) = (self.width / step, self.height / step);
        let mut buffer = SharedPixelBuffer::<Rgb8Pixel>::new(width as u32, height as u32);
        for (i, pixel) in buffer.make_mut_slice().iter_mut().enumerate() {
            let x = (width - 1 - i % width) * step;
            let row = &self.data[(i / width) * step * self.stride..];
            // The two pixels of a pair share Cb and Cr.
            let pair = 2 * (x & !1);
            *pixel = rgb(row[2 * x], row[pair + 1], row[pair + 3]);
        }
        buffer
    }
}

/// BT.601 video range (Y 16–235, Cb and Cr 16–240) to RGB, in integers.
fn rgb(y: u8, cb: u8, cr: u8) -> Rgb8Pixel {
    let c = 298 * (i32::from(y) - 16);
    let d = i32::from(cb) - 128;
    let e = i32::from(cr) - 128;
    let channel = |v: i32| ((v + 128) >> 8).clamp(0, 255) as u8;
    Rgb8Pixel {
        r: channel(c + 409 * e),
        g: channel(c - 100 * d - 208 * e),
        b: channel(c + 516 * d),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nokhwa::utils::Resolution;
    use std::cell::RefCell;

    /// A YUYV frame of `width` × `height` with `luma(x, y)` and no colour, each row padded by
    /// `pad` bytes.
    fn gray_frame(
        width: usize,
        height: usize,
        pad: usize,
        luma: impl Fn(usize, usize) -> u8,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        for y in 0..height {
            for x in 0..width {
                data.extend([luma(x, y), 128]);
            }
            data.extend(std::iter::repeat_n(0, pad));
        }
        data
    }

    /// The luma is the Y bytes, in place (padding skipped); the preview is RGB, mirrored, and
    /// video-range black and white map to 0 and 255.
    #[test]
    fn yuyv_gives_luma_and_a_mirrored_preview() {
        // Two pixels a row: black then white; a row padding of 4 bytes.
        let data = gray_frame(2, 3, 4, |x, _| if x == 0 { 16 } else { 235 });
        let frame = Yuyv::new(&data, 2, 3).expect("a frame");
        let luma = frame.luma();
        assert_eq!((luma.width(), luma.height()), (2, 3));
        assert_eq!(luma.get_pixel(0, 2).0, [16]);
        assert_eq!(luma.get_pixel(1, 2).0, [235]);
        let preview = frame.preview();
        assert_eq!((preview.width(), preview.height()), (2, 3));
        let px = preview.as_slice();
        // Mirrored: the white pixel comes first.
        assert_eq!((px[0].r, px[0].g, px[0].b), (255, 255, 255));
        assert_eq!((px[1].r, px[1].g, px[1].b), (0, 0, 0));
        // Colour: Cr high is red, Cb high is blue.
        assert!(rgb(81, 90, 240).r > 200 && rgb(81, 90, 240).b < 60);
        assert!(rgb(41, 240, 110).b > 200 && rgb(41, 240, 110).r < 60);
        // A size that the data does not hold, or an odd width, is no frame.
        // (The padded rows hold 8 bytes: 4 pixels fit, 6 do not.)
        assert!(Yuyv::new(&data, 4, 3).is_some());
        assert!(Yuyv::new(&data, 6, 3).is_none());
        assert!(Yuyv::new(&data, 3, 1).is_none());
    }

    /// A 1280-pixel-wide frame gives a 640-pixel preview; the pixels are taken, mirrored, at every
    /// second column and row.
    #[test]
    fn wide_frames_give_a_smaller_preview() {
        let data = gray_frame(1280, 4, 0, |x, _| if x < 640 { 16 } else { 235 });
        let preview = Yuyv::new(&data, 1280, 4).expect("a frame").preview();
        assert_eq!((preview.width(), preview.height()), (640, 2));
        let px = preview.as_slice();
        // Column 0 of the preview is column 1278 of the frame (white), column 639 is column 0.
        assert_eq!((px[0].r, px[639].r), (255, 0));
    }

    fn format(width: u32, height: u32, format: FrameFormat, rate: u32) -> CameraFormat {
        CameraFormat::new(Resolution::new(width, height), format, rate)
    }

    /// 1280 × 720 YUYV at the rate nearest 30; without that size, the nearest size.
    #[test]
    fn the_format_nearest_1280_by_720() {
        let formats = [
            format(640, 480, FrameFormat::YUYV, 30),
            format(1280, 720, FrameFormat::MJPEG, 30),
            format(1280, 720, FrameFormat::YUYV, 15),
            format(1280, 720, FrameFormat::YUYV, 29),
            format(1920, 1080, FrameFormat::YUYV, 30),
        ];
        assert_eq!(nearest_format(&formats), Some(formats[3]));
        assert_eq!(nearest_format(&formats[4..]), Some(formats[4]));
        assert_eq!(nearest_format(&formats[1..2]), None, "no YUYV format");
    }

    /// A gray YUYV frame of 640 × 480 with `code`'s QR code (`qr::pixels`, 8 px modules) at the
    /// top left; no code for `None`.
    fn code_frame(code: Option<&str>) -> Vec<u8> {
        let qr = code.map(|code| crate::qr::pixels(code).expect("a QR code"));
        gray_frame(640, 480, 0, |x, y| match &qr {
            Some(qr) if x < qr.width() as usize && y < qr.height() as usize => {
                // The QR image is black on white; video range.
                if qr.as_slice()[y * qr.width() as usize + x].r < 128 {
                    16
                } else {
                    235
                }
            }
            _ => 128,
        })
    }

    /// R108: every frame's preview goes to `on_frame`; a QR code with other text is ignored and
    /// the scan goes on; the first invite code goes to `on_code`, and then no frame is decoded any
    /// more (`on_code` is gone: a later invite code is not read). Once the gate is closed, a frame
    /// calls nothing.
    #[test]
    fn the_first_invite_code_wins() {
        let frames_seen = RefCell::new(0);
        let codes = RefCell::new(Vec::new());
        let gate = Gate::default();
        let mut frames = Frames::new(
            |_| *frames_seen.borrow_mut() += 1,
            |code: Zeroizing<String>| codes.borrow_mut().push(code.to_string()),
            Duration::ZERO,
        );
        let first = "P2PASS1:FIRSTCODE234567";
        for (n, code) in [None, Some("HTTPS://EXAMPLE.COM/JOIN"), Some(first)]
            .into_iter()
            .enumerate()
        {
            let data = code_frame(code);
            assert!(frames.frame(&gate, &Yuyv::new(&data, 640, 480).expect("a frame")));
            assert_eq!(frames.on_code.is_none(), n == 2, "after frame {n}");
        }
        assert_eq!(*codes.borrow(), [first]);
        let second = code_frame(Some("P2PASS1:SECOND"));
        assert!(frames.frame(&gate, &Yuyv::new(&second, 640, 480).expect("a frame")));
        assert_eq!(*frames_seen.borrow(), 4);
        assert_eq!(*codes.borrow(), [first], "one code per scan");

        gate.close();
        let data = code_frame(None);
        assert!(!frames.frame(&gate, &Yuyv::new(&data, 640, 480).expect("a frame")));
        assert_eq!(
            *frames_seen.borrow(),
            4,
            "no callback after the gate closed"
        );
    }

    /// R109: a closed gate runs nothing, also a code found while it closed.
    #[test]
    fn a_closed_gate_runs_nothing() {
        let gate = Gate::default();
        let ran = RefCell::new(0);
        assert!(gate.pass(|| *ran.borrow_mut() += 1));
        gate.close();
        assert!(gate.is_closed());
        assert!(!gate.pass(|| *ran.borrow_mut() += 1));
        assert_eq!(*ran.borrow(), 1);
    }

    /// Decodes are at most once per `decode_every`; previews are not limited.
    #[test]
    fn decodes_are_rate_limited() {
        let gate = Gate::default();
        let codes = RefCell::new(0);
        let mut frames = Frames::new(
            |_| {},
            |_| *codes.borrow_mut() += 1,
            Duration::from_secs(3600),
        );
        let blank = code_frame(None);
        let coded = code_frame(Some("P2PASS1:RATECODE"));
        // The first frame is decoded (no code in it); the coded one comes within the hour.
        assert!(frames.frame(&gate, &Yuyv::new(&blank, 640, 480).expect("a frame")));
        assert!(frames.frame(&gate, &Yuyv::new(&coded, 640, 480).expect("a frame")));
        assert_eq!(*codes.borrow(), 0);
    }
}
