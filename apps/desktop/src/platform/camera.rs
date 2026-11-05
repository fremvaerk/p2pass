//! The camera of the join sheet's "Scan QR" (Task 10; spec §8: "join (scan QR via camera …)"):
//! AVFoundation directly (R114, objc2-av-foundation), and the macOS camera permission. Nothing
//! here knows about the controller: the bridge wires a [`Scanner`] to the window and the
//! controller (R107).
//!
//! Capture. The system's default camera (`defaultDeviceWithMediaType:` video), the 1280 × 720
//! session preset when the session can use it (else its default), BGRA frames to a delegate
//! ([`FrameDelegate`], the app's one Objective-C class) on a serial dispatch queue; AVFoundation
//! drops a frame that comes while the delegate is busy (`alwaysDiscardsLateVideoFrames`). No
//! `lockForConfiguration`.
//!
//! Threads (R108). A scanner has an owner thread, `p2pass-camera`: it builds the session, starts
//! it, waits for the stop and stops it; the AVFoundation objects never leave it. The frames come on
//! the delegate's queue: each one gives a preview (RGB, scaled down, mirrored as a mirror shows the
//! user) to `on_frame`; about 10 frames a second go to `qr::decode` until the first invite code,
//! which goes to `on_code` once (then no frame is decoded). A QR code with other text is ignored.
//! The delegate body runs in an autorelease pool, and a panic in it is caught there: no unwind
//! crosses into Objective-C.
//!
//! Start and end (R115). `start` reports success only when the first frame has come, within
//! [`TIMING`]'s start wait; else the camera did not start. After that, `on_end` runs once, through
//! the gate, when the capture ends without a stop: a runtime error or an interruption of the
//! session (its notifications), a panic caught in the delegate, or no frame for the stall time.
//! No callback runs after it.
//!
//! Stop (R109). `stop()` and `Drop` signal the owner thread and wait for it: it calls `stopRunning`,
//! then runs an empty block synchronously on the delegate queue (every frame already queued has
//! been handled then), and closes the gate that every callback passes. When either returns, no
//! callback runs any more, and a stop fires no `on_end`. They wait for the camera: call them off
//! the UI thread (the bridge does).
//!
//! The code is a secret (R111): it goes to `on_code` in a `Zeroizing` string, and nothing here
//! logs it or puts it in an error. The frames show the QR code: their buffers are not wiped (Slint
//! and CoreVideo own them).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchQueueAttr, DispatchRetained};
use image::{GrayImage, Luma};
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyObject, Bool, NSObjectProtocol, ProtocolObject};
use objc2::{AnyThread, DefinedClass, define_class, msg_send};
use objc2_av_foundation::{
    AVAuthorizationStatus, AVCaptureConnection, AVCaptureDevice, AVCaptureDeviceInput,
    AVCaptureOutput, AVCaptureSession, AVCaptureSessionPreset1280x720,
    AVCaptureSessionRuntimeErrorNotification, AVCaptureSessionWasInterruptedNotification,
    AVCaptureVideoDataOutput, AVCaptureVideoDataOutputSampleBufferDelegate, AVMediaTypeVideo,
};
use objc2_core_media::CMSampleBuffer;
use objc2_core_video::{
    CVPixelBuffer, CVPixelBufferGetBaseAddress, CVPixelBufferGetBytesPerRow,
    CVPixelBufferGetDataSize, CVPixelBufferGetHeight, CVPixelBufferGetPixelFormatType,
    CVPixelBufferGetWidth, CVPixelBufferLockBaseAddress, CVPixelBufferLockFlags,
    CVPixelBufferUnlockBaseAddress, kCVPixelBufferPixelFormatTypeKey, kCVPixelFormatType_32BGRA,
    kCVReturnSuccess,
};
use objc2_foundation::{
    NSDictionary, NSNotification, NSNotificationCenter, NSNumber, NSObject, NSString,
};
use slint::{Rgb8Pixel, SharedPixelBuffer};
use zeroize::Zeroizing;

/// The luma of one frame in this time goes to `qr::decode` (about 10 a second).
const DECODE_EVERY: Duration = Duration::from_millis(100);
/// The widest preview: a frame wider than this is scaled down by a whole factor.
const PREVIEW_WIDTH: usize = 640;
/// The label of the delegate's serial queue.
const QUEUE_LABEL: &str = "dk.fremvaerk.p2pass.camera";

/// The waits of a scanner (R115).
#[derive(Clone, Copy)]
struct Timing {
    /// How long `start` waits for the first frame.
    start_wait: Duration,
    /// After the first frame, no frame for this long ends the capture.
    stall: Duration,
    /// How often the owner thread looks at the time of the last frame.
    tick: Duration,
}

const TIMING: Timing = Timing {
    start_wait: Duration::from_secs(10),
    stall: Duration::from_secs(3),
    tick: Duration::from_millis(100),
};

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

/// Why a scanner did not start. It holds no OS text (R85, R110).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StartError {
    /// The camera permission is not given.
    Denied,
    /// macOS has no default camera.
    NoCamera,
    /// Any other failure: the camera could not open or start.
    Failed,
}

/// The camera permission now. A quick read; any thread.
pub fn access() -> CameraAccess {
    // SAFETY: a constant of AVFoundation, read only.
    let Some(video) = (unsafe { AVMediaTypeVideo }) else {
        return CameraAccess::Restricted;
    };
    // SAFETY: a class method with a valid media type; it reads the permission only.
    match unsafe { AVCaptureDevice::authorizationStatusForMediaType(video) } {
        AVAuthorizationStatus::NotDetermined => CameraAccess::NotDetermined,
        AVAuthorizationStatus::Authorized => CameraAccess::Authorized,
        AVAuthorizationStatus::Denied => CameraAccess::Denied,
        _ => CameraAccess::Restricted,
    }
}

/// Shows the macOS camera prompt (`requestAccessForMediaType:completionHandler:`); `done(granted)`
/// runs once, on a queue of macOS. The bundle needs `NSCameraUsageDescription` (Info.plist).
pub fn request_access(done: impl FnOnce(bool) + Send + 'static) {
    // SAFETY: a constant of AVFoundation, read only.
    let Some(video) = (unsafe { AVMediaTypeVideo }) else {
        done(false);
        return;
    };
    let done = Mutex::new(Some(done));
    let block = RcBlock::new(move |granted: Bool| {
        if let Some(done) = lock(&done).take() {
            done(granted.as_bool());
        }
    });
    // SAFETY: a valid media type; AVFoundation copies the block, which may run on any thread (it
    // only takes `done` out of its mutex and calls it).
    unsafe { AVCaptureDevice::requestAccessForMediaType_completionHandler(video, &block) };
}

/// A running camera scan. Dropping it stops it, as [`Scanner::stop`] does.
pub struct Scanner {
    /// Its drop ends the owner thread's wait: the camera then stops.
    stop: Option<mpsc::Sender<()>>,
    owner: Option<thread::JoinHandle<()>>,
    shared: Arc<Shared>,
}

impl Scanner {
    /// Opens the default camera and starts it; returns once its first frame came, or why it
    /// could not start (it waits for the camera: call it off the UI thread). From then on, on the
    /// delegate's queue: each frame's preview to `on_frame`, and the first invite code to
    /// `on_code`; `on_end` once if the capture ends without a stop (R115).
    pub fn start(
        on_frame: impl Fn(SharedPixelBuffer<Rgb8Pixel>) + Send + 'static,
        on_code: impl FnOnce(Zeroizing<String>) + Send + 'static,
        on_end: impl FnOnce() + Send + 'static,
    ) -> Result<Scanner, StartError> {
        Self::start_with(AvSession::open, on_frame, on_code, on_end, TIMING)
    }

    /// `start` with the session that `open` builds on the owner thread (the tests give a fake),
    /// and `timing`.
    fn start_with<S: Session>(
        open: impl FnOnce(&Arc<Shared>) -> Result<S, StartError> + Send + 'static,
        on_frame: impl Fn(SharedPixelBuffer<Rgb8Pixel>) + Send + 'static,
        on_code: impl FnOnce(Zeroizing<String>) + Send + 'static,
        on_end: impl FnOnce() + Send + 'static,
        timing: Timing,
    ) -> Result<Scanner, StartError> {
        let shared = Arc::new(Shared::new(
            Box::new(on_frame),
            Box::new(on_code),
            Box::new(on_end),
        ));
        let (stop, stopped) = mpsc::channel();
        let (opened_tx, opened) = mpsc::sync_channel(1);
        let owner = thread::Builder::new()
            .name("p2pass-camera".into())
            .spawn({
                let shared = Arc::clone(&shared);
                move || own(open, &shared, &stopped, &opened_tx, timing)
            })
            .map_err(|_| StartError::Failed)?;
        let scanner = Scanner {
            stop: Some(stop),
            owner: Some(owner),
            shared,
        };
        // On an error the scanner drops here: the owner thread has ended, or ends at once.
        match opened.recv() {
            Ok(Ok(())) => Ok(scanner),
            Ok(Err(e)) => Err(e),
            // The owner thread panicked.
            Err(_) => Err(StartError::Failed),
        }
    }

    /// Stops the scan (R109): when this returns, the camera has stopped, every frame it had queued
    /// has been handled, and no callback runs any more.
    pub fn stop(mut self) {
        self.end();
    }

    fn end(&mut self) {
        // A stop is no end of the capture: `on_end` does not run from here on.
        self.shared.stopping.store(true, Ordering::SeqCst);
        drop(self.stop.take());
        if let Some(owner) = self.owner.take() {
            let _ = owner.join();
        }
        self.shared.gate.close();
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        self.end();
    }
}

/// The owner thread: opens the session and starts it, says whether its first frame came in time
/// (`opened`, R115), then until the stop (a message, or the scanner's drop) ends the capture when
/// no frame comes for the stall time; at the stop it stops the session, and the gate closes.
fn own<S: Session>(
    open: impl FnOnce(&Arc<Shared>) -> Result<S, StartError>,
    shared: &Arc<Shared>,
    stopped: &mpsc::Receiver<()>,
    opened: &mpsc::SyncSender<Result<(), StartError>>,
    timing: Timing,
) {
    let mut session = match open(shared) {
        Ok(session) => session,
        Err(e) => {
            shared.gate.close();
            let _ = opened.send(Err(e));
            return;
        }
    };
    if !(session.start() && first_frame(shared, stopped, timing)) {
        shared.stopping.store(true, Ordering::SeqCst);
        session.stop();
        shared.gate.close();
        let _ = opened.send(Err(StartError::Failed));
        return;
    }
    let _ = opened.send(Ok(()));
    // Until a stop, or the scanner's drop.
    while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(timing.tick) {
        if shared.stalled(timing.stall) {
            shared.end();
        }
    }
    shared.stopping.store(true, Ordering::SeqCst);
    session.stop();
    shared.gate.close();
}

/// Waits at most the start wait for the first frame; false when none came, or the capture ended.
fn first_frame(shared: &Shared, stopped: &mpsc::Receiver<()>, timing: Timing) -> bool {
    let deadline = Instant::now() + timing.start_wait;
    loop {
        if shared.ended() {
            return false;
        }
        if lock(&shared.last_frame).is_some() {
            return true;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        if !matches!(
            stopped.recv_timeout(left.min(timing.tick)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            return false;
        }
    }
}

/// What the owner thread drives: the AVFoundation session in the app, a fake in the tests.
trait Session {
    /// Starts the capture; false when it does not run.
    fn start(&mut self) -> bool;
    /// Stops the capture and handles every frame it had queued; no frame comes after it.
    fn stop(&mut self);
}

/// The capture session of the default camera, its output, the delegate's queue and the observers
/// of the session's runtime errors and interruptions. It lives on the owner thread.
struct AvSession {
    session: Retained<AVCaptureSession>,
    output: Retained<AVCaptureVideoDataOutput>,
    queue: DispatchRetained<DispatchQueue>,
    _delegate: Retained<FrameDelegate>,
    observers: Vec<Retained<ProtocolObject<dyn NSObjectProtocol>>>,
    /// `stop` ran (it runs once; a drop without it, after a panic on the owner thread, stops).
    stopped: bool,
}

impl AvSession {
    /// The session of the default camera at 1280 × 720 (or the session's default), BGRA frames to
    /// a [`FrameDelegate`] of `shared`. Not started.
    fn open(shared: &Arc<Shared>) -> Result<AvSession, StartError> {
        if access() != CameraAccess::Authorized {
            return Err(StartError::Denied);
        }
        autoreleasepool(|_| {
            // SAFETY: AVFoundation's constants and class methods, called with valid arguments; the
            // session is configured between `beginConfiguration` and `commitConfiguration`, and an
            // input or output is added only when `canAdd…` allows it (no Objective-C exception).
            unsafe {
                let video = AVMediaTypeVideo.ok_or(StartError::Failed)?;
                let device = AVCaptureDevice::defaultDeviceWithMediaType(video)
                    .ok_or(StartError::NoCamera)?;
                let input = AVCaptureDeviceInput::deviceInputWithDevice_error(&device)
                    .map_err(|_| StartError::Failed)?;
                let session = AVCaptureSession::new();
                session.beginConfiguration();
                let (output, queue, delegate) = video_output(shared);
                let added = session.canAddInput(&input) && session.canAddOutput(&output);
                if added {
                    session.addInput(&input);
                    session.addOutput(&output);
                    // R120 (N1): the session decides on its inputs and outputs: after they are
                    // added, in the same configuration; else the session's default stays.
                    if session.canSetSessionPreset(AVCaptureSessionPreset1280x720) {
                        session.setSessionPreset(AVCaptureSessionPreset1280x720);
                    }
                }
                session.commitConfiguration();
                if !added {
                    return Err(StartError::Failed);
                }
                // R115: a runtime error or an interruption ends the capture. The block runs on the
                // thread that posts the notification.
                let center = NSNotificationCenter::defaultCenter();
                let observers = [
                    AVCaptureSessionRuntimeErrorNotification,
                    AVCaptureSessionWasInterruptedNotification,
                ]
                .into_iter()
                .map(|name| {
                    let shared = Arc::clone(shared);
                    let block = RcBlock::new(move |_: NonNull<NSNotification>| {
                        shared.guarded(|| shared.end());
                    });
                    center.addObserverForName_object_queue_usingBlock(
                        Some(name),
                        Some(&session),
                        None,
                        &block,
                    )
                })
                .collect();
                Ok(AvSession {
                    session,
                    output,
                    queue,
                    _delegate: delegate,
                    observers,
                    stopped: false,
                })
            }
        })
    }
}

/// The video output: BGRA frames, late ones dropped, to a [`FrameDelegate`] of `shared` on a
/// serial queue. It needs no camera.
fn video_output(
    shared: &Arc<Shared>,
) -> (
    Retained<AVCaptureVideoDataOutput>,
    DispatchRetained<DispatchQueue>,
    Retained<FrameDelegate>,
) {
    // SAFETY: a new output, configured with a pixel format that it supports, and a serial queue
    // for its delegate, as the method requires.
    unsafe {
        let output = AVCaptureVideoDataOutput::new();
        let format = NSNumber::new_u32(kCVPixelFormatType_32BGRA);
        let key: &NSString = kCVPixelBufferPixelFormatTypeKey.as_ref();
        let settings = NSDictionary::<NSString, AnyObject>::from_slices(&[key], &[format.as_ref()]);
        output.setVideoSettings(Some(&settings));
        output.setAlwaysDiscardsLateVideoFrames(true);
        let queue = DispatchQueue::new(QUEUE_LABEL, DispatchQueueAttr::SERIAL);
        let delegate = FrameDelegate::new(Arc::clone(shared));
        output.setSampleBufferDelegate_queue(
            Some(ProtocolObject::from_ref(&*delegate)),
            Some(&queue),
        );
        (output, queue, delegate)
    }
}

impl Session for AvSession {
    fn start(&mut self) -> bool {
        autoreleasepool(|_| {
            // SAFETY: a configured session; `startRunning` blocks until it runs or fails.
            unsafe {
                self.session.startRunning();
                self.session.isRunning()
            }
        })
    }

    fn stop(&mut self) {
        if std::mem::replace(&mut self.stopped, true) {
            return;
        }
        autoreleasepool(|_| {
            // SAFETY: `stopRunning` is synchronous: no frame is queued after it returns.
            unsafe { self.session.stopRunning() };
            // Every frame queued before it is handled when this empty block has run.
            self.queue.exec_sync(|| {});
            // SAFETY: no delegate and no queue, as the method allows; the observers of `open`.
            unsafe {
                self.output.setSampleBufferDelegate_queue(None, None);
                let center = NSNotificationCenter::defaultCenter();
                for observer in self.observers.drain(..) {
                    center.removeObserver(observer.as_ref());
                }
            }
        });
    }
}

impl Drop for AvSession {
    fn drop(&mut self) {
        self.stop();
    }
}

define_class!(
    // SAFETY: `NSObject` has no subclassing requirements, and `FrameDelegate` does not implement
    // `Drop`.
    #[unsafe(super(NSObject))]
    // R120 (N4): a prefixed name, unique in the process (a clash would fail every start).
    #[name = "P2passFrameDelegate"]
    #[ivars = Arc<Shared>]
    /// The video output's delegate: each sample buffer to [`Shared::sample`], on the serial queue.
    struct FrameDelegate;

    unsafe impl NSObjectProtocol for FrameDelegate {}

    unsafe impl AVCaptureVideoDataOutputSampleBufferDelegate for FrameDelegate {
        #[unsafe(method(captureOutput:didOutputSampleBuffer:fromConnection:))]
        fn did_output_sample_buffer(
            &self,
            _output: &AVCaptureOutput,
            sample_buffer: &CMSampleBuffer,
            _connection: &AVCaptureConnection,
        ) {
            let shared = self.ivars();
            shared.guarded(|| {
                autoreleasepool(|_| {
                    // SAFETY: the sample buffer of this call; the image buffer is retained.
                    let image = unsafe { sample_buffer.image_buffer() };
                    let pixels = image.as_deref().and_then(LockedPixels::lock);
                    shared.sample(pixels.as_ref().and_then(LockedPixels::frame).as_ref());
                });
            });
        }
    }
);

impl FrameDelegate {
    fn new(shared: Arc<Shared>) -> Retained<FrameDelegate> {
        let this = Self::alloc().set_ivars(shared);
        // SAFETY: `NSObject`'s designated initializer.
        unsafe { msg_send![super(this), init] }
    }
}

/// What the delegate, the observers, the owner thread and the scanner share: the gate, the frame
/// handling, the end of the capture and the time of the last frame.
struct Shared {
    gate: Gate,
    frames: Mutex<Frames<OnFrame, OnCode>>,
    /// Taken by the end of the capture (`None` once it ran).
    on_end: Mutex<Option<OnEnd>>,
    last_frame: Mutex<Option<Instant>>,
    /// A stop runs: the capture's end is no end (no `on_end`).
    stopping: AtomicBool,
}

type OnFrame = Box<dyn Fn(SharedPixelBuffer<Rgb8Pixel>) + Send>;
type OnCode = Box<dyn FnOnce(Zeroizing<String>) + Send>;
type OnEnd = Box<dyn FnOnce() + Send>;

impl Shared {
    fn new(on_frame: OnFrame, on_code: OnCode, on_end: OnEnd) -> Shared {
        Shared {
            gate: Gate::default(),
            frames: Mutex::new(Frames::new(on_frame, on_code, DECODE_EVERY)),
            on_end: Mutex::new(Some(on_end)),
            last_frame: Mutex::new(None),
            stopping: AtomicBool::new(false),
        }
    }

    /// A frame of the camera; `None` for one that could not be read (wrong format, no lock, no
    /// base address, a short buffer). R120 (N3): only a readable frame counts as the first frame and
    /// for the stall watchdog, so a camera that sends only unreadable frames did not start, or
    /// ends. The time is noted after the frame was handled: `start` returns once the first frame
    /// went out.
    fn sample(&self, frame: Option<&Bgra<'_>>) {
        let Some(frame) = frame else {
            return;
        };
        lock(&self.frames).frame(&self.gate, frame);
        *lock(&self.last_frame) = Some(Instant::now());
    }

    /// Frames came, and none in the last `after`.
    fn stalled(&self, after: Duration) -> bool {
        lock(&self.last_frame).is_some_and(|last| last.elapsed() >= after)
    }

    /// R115: the capture ended without a stop: `on_end` runs once, through the gate, which closes
    /// after it (no callback runs after the end). Nothing during a stop.
    fn end(&self) {
        if self.stopping.load(Ordering::SeqCst) {
            return;
        }
        let Some(on_end) = lock(&self.on_end).take() else {
            return;
        };
        self.gate.pass_then_close(on_end);
    }

    /// The capture ended (`on_end` was taken).
    fn ended(&self) -> bool {
        lock(&self.on_end).is_none()
    }

    /// Runs `f` and catches a panic in it: no unwind leaves the delegate or an observer into
    /// Objective-C, and a panic ends the capture (R115).
    fn guarded(&self, f: impl FnOnce()) {
        if catch_unwind(AssertUnwindSafe(f)).is_err() {
            let _ = catch_unwind(AssertUnwindSafe(|| self.end()));
        }
    }
}

/// A pixel buffer whose base address is locked for reading; unlocked when this drops.
struct LockedPixels<'a>(&'a CVPixelBuffer);

impl<'a> LockedPixels<'a> {
    fn lock(buffer: &'a CVPixelBuffer) -> Option<LockedPixels<'a>> {
        // SAFETY: a valid pixel buffer; the read-only lock is undone with the same flag in `drop`.
        let status =
            unsafe { CVPixelBufferLockBaseAddress(buffer, CVPixelBufferLockFlags::ReadOnly) };
        (status == kCVReturnSuccess).then_some(LockedPixels(buffer))
    }

    /// The frame, if the buffer is BGRA and holds the size it gives.
    fn frame(&self) -> Option<Bgra<'_>> {
        let buffer = self.0;
        if CVPixelBufferGetPixelFormatType(buffer) != kCVPixelFormatType_32BGRA {
            return None;
        }
        let base = CVPixelBufferGetBaseAddress(buffer);
        if base.is_null() {
            return None;
        }
        let (width, height) = (
            CVPixelBufferGetWidth(buffer),
            CVPixelBufferGetHeight(buffer),
        );
        let stride = CVPixelBufferGetBytesPerRow(buffer);
        // R120 (N2): only the bytes of the frame, from pixel (0, 0) to the end of its last row, and
        // only when the buffer holds them.
        let needed = Bgra::needed(width, height, stride)?;
        if needed > CVPixelBufferGetDataSize(buffer) {
            return None;
        }
        // SAFETY: while the base address is locked, the `needed` bytes from it are the frame's
        // rows within the buffer (`needed` ≤ its data size); the slice lives no longer than the
        // lock (`&self`).
        let data = unsafe { std::slice::from_raw_parts(base.cast::<u8>(), needed) };
        Bgra::new(data, width, height, stride)
    }
}

impl Drop for LockedPixels<'_> {
    fn drop(&mut self) {
        // SAFETY: the lock of `lock`, with the same flag.
        unsafe { CVPixelBufferUnlockBaseAddress(self.0, CVPixelBufferLockFlags::ReadOnly) };
    }
}

/// What the delegate does with each frame (R108): the preview to `on_frame`, and, at most once per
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

    /// One frame. False once the gate is closed.
    fn frame(&mut self, gate: &Gate, frame: &Bgra<'_>) -> bool {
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

    /// Runs `f` unless the gate is closed, then closes it: `f` is the last callback.
    fn pass_then_close(&self, f: impl FnOnce()) {
        let mut closed = lock(&self.0);
        if !*closed {
            f();
            *closed = true;
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One BGRA frame (B, G, R, A for each pixel), `stride` bytes a row (CoreVideo can pad the rows).
struct Bgra<'a> {
    data: &'a [u8],
    width: usize,
    height: usize,
    stride: usize,
}

impl<'a> Bgra<'a> {
    /// `None` for a size that the data does not hold (a short buffer cannot be read past its end).
    fn new(data: &'a [u8], width: usize, height: usize, stride: usize) -> Option<Self> {
        let needed = Self::needed(width, height, stride)?;
        (data.len() >= needed).then_some(Bgra {
            data,
            width,
            height,
            stride,
        })
    }

    /// The bytes that a frame of this size takes, `(height − 1) × stride + 4 × width`; `None` for
    /// a zero size, a stride under the row, or an overflow.
    fn needed(width: usize, height: usize, stride: usize) -> Option<usize> {
        let row = width.checked_mul(4)?;
        if width == 0 || stride < row {
            return None;
        }
        height.checked_sub(1)?.checked_mul(stride)?.checked_add(row)
    }

    /// The offset of pixel (`x`, `y`).
    fn at(&self, x: usize, y: usize) -> usize {
        y * self.stride + 4 * x
    }

    /// The luma (BT.601 weights): what `qr::decode` reads (not mirrored).
    fn luma(&self) -> GrayImage {
        GrayImage::from_fn(self.width as u32, self.height as u32, |x, y| {
            let p = self.at(x as usize, y as usize);
            let (b, g, r) = (
                u32::from(self.data[p]),
                u32::from(self.data[p + 1]),
                u32::from(self.data[p + 2]),
            );
            Luma([((29 * b + 150 * g + 77 * r + 128) >> 8) as u8])
        })
    }

    /// The preview: RGB, scaled down by a whole factor (rounded up) to at most `PREVIEW_WIDTH`
    /// pixels wide, and mirrored left to right.
    fn preview(&self) -> SharedPixelBuffer<Rgb8Pixel> {
        let step = self.width.div_ceil(PREVIEW_WIDTH).max(1);
        let (width, height) = (self.width / step, self.height / step);
        let mut buffer = SharedPixelBuffer::<Rgb8Pixel>::new(width as u32, height as u32);
        for (i, pixel) in buffer.make_mut_slice().iter_mut().enumerate() {
            let p = self.at((width - 1 - i % width) * step, (i / width) * step);
            *pixel = Rgb8Pixel {
                r: self.data[p + 2],
                g: self.data[p + 1],
                b: self.data[p],
            };
        }
        buffer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A BGRA frame of `width` × `height` with the grey `luma(x, y)`, each row padded by `pad`
    /// bytes.
    fn grey_frame(
        width: usize,
        height: usize,
        pad: usize,
        luma: impl Fn(usize, usize) -> u8,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        for y in 0..height {
            for x in 0..width {
                let v = luma(x, y);
                data.extend([v, v, v, 255]);
            }
            data.extend(std::iter::repeat_n(0, pad));
        }
        data
    }

    /// The luma reads the pixels in place (padding skipped); the preview is RGB from BGRA, and
    /// mirrored. A short buffer, a stride under the row, or a zero size is no frame.
    #[test]
    fn bgra_gives_luma_and_a_mirrored_preview() {
        // Two pixels a row: black then white; a row padding of 8 bytes.
        let data = grey_frame(2, 3, 8, |x, _| if x == 0 { 0 } else { 255 });
        let frame = Bgra::new(&data, 2, 3, 16).expect("a frame");
        let luma = frame.luma();
        assert_eq!((luma.width(), luma.height()), (2, 3));
        assert_eq!(
            (luma.get_pixel(0, 2).0, luma.get_pixel(1, 2).0),
            ([0], [255])
        );
        let preview = frame.preview();
        assert_eq!((preview.width(), preview.height()), (2, 3));
        let px = preview.as_slice();
        // Mirrored: the white pixel comes first.
        assert_eq!((px[0].r, px[0].g, px[0].b), (255, 255, 255));
        assert_eq!((px[1].r, px[1].g, px[1].b), (0, 0, 0));
        // Colour: BGRA order.
        let blue = [255, 0, 0, 255, 0, 0, 255, 255];
        let preview = Bgra::new(&blue, 2, 1, 8).expect("a frame").preview();
        let px = preview.as_slice();
        assert_eq!((px[1].r, px[1].g, px[1].b), (0, 0, 255), "BGRA blue");
        assert_eq!((px[0].r, px[0].g, px[0].b), (255, 0, 0), "BGRA red");
        // The last row needs no padding; one byte less is no frame.
        assert!(Bgra::new(&data[..40], 2, 3, 16).is_some());
        assert!(Bgra::new(&data[..39], 2, 3, 16).is_none());
        assert!(
            Bgra::new(&data, 2, 3, 7).is_none(),
            "a stride under the row"
        );
        assert!(Bgra::new(&data, 0, 3, 16).is_none());
        assert!(Bgra::new(&data, 2, 0, 16).is_none());
        assert!(Bgra::new(&data, usize::MAX, 3, 16).is_none());
    }

    /// R114: the capture plumbing that needs no camera (no device, no input: nothing opens a
    /// camera). The delegate class registers (objc2 checks its protocol and method types then)
    /// and conforms to the sample-buffer delegate protocol; the video output takes the BGRA
    /// setting, drops late frames and has that delegate on a queue; a session takes the output.
    #[test]
    fn the_video_output_builds_without_a_camera() {
        use objc2::{ClassType, ProtocolType};
        let shared = Arc::new(Shared::new(
            Box::new(|_| {}),
            Box::new(|_| {}),
            Box::new(|| {}),
        ));
        autoreleasepool(|_| {
            let (output, _queue, delegate) = video_output(&shared);
            let protocol =
                <dyn AVCaptureVideoDataOutputSampleBufferDelegate as ProtocolType>::protocol()
                    .expect("AVFoundation's delegate protocol");
            assert!(FrameDelegate::class().conforms_to(protocol));
            // SAFETY: getters of a configured output, and a new session with no input.
            unsafe {
                assert!(output.alwaysDiscardsLateVideoFrames());
                let set = output.sampleBufferDelegate().expect("a delegate");
                assert!(std::ptr::addr_eq(
                    Retained::as_ptr(&set),
                    Retained::as_ptr(&delegate)
                ));
                assert!(output.sampleBufferCallbackQueue().is_some());
                let session = AVCaptureSession::new();
                assert!(session.canAddOutput(&output));
                session.addOutput(&output);
                // The BGRA setting raised no exception; macOS gives it back only with a camera
                // connected (`videoSettings` is nil before), so D3 checks the colours.
            }
        });
    }

    /// R118: the preview is at most 640 pixels wide (a whole factor, rounded up): 960 → 480,
    /// 1280 → 640, 1282 → 427, 640 → 640.
    #[test]
    fn previews_are_at_most_640_pixels_wide() {
        for (width, preview_width) in [(960, 480), (1280, 640), (1282, 427), (640, 640)] {
            let data = grey_frame(width, 3, 0, |_, _| 128);
            let preview = Bgra::new(&data, width, 3, width * 4)
                .expect("a frame")
                .preview();
            assert_eq!(
                preview.width() as usize,
                preview_width,
                "a {width}-pixel frame"
            );
        }
    }

    /// A 1280-pixel-wide frame gives a 640-pixel preview; the pixels are taken, mirrored, at every
    /// second column and row.
    #[test]
    fn wide_frames_give_a_smaller_preview() {
        let data = grey_frame(1280, 4, 0, |x, _| if x < 640 { 0 } else { 255 });
        let preview = Bgra::new(&data, 1280, 4, 5120).expect("a frame").preview();
        assert_eq!((preview.width(), preview.height()), (640, 2));
        let px = preview.as_slice();
        // Column 0 of the preview is column 1278 of the frame (white), column 639 is column 0.
        assert_eq!((px[0].r, px[639].r), (255, 0));
    }

    /// A grey BGRA frame of 640 × 480 with `code`'s QR code (`qr::pixels`, 8 px modules) at the
    /// top left; no code for `None`.
    fn code_frame(code: Option<&str>) -> Vec<u8> {
        let qr = code.map(|code| crate::qr::pixels(code).expect("a QR code"));
        grey_frame(640, 480, 0, |x, y| match &qr {
            Some(qr) if x < qr.width() as usize && y < qr.height() as usize => {
                qr.as_slice()[y * qr.width() as usize + x].r
            }
            _ => 128,
        })
    }

    fn frame_of(data: &[u8]) -> Bgra<'_> {
        Bgra::new(data, 640, 480, 2560).expect("a frame")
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
            assert!(frames.frame(&gate, &frame_of(&data)));
            assert_eq!(frames.on_code.is_none(), n == 2, "after frame {n}");
        }
        assert_eq!(*codes.borrow(), [first]);
        let second = code_frame(Some("P2PASS1:SECOND"));
        assert!(frames.frame(&gate, &frame_of(&second)));
        assert_eq!(*frames_seen.borrow(), 4);
        assert_eq!(*codes.borrow(), [first], "one code per scan");

        gate.close();
        let data = code_frame(None);
        assert!(!frames.frame(&gate, &frame_of(&data)));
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
        assert!(frames.frame(&gate, &frame_of(&blank)));
        assert!(frames.frame(&gate, &frame_of(&coded)));
        assert_eq!(*codes.borrow(), 0);
    }

    // ------------------------------------------------------------ the owner thread (R109)

    type Events = Arc<Mutex<Vec<&'static str>>>;

    /// The tests' session: it records `start` and `stop`, and on `stop` sends one more frame, as
    /// a frame still queued on the delegate's queue would come during the drain.
    struct FakeSession {
        events: Events,
        shared: Arc<Shared>,
        runs: bool,
    }

    impl Session for FakeSession {
        fn start(&mut self) -> bool {
            lock(&self.events).push("start");
            self.runs
        }

        fn stop(&mut self) {
            lock(&self.events).push("stop");
            let data = code_frame(None);
            self.shared.sample(Some(&frame_of(&data)));
        }
    }

    /// The start's result, the session's events, the count of frames, and the session's state.
    type FakeScanner = (
        Result<Scanner, StartError>,
        Events,
        Arc<Mutex<usize>>,
        mpsc::Receiver<Arc<Shared>>,
    );

    /// What a test waits for an event at most.
    const EVENT: Duration = Duration::from_secs(5);
    /// The waits of a fake scanner whose test is not about them: a first frame may take the
    /// event wait, and a stall never comes.
    const STEADY: Timing = Timing {
        start_wait: EVENT,
        stall: Duration::from_secs(3600),
        tick: Duration::from_millis(5),
    };
    /// A short wait: what a test of the start wait or the stall waits for (50 times shorter than
    /// the event wait).
    const SHORT: Duration = Duration::from_millis(100);

    /// A scanner on a fake session that `runs` or not; its frames are counted, and the session's
    /// shared state comes back for the test to send frames. Its first frame comes from a helper
    /// thread as soon as the session exists (`start` waits for a first frame, R115), unless
    /// `first_frame` is false; its ends go to `ends`.
    fn fake_scanner(runs: bool) -> FakeScanner {
        fake_scanner_with(runs, true, mpsc::channel().0, STEADY)
    }

    fn fake_scanner_with(
        runs: bool,
        first_frame: bool,
        ends: mpsc::Sender<()>,
        timing: Timing,
    ) -> FakeScanner {
        let events = Events::default();
        let frames = Arc::new(Mutex::new(0));
        let (shared_tx, shared) = mpsc::channel();
        let scanner = Scanner::start_with(
            {
                let events = Arc::clone(&events);
                move |shared: &Arc<Shared>| {
                    let _ = shared_tx.send(Arc::clone(shared));
                    if first_frame {
                        // The camera's first frame, while `start` waits for it.
                        let shared = Arc::clone(shared);
                        thread::spawn(move || {
                            let data = code_frame(None);
                            shared.sample(Some(&frame_of(&data)));
                        });
                    }
                    Ok(FakeSession {
                        events,
                        shared: Arc::clone(shared),
                        runs,
                    })
                }
            },
            {
                let frames = Arc::clone(&frames);
                move |_| *lock(&frames) += 1
            },
            |_| {},
            move || {
                let _ = ends.send(());
            },
            timing,
        );
        (scanner, events, frames, shared)
    }

    /// R109: `stop` returns after the session stopped and drained its queue (the frame it still
    /// had queued is handled before `stop` returns); a frame after that calls nothing. `Drop` does
    /// the same.
    #[test]
    fn stop_returns_after_the_camera_stopped() {
        for by_drop in [false, true] {
            let (scanner, events, frames, shared) = fake_scanner(true);
            let scanner = scanner.expect("the scanner starts");
            let shared = shared.recv().expect("the session's state");
            // The first frame came before `start` returned.
            assert_eq!(*lock(&frames), 1);
            let data = code_frame(None);
            shared.sample(Some(&frame_of(&data)));
            assert_eq!(*lock(&frames), 2);
            if by_drop {
                drop(scanner);
            } else {
                scanner.stop();
            }
            assert_eq!(*lock(&events), ["start", "stop"], "drop: {by_drop}");
            assert_eq!(
                *lock(&frames),
                3,
                "the queued frame came before the stop returned"
            );
            shared.sample(Some(&frame_of(&data)));
            assert_eq!(*lock(&frames), 3, "no callback after the stop returned");
        }
    }

    /// A session that does not run is a start failure; the session is stopped and nothing runs.
    #[test]
    fn a_session_that_does_not_run_fails() {
        let (scanner, events, frames, shared) =
            fake_scanner_with(false, false, mpsc::channel().0, STEADY);
        assert_eq!(scanner.err(), Some(StartError::Failed));
        assert_eq!(*lock(&events), ["start", "stop"]);
        let shared = shared.recv().expect("the session's state");
        let data = code_frame(None);
        shared.sample(Some(&frame_of(&data)));
        assert_eq!(
            *lock(&frames),
            1,
            "only the frame of the drain, before the failure"
        );
    }

    /// An open error (no camera) is the start's error; no session starts.
    #[test]
    fn an_open_error_is_the_start_error() {
        let scanner = Scanner::start_with(
            |_: &Arc<Shared>| -> Result<FakeSession, StartError> { Err(StartError::NoCamera) },
            |_| {},
            |_| {},
            || {},
            STEADY,
        );
        assert_eq!(scanner.err(), Some(StartError::NoCamera));
    }

    /// R115: a camera that runs but sends no frame within the start wait did not start: the start
    /// fails, and the session is stopped.
    #[test]
    fn no_first_frame_is_a_start_failure() {
        let timing = Timing {
            start_wait: SHORT,
            ..STEADY
        };
        let (scanner, events, frames, _) =
            fake_scanner_with(true, false, mpsc::channel().0, timing);
        assert_eq!(scanner.err(), Some(StartError::Failed));
        assert_eq!(*lock(&events), ["start", "stop"]);
        assert_eq!(*lock(&frames), 1, "only the frame of the drain");
    }

    /// R115: once frames came, a camera that sends none for the stall time has ended: `on_end`
    /// runs once, and no callback runs after it. A stop then fires no second end.
    #[test]
    fn a_stall_ends_the_scan_once() {
        let (ends_tx, ends) = mpsc::channel();
        let timing = Timing {
            stall: SHORT,
            ..STEADY
        };
        let (scanner, _, frames, shared) = fake_scanner_with(true, true, ends_tx, timing);
        let scanner = scanner.expect("the scanner starts");
        let shared = shared.recv().expect("the session's state");
        ends.recv_timeout(EVENT).expect("the stall ends the scan");
        let seen = *lock(&frames);
        let data = code_frame(None);
        shared.sample(Some(&frame_of(&data)));
        assert_eq!(*lock(&frames), seen, "no frame after the end");
        scanner.stop();
        assert!(ends.try_recv().is_err(), "one end");
    }

    /// R120 (N3): only a readable frame counts. A camera whose frames are all unreadable (wrong
    /// format, no lock, no base address) did not start; one whose frames turn unreadable after a
    /// readable first frame ends after the stall time.
    #[test]
    fn unreadable_frames_do_not_count() {
        // A session whose helper thread sends unreadable frames until the test ends, after a
        // readable first one when `readable_first`.
        let start = |readable_first: bool, timing: Timing, ends: mpsc::Sender<()>| {
            let running = Arc::new(AtomicBool::new(true));
            let scanner = Scanner::start_with(
                {
                    let running = Arc::clone(&running);
                    move |shared: &Arc<Shared>| {
                        let shared_frames = Arc::clone(shared);
                        thread::spawn(move || {
                            if readable_first {
                                let data = code_frame(None);
                                shared_frames.sample(Some(&frame_of(&data)));
                            }
                            while running.load(Ordering::SeqCst) {
                                shared_frames.sample(None);
                                thread::sleep(Duration::from_millis(2));
                            }
                        });
                        Ok(FakeSession {
                            events: Events::default(),
                            shared: Arc::clone(shared),
                            runs: true,
                        })
                    }
                },
                |_| {},
                |_| {},
                move || {
                    let _ = ends.send(());
                },
                timing,
            );
            (scanner, running)
        };

        let (scanner, running) = start(
            false,
            Timing {
                start_wait: SHORT,
                ..STEADY
            },
            mpsc::channel().0,
        );
        running.store(false, Ordering::SeqCst);
        assert_eq!(
            scanner.err(),
            Some(StartError::Failed),
            "only unreadable frames"
        );

        let (ends_tx, ends) = mpsc::channel();
        let (scanner, running) = start(
            true,
            Timing {
                stall: SHORT,
                ..STEADY
            },
            ends_tx,
        );
        let scanner = scanner.expect("the readable first frame starts it");
        let ended = ends.recv_timeout(EVENT);
        running.store(false, Ordering::SeqCst);
        drop(scanner);
        ended.expect("unreadable frames after the first one end the scan");
    }

    /// R115: a panic in the delegate is caught there and ends the scan. A stop is no end.
    #[test]
    fn a_panic_ends_the_scan_and_a_stop_does_not() {
        let (ends_tx, ends) = mpsc::channel();
        let (scanner, _, _, shared) = fake_scanner_with(true, true, ends_tx, STEADY);
        let scanner = scanner.expect("the scanner starts");
        let shared = shared.recv().expect("the session's state");
        shared.guarded(|| panic!("a frame that cannot be read"));
        ends.recv_timeout(EVENT).expect("the panic ends the scan");
        drop(scanner);

        // No stall in the test's time: only the stop could end it, and it does not.
        let (ends_tx, ends) = mpsc::channel();
        let scanner = Scanner::start_with(
            |shared: &Arc<Shared>| {
                let data = code_frame(None);
                shared.sample(Some(&frame_of(&data)));
                Ok(FakeSession {
                    events: Events::default(),
                    shared: Arc::clone(shared),
                    runs: true,
                })
            },
            |_| {},
            |_| {},
            move || {
                let _ = ends_tx.send(());
            },
            STEADY,
        );
        scanner.expect("the scanner starts").stop();
        assert!(ends.try_recv().is_err(), "a stop is no end");
    }
}
