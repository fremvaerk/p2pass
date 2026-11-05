//! The bridge's part of "Scan QR" (Task 10): the app's camera for the controller (R107), the
//! preview frames to the window (R108), and the "Paste code | Scan QR code" switch.
//!
//! [`AppCamera`] is the controller's `ScanCamera` in the app: AVFoundation through
//! `platform::camera`. Its preview frames go to the UI thread one at a time ([`FramePoster`]): a
//! frame that comes while the one before waits is dropped, so the event loop never queues frames.
//! On the UI thread, `slint::Image::from_rgb8` takes the pixels, and only while the controller
//! says that the frame's scan still shows ([`show_frame`]; R109: no late frame repaints an emptied
//! preview). The camera's stop waits for the camera (about one frame), so it runs on a thread of
//! its own, never on the UI thread.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread;

use slint::{ComponentHandle, Rgb8Pixel, SharedPixelBuffer};
use zeroize::Zeroizing;

use super::{Ctl, Link};
use crate::controller::{AppController, ScanCamera, ScanHandle};
use crate::core_api::Transport;
use crate::platform::camera::{self, CameraAccess, Scanner, StartError};
use crate::runtime::RtHandle;
use crate::{AppWindow, JoinState};

/// The app's camera (R107): `platform::camera` for the controller, with the preview to `app`.
pub(super) struct AppCamera {
    app: slint::Weak<AppWindow>,
    ctl: Weak<Mutex<Ctl>>,
    rt: RtHandle,
}

impl AppCamera {
    pub(super) fn new(app: &AppWindow, ctl: &Arc<Mutex<Ctl>>, rt: &RtHandle) -> AppCamera {
        AppCamera {
            app: app.as_weak(),
            ctl: Arc::downgrade(ctl),
            rt: rt.clone(),
        }
    }
}

impl ScanCamera for AppCamera {
    fn access(&self) -> CameraAccess {
        camera::access()
    }

    fn request_access(&self, done: Box<dyn FnOnce(bool) + Send>) {
        camera::request_access(done);
    }

    fn start(
        &self,
        scan: u64,
        on_code: Box<dyn FnOnce(Zeroizing<String>) + Send>,
        on_end: Box<dyn FnOnce() + Send>,
    ) -> Result<ScanHandle, StartError> {
        let poster = FramePoster::new(self.rt.clone());
        let (app, ctl) = (self.app.clone(), Weak::clone(&self.ctl));
        let on_frame = move |frame: SharedPixelBuffer<Rgb8Pixel>| {
            let (app, ctl) = (app.clone(), Weak::clone(&ctl));
            poster.post(move || {
                if let (Some(app), Some(ctl)) = (app.upgrade(), ctl.upgrade()) {
                    show_frame(&app, &AppController::guard(&ctl), scan, frame);
                }
            });
        };
        let scanner = Scanner::start(on_frame, on_code, on_end)?;
        Ok(ScanHandle::new(move || stop_elsewhere(scanner)))
    }
}

/// R109: `Scanner::stop` waits for the camera (its owner thread stops the session and drains the
/// delegate queue), so it runs on a thread of its own. (Should the system have no thread left, the
/// scanner drops with the failed spawn, and its drop stops it here, on the calling thread, with no
/// bound; it waits on no UI-thread work, so it cannot deadlock.)
fn stop_elsewhere(scanner: Scanner) {
    let _ = thread::Builder::new()
        .name("p2pass-camera-stop".into())
        .spawn(move || scanner.stop());
}

/// R108: at most one preview frame on its way to the UI thread. A frame that comes while one
/// waits is dropped.
pub struct FramePoster {
    post: RtHandle,
    waiting: Arc<AtomicBool>,
}

impl FramePoster {
    pub fn new(post: RtHandle) -> FramePoster {
        FramePoster {
            post,
            waiting: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Posts `show` to the UI thread, unless an earlier one has not run yet; false when dropped.
    pub fn post(&self, show: impl FnOnce() + Send + 'static) -> bool {
        if self.waiting.swap(true, Ordering::AcqRel) {
            return false;
        }
        let waiting = Waiting(Arc::clone(&self.waiting));
        self.post.post(move || {
            let _waiting = waiting;
            show();
        });
        true
    }
}

/// Lets the next frame go when the posted closure has run, or was dropped unrun.
struct Waiting(Arc<AtomicBool>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// R108: a preview frame of scan `scan`, on the UI thread: into the join sheet's camera while that
/// scan shows on the main window; else dropped (R109, R50). It holds the guard, as `render`: no
/// property of `JoinState` has a `changed` handler that calls Rust (Task 3 m7). Public for the
/// snapshot harness, whose fake camera sends its frames this way.
pub fn show_frame<T: Transport>(
    app: &AppWindow,
    c: &AppController<T>,
    scan: u64,
    frame: SharedPixelBuffer<Rgb8Pixel>,
) {
    if c.scan_shows(scan) {
        render_preview(app, frame);
    }
}

/// The camera's preview of the join sheet. `render_join` empties it when no scan shows. Public
/// for the snapshot tests.
pub fn render_preview(app: &AppWindow, frame: SharedPixelBuffer<Rgb8Pixel>) {
    app.global::<JoinState>()
        .set_preview(slint::Image::from_rgb8(frame));
}

/// The "Paste code | Scan QR code" switch of the join sheet. Generic over the transport, so the
/// snapshot harness installs these same handlers on its controller.
pub fn install_scan_callbacks<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
    rt: &RtHandle,
) {
    let link = Link {
        app: app.as_weak(),
        ctl: Arc::downgrade(ctl),
        rt: rt.clone(),
    };
    let join = app.global::<JoinState>();
    join.on_scan({
        let link = link.clone();
        move || link.call(AppController::scan_join)
    });
    join.on_paste(move || link.call(|ctl, _| AppController::guard(ctl).stop_scan()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{Rt, UiPost};
    use std::sync::mpsc;

    type Job = Box<dyn FnOnce() + Send>;

    struct ChannelPost(mpsc::Sender<Job>);

    impl UiPost for ChannelPost {
        fn post(&self, f: Job) {
            let _ = self.0.send(f);
        }
    }

    /// R108: while a frame waits for the UI thread, the next ones are dropped; once it has run
    /// (or was dropped unrun, as at quit), the next frame goes.
    #[test]
    fn one_frame_at_a_time() {
        let (tx, jobs) = mpsc::channel::<Job>();
        let rt = Rt::start(Arc::new(ChannelPost(tx)));
        let poster = FramePoster::new(rt.handle());
        let shown = Arc::new(Mutex::new(Vec::new()));
        let frame = |n: u32| {
            let shown = Arc::clone(&shown);
            move || shown.lock().unwrap().push(n)
        };
        assert_eq!(
            [
                poster.post(frame(1)),
                poster.post(frame(2)),
                poster.post(frame(3))
            ],
            [true, false, false]
        );
        let queued: Vec<Job> = jobs.try_iter().collect();
        assert_eq!(queued.len(), 1, "one frame on its way");
        queued.into_iter().for_each(|job| job());
        assert_eq!(*shown.lock().unwrap(), [1]);
        assert!(poster.post(frame(4)));
        // Dropped unrun: the next frame goes all the same.
        drop(jobs.try_iter().collect::<Vec<Job>>());
        assert!(poster.post(frame(5)));
        jobs.try_iter().for_each(|job| job());
        assert_eq!(*shown.lock().unwrap(), [1, 5]);
    }
}
