//! The tokio runtime of the app and the seam back to the UI thread (R2, R18).
//!
//! Core work runs on the `p2pass-rt` worker threads; its result comes back to the UI thread
//! through [`UiPost`]. The controller and its tests see only this module, no Slint types: the
//! app posts with [`SlintPost`], a test with a channel that the test thread drains.
//!
//! [`Rt`] owns the runtime and is never captured by a closure. Closures that start more work
//! (for example a completion on the UI thread that starts a timer) take an [`RtHandle`].

use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

/// Puts a closure on the UI thread.
pub trait UiPost: Send + Sync + 'static {
    fn post(&self, f: Box<dyn FnOnce() + Send>);
}

/// The app's [`UiPost`]: `slint::invoke_from_event_loop`. Start the [`Rt`] that uses it after
/// `AppWindow::new()`: `invoke_from_event_loop` needs the Slint backend.
pub struct SlintPost;

impl UiPost for SlintPost {
    fn post(&self, f: Box<dyn FnOnce() + Send>) {
        // An error means that the event loop is gone (the app quits): `f` is dropped.
        let _ = slint::invoke_from_event_loop(f);
    }
}

/// Owns the tokio runtime. Drop it only on the main thread or a test thread, never inside an
/// async context (dropping a `Runtime` there panics): so no closure captures it. `Rt` is not
/// `Send`, so it cannot move into a future, a `done` closure or another thread:
///
/// ```compile_fail
/// fn needs_send<T: Send>() {}
/// needs_send::<p2pass_desktop::runtime::Rt>();
/// ```
pub struct Rt {
    runtime: tokio::runtime::Runtime,
    handle: RtHandle,
    _not_send: PhantomData<*const ()>,
}

impl Rt {
    /// Multi-thread runtime, 2 workers, `thread_name("p2pass-rt")`, `enable_all()`.
    pub fn start(ui: Arc<dyn UiPost>) -> Rt {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("p2pass-rt")
            .enable_all()
            .build()
            .expect("start the tokio runtime");
        let handle = RtHandle {
            tokio: runtime.handle().clone(),
            ui,
        };
        Rt {
            runtime,
            handle,
            _not_send: PhantomData,
        }
    }

    /// A handle that closures can own.
    pub fn handle(&self) -> RtHandle {
        self.handle.clone()
    }

    /// The tokio handle, for example for `rt.tokio().enter()`.
    pub fn tokio(&self) -> &tokio::runtime::Handle {
        &self.handle.tokio
    }

    /// Start-up (bind) and the quit sequence (Task 3) only; never from another UI callback.
    pub fn block_on<F: Future>(&self, f: F) -> F::Output {
        self.runtime.block_on(f)
    }

    /// [`RtHandle::spawn_ui`].
    pub fn spawn_ui<R: Send + 'static>(
        &self,
        fut: impl Future<Output = R> + Send + 'static,
        done: impl FnOnce(R) + Send + 'static,
    ) {
        self.handle.spawn_ui(fut, done);
    }

    /// The last step of the quit sequence (R22): stops the runtime and waits at most `wait` for
    /// its threads. A task that does not yield (a blocking call on a worker, a `spawn_blocking`
    /// that hangs) is left behind instead of hanging the quit. Main thread only.
    pub fn shutdown_timeout(self, wait: Duration) {
        let Rt { runtime, .. } = self;
        runtime.shutdown_timeout(wait);
    }
}

/// A clonable handle to the runtime of an [`Rt`]. It does not own the runtime, so a closure
/// may hold it and drop it on any thread.
#[derive(Clone)]
pub struct RtHandle {
    tokio: tokio::runtime::Handle,
    ui: Arc<dyn UiPost>,
}

impl RtHandle {
    /// `fut` runs on a `p2pass-rt` worker; `done(result)` runs where `UiPost` puts it (the UI
    /// thread). If `fut` panics or the runtime shuts down first, `done` does not run.
    pub fn spawn_ui<R: Send + 'static>(
        &self,
        fut: impl Future<Output = R> + Send + 'static,
        done: impl FnOnce(R) + Send + 'static,
    ) {
        let ui = Arc::clone(&self.ui);
        self.tokio.spawn(async move {
            let result = fut.await;
            ui.post(Box::new(move || done(result)));
        });
    }

    /// Runs `fut` on a `p2pass-rt` worker, with no completion (for example a loop that posts
    /// with [`RtHandle::post`]).
    pub fn spawn(&self, fut: impl Future<Output = ()> + Send + 'static) {
        self.tokio.spawn(fut);
    }

    /// Puts `f` on the UI thread now. Closures posted from one task run in the order of the
    /// posts.
    pub fn post(&self, f: impl FnOnce() + Send + 'static) {
        self.ui.post(Box::new(f));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread::{self, ThreadId};
    use std::time::Duration;

    type Job = Box<dyn FnOnce() + Send>;

    /// The test `UiPost`: the test thread drains the channel and runs each closure.
    struct ChannelPost(mpsc::Sender<Job>);

    impl UiPost for ChannelPost {
        fn post(&self, f: Job) {
            let _ = self.0.send(f);
        }
    }

    #[derive(Debug)]
    struct Seen {
        step: &'static str,
        thread: ThreadId,
        name: Option<String>,
    }

    fn here(step: &'static str) -> Seen {
        let t = thread::current();
        Seen {
            step,
            thread: t.id(),
            name: t.name().map(str::to_owned),
        }
    }

    #[test]
    fn work_runs_on_rt_done_on_ui_thread_and_done_can_spawn_again() {
        let (jobs_tx, jobs) = mpsc::channel::<Job>();
        let rt = Rt::start(Arc::new(ChannelPost(jobs_tx)));
        let ui_thread = thread::current().id();
        let (seen_tx, seen) = mpsc::channel::<Seen>();

        let handle = rt.handle();
        rt.spawn_ui(async { here("first work") }, move |work| {
            seen_tx.send(work).unwrap();
            seen_tx.send(here("first done")).unwrap();
            // A completion on the UI thread starts more work through its own handle.
            handle.spawn_ui(async { here("second work") }, move |work| {
                seen_tx.send(work).unwrap();
                seen_tx.send(here("second done")).unwrap();
            });
        });

        let mut log = Vec::new();
        while log.len() < 4 {
            let job = jobs
                .recv_timeout(Duration::from_secs(5))
                .expect("a posted closure within 5 s");
            job();
            log.extend(seen.try_iter());
        }

        let steps: Vec<_> = log.iter().map(|s| s.step).collect();
        assert_eq!(
            steps,
            ["first work", "first done", "second work", "second done"]
        );
        for work in [&log[0], &log[2]] {
            assert_eq!(work.name.as_deref(), Some("p2pass-rt"), "{work:?}");
            assert_ne!(work.thread, ui_thread, "{work:?}");
        }
        for done in [&log[1], &log[3]] {
            assert_eq!(done.thread, ui_thread, "{done:?}");
        }
    }
}
