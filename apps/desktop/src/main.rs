//! p2pass desktop: start-up. A thin binary over the `p2pass_desktop` library.
//!
//! Order: refuse a build with core test features (R6) or the desktop's test seams (R183), the
//! data directory, the single-instance
//! lock (R20), the core, the window, the runtime, the transport, the `Node`, the controller (with
//! the saved sync times of `health.json`) and the bridge (with the menu bar icon), the
//! connected-app server on `ext.sock` and the write of Chrome's host manifest (browser extension
//! design 2026-11-19 §4.1, §4.2), the relay poll, the start read of the device settings ("Keep
//! running in the menu bar…" and the auto-lock minutes); then the event loop and the quit
//! sequence (1C carry-forward).

#[cfg(not(target_os = "macos"))]
compile_error!("p2pass-desktop is a macOS app (phase 1)");

use std::cell::Cell;
use std::fs::{DirBuilder, Permissions};
use std::future::Future;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;

use p2pass_desktop::bridge;
use p2pass_desktop::bridge::connect::BridgeConnectUi;
use p2pass_desktop::connect::{self, ConnectServer, host_manifest};
use p2pass_desktop::controller::{AppController, OnlineCheck, SyncTimesSaver};
use p2pass_desktop::core_api::{
    Clock, Core, CoreConfig, KdfParams, KeyStore, Node, TEST_FEATURES_ENABLED,
};
use p2pass_desktop::instance::{InstanceLock, LOCK_RETRY};
use p2pass_desktop::platform::{self, Activation};
use p2pass_desktop::runtime::{Rt, SlintPost};
use p2pass_desktop::{AppWindow, BUNDLE_ID, TEST_SEAMS_ENABLED};
use p2pass_net_iroh::{IrohConfig, IrohTransport};
use slint::ComponentHandle;

/// The Keychain service of the generic passwords (the same string as the bundle id).
const KEYCHAIN_SERVICE: &str = "dk.fremvaerk.p2pass.desktop";
/// The bound of `node.shutdown()` and `transport.close()` together at quit.
const NETWORK_STOP_WAIT: Duration = Duration::from_secs(5);
/// The bound of the runtime shutdown after them (R22, R23).
const RUNTIME_STOP_WAIT: Duration = Duration::from_secs(1);

fn main() -> ExitCode {
    #[cfg(feature = "measure-first-frame")]
    p2pass_desktop::first_frame::start();
    if TEST_FEATURES_ENABLED {
        eprintln!(
            "p2pass-desktop was built with p2pass-core test features (test-keystore, \
             mem-transport or testutil). Build it with `cargo build -p p2pass-desktop`."
        );
        return ExitCode::from(2);
    }
    if TEST_SEAMS_ENABLED {
        eprintln!(
            "p2pass-desktop was built with its test seams (the `test-seams` feature). Build it \
             with `cargo build -p p2pass-desktop`."
        );
        return ExitCode::from(2);
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("p2pass-desktop: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let data = data_dir()?;
    // Held until the process ends: dropping it releases the lock.
    let Some(_lock) = single_instance(&data.join("app.lock"))? else {
        return Ok(());
    };
    // On an unsigned build this can show a keychain prompt before the window.
    let core = Core::open(CoreConfig {
        db_path: data.join("p2pass.sqlite3"),
        keystore: KeyStore::Keychain {
            service: KEYCHAIN_SERVICE.into(),
        },
        kdf: KdfParams::DESKTOP,
        clock: Clock::System,
        device_name: platform::device_name(),
    })
    .map_err(|e| format!("cannot open the vault store: {e}"))?;
    let app = AppWindow::new().map_err(|e| format!("cannot create the window: {e}"))?;
    #[cfg(feature = "measure-first-frame")]
    p2pass_desktop::first_frame::install(&app);
    // After `AppWindow::new()`: `SlintPost` needs the Slint backend.
    let rt = Rt::start(Arc::new(SlintPost));
    // Phase 1 has no offline mode: without a transport the app does not start.
    let transport = rt
        .block_on(IrohTransport::bind(
            core.transport_secret_key(),
            IrohConfig::default(),
        ))
        .map_err(|e| format!("cannot start the network: {e:#}"))?;
    // `Node::start` spawns on the current runtime and panics outside one. Sync runs while
    // locked (ADR 0009).
    let node = {
        let _rt = rt.tokio().enter();
        Node::start(core.clone(), Arc::clone(&transport))
    };
    let mut controller = AppController::new(node.clone(), online_check(&transport));
    // Sync details design §6: the saved sync times, from `health.json` (mode 0600).
    controller.open_sync_times(data.join("health.json"));
    let sync_times = controller.sync_times_saver();
    let ctl = Arc::new(Mutex::new(controller));
    // Held until the event loop ends: it runs the idle check (R121).
    let _installed = bridge::install(&app, Arc::clone(&ctl), &rt);
    // Browser extension design §4.2: the connected-app server, kept until the quit sequence.
    // Without its socket the app runs on, with no browser connection.
    let server = connect::start(
        core.clone(),
        Arc::new(BridgeConnectUi::new(&app, &ctl, &rt)),
        rt.tokio(),
        &data.join("ext.sock"),
    )
    .map_err(|e| eprintln!("p2pass-desktop: connected apps: cannot open ext.sock: {e}"))
    .ok();
    write_host_manifest(&rt);
    // R33: the relay check, 5 s once, then 2 s every 60 s; it ends at the runtime shutdown.
    AppController::start_relay_poll(&ctl, &rt.handle());
    // The Local Network banner stays hidden for the first 60 s (the macOS prompt may be open).
    AppController::start_lan_grace(&ctl, &rt.handle());
    // The device settings, read off the UI thread: "Keep running in the menu bar when the window
    // closes" (until it ends, the close button keeps running, the default) and the auto-lock
    // minutes of the idle check (until then, 15).
    AppController::start_settings_read(&ctl, &rt.handle());

    let quit = Rc::new(Quit(Cell::new(Some(QuitParts {
        app: app.as_weak(),
        ctl: Arc::clone(&ctl),
        server,
        rt,
        sync_times,
        node,
        transport,
    }))));
    // ⌘Q and Quit in the app menu (`NSApp terminate:`): AppKit exits after this notification, so
    // the event loop never returns on that path.
    platform::terminate::on_will_terminate({
        let quit = Rc::clone(&quit);
        move || quit.run()
    });
    // The event loop goes on while the window is hidden (the close button with "Keep running in the
    // menu bar…" on, `bridge/tray.rs`). The close button with it off, and Quit in the menu bar
    // icon's menu, end the loop (`slint::quit_event_loop`), and the quit sequence runs here.
    let ran = app
        .show()
        .and_then(|()| slint::run_event_loop_until_quit())
        .map_err(|e| format!("event loop: {e}"));
    let _ = app.hide();
    quit.run();
    // Held until here: the bridge holds only weak references.
    drop(ctl);
    ran
}

/// Browser extension design §4.1: Chrome's manifest of the native host, written on the blocking
/// pool when this executable runs from its bundle (`host_manifest::write_if_needed`). A failure is
/// one stderr line; the app runs on.
fn write_host_manifest(rt: &Rt) {
    let (exe, home) = match (
        std::env::current_exe().and_then(|exe| exe.canonicalize()),
        std::env::var_os("HOME"),
    ) {
        (Ok(exe), Some(home)) => (exe, PathBuf::from(home)),
        (Err(e), _) => {
            eprintln!("p2pass-desktop: Chrome host manifest: no path of this executable: {e}");
            return;
        }
        (_, None) => return,
    };
    rt.tokio().spawn_blocking(move || {
        if let Err(e) = host_manifest::write_if_needed(&exe, &home) {
            eprintln!("p2pass-desktop: Chrome host manifest: {e}");
        }
    });
}

/// `IrohTransport::online` for the controller.
fn online_check(transport: &Arc<IrohTransport>) -> OnlineCheck {
    let transport = Arc::clone(transport);
    Arc::new(
        move |timeout: Duration| -> Pin<Box<dyn Future<Output = bool> + Send>> {
            let transport = Arc::clone(&transport);
            Box::pin(async move { transport.online(timeout).await })
        },
    )
}

/// The quit sequence (1C carry-forward, R22). It runs once, on the quit path that comes first:
/// the parts are taken out on the first run.
struct Quit(Cell<Option<QuitParts>>);

/// What the quit sequence stops.
struct QuitParts {
    /// The window: its scan preview empties (R116).
    app: slint::Weak<AppWindow>,
    /// R92: its join requests go first; R56: then its copy leaves the clipboard; R109: then the
    /// camera of a scan stops.
    ctl: Arc<Mutex<AppController<IrohTransport>>>,
    /// Browser extension design §4.2: the connected-app server; `None` when its socket did not
    /// open.
    server: Option<ConnectServer>,
    rt: Rt,
    /// Sync details design §6: the last merge and save of the saved sync times.
    sync_times: SyncTimesSaver<IrohTransport>,
    node: Node<IrohTransport>,
    transport: Arc<IrohTransport>,
}

impl Quit {
    /// Browser extension design §4.2: first the connected-app server stops (its connections
    /// close, its socket goes; no browser request reaches the app after this). R92: then every
    /// join request goes (no answer is sent: core sends no `JoinConfirmClosed`
    /// at shutdown, and its shutdown rejects the joins). R56: then the clipboard (the copy p2pass
    /// put there, if it is still there: its 90 s timer stops with the runtime). R109: then the
    /// camera of a scan. Then the last merge and save of the saved sync times (sync details design
    /// §6: a store read and a file write, on the blocking pool), `node.shutdown()`, then
    /// `transport.close()` (a drop without `close()` keeps the connections about 60 s and iroh
    /// logs an error, 1C), at most 5 s together; then at most 1 s for the runtime (`Rt::quit`,
    /// R23). The main thread waits on a std channel, so the bound holds also when synchronous
    /// work blocks both async workers.
    fn run(&self) {
        let Some(QuitParts {
            app,
            ctl,
            server,
            rt,
            sync_times,
            node,
            transport,
        }) = self.0.take()
        else {
            return;
        };
        // Before `node.shutdown()` (in `stop`, below), on the main thread.
        drop(server);
        // On the main thread. Only that thread takes the controller's guard; `try_lock` so that a
        // quit that ever came while it is held skips these steps instead of waiting for itself.
        let app = app.upgrade();
        let first_steps =
            |c: &mut AppController<IrohTransport>| bridge::quit_first_steps(app.as_ref(), c);
        match ctl.try_lock() {
            Ok(mut c) => first_steps(&mut c),
            Err(TryLockError::Poisoned(c)) => first_steps(&mut c.into_inner()),
            Err(TryLockError::WouldBlock) => {
                eprintln!(
                    "p2pass-desktop: the join requests were not dropped, the clipboard was not \
                     cleared and the camera was not stopped at quit (controller busy)"
                );
            }
        }
        drop(ctl);
        // `node` and `transport` move into the stop future: they drop on the runtime, when it
        // ends or when the shutdown drops it.
        let stop = async move {
            // Before the node stops: its times are in memory only. A panic in the save is printed
            // by tokio and does not stop the rest.
            let _ = tokio::task::spawn_blocking(move || sync_times.merge_and_save()).await;
            node.shutdown().await;
            transport.close().await;
        };
        if !rt.quit(stop, NETWORK_STOP_WAIT, RUNTIME_STOP_WAIT) {
            eprintln!("p2pass-desktop: the network did not stop within {NETWORK_STOP_WAIT:?}");
        }
    }
}

/// `$HOME/Library/Application Support/p2pass/`, mode 0700.
fn data_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let dir = Path::new(&home).join("Library/Application Support/p2pass");
    let fail = |e: std::io::Error| format!("data directory {}: {e}", dir.display());
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(fail)?;
    // `mode` applies only to a directory that `create` makes.
    std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).map_err(fail)?;
    Ok(dir)
}

/// R20: the lock decides. `None`: another instance runs, and this one ends.
///
/// When the lock is taken, the other app with the bundle id is brought to the front. When no
/// such app runs (an unbundled dev build, or the owner is quitting), this one waits up to
/// `LOCK_RETRY` for the lock and becomes the primary instance if it gets it.
fn single_instance(path: &Path) -> Result<Option<InstanceLock>, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    if let Some(lock) = InstanceLock::try_acquire(path).map_err(fail)? {
        return Ok(Some(lock));
    }
    match platform::activate_other_instance(BUNDLE_ID) {
        Activation::Activated => return Ok(None),
        Activation::Refused => {
            eprintln!("p2pass is already running; macOS did not bring it to the front.");
            return Ok(None);
        }
        Activation::NotFound => {}
    }
    match InstanceLock::acquire_within(path, LOCK_RETRY).map_err(fail)? {
        Some(lock) => Ok(Some(lock)),
        None => {
            eprintln!("p2pass is already running.");
            Ok(None)
        }
    }
}
