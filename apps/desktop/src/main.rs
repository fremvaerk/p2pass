//! p2pass desktop: start-up. A thin binary over the `p2pass_desktop` library.
//!
//! Order: refuse a build with core test features (R6), the data directory, the single-instance
//! lock (R20), the core, the window. Task 3 adds the runtime, the transport, the `Node` and the
//! quit sequence.

#[cfg(not(target_os = "macos"))]
compile_error!("p2pass-desktop is a macOS app (phase 1)");

use std::fs::{DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use p2pass_desktop::core_api::{
    Clock, Core, CoreConfig, KdfParams, KeyStore, TEST_FEATURES_ENABLED,
};
use p2pass_desktop::instance::{InstanceLock, LOCK_RETRY};
use p2pass_desktop::platform::{self, Activation};
use p2pass_desktop::{AppWindow, BUNDLE_ID};
use slint::ComponentHandle;

/// The Keychain service of the generic passwords (the same string as the bundle id).
const KEYCHAIN_SERVICE: &str = "dk.fremvaerk.p2pass.desktop";

fn main() -> ExitCode {
    if TEST_FEATURES_ENABLED {
        eprintln!(
            "p2pass-desktop was built with p2pass-core test features (test-keystore, \
             mem-transport or testutil). Build it with `cargo build -p p2pass-desktop`."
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
    let _core = Core::open(CoreConfig {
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
    app.run().map_err(|e| format!("event loop: {e}"))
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
