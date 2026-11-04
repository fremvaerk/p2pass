//! p2pass desktop: start-up. A thin binary over the `p2pass_desktop` library.
//!
//! Order: refuse a build with core test features (R6), the data directory, the single-instance
//! lock, the core, the window. Task 3 adds the runtime, the transport, the `Node` and the quit
//! sequence.

use std::fs::{DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use p2pass_desktop::core_api::{
    Clock, Core, CoreConfig, KdfParams, KeyStore, TEST_FEATURES_ENABLED,
};
use p2pass_desktop::{AppWindow, platform};
use slint::ComponentHandle;

/// The Keychain service of the generic passwords; also the bundle id.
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
    // Held until the process ends: dropping the file releases the lock.
    let Some(_lock) = single_instance(&data)? else {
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

/// Takes `app.lock` and writes this process id into it. `None` when another instance holds the
/// lock: that instance is asked to come to the front, and this one ends.
fn single_instance(data: &Path) -> Result<Option<File>, String> {
    let path = data.join("app.lock");
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(fail)?;
    match file.try_lock() {
        Ok(()) => {
            file.set_len(0).map_err(fail)?;
            write!(file, "{}", std::process::id()).map_err(fail)?;
            Ok(Some(file))
        }
        Err(TryLockError::WouldBlock) => {
            let mut pid = String::new();
            file.read_to_string(&mut pid).map_err(fail)?;
            if let Ok(pid) = pid.trim().parse::<i32>() {
                platform::activate_process(pid);
            }
            Ok(None)
        }
        Err(TryLockError::Error(e)) => Err(fail(e)),
    }
}
