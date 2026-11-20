//! `p2pass-native-host`: the Chrome native messaging host of p2pass (design 2026-11-19 §4.1).
//!
//! Chrome starts it for the extension's native port, in `p2pass.app/Contents/MacOS/`. It forwards
//! the frames between Chrome's stdin and stdout and the desktop app's `ext.sock`. Stdout is the
//! channel to Chrome: nothing else writes to it. An error is one line on stderr (Chrome logs it)
//! and the exit code 1.

mod host;

use std::io;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use host::HostError;

/// The connect retries after the app start (design §4.1).
const CONNECT_WAIT: Duration = Duration::from_secs(10);

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("p2pass-native-host: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), HostError> {
    let home = std::env::var_os("HOME").ok_or(HostError::NoHome)?;
    // Lossy: an argument that is not UTF-8 is not the extension's origin either.
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    host::check_caller(&args)?;
    let dir = Path::new(&home).join("Library/Application Support/p2pass");
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    host::check_socket_dir(&dir, unsafe { libc::geteuid() })?;
    let socket = host::connect_or_launch(&dir.join("ext.sock"), &mut launch, CONNECT_WAIT)?;
    // Nothing may wait after `forward`: a copy thread can still block in a read of stdin or a
    // write to stdout, and the exit of the process ends it.
    host::forward(io::stdin(), io::stdout(), socket)
}

/// Starts the app bundle that holds this host (`host::containing_bundle`) with LaunchServices
/// without activation, so Chrome stays in front. Not by its bundle id: that could start another
/// build that LaunchServices knows (a development bundle) against the user's data. A host that is
/// not in a bundle starts nothing: one line on stderr, and the connect wait then ends as for an
/// app that does not come up. The child gets none of the host's streams: stdin and stdout are
/// Chrome's, and its stderr would add lines to Chrome's log.
fn launch() -> io::Result<()> {
    let Some(bundle) = std::env::current_exe()
        .ok()
        .and_then(|exe| host::containing_bundle(&exe))
    else {
        eprintln!("p2pass-native-host: the host is not in an app bundle, so it starts no app");
        return Ok(());
    };
    let status = Command::new("/usr/bin/open")
        .arg("-g")
        .arg(&bundle)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("open: {status}")))
    }
}
