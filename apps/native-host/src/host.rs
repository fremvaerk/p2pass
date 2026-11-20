//! The native messaging host (design 2026-11-19 §4.1): the caller check, the check of the data
//! directory, the app bundle that holds the host, the connect with one app start, and the frames
//! between Chrome and `ext.sock`.
//!
//! A frame is a `u32` length in native byte order, then that many bytes, at most [`MAX_FRAME`]:
//! Chrome's native messaging framing, and the framing of `p2pass_core::ipc`, which this crate
//! does not depend on. The host does not parse a frame body and never writes one to stderr
//! (Chrome logs the host's stderr).

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// The fixed id of the p2pass extension: the `key` in `apps/extension/src/manifest.json`.
pub const EXTENSION_ID: &str = "ipogbahaohkgnnafjleojnlmaedbnlbe";
/// The longest frame body in bytes (1 MiB), as `p2pass_core::ipc::MAX_FRAME`.
pub const MAX_FRAME: usize = 1 << 20;

/// Why the host stops. The text is one short line, without frame content.
#[derive(Debug)]
pub enum HostError {
    /// The first argument is not the origin of the p2pass extension.
    Caller,
    /// `HOME` is not set.
    NoHome,
    /// The data directory cannot be read (it is missing, for example).
    DataDir(io::Error),
    /// The data directory is not a directory of this user with mode 0700.
    DataDirUnsafe,
    /// `open` did not start, or it exited with an error.
    Launch(io::Error),
    /// No connect within the wait after the app start.
    NotRunning,
    /// A frame length over [`MAX_FRAME`].
    Oversize,
    /// A stream ended inside a frame.
    Truncated,
    /// A read or a write failed.
    Io(io::Error),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostError::Caller => f.write_str("the caller is not the p2pass extension"),
            HostError::NoHome => f.write_str("HOME is not set"),
            HostError::DataDir(e) => write!(f, "the p2pass data directory: {e}"),
            HostError::DataDirUnsafe => {
                f.write_str("the p2pass data directory is not this user's with mode 0700")
            }
            HostError::Launch(e) => write!(f, "p2pass did not start: {e}"),
            HostError::NotRunning => f.write_str("p2pass does not listen on its socket"),
            HostError::Oversize => write!(f, "a frame is over the limit of {MAX_FRAME} bytes"),
            HostError::Truncated => f.write_str("a stream ended inside a frame"),
            HostError::Io(e) => write!(f, "a read or a write failed: {e}"),
        }
    }
}

impl From<io::Error> for HostError {
    fn from(e: io::Error) -> HostError {
        // `read_exact` gives `UnexpectedEof` when the stream ends inside a frame.
        if e.kind() == io::ErrorKind::UnexpectedEof {
            HostError::Truncated
        } else {
            HostError::Io(e)
        }
    }
}

/// The time between two connects after the app start (design §4.1).
const RETRY: Duration = Duration::from_millis(200);
/// The copy buffer of one direction.
const CHUNK: usize = 64 * 1024;

/// Chrome starts the host with the caller's origin as the first argument. Only the p2pass
/// extension may use the host: Chrome's `allowed_origins` already limits it, and this is a
/// second guard (design §4.1).
pub fn check_caller(args: &[String]) -> Result<(), HostError> {
    let id = args
        .get(1)
        .and_then(|origin| origin.strip_prefix("chrome-extension://"))
        .and_then(|rest| rest.strip_suffix('/'));
    if id == Some(EXTENSION_ID) {
        Ok(())
    } else {
        Err(HostError::Caller)
    }
}

/// The directory of `ext.sock` must be a directory of `uid` with mode exactly 0700, so that no
/// other user can have put a socket there (design §4.1). A symbolic link is followed: what
/// counts is the directory that holds the socket.
pub fn check_socket_dir(dir: &Path, uid: u32) -> Result<(), HostError> {
    let meta = fs::metadata(dir).map_err(HostError::DataDir)?;
    if meta.is_dir() && meta.uid() == uid && meta.mode() & 0o7777 == 0o700 {
        Ok(())
    } else {
        Err(HostError::DataDirUnsafe)
    }
}

/// The app bundle that `exe` is in: `…/<name>.app` for `…/<name>.app/Contents/MacOS/<file>`, else
/// `None`. Only the path is read, so `exe` should have no symbolic link in it
/// ([`containing_bundle`]).
pub fn app_bundle_of(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let bundle = contents.parent()?;
    let is_app = bundle
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.len() > ".app".len() && name.ends_with(".app"));
    (exe.file_name().is_some()
        && macos.file_name() == Some("MacOS".as_ref())
        && contents.file_name() == Some("Contents".as_ref())
        && is_app)
        .then(|| bundle.to_path_buf())
}

/// The app bundle that holds the file `exe` names, after its symbolic links are resolved: the
/// app that the host starts (design §4.1). The host starts the bundle it is in, not an app found
/// by its bundle id, so that it never starts another build (a development bundle that
/// LaunchServices knows) against the user's data. `None` when `exe` cannot be resolved or is not
/// in a bundle.
pub fn containing_bundle(exe: &Path) -> Option<PathBuf> {
    app_bundle_of(&fs::canonicalize(exe).ok()?)
}

/// Connects to `socket`. If that fails, it calls `launch` one time, then tries a connect every
/// [`RETRY`] until `wait` has passed after the start.
pub fn connect_or_launch(
    socket: &Path,
    launch: &mut dyn FnMut() -> io::Result<()>,
    wait: Duration,
) -> Result<UnixStream, HostError> {
    if let Ok(stream) = UnixStream::connect(socket) {
        return Ok(stream);
    }
    launch().map_err(HostError::Launch)?;
    let deadline = Instant::now() + wait;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(HostError::NotRunning);
        }
        thread::sleep(RETRY.min(deadline - now));
        if let Ok(stream) = UnixStream::connect(socket) {
            return Ok(stream);
        }
    }
}

/// Copies the frames between Chrome and the app, one thread for each direction, until one
/// direction ends: its stream ends at a frame boundary, a length is over [`MAX_FRAME`], its
/// stream ends inside a frame, or a read or a write fails. The result of that direction is the
/// result. At the return the socket is shut down, so the app sees the close.
///
/// `forward` does not wait for the other direction. It can be blocked in a read of stdin, or in
/// a write to stdout that Chrome does not read, and nothing stops either. So both threads are
/// detached (hence `'static`): `main` returns right after `forward`, and the exit of the
/// process ends them. A thread drops its reader and its writer when its direction ends.
pub fn forward(
    mut chrome_in: impl Read + Send + 'static,
    mut chrome_out: impl Write + Send + 'static,
    socket: UnixStream,
) -> Result<(), HostError> {
    let mut to_app = socket.try_clone()?;
    let mut from_app = socket.try_clone()?;
    let (chrome_done, first) = mpsc::channel();
    let app_done = chrome_done.clone();
    let started = thread::Builder::new()
        .name("chrome-to-app".into())
        .spawn(move || {
            let _ = chrome_done.send(copy_frames(&mut chrome_in, &mut to_app));
        })
        .and_then(|_| {
            thread::Builder::new()
                .name("app-to-chrome".into())
                .spawn(move || {
                    let _ = app_done.send(copy_frames(&mut from_app, &mut chrome_out));
                })
        });
    let result = match started {
        // Each thread sends its result before it ends: `recv` fails only if both panicked.
        Ok(_) => first
            .recv()
            .unwrap_or_else(|_| Err(io::Error::other("the copy threads stopped").into())),
        Err(e) => Err(HostError::Io(e)),
    };
    let _ = socket.shutdown(Shutdown::Both);
    result
}

/// Copies frames from `from` to `to`, each one flushed, until `from` ends at a frame boundary.
fn copy_frames(from: &mut impl Read, to: &mut impl Write) -> Result<(), HostError> {
    let mut buf = vec![0; CHUNK];
    loop {
        let mut len = [0; 4];
        let first = loop {
            match from.read(&mut len) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                read => break read?,
            }
        };
        // The end of the stream before a length is the normal end.
        if first == 0 {
            return Ok(());
        }
        from.read_exact(&mut len[first..])?;
        let mut left = u32::from_ne_bytes(len) as usize;
        if left > MAX_FRAME {
            return Err(HostError::Oversize);
        }
        to.write_all(&len)?;
        while left > 0 {
            let part = &mut buf[..left.min(CHUNK)];
            from.read_exact(part)?;
            to.write_all(part)?;
            left -= part.len();
        }
        to.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufWriter;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread::JoinHandle;

    use sha2::{Digest, Sha256};

    use super::*;

    /// A test fails after this time instead of hanging.
    const LIMIT: Duration = Duration::from_secs(10);

    /// A new empty directory in the temp directory, removed on drop. The name is short: a socket
    /// path on macOS has at most 104 bytes.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let name = format!(
                "nh{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(name);
            fs::create_dir(&path).unwrap();
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn uid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and always succeeds.
        unsafe { libc::geteuid() }
    }

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut frame = u32::try_from(body.len()).unwrap().to_ne_bytes().to_vec();
        frame.extend_from_slice(body);
        frame
    }

    /// A stream pair: the first end for the host, the second for the test. A read of the
    /// test's end fails after [`LIMIT`].
    fn pair() -> (UnixStream, UnixStream) {
        let (host, test) = UnixStream::pair().unwrap();
        test.set_read_timeout(Some(LIMIT)).unwrap();
        (host, test)
    }

    /// Runs `forward` on a thread. Its result arrives on the receiver.
    fn spawn_forward(
        chrome_in: impl Read + Send + 'static,
        chrome_out: impl Write + Send + 'static,
        socket: UnixStream,
    ) -> mpsc::Receiver<Result<(), HostError>> {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(forward(chrome_in, chrome_out, socket));
        });
        rx
    }

    #[test]
    fn caller_must_be_the_extension() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let origin = format!("chrome-extension://{EXTENSION_ID}/");
        assert!(check_caller(&args(&["p2pass-native-host", &origin])).is_ok());
        let bad = [
            args(&[
                "p2pass-native-host",
                "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/",
            ]),
            args(&["p2pass-native-host"]),
            args(&[]),
            args(&[
                "p2pass-native-host",
                &format!("chrome-extension://{EXTENSION_ID}"),
            ]),
            args(&[
                "p2pass-native-host",
                &format!("chrome-extension://{EXTENSION_ID}//"),
            ]),
            // The origin as the program name is not the first argument.
            args(&[&origin]),
        ];
        for args in bad {
            assert!(
                matches!(check_caller(&args), Err(HostError::Caller)),
                "{args:?}"
            );
        }
    }

    #[test]
    fn socket_dir_mode_and_owner() {
        let dir = TempDir::new();
        let mode = |m| fs::set_permissions(&dir.0, fs::Permissions::from_mode(m)).unwrap();
        mode(0o700);
        assert!(check_socket_dir(&dir.0, uid()).is_ok());
        assert!(matches!(
            check_socket_dir(&dir.0, uid().wrapping_add(1)),
            Err(HostError::DataDirUnsafe)
        ));
        for other in [0o755, 0o750, 0o710, 0o701, 0o1700] {
            mode(other);
            assert!(
                matches!(
                    check_socket_dir(&dir.0, uid()),
                    Err(HostError::DataDirUnsafe)
                ),
                "{other:o}"
            );
        }
        mode(0o700);
        // A file with mode 0700 is not a directory.
        let file = dir.0.join("f");
        fs::write(&file, b"").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            check_socket_dir(&file, uid()),
            Err(HostError::DataDirUnsafe)
        ));
        assert!(matches!(
            check_socket_dir(&dir.0.join("missing"), uid()),
            Err(HostError::DataDir(_))
        ));
    }

    #[test]
    fn app_bundle_of_the_host_path() {
        let bundle = |path: &str| app_bundle_of(Path::new(path));
        assert_eq!(
            bundle("/Users/me/Applications/p2pass.app/Contents/MacOS/p2pass-native-host"),
            Some(PathBuf::from("/Users/me/Applications/p2pass.app"))
        );
        // Any bundle name: the host starts the bundle it is in, whatever its name.
        assert_eq!(
            bundle("/Users/me/.tmp/cargo/p2pass dev.app/Contents/MacOS/p2pass-native-host"),
            Some(PathBuf::from("/Users/me/.tmp/cargo/p2pass dev.app"))
        );
        for outside in [
            // A cargo build, and a copy outside a bundle.
            "/Users/me/p2pass/target/debug/p2pass-native-host",
            "/usr/local/bin/p2pass-native-host",
            // Not the bundle layout.
            "/Users/me/p2pass.app/Contents/Resources/p2pass-native-host",
            "/Users/me/p2pass.app/MacOS/p2pass-native-host",
            "/Users/me/p2pass/Contents/MacOS/p2pass-native-host",
            "/Users/me/p2pass.App/Contents/MacOS/p2pass-native-host",
            "/Users/me/.app/Contents/MacOS/p2pass-native-host",
            "/Contents/MacOS/p2pass-native-host",
            "p2pass-native-host",
            "",
        ] {
            assert_eq!(bundle(outside), None, "{outside}");
        }
    }

    #[test]
    fn containing_bundle_follows_symlinks() {
        let dir = TempDir::new();
        let macos = dir.0.join("Real.app/Contents/MacOS");
        fs::create_dir_all(&macos).unwrap();
        let host = macos.join("p2pass-native-host");
        fs::write(&host, b"").unwrap();
        let real = fs::canonicalize(dir.0.join("Real.app")).unwrap();
        assert_eq!(containing_bundle(&host), Some(real.clone()));
        // A link to the host from outside a bundle: the bundle of the file it names.
        let link = dir.0.join("p2pass-native-host");
        std::os::unix::fs::symlink(&host, &link).unwrap();
        assert_eq!(containing_bundle(&link), Some(real));
        // A link in the bundle layout to a host outside any bundle: no bundle, not the link's.
        let plain = dir.0.join("plain-host");
        fs::write(&plain, b"").unwrap();
        let fake = dir.0.join("Fake.app/Contents/MacOS");
        fs::create_dir_all(&fake).unwrap();
        std::os::unix::fs::symlink(&plain, fake.join("p2pass-native-host")).unwrap();
        assert_eq!(containing_bundle(&fake.join("p2pass-native-host")), None);
        // A path that does not exist.
        assert_eq!(
            containing_bundle(&dir.0.join("Gone.app/Contents/MacOS/x")),
            None
        );
    }

    #[test]
    fn connect_launches_once_then_retries() {
        let dir = TempDir::new();
        let path = dir.0.join("s");
        let mut calls = 0;
        let mut app: Option<JoinHandle<UnixStream>> = None;
        let mut launch = || {
            calls += 1;
            let path = path.clone();
            // The app binds its socket 300 ms after the start.
            app = Some(thread::spawn(move || {
                thread::sleep(Duration::from_millis(300));
                let listener = UnixListener::bind(&path).unwrap();
                listener.accept().unwrap().0
            }));
            Ok(())
        };
        let mut stream = connect_or_launch(&path, &mut launch, LIMIT).unwrap();
        assert_eq!(calls, 1);
        // The stream is connected to the app's listener.
        let mut accepted = app.take().unwrap().join().unwrap();
        accepted.set_read_timeout(Some(LIMIT)).unwrap();
        stream.write_all(b"x").unwrap();
        let mut byte = [0];
        accepted.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x");
    }

    #[test]
    fn connect_without_launch_when_the_app_listens() {
        let dir = TempDir::new();
        let path = dir.0.join("s");
        let _listener = UnixListener::bind(&path).unwrap();
        let mut calls = 0;
        assert!(
            connect_or_launch(
                &path,
                &mut || {
                    calls += 1;
                    Ok(())
                },
                LIMIT
            )
            .is_ok()
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn connect_gives_up_after_wait() {
        let dir = TempDir::new();
        let mut calls = 0;
        let wait = Duration::from_millis(500);
        let start = Instant::now();
        let result = connect_or_launch(
            &dir.0.join("s"),
            &mut || {
                calls += 1;
                Ok(())
            },
            wait,
        );
        assert!(matches!(result, Err(HostError::NotRunning)));
        assert_eq!(calls, 1);
        assert!(start.elapsed() >= wait);
    }

    #[test]
    fn connect_stops_when_launch_fails() {
        let dir = TempDir::new();
        let start = Instant::now();
        let result = connect_or_launch(
            &dir.0.join("s"),
            &mut || Err(io::Error::other("no app")),
            LIMIT,
        );
        assert!(matches!(result, Err(HostError::Launch(_))));
        assert!(start.elapsed() < LIMIT);
    }

    #[test]
    fn forward_copies_both_ways_verbatim() {
        // Chrome writes to `chrome` and reads `chrome_reads`; the app is `app`.
        let (chrome_in, chrome) = pair();
        let (chrome_out, mut chrome_reads) = pair();
        let (socket, mut app) = pair();
        // A `BufWriter`: the frames reach Chrome only if the host flushes.
        let done = spawn_forward(chrome_in, BufWriter::new(chrome_out), socket);

        // Chrome to the app: a small frame and one of `MAX_FRAME` bytes. A thread writes them:
        // the socket buffers are smaller than the big frame.
        let big: Vec<u8> = (0..MAX_FRAME).map(|i| (i % 251) as u8).collect();
        let to_app = [frame(br#"{"type":"Status"}"#), frame(&big)].concat();
        let writer = {
            let mut chrome = chrome.try_clone().unwrap();
            let bytes = to_app.clone();
            thread::spawn(move || chrome.write_all(&bytes).unwrap())
        };
        let mut got = vec![0; to_app.len()];
        app.read_exact(&mut got).unwrap();
        assert!(got == to_app, "the bytes at the app differ");
        writer.join().unwrap();

        // The app to Chrome: bytes that are not JSON, and an empty frame.
        let to_chrome = [frame(b"\x00\xff\n{\"a\":1}"), frame(b"")].concat();
        app.write_all(&to_chrome).unwrap();
        let mut got = vec![0; to_chrome.len()];
        chrome_reads.read_exact(&mut got).unwrap();
        assert_eq!(got, to_chrome);

        // The app closes while Chrome's side stays open: `forward` returns, and Chrome's side
        // closes with nothing more on it.
        drop(app);
        assert!(done.recv_timeout(LIMIT).unwrap().is_ok());
        let mut rest = Vec::new();
        chrome_reads.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
        drop(chrome);
    }

    #[test]
    fn forward_returns_when_chrome_closes() {
        let (chrome_in, chrome) = pair();
        let (chrome_out, mut chrome_reads) = pair();
        let (socket, mut app) = pair();
        let done = spawn_forward(chrome_in, chrome_out, socket);
        drop(chrome);
        assert!(done.recv_timeout(LIMIT).unwrap().is_ok());
        // Both sides are closed.
        let mut rest = Vec::new();
        app.read_to_end(&mut rest).unwrap();
        chrome_reads.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
    }

    #[test]
    fn oversize_frame_closes() {
        let over = u32::try_from(MAX_FRAME + 1).unwrap().to_ne_bytes();

        // From Chrome: nothing reaches the app, and both sides close.
        let (chrome_out, mut chrome_reads) = pair();
        let (socket, mut app) = pair();
        let chrome_in = io::Cursor::new([&over[..], b"rest"].concat());
        let done = spawn_forward(chrome_in, chrome_out, socket);
        assert!(matches!(
            done.recv_timeout(LIMIT).unwrap(),
            Err(HostError::Oversize)
        ));
        let mut rest = Vec::new();
        app.read_to_end(&mut rest).unwrap();
        chrome_reads.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());

        // From the app, while Chrome's side stays open: the same.
        let (chrome_in, chrome) = pair();
        let (chrome_out, mut chrome_reads) = pair();
        let (socket, mut app) = pair();
        let done = spawn_forward(chrome_in, chrome_out, socket);
        app.write_all(&over).unwrap();
        app.write_all(b"rest").unwrap();
        assert!(matches!(
            done.recv_timeout(LIMIT).unwrap(),
            Err(HostError::Oversize)
        ));
        app.read_to_end(&mut rest).unwrap();
        chrome_reads.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
        drop(chrome);
    }

    /// Chrome's stdout when Chrome does not read it: a write blocks until the test drops the
    /// sender of `gate`. `entered` tells the test that a write has started.
    struct BlockedOutput {
        gate: mpsc::Receiver<()>,
        entered: mpsc::Sender<()>,
    }

    impl Write for BlockedOutput {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            let _ = self.entered.send(());
            let _ = self.gate.recv();
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn forward_returns_while_chrome_output_is_blocked() {
        let over = u32::try_from(MAX_FRAME + 1).unwrap().to_ne_bytes();
        // Chrome's side ends with an oversize frame, then with the end of its stream.
        for oversize in [true, false] {
            let (gate, gate_rx) = mpsc::channel::<()>();
            let (entered_tx, entered) = mpsc::channel();
            let output = BlockedOutput {
                gate: gate_rx,
                entered: entered_tx,
            };
            let (chrome_in, mut chrome) = pair();
            let (socket, mut app) = pair();
            let done = spawn_forward(chrome_in, output, socket);
            // A frame from the app: the app-to-Chrome direction blocks in its write.
            app.write_all(&frame(b"{}")).unwrap();
            entered.recv_timeout(LIMIT).unwrap();
            if oversize {
                chrome.write_all(&over).unwrap();
            } else {
                chrome.shutdown(Shutdown::Write).unwrap();
            }
            let result = done.recv_timeout(LIMIT).expect("forward returns");
            if oversize {
                assert!(matches!(result, Err(HostError::Oversize)));
            } else {
                assert!(result.is_ok());
            }
            // The socket is closed.
            let mut rest = Vec::new();
            app.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty());
            drop(gate);
        }
    }

    #[test]
    fn truncated_frame_is_an_error() {
        let (chrome_out, mut chrome_reads) = pair();
        let (socket, _app) = pair();
        let mut cut = frame(b"0123456789");
        cut.truncate(8);
        let done = spawn_forward(io::Cursor::new(cut), chrome_out, socket);
        assert!(matches!(
            done.recv_timeout(LIMIT).unwrap(),
            Err(HostError::Truncated)
        ));
        let mut rest = Vec::new();
        chrome_reads.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
    }

    #[test]
    fn extension_id_matches_manifest() {
        let manifest = include_str!("../../extension/src/manifest.json");
        // The value of `"key"`: base64 has no quote, so it is the text between the next two.
        let (_, after) = manifest
            .split_once("\"key\"")
            .expect("the manifest has a key");
        let key = after.split('"').nth(1).expect("the key is a string");
        let der = data_encoding::BASE64.decode(key.as_bytes()).unwrap();
        let digest = Sha256::digest(&der);
        // As Chrome computes it: the first 32 hex digits, each digit 0-f written as a-p.
        let id: String = digest[..16]
            .iter()
            .flat_map(|b| [b >> 4, b & 0x0f])
            .map(|d| char::from(b'a' + d))
            .collect();
        assert_eq!(id, EXTENSION_ID);
    }
}
