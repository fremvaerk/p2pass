//! Two `p2pass-node` processes on localhost (plan 1C Task 7): pairing through an invite, then the
//! sync of a login that a second process wrote on the inviter's `--dir` while the inviter's node
//! ran, and a second process on the joiner's `--dir` that lists it while the joiner's node runs.
//!
//! Every process runs with `--relay disabled --mdns off --pkarr off --loopback`: no internet, no
//! multicast, every socket on 127.0.0.1. Every wait is bounded. Every child is a [`Proc`], which
//! kills and reaps its process when it drops, so a failed assertion leaves no process behind;
//! the long-running children also get `--seconds`, so they end even if this test process is
//! killed.
#![cfg(feature = "dev-node")]

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_p2pass-node");
/// The bound of one command and of one expected output line.
const STEP: Duration = Duration::from_secs(30);
/// The login must show on B within this time after B's `serve` started (brief: 20 s).
const LIST_WITHIN: Duration = Duration::from_secs(20);
const LIST_EVERY: Duration = Duration::from_millis(500);

/// A child process of the tool. Dropping it kills and reaps the process.
struct Proc {
    name: String,
    child: Child,
    /// The stdout lines, in order, from a reader thread.
    lines: Receiver<String>,
    /// Everything the process wrote to stderr so far, for failure messages.
    stderr: Arc<Mutex<String>>,
    /// Lines read and skipped by `line_starting`, for failure messages.
    skipped: Vec<String>,
}

impl Proc {
    fn spawn(name: &str, dir: &Path, args: &[&str]) -> Proc {
        let mut child = Command::new(BIN)
            .args(["--dir", dir.to_str().expect("utf-8 temp dir")])
            .args(["--relay", "disabled", "--mdns", "off", "--pkarr", "off"])
            .arg("--loopback")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{name}: spawn {BIN}: {e}"));
        let stdout = child.stdout.take().expect("piped stdout");
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut pipe = child.stderr.take().expect("piped stderr");
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = stderr.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = pipe.read(&mut buf) {
                sink.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });
        Proc {
            name: name.to_string(),
            child,
            lines,
            stderr,
            skipped: Vec::new(),
        }
    }

    fn stderr(&self) -> String {
        self.stderr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// What a failure message shows of this process.
    fn report(&mut self) -> String {
        let exit = self.child.try_wait().ok().flatten();
        format!(
            "{}: exit {exit:?}; stdout lines skipped: {:?}; stderr:\n{}",
            self.name,
            self.skipped,
            self.stderr()
        )
    }

    /// The next stdout line, within `within`.
    fn line(&mut self, within: Duration) -> String {
        match self.lines.recv_timeout(within) {
            Ok(line) => line,
            Err(RecvTimeoutError::Timeout) => {
                panic!("no stdout line within {within:?}. {}", self.report())
            }
            Err(RecvTimeoutError::Disconnected) => {
                // Give the stderr thread a moment to read the last words.
                thread::sleep(Duration::from_millis(100));
                panic!("stdout closed. {}", self.report())
            }
        }
    }

    /// The first stdout line that starts with `prefix`, within `within`; earlier lines are
    /// skipped.
    fn line_starting(&mut self, prefix: &str, within: Duration) -> String {
        let deadline = Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                panic!(
                    "no line starting with {prefix:?} within {within:?}. {}",
                    self.report()
                );
            }
            let line = self.line(left);
            if line.starts_with(prefix) {
                return line;
            }
            self.skipped.push(line);
        }
    }

    /// The exit status, within `within`.
    fn wait(&mut self, within: Duration) -> ExitStatus {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return status;
            }
            if Instant::now() >= deadline {
                panic!("no exit within {within:?}. {}", self.report());
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn running(&mut self) -> bool {
        self.child.try_wait().expect("try_wait").is_none()
    }

    /// Every remaining stdout line, until the process closes its stdout (within `STEP`).
    fn rest(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        let deadline = Instant::now() + STEP;
        loop {
            match self
                .lines
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(line) => out.push(line),
                Err(RecvTimeoutError::Disconnected) => return out,
                Err(RecvTimeoutError::Timeout) => panic!("stdout not closed. {}", self.report()),
            }
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs a one-shot command to its end and returns its stdout lines. Panics when it fails or
/// does not end within `STEP` (the process is killed then).
fn run(name: &str, dir: &Path, args: &[&str]) -> Vec<String> {
    let mut p = Proc::spawn(name, dir, args);
    let status = p.wait(STEP);
    if !status.success() {
        panic!("failed: {status}. {}", p.report());
    }
    p.rest()
}

fn is_vault_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[test]
fn two_processes_pair_and_sync() {
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (dir_a.path(), dir_b.path());

    // 1. A sets up, creates a vault and runs the invite as a long-running child.
    run("A init", a, &["init"]);
    let created = run("A create-vault", a, &["create-vault", "Shared"]);
    let [vault] = created.as_slice() else {
        panic!("create-vault prints one line, the vault id: {created:?}");
    };
    assert!(is_vault_id(vault), "a vault id in hex: {vault:?}");
    let mut invite = Proc::spawn(
        "A invite",
        a,
        &["invite", vault, "--yes", "--seconds", "120"],
    );
    let code = invite.line_starting("P2PASS1:", STEP);

    // 2. B sets up and joins through the code: both show the same code, B joins and exits.
    run("B init", b, &["init"]);
    let mut join = Proc::spawn("B join", b, &["join", &code]);
    let b_sas = join.line(STEP);
    assert!(
        b_sas.len() == "SAS 123 456".len() && b_sas.starts_with("SAS "),
        "B shows the code: {b_sas:?}"
    );
    let a_sas = invite.line_starting("SAS ", STEP);
    assert_eq!(a_sas, b_sas, "both devices show the same code");
    assert_eq!(join.line(STEP), format!("joined {vault}"));
    let status = join.wait(STEP);
    assert!(
        status.success(),
        "B's join ends: {status}. {}",
        join.report()
    );

    // 3. A second process on A's --dir writes a login while A's invite process runs.
    run(
        "A put-login",
        a,
        &["put-login", vault, "GitHub", "octo", "pw1"],
    );
    assert!(
        invite.running(),
        "A's invite process still runs. {}",
        invite.report()
    );

    // 4. B serves: it holds A's hint from the invite and dials A; the new session's backfill
    //    carries the login.
    let mut serve = Proc::spawn("B serve", b, &["serve", "--seconds", "30"]);

    // 5. A second process on B's --dir lists the login while B's serve runs.
    let deadline = Instant::now() + LIST_WITHIN;
    loop {
        let lines = run("B list", b, &["list", vault]);
        if lines.iter().any(|l| l == "GitHub\tocto") {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "B lists no GitHub login within {LIST_WITHIN:?}: {lines:?}.\n{}\n{}",
                serve.report(),
                invite.report()
            );
        }
        thread::sleep(LIST_EVERY);
    }
    assert!(serve.running(), "B's serve still runs. {}", serve.report());
    serve.line_starting(&format!("status {vault} InSync"), STEP);

    // 6. Both children are killed and reaped as their guards drop.
    drop(serve);
    drop(invite);
}
