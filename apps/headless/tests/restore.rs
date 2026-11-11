//! The restore drill (design §4.5, plan call P4): devices A and C in this process (a core with an
//! in-memory key store and the fast test KDF, iroh on loopback), the node as `p2pass-headless`
//! child processes on loopback with relay, mDNS and pkarr off. A backs up to the node, goes
//! away, and C restores from the node alone. At the end, a real SIGTERM stops `run` (ruling R5).
//!
//! Every wait is bounded. A child is killed and reaped when its `Proc` drops, so a failed
//! assertion leaves no process behind.
#![cfg(feature = "test-seams")]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use p2pass_core::keystore::{KeyStore, MemoryKeyStore};
use p2pass_core::model::{Entry, EntryBody, Login};
use p2pass_core::{
    Clock, Core, CoreConfig, CoreEvent, FolderFilter, JoinRequestId, KdfParams, Node, NodeOptions,
    Sas, VaultId,
};
use p2pass_net_iroh::{IrohConfig, IrohTransport, RelayChoice};
use tokio::sync::broadcast::{self, error::RecvError};

const BIN: &str = env!("CARGO_BIN_EXE_p2pass-headless");
const PASSWORD: &str = "node master password";
/// The bound of one step: a command, an expected line, a sync. Long enough for an unlock with
/// `KdfParams::DESKTOP` in a debug build.
const STEP: Duration = Duration::from_secs(180);

/// A child process of `p2pass-headless` on the node's `DIR`.
struct Proc {
    name: String,
    child: Child,
    stdin: Option<ChildStdin>,
    out: Receiver<String>,
    err: Receiver<String>,
    /// Everything the process wrote, for failure messages and the secret checks.
    log: Arc<Mutex<String>>,
}

fn lines_of(
    pipe: impl Read + Send + 'static,
    tag: &'static str,
    log: Arc<Mutex<String>>,
) -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            let Ok(line) = line else { break };
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_str(&format!("{tag}{line}\n"));
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

impl Proc {
    fn spawn(name: &str, dir: &Path, args: &[&str]) -> Proc {
        let mut child = Command::new(BIN)
            .arg("--dir")
            .arg(dir)
            .args(["--loopback", "--relay", "disabled", "--mdns", "off"])
            .args(["--pkarr", "off", "--prompts-from-stdin"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{name}: spawn {BIN}: {e}"));
        let log = Arc::new(Mutex::new(String::new()));
        let out = lines_of(child.stdout.take().unwrap(), "out: ", Arc::clone(&log));
        let err = lines_of(child.stderr.take().unwrap(), "err: ", Arc::clone(&log));
        Proc {
            name: name.into(),
            stdin: child.stdin.take(),
            child,
            out,
            err,
            log,
        }
    }

    fn log(&self) -> String {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn write(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin is open");
        writeln!(stdin, "{line}").unwrap_or_else(|e| panic!("{}: write stdin: {e}", self.name));
        stdin.flush().unwrap();
    }

    /// The first line on stdout (`err == false`) or stderr that contains `needle`.
    fn line_with(&mut self, err: bool, needle: &str) -> String {
        let deadline = Instant::now() + STEP;
        let rx = if err { &self.err } else { &self.out };
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(line) if line.contains(needle) => return line,
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => {
                    panic!("{}: no line with {needle:?}:\n{}", self.name, self.log())
                }
                Err(RecvTimeoutError::Disconnected) => {
                    panic!("{}: ended before {needle:?}:\n{}", self.name, self.log())
                }
            }
        }
    }

    fn out_line(&mut self, needle: &str) -> String {
        self.line_with(false, needle)
    }

    fn err_line(&mut self, needle: &str) -> String {
        self.line_with(true, needle)
    }

    /// Waits (bounded) for the exit.
    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + STEP;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "{}: still runs:\n{}",
                self.name,
                self.log()
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_success(&mut self) {
        let status = self.wait();
        // The reader threads see the end of the pipes after the exit; give them a moment.
        thread::sleep(Duration::from_millis(100));
        assert!(status.success(), "{}: {status}:\n{}", self.name, self.log());
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn node_dir() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    tmp
}

fn socket(dir: &Path) -> PathBuf {
    dir.join("control.sock")
}

/// One `Status` request on the control socket, in the framing of spec §9.1 (a native-endian
/// `u32` length, then JSON).
fn status_json(dir: &Path) -> serde_json::Value {
    let mut s = std::os::unix::net::UnixStream::connect(socket(dir)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let body = br#"{"type":"Status"}"#;
    s.write_all(&u32::try_from(body.len()).unwrap().to_ne_bytes())
        .unwrap();
    s.write_all(body).unwrap();
    let mut len = [0u8; 4];
    s.read_exact(&mut len).unwrap();
    let mut reply = vec![0u8; u32::from_ne_bytes(len) as usize];
    s.read_exact(&mut reply).unwrap();
    serde_json::from_slice(&reply).unwrap()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A device in this process: the system clock (as the node), the fast test KDF, iroh on
/// loopback, and a 2 s re-check, so its vectors reach the node soon (ruling R8).
struct Device {
    _dir: tempfile::TempDir,
    node: Node<IrohTransport>,
    transport: Arc<IrohTransport>,
}

impl Device {
    async fn new(name: &str) -> Device {
        let dir = tempfile::tempdir().unwrap();
        let core = Core::open(CoreConfig {
            db_path: dir.path().join("p2pass.db"),
            keystore: KeyStore::Memory(MemoryKeyStore::default()),
            kdf: KdfParams::TEST,
            clock: Clock::System,
            device_name: name.into(),
        })
        .unwrap();
        core.setup("device pw").unwrap();
        let cfg = IrohConfig {
            relay: RelayChoice::Disabled,
            mdns: false,
            pkarr_dns: false,
            allow_loopback: true,
            ..IrohConfig::default()
        };
        let transport = IrohTransport::bind_with(core.transport_secret_key(), cfg, |b| {
            b.clear_ip_transports()
                .bind_addr("127.0.0.1:0")
                .expect("127.0.0.1:0 is a socket address")
        })
        .await
        .unwrap();
        let node = Node::start_with(
            core,
            transport.clone(),
            NodeOptions {
                recheck_after: Duration::from_secs(2),
            },
        );
        Device {
            _dir: dir,
            node,
            transport,
        }
    }

    fn core(&self) -> &Core {
        self.node.core()
    }

    fn save(&self, vault: VaultId, title: &str) {
        let entry = Entry::new(EntryBody::Login(Login {
            title: title.into(),
            username: format!("{title}@example.com"),
            password: format!("{title} password"),
            urls: vec![],
            totp_secret: None,
            notes: String::new(),
        }));
        self.core().entry().save(vault, &entry).unwrap();
    }

    fn logins(&self, vault: VaultId) -> Vec<(String, Option<String>)> {
        let mut list: Vec<_> = self
            .core()
            .entry()
            .list(vault, FolderFilter::All)
            .unwrap()
            .into_iter()
            .map(|e| (e.title, e.username))
            .collect();
        list.sort();
        list
    }

    async fn stop(self) {
        tokio::time::timeout(Duration::from_secs(30), async {
            self.node.shutdown().await;
            self.transport.close().await;
        })
        .await
        .expect("the device stops");
    }
}

/// The next `JoinConfirm` on an inviter's events.
async fn join_confirm(
    events: &mut broadcast::Receiver<CoreEvent>,
) -> (JoinRequestId, String, Sas, bool) {
    tokio::time::timeout(STEP, async {
        loop {
            match events.recv().await {
                Ok(CoreEvent::JoinConfirm {
                    request,
                    device_name,
                    sas,
                    relayed,
                    ..
                }) => return (request, device_name, sas, relayed),
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect("no JoinConfirm")
}

/// The `received_all_at` of `member` in the first vault of the node's status.
fn received_all_at(status: &serde_json::Value, member: &str) -> Option<u64> {
    status["vaults"][0]["members"]
        .as_array()?
        .iter()
        .find(|m| m["peer"] == member)?["received_all_at"]
        .as_u64()
}

#[test]
fn restore_drill_without_the_original_device() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let tmp = node_dir();
    let dir = tmp.path();

    // The node: init (the password twice), then the service in the background.
    let mut init = Proc::spawn("init", dir, &["init", "--name", "backup node"]);
    init.write(PASSWORD);
    init.write(PASSWORD);
    init.wait_success();
    let mut svc = Proc::spawn("run", dir, &["run"]);
    let deadline = Instant::now() + STEP;
    while std::os::unix::net::UnixStream::connect(socket(dir)).is_err() {
        assert!(
            Instant::now() < deadline,
            "run did not listen:\n{}",
            svc.log()
        );
        assert!(
            svc.child.try_wait().unwrap().is_none(),
            "run ended:\n{}",
            svc.log()
        );
        thread::sleep(Duration::from_millis(50));
    }

    // A, the original device, with three logins.
    let a = rt.block_on(Device::new("laptop"));
    let vault = a.core().vault().create("Shared").unwrap();
    for title in ["mail", "bank", "shop"] {
        a.save(vault, title);
    }

    // The node joins A's vault.
    let mut events = a.core().events();
    let ticket = a.node.invite().create(vault).unwrap();
    let mut join = Proc::spawn("join", dir, &["join"]);
    // The invite code first, then the password (design §4.4).
    join.write(&ticket.code);
    join.write(PASSWORD);
    let (request, joiner_name, sas, relayed) = rt.block_on(join_confirm(&mut events));
    assert_eq!(joiner_name, "backup node");
    assert!(!relayed, "a direct join on loopback");
    let code_line = join.err_line("Code: ");
    assert!(code_line.ends_with(&format!("Code: {sas}")), "{code_line}");
    join.err_line("Compare it with the confirm dialog on the other device.");
    a.node.invite().confirm(request, true);
    assert_eq!(
        join.out_line("joined"),
        format!("joined {}", vault.to_hex())
    );
    assert_eq!(join.out_line("synced"), "synced");
    join.wait_success();

    // Two more logins, and the node has every one of them: first the node holds as many
    // records of the vault as A (a re-check vector that A sent before its last saves can give
    // a fresh `received_all_at` without them), then a `received_all_at` after the saves.
    a.save(vault, "forum");
    a.save(vault, "phone");
    let last_save = now_ms();
    let a_id = a.core().peer_id().to_hex();
    let a_records = a.core().vault().record_count(vault).unwrap();
    let deadline = Instant::now() + STEP;
    loop {
        let status = status_json(dir);
        if status["vaults"][0]["record_count"].as_u64() == Some(a_records)
            && received_all_at(&status, &a_id).is_some_and(|at| at >= last_save)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the node did not receive A's last logins: {status}\n{}",
            svc.log()
        );
        thread::sleep(Duration::from_millis(250));
    }
    let want = a.logins(vault);
    assert_eq!(want.len(), 5);
    rt.block_on(a.stop());

    // The restore: the node invites the new device C.
    let mut invite = Proc::spawn("invite", dir, &["invite"]);
    invite.write(PASSWORD);
    invite.err_line("1. Shared");
    invite.write("1");
    let secret = invite.out_line("secret ");
    let code = secret.strip_prefix("secret ").unwrap().to_owned();
    invite.err_line("Paste this code on the new device.");
    let c = rt.block_on(Device::new("new mac"));
    let session = rt
        .block_on(async { tokio::time::timeout(STEP, c.node.invite().accept(&code)).await })
        .unwrap()
        .unwrap();
    let asked = invite.err_line("wants to join. Code: ");
    assert!(
        asked.ends_with(&format!("new mac wants to join. Code: {}", session.sas())),
        "{asked}"
    );
    invite.write("y");
    let joined = rt
        .block_on(async { tokio::time::timeout(STEP, session.finish()).await })
        .unwrap()
        .unwrap();
    assert_eq!(joined, vault);
    assert_eq!(invite.out_line("admitted"), "admitted, synced");
    invite.wait_success();
    // A direct join: no relay line.
    assert!(
        !invite.log().contains("This join goes through a relay"),
        "{}",
        invite.log()
    );
    assert_eq!(c.logins(vault), want);

    // No secret in any output of the node, also not as the hex of the socket (F3), but the
    // code on the test seam's stdout.
    for p in [&init, &svc, &join, &invite] {
        let log = p.log();
        for secret in [PASSWORD, &ticket.code] {
            assert!(!log.contains(secret), "{}: {log}", p.name);
            assert!(!log.contains(&hex::encode(secret)), "{}: {log}", p.name);
        }
    }
    assert!(!svc.log().contains(&code), "{}", svc.log());
    assert!(!svc.log().contains(&hex::encode(&code)), "{}", svc.log());

    // A real SIGTERM stops the service: the socket is gone and the node lock is free.
    let pid = rustix::process::Pid::from_child(&svc.child);
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    svc.wait_success();
    assert!(!socket(dir).exists(), "control.sock is left");
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("node.lock"))
        .unwrap();
    lock.try_lock().expect("node.lock is free");
    rt.block_on(c.stop());
}
