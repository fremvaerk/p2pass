//! `p2pass-node`: a p2pass device on iroh, driven from a shell (plan 1C Task 7). It runs the
//! two-process test (`tests/two_process.rs`) and the manual checks in
//! `docs/testing/net-iroh-manual.md`.
//!
//! A DEV TOOL, NOT A PRODUCT BINARY. It exists only with the cargo feature `dev-node`, and it
//! keeps the device key and the topic keys in plain files (`KeyStore::InsecureFile`, under
//! `DIR/keys`), uses the fast test cost for Argon2id (`KdfParams::TEST`) and takes the master
//! password on the command line. Never use it for real secrets.
//!
//! Output. stdout carries only the lines named in [`USAGE`]: the device id, a vault id, an entry
//! id, the invite code, `SAS 123 456`, `joined <vault id>`, `status <vault id> <status>` and
//! `title<TAB>username`. Everything else (notes, prompts, errors, `RUST_LOG` logs) goes to
//! stderr. The tool never prints a vault key, a topic key, the device key, a wire message or a
//! join frame; the only secret it prints is the invite code (which holds the invite secret),
//! because that is what the other device types in.
//!
//! One `--dir` is one device: `DIR/p2pass.db` (SQLite) and `DIR/keys` (the key files).
//!
//! Network commands (`serve`, `invite`, `join`) hold an exclusive lock on `DIR/node.lock` while
//! they run: two of them on one `--dir` would be two iroh endpoints with one device key, so the
//! second one stops with an error. The OS releases the lock when the process ends, also on a kill.
//!
//! A one-shot command (`create-vault`, `put-login`, `list`, `allow-relay`) may run as a second
//! process on the `--dir` of a running `serve` or `invite`:
//! - It opens its own `Core` on the same SQLite file (WAL mode, so reads never wait for the
//!   other process) and reads the same key files. Core sets no busy timeout, so a write that
//!   meets the other process's write lock fails at once with `Storage("database is locked")`;
//!   the tool then runs the whole command again (open, unlock, the command), at most 5 more
//!   times, 200 ms apart. Even `list` writes: the unlock updates index rows. Each write takes
//!   its `seq` inside its SQLite transaction, so two processes never give two records one `seq`
//!   (no false "forked" device).
//! - The running node sees the change only at its next store read: a new sync session (the
//!   vector, checkpoint and backfill come from the store) or its 5-minute re-check. Local-write
//!   events and `VaultsChanged` are in-process, so a login saved by a second process is not
//!   pushed on an open session, and a vault created or an `allow-relay` changed by a second
//!   process changes the running node's dials only after a restart of `serve`.
//! - A sync session of the running node whose write meets the second process's lock ends with
//!   that error and is retried with the usual backoff (the first retry after 0.5–1 s).
//! - Each process has its own hybrid logical clock, loaded from the store when it opens, and the
//!   running node may store its older clock over a newer one. Stamps follow the system clock, so
//!   this matters only for two writes to one entry in one millisecond or with a clock that runs
//!   backwards. The running node writes no entries (only the member record of a join it admits).

use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use p2pass_core::keystore::KeyStore;
use p2pass_core::model::{Entry, EntryBody, Kind, Login};
use p2pass_core::{
    Clock, Core, CoreConfig, CoreEvent, Error, FolderFilter, JoinRequestId, KdfParams, LockState,
    Node, SyncStatus, VaultId,
};
use p2pass_net_iroh::{IrohConfig, IrohTransport, RelayChoice};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::mpsc;

const USAGE: &str = "\
p2pass-node: a p2pass device on iroh, for tests from a shell.
DEV TOOL, NOT A PRODUCT BINARY: the device key is kept in plain files (DIR/keys), the KDF uses
the fast test cost, and the master password is a command-line argument. Never use real secrets.

usage: p2pass-node --dir DIR [--relay default|disabled] [--mdns on|off] [--pkarr on|off]
                   [--loopback] [--password PW] <command>

commands:
  init                          set up the device; prints \"device <device id>\"
  create-vault NAME             prints the vault id
  invite VAULT_ID [--yes] [--seconds N]
                                prints the invite code, then \"SAS 123 456\" when a device asks
                                to join; --yes allows the first direct request (never a
                                relayed one), else answer y or n on stdin; then keeps running
                                as `serve` does
  join CODE                     prints \"SAS 123 456\", then \"joined <vault id>\", waits at most
                                10 s for the first sync, then exits
  put-login VAULT_ID TITLE USERNAME PW
                                saves a login; prints \"saved <entry id>\"
  list VAULT_ID                 prints \"title<TAB>username\" lines
  allow-relay VAULT_ID on|off   sets the vault's \"Allow relayed sync\"
  serve [--seconds N]           runs the node; prints \"status <vault id> <status>\" on change,
                                <status>: NoPeers | Syncing | InSync | Paused relay_only=<ids>
                                (the first 8 hex digits of each device id); stops after N
                                seconds, or on Ctrl-C

flags:
  --dir DIR         the device: DIR/p2pass.db and DIR/keys (init creates DIR)
  --relay           default: n0's public relays; disabled: direct paths only (default: default)
  --mdns            LAN discovery (default: on)
  --pkarr           pkarr/DNS publish and lookup by device id (default: on with --relay default,
                    off with --relay disabled: pkarr publishes relay URLs only)
  --loopback        bind 127.0.0.1 only and keep loopback addresses (localhost tests)
  --password PW     the master password (default: p2pass-node)

serve, invite and join lock DIR/node.lock: one network process per DIR. A one-shot command may
run next to them on the same DIR; a running node sees its writes at its next session (or after
5 minutes), and a changed vault list or allow-relay after a restart of serve.
RUST_LOG (for example RUST_LOG=iroh=debug) sends logs to stderr; default: warnings.
On exit, serve, invite and join print iroh's relay byte counters to stderr:
\"p2pass-node: relay bytes: sent N, received M\".
";

const DEFAULT_PASSWORD: &str = "p2pass-node";
const DB_FILE: &str = "p2pass.db";
const KEY_DIR: &str = "keys";
const LOCK_FILE: &str = "node.lock";
/// Runs of a one-shot command after the first that met a write lock, and the gap between runs.
const BUSY_RETRIES: u32 = 5;
const BUSY_GAP: Duration = Duration::from_millis(200);
/// `invite` with a relay waits this long for the home relay, so the code holds its URL.
const ONLINE_WAIT: Duration = Duration::from_secs(10);
/// `join` waits this long for the first sync of the vault (the inviter gets the `JoinAck`).
const FIRST_SYNC: Duration = Duration::from_secs(10);
/// The bound on the node's shutdown and the endpoint's close.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(10);
/// The relay line of a join request whose stream runs through a relay (design §4.8 step 3).
const RELAY_LINE: &str = "This join goes through a relay (end-to-end encrypted). Allow also \
                          turns on relayed sync for this vault on this device.";

struct Global {
    dir: PathBuf,
    relay: bool,
    mdns: bool,
    pkarr: bool,
    loopback: bool,
    password: String,
}

enum Cmd {
    Init,
    CreateVault {
        name: String,
    },
    Invite {
        vault: VaultId,
        yes: bool,
        seconds: Option<u64>,
    },
    Join {
        code: String,
    },
    PutLogin {
        vault: VaultId,
        title: String,
        username: String,
        password: String,
    },
    List {
        vault: VaultId,
    },
    AllowRelay {
        vault: VaultId,
        allow: bool,
    },
    Serve {
        seconds: Option<u64>,
    },
}

enum Parsed {
    Help,
    Run(Global, Cmd),
}

fn main() -> ExitCode {
    let (global, cmd) = match parse(std::env::args().skip(1).collect()) {
        Ok(Parsed::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Run(global, cmd)) => (global, cmd),
        Err(e) => {
            eprintln!("p2pass-node: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    init_logging();
    match run(&global, cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("p2pass-node: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    // No colour codes in a file or pipe: `grep 'network_path=Ip('` must match a saved log.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .try_init();
}

// ---- arguments ----

fn parse(args: Vec<String>) -> Result<Parsed, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Parsed::Help);
    }
    let mut it = args.into_iter().peekable();
    let mut dir = None;
    let mut relay = true;
    let mut mdns = true;
    let mut pkarr = None;
    let mut loopback = false;
    let mut password = DEFAULT_PASSWORD.to_string();
    while let Some(flag) = it.next_if(|a| a.starts_with("--")) {
        match flag.as_str() {
            "--dir" => dir = Some(PathBuf::from(value(&mut it, &flag)?)),
            "--relay" => {
                relay = match value(&mut it, &flag)?.as_str() {
                    "default" => true,
                    "disabled" => false,
                    other => {
                        return Err(format!("--relay takes default or disabled, not {other:?}"));
                    }
                }
            }
            "--mdns" => mdns = on_off(&value(&mut it, &flag)?, &flag)?,
            "--pkarr" => pkarr = Some(on_off(&value(&mut it, &flag)?, &flag)?),
            "--loopback" => loopback = true,
            "--password" => password = value(&mut it, &flag)?,
            other => return Err(format!("unknown flag {other}")),
        }
    }
    let dir = dir.ok_or("--dir is required")?;
    if password.is_empty() {
        return Err("--password must not be empty".into());
    }
    let global = Global {
        dir,
        relay,
        mdns,
        pkarr: pkarr.unwrap_or(relay),
        loopback,
        password,
    };
    let command = it.next().ok_or("no command")?;
    let rest: Vec<String> = it.collect();
    let cmd = match (command.as_str(), rest.as_slice()) {
        ("init", []) => Cmd::Init,
        ("create-vault", [name]) => Cmd::CreateVault { name: name.clone() },
        ("invite", [vault, flags @ ..]) => {
            let (yes, seconds) = run_flags(flags, true)?;
            Cmd::Invite {
                vault: vault_id(vault)?,
                yes,
                seconds,
            }
        }
        ("join", [code]) => Cmd::Join { code: code.clone() },
        ("put-login", [vault, title, username, password]) => Cmd::PutLogin {
            vault: vault_id(vault)?,
            title: title.clone(),
            username: username.clone(),
            password: password.clone(),
        },
        ("list", [vault]) => Cmd::List {
            vault: vault_id(vault)?,
        },
        ("allow-relay", [vault, allow]) => Cmd::AllowRelay {
            vault: vault_id(vault)?,
            allow: on_off(allow, "allow-relay")?,
        },
        ("serve", flags) => Cmd::Serve {
            seconds: run_flags(flags, false)?.1,
        },
        ("init" | "create-vault" | "invite" | "join" | "put-login" | "list" | "allow-relay", _) => {
            return Err(format!("wrong arguments for {command}"));
        }
        _ => return Err(format!("unknown command {command:?}")),
    };
    Ok(Parsed::Run(global, cmd))
}

fn value(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    it.next().ok_or_else(|| format!("{flag} needs a value"))
}

fn on_off(s: &str, what: &str) -> Result<bool, String> {
    match s {
        "on" => Ok(true),
        "off" => Ok(false),
        other => Err(format!("{what} takes on or off, not {other:?}")),
    }
}

fn vault_id(s: &str) -> Result<VaultId, String> {
    VaultId::from_hex(s).map_err(|_| format!("not a vault id (64 lowercase hex digits): {s:?}"))
}

/// `[--yes] [--seconds N]` (`--yes` only when `yes_allowed`).
fn run_flags(flags: &[String], yes_allowed: bool) -> Result<(bool, Option<u64>), String> {
    let mut yes = false;
    let mut seconds = None;
    let mut it = flags.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--yes" if yes_allowed => yes = true,
            "--seconds" => {
                let n = it.next().ok_or("--seconds needs a value")?;
                seconds = Some(
                    n.parse()
                        .map_err(|_| format!("--seconds takes a number, not {n:?}"))?,
                );
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok((yes, seconds))
}

// ---- commands ----

fn run(g: &Global, cmd: Cmd) -> anyhow::Result<()> {
    if !matches!(cmd, Cmd::Init) && !g.dir.join(DB_FILE).exists() {
        bail!(
            "{} holds no device: run `p2pass-node --dir {} init` first",
            g.dir.display(),
            g.dir.display()
        );
    }
    match cmd {
        Cmd::Init => {
            create_private_dir(&g.dir)?;
            let core = retry(|| {
                let core = Core::open(config(g))?;
                core.setup(&g.password)?;
                Ok(core)
            })?;
            println!("device {}", core.peer_id().to_hex());
        }
        Cmd::CreateVault { name } => {
            let vault = retry(|| open_unlocked(g)?.vault().create(&name))?;
            println!("{}", vault.to_hex());
        }
        Cmd::PutLogin {
            vault,
            title,
            username,
            password,
        } => {
            let entry = Entry::new(EntryBody::Login(Login {
                title,
                username,
                password,
                urls: vec![],
                totp_secret: None,
                notes: String::new(),
            }));
            let id = retry(|| open_unlocked(g)?.entry().save(vault, &entry))?;
            println!("saved {}", id.to_hex());
        }
        Cmd::List { vault } => {
            let entries = retry(|| open_unlocked(g)?.entry().list(vault, FolderFilter::All))?;
            for e in entries.iter().filter(|e| e.kind != Kind::Folder) {
                println!(
                    "{}\t{}",
                    one_line(&e.title),
                    one_line(e.username.as_deref().unwrap_or(""))
                );
            }
        }
        Cmd::AllowRelay { vault, allow } => {
            // Works while locked: no unlock.
            retry(|| Core::open(config(g))?.vault().set_allow_relay(vault, allow))?;
            eprintln!(
                "p2pass-node: allow-relay {} for {}; a running serve uses it after its restart",
                if allow { "on" } else { "off" },
                vault.to_hex()
            );
        }
        Cmd::Serve { seconds } => {
            let _lock = lock_node(&g.dir)?;
            let core = retry(|| open_unlocked(g))?;
            block_on(serve(g, core, seconds, Confirm::Deny))?;
        }
        Cmd::Invite {
            vault,
            yes,
            seconds,
        } => {
            let _lock = lock_node(&g.dir)?;
            let core = retry(|| open_unlocked(g))?;
            let confirm = if yes {
                Confirm::Yes { used: false }
            } else {
                Confirm::Ask {
                    stdin: Some(stdin_lines()),
                    pending: None,
                }
            };
            block_on(invite(g, core, vault, seconds, confirm))?;
        }
        Cmd::Join { code } => {
            let _lock = lock_node(&g.dir)?;
            let core = retry(|| open_unlocked(g))?;
            block_on(join(g, core, code.trim()))?;
        }
    }
    Ok(())
}

fn config(g: &Global) -> CoreConfig {
    let name = g
        .dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    CoreConfig {
        db_path: g.dir.join(DB_FILE),
        keystore: KeyStore::InsecureFile(g.dir.join(KEY_DIR)),
        kdf: KdfParams::TEST,
        clock: Clock::System,
        device_name: format!("p2pass-node {name}"),
    }
}

fn open_unlocked(g: &Global) -> p2pass_core::Result<Core> {
    let core = Core::open(config(g))?;
    if core.lock_state() == LockState::NeedsSetup {
        return Err(Error::NeedsSetup);
    }
    core.unlock(&g.password)?;
    Ok(core)
}

/// Runs `op` again while it fails on another process's write lock (see the module doc).
fn retry<T>(mut op: impl FnMut() -> p2pass_core::Result<T>) -> p2pass_core::Result<T> {
    let mut retries = 0;
    loop {
        match op() {
            Err(Error::Storage(msg))
                if msg.contains("database is locked") && retries < BUSY_RETRIES =>
            {
                retries += 1;
                eprintln!(
                    "p2pass-node: database is locked by another process, try {retries} of {BUSY_RETRIES} again in 200 ms"
                );
                std::thread::sleep(BUSY_GAP);
            }
            other => return other,
        }
    }
}

fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .with_context(|| format!("create {}", dir.display()))
}

/// The exclusive lock of a network command on `DIR/node.lock`; held until the file drops.
fn lock_node(dir: &Path) -> anyhow::Result<File> {
    let path = dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => bail!(
            "another serve, invite or join runs on {} (one device key, one endpoint); stop it first",
            dir.display()
        ),
        Err(TryLockError::Error(e)) => Err(e).with_context(|| format!("lock {}", path.display())),
    }
}

/// Runs `fut` on a new multi-thread runtime. The runtime then gets 1 s for its blocking tasks (a
/// DNS lookup, for example), so the process never hangs on its way out.
fn block_on<T>(fut: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let out = runtime.block_on(fut);
    runtime.shutdown_timeout(Duration::from_secs(1));
    out
}

/// One line of user text: control characters (tabs, line breaks) become spaces.
fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

// ---- the node ----

async fn start(
    g: &Global,
    core: Core,
) -> anyhow::Result<(Node<IrohTransport>, Arc<IrohTransport>)> {
    let cfg = IrohConfig {
        relay: if g.relay {
            RelayChoice::Default
        } else {
            RelayChoice::Disabled
        },
        mdns: g.mdns,
        pkarr_dns: g.pkarr,
        allow_loopback: g.loopback,
        ..IrohConfig::default()
    };
    let secret = core.transport_secret_key();
    let transport = if g.loopback {
        IrohTransport::bind_with(secret, cfg, |b| {
            b.clear_ip_transports()
                .bind_addr("127.0.0.1:0")
                .expect("127.0.0.1:0 is a socket address")
        })
        .await
    } else {
        IrohTransport::bind(secret, cfg).await
    }
    .context("bind the iroh endpoint")?;
    eprintln!(
        "p2pass-node: device {} on iroh (relay {}, mdns {}, pkarr {}{})",
        short(&core.peer_id().to_hex()),
        if g.relay { "default" } else { "disabled" },
        on_off_text(g.mdns),
        on_off_text(g.pkarr),
        if g.loopback { ", loopback" } else { "" },
    );
    Ok((Node::start(core, transport.clone()), transport))
}

async fn stop(node: Node<IrohTransport>, transport: Arc<IrohTransport>) {
    // iroh's socket counters since bind: the QUIC packets this process sent to and received
    // from peers through a relay (sync data of a vault with "Allow relayed sync", and iroh's own
    // traffic: the dial before an upgrade, path probes and keep-alives on the relay path; not
    // the relay link's TLS and pings). A DirectOnly vault adds nothing during a transfer.
    let socket = &transport.endpoint().metrics().socket;
    eprintln!(
        "p2pass-node: relay bytes: sent {}, received {}",
        socket.send_relay.get(),
        socket.recv_data_relay.get()
    );
    let stopped = tokio::time::timeout(SHUTDOWN_WAIT, async {
        node.shutdown().await;
        transport.close().await;
    })
    .await;
    if stopped.is_err() {
        eprintln!("p2pass-node: shutdown took longer than {SHUTDOWN_WAIT:?}; exiting");
    }
}

async fn serve(
    g: &Global,
    core: Core,
    seconds: Option<u64>,
    confirm: Confirm,
) -> anyhow::Result<()> {
    // Subscribed before the node starts, so no status change is missed.
    let events = core.events();
    let (node, transport) = start(g, core).await?;
    let result = run_node(&node, events, seconds, confirm).await;
    stop(node, transport).await;
    result
}

async fn invite(
    g: &Global,
    core: Core,
    vault: VaultId,
    seconds: Option<u64>,
    confirm: Confirm,
) -> anyhow::Result<()> {
    let events = core.events();
    let (node, transport) = start(g, core).await?;
    if g.relay && !transport.online(ONLINE_WAIT).await {
        eprintln!(
            "p2pass-node: no home relay within {ONLINE_WAIT:?}; the code holds direct addresses only"
        );
    }
    let result = match node.invite().create(vault) {
        Ok(ticket) => {
            println!("{}", ticket.code);
            eprintln!(
                "p2pass-node: invite valid for 10 minutes; on the other device run: join <the code>"
            );
            run_node(&node, events, seconds, confirm).await
        }
        Err(e) => Err(anyhow::Error::new(e).context("create the invite")),
    };
    stop(node, transport).await;
    result
}

async fn join(g: &Global, core: Core, code: &str) -> anyhow::Result<()> {
    let (node, transport) = start(g, core).await?;
    let result = async {
        let session = node.invite().accept(code).await.context("join")?;
        println!("SAS {}", session.sas());
        eprintln!("p2pass-node: check that the inviting device shows the same code");
        let vault = session.finish().await.context("join")?;
        println!("joined {}", vault.to_hex());
        let synced = tokio::time::timeout(FIRST_SYNC, async {
            while node.sync_status(vault) != SyncStatus::InSync {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        if synced.is_err() {
            eprintln!("p2pass-node: no first sync within {FIRST_SYNC:?}; serve syncs later");
        }
        anyhow::Ok(())
    }
    .await;
    stop(node, transport).await;
    result
}

/// How a node answers `CoreEvent::JoinConfirm`.
enum Confirm {
    /// `serve`: it has no invite, so a request cannot come; one would be refused.
    Deny,
    /// `invite --yes`: allow the first direct request, refuse later ones and every relayed one
    /// (`decide`).
    Yes { used: bool },
    /// `invite`: ask on stdin. `stdin` is None after the end of stdin.
    Ask {
        stdin: Option<mpsc::UnboundedReceiver<String>>,
        pending: Option<JoinRequestId>,
    },
}

/// stdin lines, read by a thread (a blocking read cannot be cancelled).
fn stdin_lines() -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

/// The next stdin line of `Confirm::Ask`; never ready in the other modes or after the end of
/// stdin.
async fn next_stdin(confirm: &mut Confirm) -> Option<String> {
    match confirm {
        Confirm::Ask {
            stdin: Some(rx), ..
        } => rx.recv().await,
        _ => std::future::pending().await,
    }
}

/// Prints `status` lines on change, and answers join requests, until `seconds` pass or Ctrl-C.
async fn run_node(
    node: &Node<IrohTransport>,
    mut events: broadcast::Receiver<CoreEvent>,
    seconds: Option<u64>,
    mut confirm: Confirm,
) -> anyhow::Result<()> {
    let mut shown = Shown::default();
    for vault in node.core().vault().list()? {
        shown.show(vault.id, &node.sync_status(vault.id));
    }
    let end = async {
        match seconds {
            Some(s) => tokio::time::sleep(Duration::from_secs(s)).await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(end);
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    loop {
        tokio::select! {
            () = &mut end => return Ok(()),
            signal = &mut ctrl_c => {
                signal.context("wait for Ctrl-C")?;
                eprintln!("p2pass-node: stopping");
                return Ok(());
            }
            line = next_stdin(&mut confirm) => answer_from_stdin(node, &mut confirm, line),
            event = events.recv() => match event {
                Ok(CoreEvent::SyncStatus { vault, status }) => shown.show(vault, &status),
                Ok(CoreEvent::JoinConfirm { request, device_name, vault_name, sas, relayed, .. }) => {
                    println!("SAS {sas}");
                    eprintln!(
                        "p2pass-node: {:?} asks to join {:?}",
                        one_line(&device_name),
                        one_line(&vault_name)
                    );
                    on_request(node, &mut confirm, request, &sas.to_string(), relayed);
                }
                Ok(CoreEvent::JoinConfirmClosed { request }) => {
                    if let Confirm::Ask { pending, .. } = &mut confirm
                        && *pending == Some(request)
                    {
                        *pending = None;
                        eprintln!("p2pass-node: the join request ended without an answer");
                    }
                }
                Ok(CoreEvent::JoinAdmittedNoAck { device_name, vault_name }) => eprintln!(
                    "p2pass-node: {:?} was added to {:?} but may not have received the key",
                    one_line(&device_name),
                    one_line(&vault_name)
                ),
                Ok(CoreEvent::LanBlocked { blocked: true }) => eprintln!(
                    "p2pass-node: LanBlocked: macOS denies this process Local Network access; \
                     mDNS and LAN paths fail (run from Apple Terminal)"
                ),
                Ok(CoreEvent::LanBlocked { blocked: false }) => {
                    eprintln!("p2pass-node: Local Network access allowed again");
                }
                Ok(CoreEvent::ForkDetected { vault, author }) => eprintln!(
                    "p2pass-node: device {} is forked in vault {}",
                    short(&author.to_hex()),
                    vault.to_hex()
                ),
                Ok(_) => {}
                Err(RecvError::Lagged(_)) => {
                    let vaults: Vec<VaultId> = shown.0.keys().copied().collect();
                    for vault in vaults {
                        shown.show(vault, &node.sync_status(vault));
                    }
                }
                Err(RecvError::Closed) => return Ok(()),
            },
        }
    }
}

fn on_request(
    node: &Node<IrohTransport>,
    confirm: &mut Confirm,
    request: JoinRequestId,
    sas: &str,
    relayed: bool,
) {
    let (answer, lines) = decide(confirm, request, sas, relayed);
    for line in lines {
        eprintln!("p2pass-node: {line}");
    }
    if let Some(allow) = answer {
        node.invite().confirm(request, allow);
    }
}

/// What `on_request` does with a join request: the answer now (`Some(allow)`) or a question on
/// stdin (`None`; `pending` is set), and the lines for stderr. A relayed request (`relayed`)
/// shows the relay line first, and `--yes` refuses it without being used up: its allow would
/// turn on relayed sync for the vault (core does that for a relayed dialog), and only a person
/// who read the line may give that consent.
fn decide(
    confirm: &mut Confirm,
    request: JoinRequestId,
    sas: &str,
    relayed: bool,
) -> (Option<bool>, Vec<String>) {
    let mut lines = Vec::new();
    if relayed {
        lines.push(RELAY_LINE.to_string());
    }
    let answer = match confirm {
        Confirm::Deny => {
            lines.push("refused (serve answers no join request)".into());
            Some(false)
        }
        Confirm::Yes { used: false } if relayed => {
            lines.push("refused a relayed join (--yes does not allow one; answer by hand)".into());
            Some(false)
        }
        Confirm::Yes { used: false } => {
            *confirm = Confirm::Yes { used: true };
            lines.push("allowed (--yes)".into());
            Some(true)
        }
        Confirm::Yes { used: true } => {
            lines.push("refused (--yes allows the first request only)".into());
            Some(false)
        }
        Confirm::Ask { stdin: None, .. } => {
            lines.push(if relayed {
                "refused (stdin is closed; a relayed join needs an answer by hand)".into()
            } else {
                "refused (stdin is closed: use --yes)".into()
            });
            Some(false)
        }
        Confirm::Ask { pending, .. } => {
            *pending = Some(request);
            lines.push(format!(
                "allow? Type y and Enter only if the joining device shows SAS {sas}; \
                 anything else refuses (2 minutes)"
            ));
            None
        }
    };
    (answer, lines)
}

fn answer_from_stdin(node: &Node<IrohTransport>, confirm: &mut Confirm, line: Option<String>) {
    let Confirm::Ask { stdin, pending } = confirm else {
        return;
    };
    let Some(line) = line else {
        *stdin = None;
        return;
    };
    if let Some(request) = pending.take() {
        let allow = line.trim().eq_ignore_ascii_case("y");
        node.invite().confirm(request, allow);
        eprintln!("p2pass-node: {}", if allow { "allowed" } else { "refused" });
    }
}

/// The status line last printed per vault.
#[derive(Default)]
struct Shown(HashMap<VaultId, String>);

impl Shown {
    fn show(&mut self, vault: VaultId, status: &SyncStatus) {
        let text = status_text(status);
        if self.0.get(&vault) != Some(&text) {
            println!("status {} {text}", vault.to_hex());
            self.0.insert(vault, text);
        }
    }
}

fn status_text(status: &SyncStatus) -> String {
    match status {
        SyncStatus::NoPeers => "NoPeers".into(),
        SyncStatus::Syncing => "Syncing".into(),
        SyncStatus::InSync => "InSync".into(),
        SyncStatus::Paused { relay_only } => {
            let ids: Vec<String> = relay_only
                .iter()
                .map(|m| short(&m.peer.to_hex()).to_string())
                .collect();
            format!("Paused relay_only={}", ids.join(","))
        }
    }
}

/// The first 8 hex digits of an id.
fn short(hex: &str) -> &str {
    &hex[..hex.len().min(8)]
}

fn on_off_text(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

#[cfg(test)]
mod tests {
    use p2pass_core::{MemberInfo, PeerId};

    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    fn global(s: &str) -> Global {
        match parse(args(s)) {
            Ok(Parsed::Run(g, _)) => g,
            Ok(Parsed::Help) => panic!("help for {s:?}"),
            Err(e) => panic!("{s:?}: {e}"),
        }
    }

    #[test]
    fn pkarr_follows_the_relay_unless_set() {
        let g = global("--dir d serve");
        assert!(g.relay && g.mdns && g.pkarr && !g.loopback);
        assert_eq!(g.password, DEFAULT_PASSWORD);
        let g = global("--dir d --relay disabled serve");
        assert!(!g.relay && g.mdns && !g.pkarr);
        let g = global("--dir d --relay disabled --pkarr on --mdns off --loopback serve");
        assert!(!g.relay && !g.mdns && g.pkarr && g.loopback);
        let g = global("--dir d --pkarr off serve");
        assert!(g.relay && !g.pkarr);
    }

    #[test]
    fn command_arguments() {
        let vault = "ab".repeat(32);
        match parse(args(&format!("--dir d invite {vault} --seconds 5 --yes"))) {
            Ok(Parsed::Run(_, Cmd::Invite { yes, seconds, .. })) => {
                assert!(yes);
                assert_eq!(seconds, Some(5));
            }
            _ => panic!("invite with --seconds and --yes"),
        }
        assert!(
            parse(args("--dir d serve --yes")).is_err(),
            "--yes is for invite only"
        );
        assert!(parse(args("--dir d serve --seconds x")).is_err());
        assert!(parse(args("--dir d list nothex")).is_err());
        assert!(parse(args(&format!("--dir d put-login {vault} t u"))).is_err());
        assert!(parse(args("--dir d --relay maybe serve")).is_err());
        assert!(parse(args("--dir d --password")).is_err(), "no value");
        assert!(parse(args("serve")).is_err(), "--dir is required");
        assert!(matches!(
            parse(args("--dir d serve --help")),
            Ok(Parsed::Help)
        ));
    }

    fn ask() -> Confirm {
        Confirm::Ask {
            stdin: Some(mpsc::unbounded_channel().1),
            pending: None,
        }
    }

    #[test]
    fn yes_refuses_a_relayed_request_and_stays_unused() {
        let mut c = Confirm::Yes { used: false };
        let (answer, lines) = decide(&mut c, JoinRequestId(1), "123 456", true);
        assert_eq!(answer, Some(false));
        assert_eq!(
            lines,
            [
                RELAY_LINE,
                "refused a relayed join (--yes does not allow one; answer by hand)"
            ]
        );
        assert!(matches!(c, Confirm::Yes { used: false }), "not used up");
        // A later direct request is still allowed, once.
        let (answer, lines) = decide(&mut c, JoinRequestId(2), "123 456", false);
        assert_eq!(answer, Some(true));
        assert_eq!(lines, ["allowed (--yes)"]);
        assert!(matches!(c, Confirm::Yes { used: true }));
        let (answer, _) = decide(&mut c, JoinRequestId(3), "123 456", false);
        assert_eq!(answer, Some(false), "the first request only");
    }

    #[test]
    fn the_question_shows_the_relay_line_only_for_a_relayed_request() {
        let mut c = ask();
        let (answer, lines) = decide(&mut c, JoinRequestId(4), "123 456", true);
        assert_eq!(answer, None, "asked on stdin");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], RELAY_LINE);
        assert!(lines[1].starts_with("allow? ") && lines[1].contains("SAS 123 456"));
        assert!(matches!(
            c,
            Confirm::Ask {
                pending: Some(JoinRequestId(4)),
                ..
            }
        ));
        let mut c = ask();
        let (answer, lines) = decide(&mut c, JoinRequestId(5), "123 456", false);
        assert_eq!(answer, None);
        assert_eq!(lines.len(), 1, "no relay line: {lines:?}");
        assert!(lines[0].starts_with("allow? "));
        // `serve` and a closed stdin refuse; a relayed request shows the line first.
        for mut c in [
            Confirm::Deny,
            Confirm::Ask {
                stdin: None,
                pending: None,
            },
        ] {
            let (answer, lines) = decide(&mut c, JoinRequestId(6), "123 456", true);
            assert_eq!(answer, Some(false));
            assert_eq!(lines[0], RELAY_LINE);
        }
    }

    #[test]
    fn status_lines_and_user_text() {
        let member = |b: u8| MemberInfo {
            peer: PeerId([b; 32]),
            name: Some("ignored".into()),
            is_self: false,
        };
        assert_eq!(status_text(&SyncStatus::InSync), "InSync");
        assert_eq!(
            status_text(&SyncStatus::Paused {
                relay_only: vec![member(0xab), member(0x01)]
            }),
            "Paused relay_only=abababab,01010101"
        );
        assert_eq!(one_line("a\tb\nc"), "a b c");
    }
}
