//! `p2pass-headless`: a backup node for p2pass on a Linux server (design 2026-11-10).

mod client;
mod frame;
mod health_file;
mod init;
mod ops;
mod paths;
mod prompt;
mod protect;
mod proto;
mod service;
mod session;
mod status;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use p2pass_core::VaultId;

use crate::paths::Paths;
use crate::prompt::{Prompt, TtyPrompt};
use crate::service::{NetOpts, ServiceOpts};

const USAGE: &str = "\
usage: p2pass-headless [--dir DIR] [--relay default|disabled] [--mdns on|off] [--pkarr on|off] <command>

commands:
  init [--name NAME]
  run
  status [--max-age HOURS]
  allow-relay VAULT_ID on|off
  join
  invite [VAULT_ID] [--sync-wait SECONDS]   (SECONDS at most 900, the session limit)";

#[derive(Debug, PartialEq)]
pub enum Cmd {
    Init {
        name: Option<String>,
    },
    Run,
    Status {
        max_age_hours: u64,
    },
    AllowRelay {
        vault: VaultId,
        on: bool,
    },
    Join,
    Invite {
        vault: Option<VaultId>,
        sync_wait: Option<u64>,
    },
}

#[derive(Debug)]
pub struct Global {
    pub dir: PathBuf,
    pub relay: bool,
    pub mdns: bool,
    pub pkarr: bool,
    #[cfg(feature = "test-seams")]
    pub loopback: bool,
    #[cfg(feature = "test-seams")]
    pub prompts_from_stdin: bool,
}

#[derive(Debug)]
enum Parsed {
    Help,
    Run(Global, Cmd),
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

fn number(s: &str, what: &str) -> Result<u64, String> {
    s.parse()
        .map_err(|_| format!("{what} takes a number, not {s:?}"))
}

fn parse(args: Vec<String>) -> Result<Parsed, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Parsed::Help);
    }
    let mut it = args.into_iter().peekable();
    let mut g = Global {
        dir: PathBuf::from("/var/lib/p2pass"),
        relay: true,
        mdns: true,
        pkarr: true,
        #[cfg(feature = "test-seams")]
        loopback: false,
        #[cfg(feature = "test-seams")]
        prompts_from_stdin: false,
    };
    let mut pkarr = None;
    while let Some(flag) = it.next_if(|a| a.starts_with("--")) {
        match flag.as_str() {
            "--dir" => g.dir = PathBuf::from(value(&mut it, &flag)?),
            "--relay" => {
                g.relay = match value(&mut it, &flag)?.as_str() {
                    "default" => true,
                    "disabled" => false,
                    other => {
                        return Err(format!("--relay takes default or disabled, not {other:?}"));
                    }
                }
            }
            "--mdns" => g.mdns = on_off(&value(&mut it, &flag)?, &flag)?,
            "--pkarr" => pkarr = Some(on_off(&value(&mut it, &flag)?, &flag)?),
            #[cfg(feature = "test-seams")]
            "--loopback" => g.loopback = true,
            #[cfg(feature = "test-seams")]
            "--prompts-from-stdin" => g.prompts_from_stdin = true,
            other => return Err(format!("unknown flag {other}")),
        }
    }
    g.pkarr = pkarr.unwrap_or(g.relay);
    let command = it.next().ok_or("a command is missing")?;
    let rest: Vec<String> = it.collect();
    let cmd = match command.as_str() {
        "init" => {
            let mut name = None;
            let mut r = rest.into_iter();
            while let Some(a) = r.next() {
                match a.as_str() {
                    "--name" => name = Some(value(&mut r, "--name")?),
                    other => return Err(format!("unknown argument {other:?}")),
                }
            }
            Cmd::Init { name }
        }
        "run" => no_args(rest, Cmd::Run)?,
        "join" => no_args(rest, Cmd::Join)?,
        "status" => {
            let mut max_age_hours = 24;
            let mut r = rest.into_iter();
            while let Some(a) = r.next() {
                match a.as_str() {
                    "--max-age" => {
                        max_age_hours = number(&value(&mut r, "--max-age")?, "--max-age")?
                    }
                    other => return Err(format!("unknown argument {other:?}")),
                }
            }
            Cmd::Status { max_age_hours }
        }
        "allow-relay" => match rest.as_slice() {
            [vault, state] => Cmd::AllowRelay {
                vault: vault_id(vault)?,
                on: on_off(state, "allow-relay")?,
            },
            _ => return Err("allow-relay takes VAULT_ID and on|off".into()),
        },
        "invite" => {
            let mut vault = None;
            let mut sync_wait = None;
            let mut r = rest.into_iter();
            while let Some(a) = r.next() {
                match a.as_str() {
                    "--sync-wait" => {
                        let wait = number(&value(&mut r, "--sync-wait")?, "--sync-wait")?;
                        if wait > session::SESSION_LIMIT.as_secs() {
                            return Err(format!(
                                "--sync-wait takes at most {} seconds (the session limit)",
                                session::SESSION_LIMIT.as_secs()
                            ));
                        }
                        sync_wait = Some(wait);
                    }
                    s if !s.starts_with("--") && vault.is_none() => vault = Some(vault_id(s)?),
                    other => return Err(format!("unknown argument {other:?}")),
                }
            }
            Cmd::Invite { vault, sync_wait }
        }
        other => return Err(format!("unknown command {other:?}")),
    };
    Ok(Parsed::Run(g, cmd))
}

fn no_args(rest: Vec<String>, cmd: Cmd) -> Result<Cmd, String> {
    match rest.first() {
        None => Ok(cmd),
        Some(a) => Err(format!("unknown argument {a:?}")),
    }
}

fn open_prompt(_g: &Global) -> anyhow::Result<Box<dyn Prompt>> {
    #[cfg(feature = "test-seams")]
    if _g.prompts_from_stdin {
        return Ok(Box::new(prompt::StdioPrompt));
    }
    Ok(Box::new(TtyPrompt::open()?))
}

fn net_opts(g: &Global) -> NetOpts {
    NetOpts {
        relay: g.relay,
        mdns: g.mdns,
        pkarr: g.pkarr,
        #[cfg(feature = "test-seams")]
        loopback: g.loopback,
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

/// `Ok(false)`: the command failed and printed why (exit 1 with no further line).
fn run_command(g: Global, cmd: Cmd) -> anyhow::Result<bool> {
    let paths = Paths { dir: g.dir.clone() };
    match cmd {
        Cmd::Init { name } => {
            let mut prompt = open_prompt(&g)?;
            init::init(&paths, name, prompt.as_mut())?;
            Ok(true)
        }
        Cmd::Run => {
            let opts = ServiceOpts::new(net_opts(&g));
            block_on(service::run(&paths, opts))?;
            Ok(true)
        }
        Cmd::Status { max_age_hours } => block_on(status::status(&paths, max_age_hours)),
        Cmd::AllowRelay { vault, on } => {
            block_on(client::allow_relay(&paths, vault, on))?;
            Ok(true)
        }
        // The device check comes before the terminal opens (Review Focus 4).
        Cmd::Join => {
            paths.require_device()?;
            let mut prompt = open_prompt(&g)?;
            block_on(client::join(&paths, prompt.as_mut()))?;
            Ok(true)
        }
        Cmd::Invite { vault, sync_wait } => {
            paths.require_device()?;
            let mut prompt = open_prompt(&g)?;
            let wait = sync_wait.map_or(client::SYNC_WAIT, Duration::from_secs);
            block_on(client::invite(&paths, vault, wait, prompt.as_mut()))?;
            Ok(true)
        }
    }
}

fn main() -> ExitCode {
    if let Err(e) = protect::protect_process() {
        eprintln!("p2pass-headless: {e:#}");
        return ExitCode::from(1);
    }
    let parsed = match parse(std::env::args().skip(1).collect()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("p2pass-headless: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let (g, cmd) = match parsed {
        Parsed::Help => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Parsed::Run(g, cmd) => (g, cmd),
    };
    if p2pass_core::TEST_FEATURES_ENABLED && !cfg!(feature = "test-seams") {
        eprintln!("p2pass-headless: this build has a core test feature on; refusing to start");
        return ExitCode::from(1);
    }
    // Without RUST_LOG: the service's own state changes, and warnings of the crates below it.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,p2pass_headless=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        // No color codes in the journal.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
    match run_command(g, cmd) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("p2pass-headless: {e:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    fn cmd(s: &str) -> Cmd {
        match parse(args(s)) {
            Ok(Parsed::Run(_, c)) => c,
            other => panic!("{s:?}: {other:?}"),
        }
    }

    #[test]
    fn usage_errors_exit_2() {
        assert!(parse(args("frobnicate")).is_err());
        assert!(parse(args("allow-relay nothex on")).is_err());
        assert!(parse(args("allow-relay")).is_err());
        assert!(parse(args("--relay maybe run")).is_err());
        assert!(parse(args("--dir")).is_err());
        assert!(parse(args("")).is_err());
    }

    #[test]
    fn every_command_parses() {
        let id = "ab".repeat(32);
        assert_eq!(
            cmd("init --name box"),
            Cmd::Init {
                name: Some("box".into())
            }
        );
        assert_eq!(cmd("run"), Cmd::Run);
        assert_eq!(cmd("status"), Cmd::Status { max_age_hours: 24 });
        assert_eq!(cmd("status --max-age 6"), Cmd::Status { max_age_hours: 6 });
        assert!(matches!(
            cmd(&format!("allow-relay {id} off")),
            Cmd::AllowRelay { on: false, .. }
        ));
        assert_eq!(cmd("join"), Cmd::Join);
        assert_eq!(
            cmd("invite"),
            Cmd::Invite {
                vault: None,
                sync_wait: None
            }
        );
        assert!(matches!(
            cmd(&format!("invite {id} --sync-wait 5")),
            Cmd::Invite {
                vault: Some(_),
                sync_wait: Some(5)
            }
        ));
    }

    // F11: the whole `invite` session has at most 15 minutes; a longer wait is a usage error
    // (and `Instant::now() + sync_wait` cannot overflow).
    #[test]
    fn sync_wait_above_the_session_limit_is_a_usage_error() {
        assert!(matches!(
            cmd("invite --sync-wait 900"),
            Cmd::Invite {
                sync_wait: Some(900),
                ..
            }
        ));
        for wait in ["901", &u64::MAX.to_string()] {
            let err = parse(args(&format!("invite --sync-wait {wait}"))).unwrap_err();
            assert_eq!(
                err,
                "--sync-wait takes at most 900 seconds (the session limit)"
            );
        }
    }

    #[test]
    fn global_flags() {
        match parse(args("--dir d --relay disabled run")) {
            Ok(Parsed::Run(g, _)) => {
                assert_eq!(g.dir, PathBuf::from("d"));
                assert!(!g.relay && !g.pkarr && g.mdns);
            }
            other => panic!("{other:?}"),
        }
    }
}
