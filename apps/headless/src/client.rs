//! The client side of the control socket: every command but `init` and `run` (design §4.4a).

use std::io;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use p2pass_core::VaultId;
use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::paths::Paths;
use crate::prompt::Prompt;
use crate::proto::{ErrorKind, Reply, Request, recv, send};
use crate::session::SESSION_LIMIT;
use crate::status::{one_line, rfc3339};
use p2pass_core::ipc::HexSecret;

/// How long a client waits for the socket to accept and for an answer (design §4.4 `status`).
pub const ANSWER_WAIT: Duration = Duration::from_secs(10);

/// What a failed connect means.
#[derive(Debug, PartialEq, Eq)]
enum ConnectFailure {
    /// No socket file, or nobody listens on it.
    NotRunning,
    /// The socket is there, but the service does not take the connection now (a full listen
    /// backlog: Linux answers a non-blocking connect with `EAGAIN`).
    NoAnswer,
    Other,
}

fn classify(kind: io::ErrorKind) -> ConnectFailure {
    match kind {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => ConnectFailure::NotRunning,
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ConnectFailure::NoAnswer,
        _ => ConnectFailure::Other,
    }
}

/// Opens the control socket, with no deadline of its own. `None`: the service does not take the
/// connection.
async fn open(paths: &Paths) -> anyhow::Result<Option<UnixStream>> {
    let socket = paths.socket();
    match UnixStream::connect(&socket).await {
        Ok(stream) => Ok(Some(stream)),
        Err(e) => match classify(e.kind()) {
            ConnectFailure::NotRunning => {
                bail!("the service does not run (no {})", socket.display())
            }
            ConnectFailure::NoAnswer => Ok(None),
            ConnectFailure::Other => {
                Err(e).with_context(|| format!("connect to {}", socket.display()))
            }
        },
    }
}

/// Connects to the service. First [`Paths::require_device`]; then "the service does not run" when
/// the socket is missing or nobody listens on it, and "the service does not answer" when it does
/// not take the connection within [`ANSWER_WAIT`].
pub async fn connect(paths: &Paths) -> anyhow::Result<UnixStream> {
    paths.require_device()?;
    match timeout(ANSWER_WAIT, open(paths)).await {
        Ok(Ok(Some(stream))) => Ok(stream),
        Ok(Ok(None)) | Err(_) => bail!("the service does not answer"),
        Ok(Err(e)) => Err(e),
    }
}

/// One request on a new connection; `None` when the service does not take the connection.
async fn exchange(paths: &Paths, req: &Request) -> anyhow::Result<Option<Reply>> {
    let Some(mut stream) = open(paths).await? else {
        return Ok(None);
    };
    send(&mut stream, req)
        .await
        .context("talk to the service")?;
    match recv::<_, Reply>(&mut stream)
        .await
        .context("talk to the service")?
    {
        Some(reply) => Ok(Some(reply)),
        None => bail!("the service closed the connection"),
    }
}

/// [`Paths::require_device`], then connects, sends `req` and reads one answer, all within one
/// `wait`. `None` when the service does not take the connection or does not answer in time.
async fn request_within(
    paths: &Paths,
    req: &Request,
    wait: Duration,
) -> anyhow::Result<Option<Reply>> {
    paths.require_device()?;
    timeout(wait, exchange(paths, req))
        .await
        .unwrap_or(Ok(None))
}

/// [`request_within`] [`ANSWER_WAIT`]: one deadline for the connect and the answer.
pub async fn request(paths: &Paths, req: &Request) -> anyhow::Result<Option<Reply>> {
    request_within(paths, req, ANSWER_WAIT).await
}

/// Sends `req` and reads one answer. `None` when no answer comes within [`ANSWER_WAIT`].
pub async fn ask(stream: &mut UnixStream, req: &Request) -> anyhow::Result<Option<Reply>> {
    let exchange = async {
        send(stream, req).await?;
        recv::<_, Reply>(stream).await
    };
    match timeout(ANSWER_WAIT, exchange).await {
        Err(_) => Ok(None),
        Ok(Ok(Some(reply))) => Ok(Some(reply)),
        Ok(Ok(None)) => bail!("the service closed the connection"),
        Ok(Err(e)) => Err(e).context("talk to the service"),
    }
}

/// The error for an answer that the command did not expect.
pub fn unexpected(reply: Reply) -> anyhow::Error {
    match reply {
        Reply::Error { message, .. } => anyhow!("the service refused: {message}"),
        _ => anyhow!("the service gave an unexpected answer"),
    }
}

/// The default of `invite --sync-wait` (design §4.4: 10 minutes).
pub const SYNC_WAIT: Duration = Duration::from_secs(600);
/// How long an `Unlock` may take: Argon2 with the desktop cost on a slow server.
const UNLOCK_WAIT: Duration = Duration::from_secs(120);
/// The longest wait for the next message of a session: the service ends each session within
/// its limit.
const SESSION_WAIT: Duration = Duration::from_secs(SESSION_LIMIT.as_secs() + 60);

/// The relay line of the confirm prompt (design §4.8 step 3).
pub const RELAY_LINE: &str = "This join goes through a relay (end-to-end encrypted). Allow also turns on relayed sync for this vault on this device.";
/// The joiner's relay consent (design §4.8 step 2; plan call P3: "the other device").
pub const RELAY_CONSENT: &str = "Only a relayed path to the other device is available. Continue through a relay? The data stays end-to-end encrypted; the relay sees the IP addresses and the time. This also turns on relayed sync for this vault on this device.";

/// The next message of the session on `stream`, within `wait`.
async fn next_within(stream: &mut UnixStream, wait: Duration) -> anyhow::Result<Reply> {
    match timeout(wait, recv::<_, Reply>(stream)).await {
        Err(_) => bail!("the service does not answer"),
        Ok(Ok(Some(reply))) => Ok(reply),
        Ok(Ok(None)) => bail!("the service closed the connection"),
        Ok(Err(e)) => Err(e).context("talk to the service"),
    }
}

async fn tell(stream: &mut UnixStream, req: &Request) -> anyhow::Result<()> {
    send(stream, req).await.context("talk to the service")
}

/// The start of `join` and `invite`: the master password (asked before the connection, so the
/// service's idle close never meets a slow typist), the connection, `Unlock`. `join` asks its
/// invite code before this (design §4.4), so the node is not unlocked while the user fetches it.
async fn open_session(paths: &Paths, prompt: &mut dyn Prompt) -> anyhow::Result<UnixStream> {
    paths.require_device()?;
    let password = prompt.secret("Master password of this node: ")?;
    let mut stream = connect(paths).await?;
    let unlock = Request::Unlock {
        password: HexSecret::encode(&password),
    };
    drop(password);
    tell(&mut stream, &unlock).await?;
    drop(unlock);
    match next_within(&mut stream, UNLOCK_WAIT).await? {
        Reply::Unlocked => Ok(stream),
        Reply::Error {
            kind: ErrorKind::WrongPassword,
            ..
        } => bail!("wrong password"),
        Reply::Error {
            kind: ErrorKind::Busy,
            ..
        } => bail!("another join or invite runs on this node; try again when it ends"),
        other => Err(unexpected(other)),
    }
}

/// `ListVaults` and a numbered pick.
async fn pick_vault(stream: &mut UnixStream, prompt: &mut dyn Prompt) -> anyhow::Result<VaultId> {
    let vaults = match ask(stream, &Request::ListVaults).await? {
        Some(Reply::Vaults { vaults }) => vaults,
        Some(other) => return Err(unexpected(other)),
        None => bail!("the service does not answer"),
    };
    if vaults.is_empty() {
        bail!("this node holds no vault yet; run `p2pass-headless join` first");
    }
    for (n, v) in vaults.iter().enumerate() {
        prompt.say(&format!("{}. {} ({})", n + 1, one_line(&v.name), v.vault))?;
    }
    let answer = prompt.line("Vault number: ")?;
    let pick = answer
        .trim()
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| vaults.get(i))
        .ok_or_else(|| anyhow!("not a vault number: {:?}", answer.trim()))?;
    VaultId::from_hex(&pick.vault).map_err(|_| anyhow!("the service gave an unexpected answer"))
}

/// `invite [VAULT_ID]`: the restore of a new device (design §4.4, §4.5). `Ok` only for
/// "admitted, synced"; every other outcome is the error ("admitted, not synced yet: <reason>"
/// or "not admitted").
pub async fn invite(
    paths: &Paths,
    vault: Option<VaultId>,
    sync_wait: Duration,
    prompt: &mut dyn Prompt,
) -> anyhow::Result<()> {
    let mut stream = open_session(paths, prompt).await?;
    let vault = match vault {
        Some(vault) => vault,
        None => pick_vault(&mut stream, prompt).await?,
    };
    let req = Request::CreateInvite {
        vault: vault.to_hex(),
        sync_wait: sync_wait.as_secs(),
    };
    tell(&mut stream, &req).await?;
    let mut admitted = false;
    loop {
        let reply = match next_within(&mut stream, SESSION_WAIT).await {
            Ok(reply) => reply,
            Err(e) if admitted => bail!("admitted, not synced yet: {e:#}"),
            Err(e) => bail!("not admitted: {e:#}"),
        };
        match reply {
            Reply::InviteCode { code, expires_at } => {
                let Some(code) = code.decode() else {
                    bail!("not admitted: the service gave an unexpected answer");
                };
                prompt.show_secret(&code)?;
                prompt.say(&format!(
                    "Expires {}. Paste this code on the new device.",
                    rfc3339(expires_at)
                ))?;
            }
            Reply::JoinRequested {
                request,
                device_name,
                sas,
                relayed,
            } => {
                prompt.say(&format!(
                    "{} wants to join. Code: {sas}",
                    one_line(&device_name)
                ))?;
                if relayed {
                    prompt.say(RELAY_LINE)?;
                }
                let allow =
                    prompt.yes_no("Does the new device show the same code? Allow? [y/N] ")?;
                // The dialog may have closed while the prompt waited: the service then sent
                // its last reply and closed, so a failed write is read as that reply.
                let _ = tell(&mut stream, &Request::Confirm { request, allow }).await;
            }
            Reply::Admitted => {
                admitted = true;
                prompt.say("Admitted. Waiting until the new device confirms every record.")?;
            }
            Reply::Synced => {
                println!("admitted, synced");
                return Ok(());
            }
            Reply::NotSyncedYet { reason } => bail!("admitted, not synced yet: {reason}"),
            Reply::Error {
                kind: ErrorKind::Denied,
                ..
            } => bail!("not admitted"),
            Reply::Error {
                kind: ErrorKind::NotFound,
                ..
            } => bail!("no vault {} on this node", vault.to_hex()),
            Reply::Error { message, .. } => bail!("not admitted: {message}"),
            _ => bail!("the service gave an unexpected answer"),
        }
    }
}

/// `join`: this node joins a vault of another device (design §4.4, §4.8). `Ok` once the vault
/// is joined, with the first sync's outcome on stdout.
pub async fn join(paths: &Paths, prompt: &mut dyn Prompt) -> anyhow::Result<()> {
    paths.require_device()?;
    // Design §4.4: the code first, then the password (in `open_session`).
    let typed = prompt.secret("Invite code: ")?;
    // A pasted code may come with spaces around it.
    let join = Request::Join {
        code: HexSecret::encode(typed.trim()),
    };
    drop(typed);
    let mut stream = open_session(paths, prompt).await?;
    tell(&mut stream, &join).await?;
    drop(join);
    let mut joined = false;
    loop {
        let reply = match next_within(&mut stream, SESSION_WAIT).await {
            Ok(reply) => reply,
            Err(e) if joined => {
                println!("not synced yet: {e:#}");
                return Ok(());
            }
            Err(e) => bail!("not joined: {e:#}"),
        };
        match reply {
            Reply::RelayConsentNeeded => {
                let yes = prompt.yes_no(&format!("{RELAY_CONSENT} [y/N] "))?;
                // As for `Confirm` in `invite`: the next read tells what happened.
                let _ = tell(&mut stream, &Request::RelayConsent { yes }).await;
            }
            Reply::Sas { sas } => {
                prompt.say(&format!("Code: {sas}"))?;
                prompt.say("Compare it with the confirm dialog on the other device.")?;
            }
            Reply::Joined { vault } => {
                println!("joined {vault}");
                joined = true;
            }
            Reply::Synced => {
                println!("synced");
                return Ok(());
            }
            Reply::NotSyncedYet { reason } => {
                println!("not synced yet: {reason}");
                return Ok(());
            }
            Reply::Error { message, .. } => bail!("not joined: {message}"),
            _ => bail!("the service gave an unexpected answer"),
        }
    }
}

/// `allow-relay VAULT_ID on|off`: the service changes the vault's "Allow relayed sync" at once.
pub async fn allow_relay(paths: &Paths, vault: VaultId, on: bool) -> anyhow::Result<()> {
    let req = Request::AllowRelay {
        vault: vault.to_hex(),
        on,
    };
    match request(paths, &req).await? {
        Some(Reply::Done) => Ok(()),
        Some(Reply::Error {
            kind: ErrorKind::NotFound,
            ..
        }) => bail!("no vault {} on this device", vault.to_hex()),
        Some(other) => Err(unexpected(other)),
        None => bail!("the service does not answer"),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn connect_failures_name_the_cause() {
        use io::ErrorKind::*;
        assert_eq!(classify(NotFound), ConnectFailure::NotRunning);
        assert_eq!(classify(ConnectionRefused), ConnectFailure::NotRunning);
        // Linux: a full listen backlog on a non-blocking connect.
        assert_eq!(classify(WouldBlock), ConnectFailure::NoAnswer);
        assert_eq!(classify(TimedOut), ConnectFailure::NoAnswer);
        assert_eq!(classify(PermissionDenied), ConnectFailure::Other);
    }

    #[tokio::test]
    async fn one_deadline_covers_connect_and_answer() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let paths = Paths {
            dir: tmp.path().to_path_buf(),
        };
        std::fs::write(paths.db(), b"").unwrap();
        // Listens, but never accepts and never answers.
        let _listener = std::os::unix::net::UnixListener::bind(paths.socket()).unwrap();
        let started = std::time::Instant::now();
        let reply = request_within(&paths, &Request::Status, Duration::from_millis(300))
            .await
            .unwrap();
        assert!(reply.is_none());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }
}
