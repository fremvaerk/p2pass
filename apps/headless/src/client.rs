//! The client side of the control socket: every command but `init` and `run` (design §4.4a).

use std::io;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use p2pass_core::VaultId;
use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::paths::Paths;
use crate::proto::{ErrorKind, Reply, Request, recv, send};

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
// A session connection of `join` and `invite` (Task 7); the service tests use it now.
#[cfg_attr(not(all(test, feature = "test-seams")), allow(dead_code))]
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
// A session connection of `join` and `invite` (Task 7); the service tests use it now.
#[cfg_attr(not(all(test, feature = "test-seams")), allow(dead_code))]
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
