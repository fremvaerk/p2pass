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

/// Connects to the service. First [`Paths::require_device`]; then "the service does not run" when
/// the socket is missing, refuses, or does not accept within [`ANSWER_WAIT`].
pub async fn connect(paths: &Paths) -> anyhow::Result<UnixStream> {
    paths.require_device()?;
    let socket = paths.socket();
    let not_running = || anyhow!("the service does not run (no {})", socket.display());
    match timeout(ANSWER_WAIT, UnixStream::connect(&socket)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e))
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Err(not_running())
        }
        Ok(Err(e)) => Err(e).with_context(|| format!("connect to {}", socket.display())),
        Err(_) => Err(not_running()),
    }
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

/// `allow-relay VAULT_ID on|off`: the service changes the vault's "Allow relayed sync" at once.
pub async fn allow_relay(paths: &Paths, vault: VaultId, on: bool) -> anyhow::Result<()> {
    let mut stream = connect(paths).await?;
    let req = Request::AllowRelay {
        vault: vault.to_hex(),
        on,
    };
    match ask(&mut stream, &req).await? {
        Some(Reply::Done) => Ok(()),
        Some(Reply::Error {
            kind: ErrorKind::NotFound,
            ..
        }) => bail!("no vault {} on this device", vault.to_hex()),
        Some(other) => Err(unexpected(other)),
        None => bail!("the service does not answer"),
    }
}
