//! p2pass transport on iroh 1.4 (§2, §3.1, ADR 0002, ADR 0003).
//!
//! [`IrohTransport`] owns one `iroh::Endpoint` whose secret key is the device's Ed25519 key, so the
//! endpoint id is the device `PeerId`. Connections are pooled per (peer, `PathPolicy`) per
//! direction, with one bidirectional stream per `connect` (see `conn`). Application data crosses a
//! relay only under `PathPolicy::AllowRelay` (ADR 0002, see `path`); incoming connections are
//! limited per source (see `inbound`). The transport exposes no
//! key material except [`Stream::export_keying_material`]; `endpoint()` and `bind_with` exist only
//! with the `test-support` feature, because `Endpoint::secret_key()` is public.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{BindOpts, Builder, IdleTimeout, QuicTransportConfig, VarInt, presets};
use iroh::{Endpoint, RelayMode, SecretKey};
use p2pass_core::{
    AddrHint, PathPolicy, PeerId, Stream, TResult, Topic, Transport, TransportError, TransportEvent,
};
use tokio::sync::{broadcast, mpsc};
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

mod conn;
pub mod hints;
mod inbound;
mod path;
mod stream;

pub use conn::MAX_STREAMS_PER_CONNECTION;
pub use inbound::{
    MAX_INBOUND_INTERNET_TOTAL, MAX_INBOUND_LAN_TOTAL, MAX_INBOUND_PER_48, MAX_INBOUND_PER_LAN_64,
    MAX_INBOUND_PER_SOURCE, MAX_INBOUND_RELAYED_TOTAL, MAX_INBOUND_UNKNOWN_RELAYED,
    MAX_OPEN_INTERNET_TOTAL, MAX_OPEN_LAN_TOTAL, MAX_OPEN_PER_48, MAX_OPEN_PER_LAN_64,
    MAX_OPEN_PER_SOURCE, MAX_OPEN_RELAYED_TOTAL, MAX_OPEN_UNKNOWN_RELAYED,
};
pub use stream::IrohStream;

use crate::conn::{Accepted, Pool};
use crate::hints::{decode_hint, encode_hint};

/// QUIC ALPN of p2pass sync.
pub const ALPN: &[u8] = b"p2pass/sync/1";

/// Capacity of the event channel. A slower subscriber skips the oldest events.
const EVENT_CAPACITY: usize = 1024;
/// Accepted streams waiting for `accept()` (core's `HANDSHAKE_LIMIT`). When it is full, the
/// connections' accept loops wait, and QUIC holds back the peers' new streams.
const ACCEPT_QUEUE: usize = 64;

/// Which relay servers the endpoint uses.
/// A self-hosted relay list from URLs: `RelayChoice::Custom(iroh::RelayMap::from_iter(urls))`.
#[derive(Clone)]
pub enum RelayChoice {
    /// n0's public relays.
    Default,
    /// No relay: direct paths only (§2.2).
    Disabled,
    Custom(iroh::RelayMap),
}

/// Shows the relay URLs only: a `RelayConfig` can hold an `auth_token`, and a URL its userinfo.
impl std::fmt::Debug for RelayChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayChoice::Default => f.write_str("Default"),
            RelayChoice::Disabled => f.write_str("Disabled"),
            RelayChoice::Custom(map) => {
                let urls: Vec<String> = map
                    .urls::<Vec<iroh::RelayUrl>>()
                    .iter()
                    .map(|relay| {
                        let mut url = (**relay).clone();
                        let _ = url.set_username("");
                        let _ = url.set_password(None);
                        url.to_string()
                    })
                    .collect();
                f.debug_tuple("Custom").field(&urls).finish()
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct IrohConfig {
    /// Desktop: `Default`.
    pub relay: RelayChoice,
    /// mDNS discovery on the LAN (Task 5). Desktop: true.
    pub mdns: bool,
    /// pkarr/DNS publish and lookup (Task 5). Desktop: true.
    pub pkarr_dns: bool,
    /// UDP port for IPv4 and IPv6; None = ephemeral.
    pub bind_port: Option<u16>,
    /// Keep loopback addresses in hints and discovery results. Desktop: false; localhost tests: true.
    pub allow_loopback: bool,
    /// How long `DirectOnly` waits for a direct path before it returns `RelayOnly`; also how long
    /// the accepting side waits for a first stream's direct path. The accepting side closes a
    /// connection with no first stream after this + 10 s.
    pub direct_upgrade_window: Duration,
    /// QUIC max idle timeout.
    pub idle_timeout: Duration,
    /// QUIC keep-alive; must be shorter than `idle_timeout`.
    pub keep_alive: Duration,
    /// A write with no progress for this long fails `Timeout`: bounds a peer that stops reading
    /// but keeps the stream open (QUIC still acknowledges, so the idle timeout never fires).
    pub write_stall: Duration,
    /// A connection with no open stream for this long is closed, on both sides.
    pub conn_idle_close: Duration,
}

impl Default for IrohConfig {
    /// The desktop values.
    fn default() -> IrohConfig {
        IrohConfig {
            relay: RelayChoice::Default,
            mdns: true,
            pkarr_dns: true,
            bind_port: None,
            allow_loopback: false,
            direct_upgrade_window: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            keep_alive: Duration::from_secs(5),
            write_stall: Duration::from_secs(30),
            conn_idle_close: Duration::from_secs(60),
        }
    }
}

/// The p2pass [`Transport`] on one iroh endpoint.
pub struct IrohTransport {
    endpoint: Endpoint,
    pool: Arc<Pool>,
    accepted: tokio::sync::Mutex<mpsc::Receiver<Accepted>>,
    events: broadcast::Sender<TransportEvent>,
    cfg: IrohConfig,
    accept_task: AbortHandle,
}

impl IrohTransport {
    /// Binds the endpoint with the device key `secret` (the Ed25519 seed) and starts accepting.
    pub async fn bind(
        secret: Zeroizing<[u8; 32]>,
        cfg: IrohConfig,
    ) -> anyhow::Result<Arc<IrohTransport>> {
        IrohTransport::bind_inner(secret, cfg, |b| b).await
    }

    /// `bind` with `extra` applied last to the iroh builder: the local relay's CA (`ca_tls_config`),
    /// `DnsPkarrServer::preset()`, a loopback bind.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn bind_with(
        secret: Zeroizing<[u8; 32]>,
        cfg: IrohConfig,
        extra: impl FnOnce(Builder) -> Builder,
    ) -> anyhow::Result<Arc<IrohTransport>> {
        IrohTransport::bind_inner(secret, cfg, extra).await
    }

    async fn bind_inner(
        secret: Zeroizing<[u8; 32]>,
        cfg: IrohConfig,
        extra: impl FnOnce(Builder) -> Builder,
    ) -> anyhow::Result<Arc<IrohTransport>> {
        anyhow::ensure!(
            cfg.keep_alive < cfg.idle_timeout,
            "keep_alive must be shorter than idle_timeout"
        );
        let idle_timeout: IdleTimeout = cfg.idle_timeout.try_into()?;
        let quic = QuicTransportConfig::builder()
            .max_idle_timeout(Some(idle_timeout))
            .keep_alive_interval(cfg.keep_alive)
            .max_concurrent_bidi_streams(VarInt::from_u32(MAX_STREAMS_PER_CONNECTION))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .build();
        let relay_mode = match &cfg.relay {
            RelayChoice::Default => RelayMode::Default,
            RelayChoice::Disabled => RelayMode::Disabled,
            RelayChoice::Custom(map) => RelayMode::Custom(map.clone()),
        };
        // Minimal: the crypto provider only (no lookup, relay disabled until relay_mode). Not N0:
        // it adds lookups without the SQ31 caps (Task 5 adds capped ones).
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&secret))
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(relay_mode)
            .transport_config(quic);
        drop(secret);
        if let Some(port) = cfg.bind_port {
            builder = builder
                .bind_addr((Ipv4Addr::UNSPECIFIED, port))?
                .bind_addr_with_opts(
                    (Ipv6Addr::UNSPECIFIED, port),
                    BindOpts::default().set_is_required(false),
                )?;
        }
        let endpoint = extra(builder).bind().await?;

        let events = broadcast::channel(EVENT_CAPACITY).0;
        let pool = Pool::new(endpoint.clone(), &cfg, events.clone());
        let (accepted_tx, accepted_rx) = mpsc::channel(ACCEPT_QUEUE);
        let accept_task = tokio::spawn(pool.clone().accept_loop(accepted_tx)).abort_handle();
        Ok(Arc::new(IrohTransport {
            endpoint,
            pool,
            accepted: tokio::sync::Mutex::new(accepted_rx),
            events,
            cfg,
            accept_task,
        }))
    }

    /// `online()`, `id()`, `addr()` for tests and the harness. Gated: the endpoint gives `secret_key()`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Open connections to `peer`, both directions, all policies. A dial in progress does not count.
    #[cfg(any(test, feature = "test-support"))]
    pub fn connection_count(&self, peer: PeerId) -> usize {
        self.pool.connection_count(peer)
    }

    /// `Endpoint::close`: closes every connection with code 0 and waits for the acknowledgements
    /// (about 3 s at most with bad connectivity).
    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

impl Drop for IrohTransport {
    fn drop(&mut self) {
        // The accept task holds the endpoint; without this it would live on after the transport.
        self.accept_task.abort();
    }
}

impl Transport for IrohTransport {
    fn local_peer_id(&self) -> PeerId {
        PeerId(*self.endpoint.id().as_bytes())
    }

    /// One hint: this device's relay URL and 4 direct addresses, in preference order. Right after
    /// `bind` the relay URL can be missing (home relay not connected yet).
    fn addr_hints(&self) -> Vec<AddrHint> {
        vec![encode_hint(&self.endpoint.addr(), self.cfg.allow_loopback)]
    }

    /// Topics come with discovery (Task 5).
    async fn join_topic(&self, _topic: Topic) -> TResult<()> {
        Ok(())
    }

    async fn leave_topic(&self, _topic: Topic) -> TResult<()> {
        Ok(())
    }

    /// Dials `peer` itself: the hint only adds addresses, and TLS checks the peer's key. A hint that
    /// does not decode is ignored (the dial goes by id through the lookups).
    async fn connect(
        &self,
        peer: PeerId,
        addr_hint: Option<AddrHint>,
        policy: PathPolicy,
    ) -> TResult<Box<dyn Stream>> {
        let addrs = addr_hint
            .and_then(|h| decode_hint(&h, self.cfg.allow_loopback))
            .unwrap_or_default();
        let stream = self.pool.open_stream(peer, addrs, policy).await?;
        Ok(Box::new(stream))
    }

    /// The next stream a peer opened on any connection to this side. `Err(Closed)` only after the
    /// endpoint is closed and every accepted stream was taken. Returning the first stream of a
    /// connection ends that connection's in-flight count (SQ31).
    async fn accept(&self) -> TResult<(PeerId, Box<dyn Stream>)> {
        let mut accepted = self.accepted.lock().await;
        match accepted.recv().await {
            Some((peer, stream, in_flight)) => {
                drop(in_flight);
                Ok((peer, Box::new(stream)))
            }
            None => Err(TransportError::Closed),
        }
    }

    /// Each call returns a new subscription; events are not replayed.
    fn events(&self) -> impl futures::Stream<Item = TransportEvent> + Send + Unpin + 'static {
        let rx = self.events.subscribe();
        Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(event) => return Some((event, rx)),
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_debug_shows_relay_urls_only() {
        let urls: Vec<iroh::RelayUrl> = vec![
            "https://relay.example.org./".parse().unwrap(),
            "https://user:pw-in-url@other.example.org./"
                .parse()
                .unwrap(),
        ];
        let cfg = IrohConfig {
            relay: RelayChoice::Custom(
                iroh::RelayMap::from_iter(urls).with_auth_token("token-s3cret"),
            ),
            ..IrohConfig::default()
        };
        let shown = format!("{cfg:?}");
        assert!(shown.contains("https://relay.example.org./"), "{shown}");
        assert!(shown.contains("other.example.org."), "{shown}");
        assert!(!shown.contains("token-s3cret"), "{shown}");
        assert!(!shown.contains("pw-in-url"), "{shown}");
        assert!(!shown.contains("user"), "{shown}");
        assert_eq!(format!("{:?}", RelayChoice::Disabled), "Disabled");
    }
}
