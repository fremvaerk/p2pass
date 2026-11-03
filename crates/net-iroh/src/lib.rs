//! p2pass transport on iroh 1.4 (§2, §3.1, ADR 0002, ADR 0003).
//!
//! [`IrohTransport`] owns one `iroh::Endpoint` whose secret key is the device's Ed25519 key, so the
//! endpoint id is the device `PeerId`. Connections are pooled per (peer, `PathPolicy`) per
//! direction, with one bidirectional stream per `connect` (see `conn`). Application data crosses a
//! relay only under `PathPolicy::AllowRelay` (ADR 0002, see `path`); incoming connections are
//! limited per source (see `inbound`). Peers are found by id through pkarr/DNS and mDNS, and
//! joined topics are published as short tags in the discovery user data (see [`discovery`]);
//! every discovered address list is capped. Events: `PeerSeen` (mDNS), `PathChanged` (see
//! `path`), `ConnectionLost` (see `conn`) and `LanBlocked` (see `lan`). The transport exposes no
//! key material except [`Stream::export_keying_material`]; `endpoint()` and `bind_with` exist only
//! with the `test-support` feature, because `Endpoint::secret_key()` is public.

use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use futures::StreamExt;
use iroh::address_lookup::{DnsAddressLookup, PkarrPublisher, PkarrResolver};
use iroh::endpoint::{BindOpts, Builder, IdleTimeout, QuicTransportConfig, VarInt, presets};
use iroh::{Endpoint, RelayMode, SecretKey};
use p2pass_core::{
    AddrHint, PathKind, PathPolicy, PeerId, Stream, TResult, Topic, Transport, TransportError,
    TransportEvent,
};
use tokio::sync::{broadcast, mpsc};
use tokio::task::AbortHandle;
use tracing::warn;
use zeroize::Zeroizing;

mod conn;
pub mod discovery;
pub mod hints;
mod inbound;
mod lan;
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
use crate::discovery::{Capped, CappedBuilder, Seen, mdns_builder, on_mdns, user_data_of};
use crate::hints::{decode_hint, encode_hint};

/// QUIC ALPN of p2pass sync.
pub const ALPN: &[u8] = b"p2pass/sync/1";

/// Capacity of the event channel. A slower subscriber skips the oldest events, and then gets
/// `PathChanged { Relayed }` again for each peer whose last path is a relay path (`events()`).
const EVENT_CAPACITY: usize = 1024;
/// QUIC receive window of a connection (final review I3): at most this much stream data that
/// nothing has read yet is held per connection, whatever the peer sends. noq's default has no
/// connection bound, so 32 streams × its 1.25 MB stream window (about 40 MB) would be the
/// bound. A single stream still gets its 1.25 MB window, so one sync session runs at full speed.
const RECEIVE_WINDOW: u32 = 8 << 20;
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
    /// mDNS discovery on the LAN, and the macOS Local Network probe (`LanBlocked`). Desktop:
    /// true.
    pub mdns: bool,
    /// pkarr publish (relay URL only) and pkarr/DNS lookup by id on n0's servers. Desktop: true.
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
    /// The joined topics; their tags are this device's discovery user data.
    topics: Arc<Mutex<HashSet<Topic>>>,
    /// The accept loop: aborted on drop (it holds the endpoint).
    accept_task: AbortHandle,
    /// The mDNS event task and the LAN probe: aborted on close and drop (the first holds the
    /// mDNS service).
    discovery_tasks: Vec<AbortHandle>,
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
        let quic = quic_config(&cfg)?;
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
        if cfg.pkarr_dns {
            // What `presets::N0` adds, with the resolvers capped (SQ31). The publisher keeps its
            // default filter (`AddrFilter::relay_only()`): a lookup by id finds this device's
            // relay URL, never its IP addresses.
            builder = builder
                .address_lookup(PkarrPublisher::n0_dns())
                .address_lookup(CappedBuilder::new(
                    PkarrResolver::n0_dns(),
                    cfg.allow_loopback,
                ))
                .address_lookup(CappedBuilder::new(
                    DnsAddressLookup::n0_dns(),
                    cfg.allow_loopback,
                ));
        }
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
        let topics = Arc::new(Mutex::new(HashSet::new()));
        let mut discovery_tasks = Vec::new();
        if cfg.mdns {
            if let Some(task) = start_mdns(
                &endpoint,
                cfg.allow_loopback,
                topics.clone(),
                events.clone(),
            )
            .await
            {
                discovery_tasks.push(task);
            }
            if let Some(probe) = lan::system_probe() {
                discovery_tasks.push(
                    tokio::spawn(lan::watch(probe, lan::PROBE_INTERVAL, events.clone()))
                        .abort_handle(),
                );
            }
        }
        Ok(Arc::new(IrohTransport {
            endpoint,
            pool,
            accepted: tokio::sync::Mutex::new(accepted_rx),
            events,
            cfg,
            topics,
            accept_task,
            discovery_tasks,
        }))
    }

    /// Waits at most `timeout` until the endpoint is connected to its home relay, so that its
    /// relay URL is in `addr_hints()` (an invite code made then holds it; right after `bind` it
    /// can be missing). True when connected; false after `timeout`, and at once with
    /// `RelayChoice::Disabled` (no relay, so the hint holds direct addresses only). A relay that
    /// is reachable only over the internet is never connected without it: keep `timeout` short
    /// on a LAN without internet.
    pub async fn online(&self, timeout: Duration) -> bool {
        if matches!(self.cfg.relay, RelayChoice::Disabled) {
            return false;
        }
        tokio::time::timeout(timeout, self.endpoint.online())
            .await
            .is_ok()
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

    /// Stops discovery (no more advertising and lookups), then `Endpoint::close`: closes every
    /// connection with code 0 and waits for the acknowledgements (about 3 s at most with bad
    /// connectivity).
    pub async fn close(&self) {
        for task in &self.discovery_tasks {
            task.abort();
        }
        if let Ok(lookups) = self.endpoint.address_lookup() {
            lookups.clear();
        }
        self.endpoint.close().await;
    }

    /// Publishes the tags of `topics` as this device's discovery user data (none without a
    /// topic). Called under the topics lock, so concurrent joins and leaves publish in order;
    /// iroh republishes only when the data changed.
    fn publish_topics(&self, topics: &HashSet<Topic>) {
        self.endpoint
            .set_user_data_for_address_lookup(user_data_of(topics));
    }
}

/// The QUIC transport config of the endpoint (Global Constraints).
fn quic_config(cfg: &IrohConfig) -> anyhow::Result<QuicTransportConfig> {
    anyhow::ensure!(
        cfg.keep_alive < cfg.idle_timeout,
        "keep_alive must be shorter than idle_timeout"
    );
    let idle_timeout: IdleTimeout = cfg.idle_timeout.try_into()?;
    Ok(QuicTransportConfig::builder()
        .max_idle_timeout(Some(idle_timeout))
        .keep_alive_interval(cfg.keep_alive)
        .max_concurrent_bidi_streams(VarInt::from_u32(MAX_STREAMS_PER_CONNECTION))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .receive_window(VarInt::from_u32(RECEIVE_WINDOW))
        .build())
}

/// mDNS on the LAN (advertise on, service `_p2pass._udp.local`): the service resolves ids for
/// the endpoint (capped), and its events become `PeerSeen` (see `discovery::on_mdns`). A service
/// that cannot start (no IPv4 and no IPv6 multicast socket) is logged and left out; the other
/// paths keep working (SQ32).
async fn start_mdns(
    endpoint: &Endpoint,
    allow_loopback: bool,
    topics: Arc<Mutex<HashSet<Topic>>>,
    events: broadcast::Sender<TransportEvent>,
) -> Option<AbortHandle> {
    let mdns = match mdns_builder().build(endpoint.id()) {
        Ok(mdns) => mdns,
        Err(e) => {
            warn!(error = %e, "mDNS unavailable: running without it");
            return None;
        }
    };
    let lookups = match endpoint.address_lookup() {
        Ok(lookups) => lookups,
        Err(e) => {
            warn!(error = %e, "mDNS not added: endpoint closed");
            return None;
        }
    };
    lookups.add(Capped::new(mdns.clone(), allow_loopback));
    // Subscribed before `bind` returns, so no discovery after it is missed.
    let mut discovered = mdns.subscribe().await;
    let task = tokio::spawn(async move {
        // Holds `mdns`: the service stops when this task and the endpoint's lookups drop it.
        let _mdns = mdns;
        let mut seen = Seen::default();
        // iroh-mdns drops events for a full subscriber (20 slots): no await in this loop but
        // the next event.
        while let Some(event) = discovered.next().await {
            let joined: Vec<Topic> = topics
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .copied()
                .collect();
            if let Some(seen) = on_mdns(&mut seen, &joined, event, tokio::time::Instant::now()) {
                let _ = events.send(seen);
            }
        }
    });
    Some(task.abort_handle())
}

impl Drop for IrohTransport {
    fn drop(&mut self) {
        // The tasks hold the endpoint and the mDNS service; without this they would live on
        // after the transport.
        self.accept_task.abort();
        for task in &self.discovery_tasks {
            task.abort();
        }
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

    /// Adds `topic` to this device's discovery user data (its tag; at most
    /// `discovery::MAX_TAGS` tags are published, the lowest ones). Peers seen on the LAN with
    /// the tag come as `PeerSeen { topic: Some(topic) }`.
    async fn join_topic(&self, topic: Topic) -> TResult<()> {
        let mut topics = self.topics.lock().unwrap_or_else(PoisonError::into_inner);
        if topics.insert(topic) {
            self.publish_topics(&topics);
        }
        Ok(())
    }

    async fn leave_topic(&self, topic: Topic) -> TResult<()> {
        let mut topics = self.topics.lock().unwrap_or_else(PoisonError::into_inner);
        if topics.remove(&topic) {
            self.publish_topics(&topics);
        }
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

    /// Each call returns a new subscription; events are not replayed. A subscriber that falls
    /// more than 1024 events behind loses the oldest ones (logged); it then gets
    /// `PathChanged { peer, Relayed }` again for every peer with an open connection whose last
    /// reported path is a relay path, before the events that stayed in the channel (final
    /// review I2): on the accepting side core's `PathChanged { Relayed }` is the only stop of a
    /// `DirectOnly` session, because an incoming connection is never closed for its path. A
    /// lost `PathChanged { Direct }`, `ConnectionLost` or `PeerSeen` is not replayed.
    fn events(&self) -> impl futures::Stream<Item = TransportEvent> + Send + Unpin + 'static {
        let rx = self.events.subscribe();
        // Weak: the pool holds a sender of the channel, so a strong reference here would keep
        // the channel open, and this stream would never end.
        let pool = Arc::downgrade(&self.pool);
        let state = (rx, pool, VecDeque::new());
        Box::pin(futures::stream::unfold(
            state,
            |(mut rx, pool, mut again): (_, Weak<Pool>, VecDeque<TransportEvent>)| async move {
                loop {
                    if let Some(event) = again.pop_front() {
                        return Some((event, (rx, pool, again)));
                    }
                    match rx.recv().await {
                        Ok(event) => return Some((event, (rx, pool, again))),
                        Err(broadcast::error::RecvError::Lagged(missed)) => {
                            let relayed = pool.upgrade().map(|p| p.relayed_peers());
                            let relayed = relayed.unwrap_or_default();
                            warn!(
                                missed,
                                relayed = relayed.len(),
                                "transport events lost; relayed peers reported again"
                            );
                            again.extend(relayed.into_iter().map(|peer| {
                                TransportEvent::PathChanged {
                                    peer,
                                    path: PathKind::Relayed,
                                }
                            }));
                        }
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::time::timeout;

    use super::*;

    const WAIT: Duration = Duration::from_secs(10);

    /// A transport bound to 127.0.0.1 only, relay, mDNS and pkarr off.
    async fn loopback() -> Arc<IrohTransport> {
        let cfg = IrohConfig {
            relay: RelayChoice::Disabled,
            mdns: false,
            pkarr_dns: false,
            allow_loopback: true,
            ..IrohConfig::default()
        };
        let secret = Zeroizing::new(SecretKey::generate().to_bytes());
        IrohTransport::bind_with(secret, cfg, |b| {
            b.clear_ip_transports().bind_addr("127.0.0.1:0").unwrap()
        })
        .await
        .unwrap()
    }

    /// The events `events` gives within 200 ms of each other.
    async fn drain(
        events: &mut (impl futures::Stream<Item = TransportEvent> + Unpin),
    ) -> Vec<TransportEvent> {
        let mut got = Vec::new();
        while let Ok(Some(event)) = timeout(Duration::from_millis(200), events.next()).await {
            got.push(event);
        }
        got
    }

    /// Final review I2: a subscriber that falls more than `EVENT_CAPACITY` events behind loses
    /// the oldest ones (`PathChanged` too). After the gap it gets `PathChanged { Relayed }` again
    /// for every peer whose last reported path is a relay path (first, then the events that
    /// stayed in the channel), so core still stops the peer's `DirectOnly` sessions on the
    /// accepting side (incoming connections are never closed for their path). A peer whose last
    /// path is direct is not reported again.
    #[tokio::test]
    async fn a_lagged_subscriber_gets_the_relayed_peers_again() {
        let (a, b) = (loopback().await, loopback().await);
        let pb = b.local_peer_id();
        let hint = b.addr_hints().into_iter().next();
        let mut s = timeout(WAIT, a.connect(pb, hint, PathPolicy::AllowRelay))
            .await
            .unwrap()
            .unwrap();
        s.write_all(&[1]).await.unwrap();
        let _accepted = timeout(WAIT, b.accept()).await.unwrap().unwrap();
        let mut events = a.events();
        let flood = || {
            for _ in 0..EVENT_CAPACITY + 10 {
                let _ = a.events.send(TransportEvent::LanBlocked { blocked: false });
            }
        };

        // What the path watcher does on a relay selection, then events nobody reads.
        a.pool.report_path(pb, PathKind::Relayed, false);
        flood();
        let got = drain(&mut events).await;
        let relayed = TransportEvent::PathChanged {
            peer: pb,
            path: PathKind::Relayed,
        };
        assert_eq!(got.first(), Some(&relayed), "the relayed peer first");
        assert_eq!(
            got.len(),
            1 + EVENT_CAPACITY,
            "then what stayed in the channel"
        );
        assert!(
            got[1..]
                .iter()
                .all(|e| *e == TransportEvent::LanBlocked { blocked: false })
        );

        // Direct again: nothing to report again after the next gap.
        a.pool.report_path(pb, PathKind::Direct, false);
        flood();
        let got = drain(&mut events).await;
        assert_eq!(got.len(), EVENT_CAPACITY);
        assert!(
            !got.iter()
                .any(|e| matches!(e, TransportEvent::PathChanged { .. })),
            "a direct peer is not reported again"
        );
        drop(s);
        a.close().await;
        b.close().await;
    }

    /// Final review I3: a peer can make this side hold at most `RECEIVE_WINDOW` (8 MiB) of
    /// stream data that nothing has read yet, per connection. noq's default has no connection
    /// bound (`VarInt::MAX`), so only the 32 streams × 1.25 MB stream window bound it (about
    /// 40 MB).
    #[test]
    fn quic_config_bounds_the_receive_window() {
        let shown = format!("{:?}", quic_config(&IrohConfig::default()).unwrap());
        assert!(shown.contains(", receive_window: 8388608,"), "{shown}");
        assert!(
            shown.contains(" stream_receive_window: 1250000,"),
            "{shown}"
        );
        assert!(
            shown.contains(" max_concurrent_bidi_streams: 32,"),
            "{shown}"
        );
        assert!(shown.contains(" max_concurrent_uni_streams: 0,"), "{shown}");
        let short_keep_alive = IrohConfig {
            keep_alive: Duration::from_secs(30),
            ..IrohConfig::default()
        };
        assert!(quic_config(&short_keep_alive).is_err());
    }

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
