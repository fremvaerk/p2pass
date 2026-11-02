//! net-iroh through a relay, and a pair where only one side can dial (§12 net-iroh; Review Focus
//! 2 and 11). Everything runs on 127.0.0.1: iroh's local test relay behind a TCP proxy that
//! records every byte it forwards, and the local pkarr and DNS servers. No public relay, no
//! internet.
//!
//! Relay setup (`Net`): the only relay URL any endpoint of these tests knows is the proxy's
//! (`https://127.0.0.1:<proxy port>`), so relayed data travels over the proxied HTTPS link; the
//! relay map keeps the relay's own QUIC port, which does only address discovery. Endpoint A is
//! bound to 127.0.0.1; endpoint B has no IP transport at all (UDP blocked), so every path between
//! A and B is relayed.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use iroh::address_lookup::{DnsAddressLookup, PkarrPublisher, PkarrResolver};
use iroh::test_utils::DnsPkarrServer;
use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayConfig, RelayMap, RelayUrl, TransportAddr};
use p2pass_core::model::{Entry, EntryBody, Login};
use p2pass_core::testutil::paired_cores;
use p2pass_core::{
    AddrHint, Core, Node, PathKind, PathPolicy, PeerId, Stream, SyncStatus, TResult, Topic,
    Transport, TransportError, TransportEvent, VaultId,
};
use p2pass_net_iroh::discovery::CappedBuilder;
use p2pass_net_iroh::hints::{decode_hint, encode_hint};
use p2pass_net_iroh::{IrohConfig, IrohTransport, RelayChoice};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use zeroize::Zeroizing;

/// Upper bound for one network step on localhost; a miss fails the test instead of stalling it.
const WAIT: Duration = Duration::from_secs(10);
/// The brief's bound for `Paused`: the 10 s upgrade window, the dial and the lookup.
const PAUSE_WITHIN: Duration = Duration::from_secs(15);
/// The origin of the local DNS server.
const DNS_ORIGIN: &str = "dns.p2pass.test";
/// Notes of this size make a login record large enough to see on the relay link.
const FILLER: usize = 16 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn new_secret() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(iroh::SecretKey::generate().to_bytes())
}

fn hint(t: &IrohTransport) -> AddrHint {
    t.addr_hints().into_iter().next().expect("one hint")
}

async fn accept(t: &IrohTransport) -> (PeerId, Box<dyn Stream>) {
    match timeout(WAIT, t.accept()).await {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => panic!("accept failed: {e}"),
        Err(_) => panic!("accept timed out"),
    }
}

async fn wait_until(limit: Duration, what: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < limit, "{what}: not within {limit:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn close_all(ts: &[&IrohTransport]) {
    for t in ts {
        t.close().await;
    }
}

fn login(title: &str, notes: String) -> Entry {
    Entry::new(EntryBody::Login(Login {
        title: title.into(),
        username: "user".into(),
        password: "pw".into(),
        urls: vec![],
        totp_secret: None,
        notes,
    }))
}

/// Notes of `FILLER` bytes.
fn filler() -> String {
    "filler ".repeat(FILLER / 7 + 1)[..FILLER].to_string()
}

/// The peers `node` shows as relay-only for `vault`, if its status is `Paused`.
fn relay_only<T: Transport>(node: &Node<T>, vault: VaultId) -> Option<Vec<PeerId>> {
    match node.sync_status(vault) {
        SyncStatus::Paused { relay_only } => Some(relay_only.iter().map(|m| m.peer).collect()),
        _ => None,
    }
}

fn in_sync<T: Transport>(node: &Node<T>, vault: VaultId) -> bool {
    node.sync_status(vault) == SyncStatus::InSync
}

// ---- the recording proxy ----

/// One TCP connection through the proxy: the bytes from the endpoint to the relay (`up`) and
/// from the relay to the endpoint (`down`), each in order.
#[derive(Default)]
struct Link {
    up: Vec<u8>,
    down: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Dir {
    Up,
    Down,
}

/// A TCP proxy on 127.0.0.1 that forwards each connection to `target` and records every byte
/// of both directions before it writes it on (per connection and per direction, so a search
/// never runs across a chunk of another stream).
struct Proxy {
    addr: SocketAddr,
    links: Arc<Mutex<Vec<Link>>>,
    accept_task: tokio::task::AbortHandle,
}

impl Proxy {
    async fn start(target: SocketAddr) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let links: Arc<Mutex<Vec<Link>>> = Arc::default();
        let recorded = Arc::clone(&links);
        let accept_task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(server) = TcpStream::connect(target).await else {
                    continue;
                };
                // No Nagle delay on the proxy's own sockets: it would slow the relayed path.
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let index = {
                    let mut links = lock(&recorded);
                    links.push(Link::default());
                    links.len() - 1
                };
                let (client_read, client_write) = client.into_split();
                let (server_read, server_write) = server.into_split();
                tokio::spawn(pipe(
                    client_read,
                    server_write,
                    Arc::clone(&recorded),
                    index,
                    Dir::Up,
                ));
                tokio::spawn(pipe(
                    server_read,
                    client_write,
                    Arc::clone(&recorded),
                    index,
                    Dir::Down,
                ));
            }
        })
        .abort_handle();
        Proxy {
            addr,
            links,
            accept_task,
        }
    }

    /// Bytes recorded so far, both directions of every connection.
    fn total(&self) -> usize {
        lock(&self.links)
            .iter()
            .map(|l| l.up.len() + l.down.len())
            .sum()
    }

    /// Whether `needle` appears in one direction of one connection.
    fn contains(&self, needle: &[u8]) -> bool {
        lock(&self.links).iter().any(|l| {
            [&l.up, &l.down]
                .into_iter()
                .any(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
        })
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

/// Copies `from` to `to` until either side ends; every chunk is recorded before it is written.
async fn pipe(
    mut from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    links: Arc<Mutex<Vec<Link>>>,
    index: usize,
    dir: Dir,
) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        {
            let mut links = lock(&links);
            let link = &mut links[index];
            match dir {
                Dir::Up => link.up.extend_from_slice(&buf[..n]),
                Dir::Down => link.down.extend_from_slice(&buf[..n]),
            }
        }
        if to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

/// The proxy itself: every byte of both directions is recorded, in order, nothing else.
#[tokio::test]
async fn proxy_records_every_byte_both_ways() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    let sent: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let answer: Vec<u8> = (0..300_000u32).map(|i| (i % 241) as u8 ^ 0x5a).collect();
    let (want_up, reply) = (sent.clone(), answer.clone());
    let echo = tokio::spawn(async move {
        let (mut s, _) = server.accept().await.unwrap();
        let mut got = vec![0u8; want_up.len()];
        s.read_exact(&mut got).await.unwrap();
        assert!(got == want_up, "the server got the client's bytes");
        s.write_all(&reply).await.unwrap();
        s.shutdown().await.unwrap();
    });
    let proxy = Proxy::start(target).await;
    let mut c = TcpStream::connect(proxy.addr).await.unwrap();
    c.write_all(&sent).await.unwrap();
    let mut got = Vec::new();
    timeout(WAIT, c.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert!(got == answer, "the client got the server's bytes");
    timeout(WAIT, echo).await.unwrap().unwrap();
    let links = lock(&proxy.links);
    assert_eq!(links.len(), 1);
    assert!(links[0].up == sent, "up: every byte, in order");
    assert!(links[0].down == answer, "down: every byte, in order");
}

// ---- relay, proxy and lookups ----

/// The local relay behind the recording proxy, and the local pkarr and DNS servers.
struct Net {
    proxy: Proxy,
    /// `https://127.0.0.1:<proxy port>`: the only relay URL the endpoints of these tests know.
    relay_url: RelayUrl,
    /// `relay_url` with the relay's own QUIC port (address discovery only).
    relay_map: RelayMap,
    dns: DnsPkarrServer,
    /// The relay server; it stops when dropped.
    _relay: Box<dyn std::any::Any>,
}

impl Net {
    async fn start() -> Net {
        let (map, url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let https = relay.https_addr().expect("the test relay serves HTTPS");
        let proxy = Proxy::start(https).await;
        let relay_url: RelayUrl = format!("https://{}", proxy.addr).parse().unwrap();
        // `RelayMap::from_iter([relay_url])` would point address discovery at the default QUIC
        // port, where nothing listens on 127.0.0.1; keep the relay's own port.
        let quic = map.get(&url).expect("the relay's config").quic.clone();
        let relay_map = RelayMap::from_iter([RelayConfig::new(relay_url.clone(), quic)]);
        let dns = DnsPkarrServer::run_with_origin(DNS_ORIGIN.to_string())
            .await
            .unwrap();
        Net {
            proxy,
            relay_url,
            relay_map,
            dns,
            _relay: Box::new(relay),
        }
    }

    fn cfg(&self) -> IrohConfig {
        IrohConfig {
            relay: RelayChoice::Custom(self.relay_map.clone()),
            mdns: false,
            pkarr_dns: false,
            allow_loopback: true,
            ..IrohConfig::default()
        }
    }

    /// An endpoint with the key `secret` and the proxied relay, online. Its lookups are the ones
    /// `pkarr_dns: true` builds with n0's servers, here with the local ones (as `with_lookups` in
    /// `localhost.rs`): the pkarr publisher (its default filter publishes the relay URL only)
    /// and the pkarr and DNS resolvers, each in `CappedBuilder`. `udp: true` binds it to
    /// 127.0.0.1; `udp: false` gives it no IP transport at all.
    async fn endpoint(
        &self,
        secret: Zeroizing<[u8; 32]>,
        cfg: IrohConfig,
        udp: bool,
    ) -> Arc<IrohTransport> {
        let t = IrohTransport::bind_with(secret, cfg, |b| {
            let b = b
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .clear_ip_transports();
            let b = if udp {
                b.bind_addr("127.0.0.1:0").unwrap()
            } else {
                b
            };
            b.dns_resolver(self.dns.dns_resolver())
                .address_lookup(PkarrPublisher::builder(self.dns.pkarr_url().clone()))
                .address_lookup(CappedBuilder::new(
                    PkarrResolver::builder(self.dns.pkarr_url().clone()),
                    true,
                ))
                .address_lookup(CappedBuilder::new(
                    DnsAddressLookup::builder(DNS_ORIGIN.to_string()),
                    true,
                ))
        })
        .await
        .unwrap();
        timeout(WAIT, t.endpoint().online())
            .await
            .expect("online within 10 s");
        // The home relay is the proxy: this URL goes into the hint and the published record.
        assert_eq!(
            t.endpoint().addr().relay_urls().collect::<Vec<_>>(),
            [&self.relay_url]
        );
        t
    }
}

/// Paired cores (`testutil::paired_cores`: no hint stored, so each side dials the other by id)
/// with their endpoints: A on 127.0.0.1, B without UDP. Both records are on the local pkarr
/// server before any Node starts, so the first lookup by id finds the peer's relay URL.
struct Pair {
    a: Core,
    b: Core,
    vault: VaultId,
    ta: Arc<IrohTransport>,
    tb: Arc<IrohTransport>,
    _dirs: [tempfile::TempDir; 2],
}

async fn pair(net: &Net) -> Pair {
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let (a, b, vault) = paired_cores(dirs[0].path(), dirs[1].path());
    let ta = net
        .endpoint(a.transport_secret_key(), net.cfg(), true)
        .await;
    let tb = net
        .endpoint(b.transport_secret_key(), net.cfg(), false)
        .await;
    for t in [&ta, &tb] {
        net.dns
            .on_endpoint(&t.endpoint().id(), WAIT)
            .await
            .expect("the record is published");
    }
    Pair {
        a,
        b,
        vault,
        ta,
        tb,
        _dirs: dirs,
    }
}

// ---- relay-only ----

/// Review Focus 2 (UDP blocked): B has no UDP, so the only path between A and B is the relay.
/// Under `DirectOnly` a connect in either direction returns `RelayOnly` when the window (2 s)
/// runs out, keeps its stream-less connection, and no stream of it reaches the other side; the
/// dial itself did cross the relay link (the proxy saw it), so the refusal is the path rule,
/// not an unreachable peer. The `AllowRelay` connection between the same two runs on the relay.
/// (Task 4's `direct_only_opens_no_stream_on_a_relay_path`, moved here and extended.)
#[tokio::test]
async fn relay_only_refused_under_direct_only() {
    let net = Net::start().await;
    let window = Duration::from_secs(2);
    let cfg = IrohConfig {
        direct_upgrade_window: window,
        ..net.cfg()
    };
    let a = net.endpoint(new_secret(), cfg.clone(), true).await;
    let b = net.endpoint(new_secret(), cfg, false).await;
    let (pa, pb) = (a.local_peer_id(), b.local_peer_id());
    assert_eq!(
        decode_hint(&hint(&b), true),
        Some(vec![TransportAddr::Relay(net.relay_url.clone())]),
        "B's hint holds the proxied relay URL only"
    );

    // A dials B with B's hint, then B dials A with A's hint (A's relay URL and A's 127.0.0.1
    // address, which B cannot use).
    for (from, to, to_hint, who) in [(&a, &b, hint(&b), "A → B"), (&b, &a, hint(&a), "B → A")] {
        let peer = to.local_peer_id();
        let (bytes, conns) = (net.proxy.total(), from.connection_count(peer));
        let start = Instant::now();
        let dialed = timeout(
            window + Duration::from_secs(1),
            from.connect(peer, Some(to_hint), PathPolicy::DirectOnly),
        )
        .await
        .unwrap_or_else(|_| panic!("{who}: connect returns within the window + 1 s"));
        let took = start.elapsed();
        assert_eq!(dialed.err(), Some(TransportError::RelayOnly), "{who}");
        assert!(took >= window, "{who}: waited for the window");
        assert!(
            net.proxy.total() > bytes,
            "{who}: the dial crossed the proxied relay link"
        );
        assert_eq!(
            from.connection_count(peer),
            conns + 1,
            "{who}: one more connection, kept stream-less"
        );
        assert!(
            timeout(Duration::from_secs(1), to.accept()).await.is_err(),
            "{who}: no stream reached the peer"
        );
        eprintln!("relay_only_refused_under_direct_only: {who} RelayOnly after {took:?}");
    }

    // The AllowRelay connection between the same two runs on the relay.
    let bytes = net.proxy.total();
    let mut s = timeout(WAIT, a.connect(pb, Some(hint(&b)), PathPolicy::AllowRelay))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.path(), PathKind::Relayed);
    s.write_all(b"r").await.unwrap();
    let (from, mut sb) = accept(&b).await;
    assert_eq!(from, pa);
    assert_eq!(sb.path(), PathKind::Relayed);
    let mut byte = [0u8; 1];
    timeout(WAIT, sb.read_exact(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&byte, b"r");
    assert!(
        net.proxy.total() > bytes,
        "the relayed stream crossed the proxy"
    );
    drop((s, sb));
    close_all(&[&a, &b]).await;
}

/// Review Focus 2 with Nodes: the vault is `DirectOnly` (the default) on both, so each side's
/// dial by id ends `RelayOnly` and each shows the other in `Paused`; nothing crosses. "Allow
/// relayed sync" on both: the `AllowRelay` sessions carry the vault (also what was saved before),
/// a new login each way crosses the proxied relay link, and both show `InSync`.
#[tokio::test]
async fn nodes_pause_then_sync_after_opt_in_on_both() {
    let net = Net::start().await;
    let p = pair(&net).await;
    let (pa, pb) = (p.ta.local_peer_id(), p.tb.local_peer_id());
    let early =
        p.a.entry()
            .save(p.vault, &login("early", String::new()))
            .unwrap();

    let start = Instant::now();
    let na = Node::start(p.a.clone(), p.ta.clone());
    let nb = Node::start(p.b.clone(), p.tb.clone());
    wait_until(PAUSE_WITHIN, "A shows B relay-only", || {
        relay_only(&na, p.vault) == Some(vec![pb])
    })
    .await;
    let a_paused = start.elapsed();
    wait_until(
        PAUSE_WITHIN.saturating_sub(start.elapsed()),
        "B shows A relay-only",
        || relay_only(&nb, p.vault) == Some(vec![pa]),
    )
    .await;
    let b_paused = start.elapsed();
    // Each mark comes from a `DirectOnly` connect that waited the whole window on the relay
    // path, not from a refused `Hello` that crossed the relay (core's SQ39 check, a second line).
    let window = net.cfg().direct_upgrade_window;
    assert!(
        a_paused >= window && b_paused >= window,
        "paused only after the upgrade window"
    );
    assert!(
        p.b.entry().get(p.vault, early).is_err(),
        "nothing crossed while paused"
    );

    // Opt in on both, with no await between: both managers see VaultsChanged together.
    p.a.vault().set_allow_relay(p.vault, true).unwrap();
    p.b.vault().set_allow_relay(p.vault, true).unwrap();
    let opted = Instant::now();
    wait_until(WAIT, "InSync on both after the opt-in", || {
        in_sync(&na, p.vault) && in_sync(&nb, p.vault)
    })
    .await;
    let synced_after = opted.elapsed();
    assert!(
        p.b.entry().get(p.vault, early).is_ok(),
        "the login saved before the opt-in reached B"
    );

    // A new login each way. B has no UDP, so it crosses the proxied relay link: two legs
    // (sender → relay, relay → receiver) of two records of at least FILLER bytes each.
    let bytes = net.proxy.total();
    let saved = Instant::now();
    let from_a =
        p.a.entry()
            .save(p.vault, &login("from A", filler()))
            .unwrap();
    let from_b =
        p.b.entry()
            .save(p.vault, &login("from B", filler()))
            .unwrap();
    wait_until(WAIT, "A's login reaches B", || {
        p.b.entry().get(p.vault, from_a).is_ok()
    })
    .await;
    wait_until(WAIT, "B's login reaches A", || {
        p.a.entry().get(p.vault, from_b).is_ok()
    })
    .await;
    let crossed = saved.elapsed();
    let carried = net.proxy.total() - bytes;
    assert!(
        carried >= 4 * FILLER,
        "the logins crossed the proxied relay link: {carried} bytes"
    );
    wait_until(WAIT, "InSync on both", || {
        in_sync(&na, p.vault) && in_sync(&nb, p.vault)
    })
    .await;
    eprintln!(
        "nodes_pause_then_sync_after_opt_in_on_both: Paused on A after {a_paused:?}, on B after \
         {b_paused:?}; InSync {synced_after:?} after the opt-in; new logins crossed in \
         {crossed:?} ({carried} bytes on the relay link)"
    );
    na.shutdown().await;
    nb.shutdown().await;
    close_all(&[&p.ta, &p.tb]).await;
}

const CANARY_TITLE: &str = "CANARY-5b1e";
const CANARY_PASSWORD: &str = "CANARY-PW-77";
const CANARY_USERNAME: &str = "CANARY-USER-3c09";
const CANARY_NOTE: &str = "CANARY-NOTE-91d0 ";

/// A login with canary values synced from A to B through the relay (both sides allow relayed
/// sync): no canary appears in the bytes of the relay link, in either direction of any
/// connection, and neither device's secret key does. The link is TLS (HTTPS to the relay), and
/// QUIC encrypts every packet inside it again, so this proves only that nothing crosses the
/// relay link outside those layers (no plaintext side channel); what the relay sees after its
/// TLS is not observed here. The record did cross the proxied link: its bytes are counted.
#[tokio::test]
async fn relay_sees_only_ciphertext() {
    let net = Net::start().await;
    let p = pair(&net).await;
    p.a.vault().set_allow_relay(p.vault, true).unwrap();
    p.b.vault().set_allow_relay(p.vault, true).unwrap();
    let notes = CANARY_NOTE.repeat(FILLER / CANARY_NOTE.len() + 1);
    let canary = Entry::new(EntryBody::Login(Login {
        title: CANARY_TITLE.into(),
        username: CANARY_USERNAME.into(),
        password: CANARY_PASSWORD.into(),
        urls: vec![],
        totp_secret: None,
        notes: notes.clone(),
    }));
    let id = p.a.entry().save(p.vault, &canary).unwrap();

    let bytes = net.proxy.total();
    let start = Instant::now();
    let na = Node::start(p.a.clone(), p.ta.clone());
    let nb = Node::start(p.b.clone(), p.tb.clone());
    wait_until(WAIT, "the canary reaches B", || {
        p.b.entry().get(p.vault, id).is_ok()
    })
    .await;
    let took = start.elapsed();
    match p.b.entry().get(p.vault, id).unwrap().body {
        EntryBody::Login(l) => assert_eq!(l.title, CANARY_TITLE),
        _ => panic!("B holds the canary login"),
    }
    let carried = net.proxy.total() - bytes;
    // Two legs: A → relay and relay → B.
    assert!(
        carried >= 2 * notes.len(),
        "the record crossed the proxied relay link: {carried} bytes"
    );
    for (what, needle) in [
        ("title", CANARY_TITLE),
        ("password", CANARY_PASSWORD),
        ("username", CANARY_USERNAME),
        ("notes", CANARY_NOTE),
    ] {
        assert!(
            !net.proxy.contains(needle.as_bytes()),
            "the canary {what} crossed the relay link in plaintext"
        );
    }
    for (whose, core) in [("A", &p.a), ("B", &p.b)] {
        assert!(
            !net.proxy.contains(&core.transport_secret_key()[..]),
            "{whose}'s secret key crossed the relay link"
        );
    }
    eprintln!(
        "relay_sees_only_ciphertext: the canary reached B after {took:?}; {carried} bytes on \
         the relay link searched"
    );
    na.shutdown().await;
    nb.shutdown().await;
    close_all(&[&p.ta, &p.tb]).await;
}

// ---- one-way dial ----

/// What became of one `connect` call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Dial {
    /// Still in `connect()`.
    Pending,
    /// `connect()` returned a stream (`true`) or an error.
    Returned(bool),
    /// The caller dropped the call before it returned (core cancelled the dial).
    Dropped,
}

type DialLog = Arc<Mutex<Vec<(Instant, Dial)>>>;

/// Marks its dial `Dropped` if it is dropped before it returned.
struct DialGuard {
    log: DialLog,
    index: usize,
}

impl DialGuard {
    fn returned(self, ok: bool) {
        lock(&self.log)[self.index].1 = Dial::Returned(ok);
    }
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        let mut log = lock(&self.log);
        if log[self.index].1 == Dial::Pending {
            log[self.index].1 = Dial::Dropped;
        }
    }
}

/// A test-side transport: everything delegates to `inner`, but a connect to `peer` dials with
/// `hint` instead of the hint core passes, and it is logged.
struct Steer {
    inner: Arc<IrohTransport>,
    peer: PeerId,
    hint: AddrHint,
    dials: DialLog,
}

impl Steer {
    fn new(inner: Arc<IrohTransport>, peer: PeerId, hint: AddrHint) -> Arc<Steer> {
        Arc::new(Steer {
            inner,
            peer,
            hint,
            dials: DialLog::default(),
        })
    }

    fn dials(&self) -> Vec<(Instant, Dial)> {
        lock(&self.dials).clone()
    }
}

impl Transport for Steer {
    fn local_peer_id(&self) -> PeerId {
        self.inner.local_peer_id()
    }

    fn addr_hints(&self) -> Vec<AddrHint> {
        self.inner.addr_hints()
    }

    fn join_topic(&self, topic: Topic) -> impl Future<Output = TResult<()>> + Send {
        self.inner.join_topic(topic)
    }

    fn leave_topic(&self, topic: Topic) -> impl Future<Output = TResult<()>> + Send {
        self.inner.leave_topic(topic)
    }

    fn connect(
        &self,
        peer: PeerId,
        addr_hint: Option<AddrHint>,
        policy: PathPolicy,
    ) -> impl Future<Output = TResult<Box<dyn Stream>>> + Send {
        let (addr_hint, guard) = if peer == self.peer {
            let mut log = lock(&self.dials);
            log.push((Instant::now(), Dial::Pending));
            let guard = DialGuard {
                log: Arc::clone(&self.dials),
                index: log.len() - 1,
            };
            (Some(self.hint.clone()), Some(guard))
        } else {
            (addr_hint, None)
        };
        let connect = self.inner.connect(peer, addr_hint, policy);
        async move {
            let result = connect.await;
            if let Some(guard) = guard {
                guard.returned(result.is_ok());
            }
            result
        }
    }

    fn accept(&self) -> impl Future<Output = TResult<(PeerId, Box<dyn Stream>)>> + Send {
        self.inner.accept()
    }

    fn events(&self) -> impl futures::Stream<Item = TransportEvent> + Send + Unpin + 'static {
        self.inner.events()
    }
}

/// An endpoint with the key `secret`, bound to 127.0.0.1 only.
async fn local_with(secret: Zeroizing<[u8; 32]>, cfg: IrohConfig) -> Arc<IrohTransport> {
    IrohTransport::bind_with(secret, cfg, |b| {
        b.clear_ip_transports().bind_addr("127.0.0.1:0").unwrap()
    })
    .await
    .unwrap()
}

/// How long L's dial stalls before H starts. QUIC resends the first packet of a dial that gets
/// no answer after about 1 s and again 2 s later (noq's 333 ms initial RTT); once H's connection
/// has taught L's endpoint H's address, iroh sends that next resend there, and L's dial could
/// finish at about 3 s. H starts at 1.5 s, so its `Hello` reaches L about 1.4 s before that.
const STALL: Duration = Duration::from_millis(1500);
/// The brief's bound: both logins cross within 30 s of H's start.
const CONVERGE_WITHIN: Duration = Duration::from_secs(30);

/// Review Focus 11, 1B carry-forward (Task 1a I3): only one side can dial. Nodes on loopback
/// (relay off, mDNS and pkarr off, both vaults `DirectOnly`, `idle_timeout` 10 s, so a stalled
/// dial ends within 10 s). L (lower id) dials H with a hint that points at a UDP socket that
/// never reads, so L's dial stalls in `connect()`; H dials L with L's real hint. H's incoming
/// `Hello` replaces L's dial while that dial is still in `connect()` (core drops it: it never
/// returns), and the vault converges over H's session: a login saved on each side reaches the
/// other within 30 s, and both show `InSync`.
#[tokio::test]
async fn one_way_dial_converges() {
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let (a, b, vault) = paired_cores(dirs[0].path(), dirs[1].path());
    let cfg = IrohConfig {
        relay: RelayChoice::Disabled,
        mdns: false,
        pkarr_dns: false,
        allow_loopback: true,
        idle_timeout: Duration::from_secs(10),
        ..IrohConfig::default()
    };
    let ta = local_with(a.transport_secret_key(), cfg.clone()).await;
    let tb = local_with(b.transport_secret_key(), cfg).await;
    let ((l, tl), (h, th)) = if ta.local_peer_id() < tb.local_peer_id() {
        ((a, ta), (b, tb))
    } else {
        ((b, tb), (a, ta))
    };
    let (pl, ph) = (tl.local_peer_id(), th.local_peer_id());
    // A socket that never reads: a dial to it gets no answer (and no ICMP error) and stalls.
    // Bound until the end of the test.
    let hole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead = encode_hint(
        &EndpointAddr::from_parts(
            th.endpoint().id(),
            [TransportAddr::Ip(hole.local_addr().unwrap())],
        ),
        true,
    );
    let sl = Steer::new(tl.clone(), ph, dead);
    let sh = Steer::new(th.clone(), pl, hint(&tl));
    let from_l = l
        .entry()
        .save(vault, &login("from L", String::new()))
        .unwrap();
    let from_h = h
        .entry()
        .save(vault, &login("from H", String::new()))
        .unwrap();

    let nl = Node::start(l.clone(), sl.clone());
    wait_until(WAIT, "L dials H", || !sl.dials().is_empty()).await;
    let l_dialed = sl.dials()[0].0;
    tokio::time::sleep(STALL).await;
    assert_eq!(
        sl.dials()[0].1,
        Dial::Pending,
        "L's dial stalls in connect()"
    );

    let start = Instant::now();
    let nh = Node::start(h.clone(), sh.clone());
    wait_until(CONVERGE_WITHIN, "L's login reaches H", || {
        h.entry().get(vault, from_l).is_ok()
    })
    .await;
    wait_until(
        CONVERGE_WITHIN.saturating_sub(start.elapsed()),
        "H's login reaches L",
        || l.entry().get(vault, from_h).is_ok(),
    )
    .await;
    let converged = start.elapsed();
    wait_until(WAIT, "InSync on both", || {
        in_sync(&nl, vault) && in_sync(&nh, vault)
    })
    .await;

    // Task 1a: H's incoming session replaced L's slot while L's dial was still in connect(),
    // which ended that dial: it never returned.
    let dials = sl.dials();
    assert_eq!(
        dials[0].1,
        Dial::Dropped,
        "L's first dial was cancelled in connect(), not answered"
    );
    eprintln!(
        "one_way_dial_converges: H started after L's dial stalled {:?}; both logins crossed \
         {converged:?} after H's start; L's dials to H: {:?}",
        start - l_dialed,
        dials.iter().map(|d| d.1).collect::<Vec<_>>()
    );
    nl.shutdown().await;
    nh.shutdown().await;
    close_all(&[&tl, &th]).await;
    drop(hole);
}
