//! net-iroh on localhost: no lookups, every endpoint that connects is bound to 127.0.0.1, so no
//! test traffic leaves the host. Relays are disabled, except in the path tests, which use the
//! local test relay of iroh's `test-utils` (also on 127.0.0.1).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use futures::future::join_all;
use iroh::endpoint::{RelayMode, presets};
use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap, RelayUrl, TransportAddr};
use p2pass_core::wire::{self, Msg};
use p2pass_core::{
    AddrHint, PathKind, PathPolicy, PeerId, Stream, Transport, TransportError, TransportEvent,
};
use p2pass_net_iroh::hints::{
    HINT_DIRECT_ADDRS, HINT_RELAY_URLS, MAX_DIRECT_ADDRS, MAX_HINT_BYTES, MAX_RELAY_URLS,
    cap_addrs, decode_hint, encode_hint,
};
use p2pass_net_iroh::{ALPN, IrohConfig, IrohTransport, MAX_STREAMS_PER_CONNECTION, RelayChoice};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use zeroize::Zeroizing;

/// Upper bound for one network step on localhost; a miss fails the test instead of stalling it.
const WAIT: Duration = Duration::from_secs(10);
const SAS_LABEL: &str = "p2pass/sas/v1";

fn local_cfg() -> IrohConfig {
    IrohConfig {
        relay: RelayChoice::Disabled,
        mdns: false,
        pkarr_dns: false,
        allow_loopback: true,
        ..IrohConfig::default()
    }
}

fn new_secret() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(iroh::SecretKey::generate().to_bytes())
}

/// An endpoint with the key `secret`, bound to 127.0.0.1 only.
async fn local_with(secret: Zeroizing<[u8; 32]>, cfg: IrohConfig) -> Arc<IrohTransport> {
    IrohTransport::bind_with(secret, cfg, |b| {
        b.clear_ip_transports().bind_addr("127.0.0.1:0").unwrap()
    })
    .await
    .unwrap()
}

async fn local(cfg: IrohConfig) -> Arc<IrohTransport> {
    local_with(new_secret(), cfg).await
}

fn hint(t: &IrohTransport) -> AddrHint {
    t.addr_hints().into_iter().next().expect("one hint")
}

async fn dial(from: &IrohTransport, to: &IrohTransport, policy: PathPolicy) -> Box<dyn Stream> {
    match timeout(
        WAIT,
        from.connect(to.local_peer_id(), Some(hint(to)), policy),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => panic!("connect failed: {e}"),
        Err(_) => panic!("connect timed out"),
    }
}

async fn accept(t: &IrohTransport) -> (PeerId, Box<dyn Stream>) {
    match timeout(WAIT, t.accept()).await {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => panic!("accept failed: {e}"),
        Err(_) => panic!("accept timed out"),
    }
}

fn ekm(s: &dyn Stream, context: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    s.export_keying_material(SAS_LABEL, context, &mut out)
        .unwrap();
    out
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

#[tokio::test]
async fn endpoint_id_equals_peer_id_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (core, ks, _clock) = p2pass_core::testutil::core_in(dir.path());
    let t1 = local_with(core.transport_secret_key(), local_cfg()).await;
    let peer = core.peer_id();
    assert_eq!(t1.local_peer_id(), peer);
    t1.close().await;
    drop(core);
    let core = p2pass_core::testutil::reopen(dir.path(), &ks);
    let t2 = local_with(core.transport_secret_key(), local_cfg()).await;
    assert_eq!(t2.local_peer_id(), peer);
    t2.close().await;
}

#[tokio::test]
async fn connect_accept_echo_with_hint() {
    let a = local(local_cfg()).await;
    let b = local(local_cfg()).await;
    let mut sb = dial(&b, &a, PathPolicy::AllowRelay).await;
    sb.write_all(b"ping").await.unwrap();
    let (from, mut sa) = accept(&a).await;
    assert_eq!(from, b.local_peer_id());
    let mut buf = [0u8; 4];
    timeout(WAIT, sa.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"ping");
    sa.write_all(b"pong").await.unwrap();
    timeout(WAIT, sb.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"pong");
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn streams_share_one_connection_per_policy() {
    let a = local(local_cfg()).await;
    let b = local(local_cfg()).await;
    let dials = (0..10u8).map(|i| {
        let (a, b) = (a.clone(), b.clone());
        async move {
            let policy = if i < 5 {
                PathPolicy::AllowRelay
            } else {
                PathPolicy::DirectOnly
            };
            let mut s = dial(&b, &a, policy).await;
            s.write_all(&[i]).await.unwrap();
            s
        }
    });
    let dialed = join_all(dials).await;
    let mut accepted = Vec::new();
    for _ in 0..10 {
        let (from, s) = accept(&a).await;
        assert_eq!(from, b.local_peer_id());
        accepted.push(s);
    }
    assert_eq!(b.connection_count(a.local_peer_id()), 2);
    assert_eq!(a.connection_count(b.local_peer_id()), 2);
    drop((dialed, accepted));
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn idle_connection_closes_after_last_stream() {
    let a = local(local_cfg()).await;
    let b = local(IrohConfig {
        conn_idle_close: Duration::from_secs(1),
        ..local_cfg()
    })
    .await;
    let pa = a.local_peer_id();

    // Two streams, both dropped: the connection closes after the idle time.
    let s1 = dial(&b, &a, PathPolicy::AllowRelay).await;
    let s2 = dial(&b, &a, PathPolicy::AllowRelay).await;
    assert_eq!(b.connection_count(pa), 1);
    drop((s1, s2));
    wait_until(Duration::from_secs(5), "idle close", || {
        b.connection_count(pa) == 0
    })
    .await;

    // A stream opened before the timer runs out keeps the connection. A 2 s idle close here, so
    // the reuse below has a wide margin (a reuse is one open_bi on localhost: milliseconds).
    let idle = Duration::from_secs(2);
    let c = local(IrohConfig {
        conn_idle_close: idle,
        ..local_cfg()
    })
    .await;
    let s3 = dial(&c, &a, PathPolicy::AllowRelay).await;
    let first = ekm(&*s3, &[1; 32]);
    drop(s3);
    let dropped = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut s4 = dial(&c, &a, PathPolicy::AllowRelay).await;
    assert_eq!(ekm(&*s4, &[1; 32]), first, "s4 is on the connection of s3");
    // Past the deadline of the timer that s3's drop started.
    tokio::time::sleep_until(dropped + idle + Duration::from_millis(800)).await;
    assert_eq!(c.connection_count(pa), 1);
    s4.write_all(b"y").await.unwrap();
    // A gets the stream-less ends of s1..s3 (their FIN) and then s4 with its byte.
    let mut got = false;
    for _ in 0..6 {
        let (_, mut s) = accept(&a).await;
        let mut byte = [0u8; 1];
        if let Ok(Ok(1)) = timeout(WAIT, s.read(&mut byte)).await {
            assert_eq!(&byte, b"y");
            got = true;
            break;
        }
    }
    assert!(got, "s4's byte reached A");
    drop(s4);
    wait_until(idle + Duration::from_secs(5), "idle close after s4", || {
        c.connection_count(pa) == 0
    })
    .await;
    c.close().await;
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn ekm_matches_on_both_ends() {
    let a = local(local_cfg()).await;
    let b = local(local_cfg()).await;
    let vault_id = [0x5au8; 32];
    let mut sb = dial(&b, &a, PathPolicy::AllowRelay).await;
    sb.write_all(b"x").await.unwrap();
    let (_, sa) = accept(&a).await;
    let on_b = ekm(&*sb, &vault_id);
    let on_a = ekm(&*sa, &vault_id);
    assert_eq!(on_a, on_b);
    assert_ne!(on_a, [0u8; 32]);
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn ekm_differs_between_connections() {
    let a = local(local_cfg()).await;
    let b = local(local_cfg()).await;
    let vault_id = [0x5au8; 32];
    let relay_1 = dial(&b, &a, PathPolicy::AllowRelay).await;
    let relay_2 = dial(&b, &a, PathPolicy::AllowRelay).await;
    let direct = dial(&b, &a, PathPolicy::DirectOnly).await;
    assert_eq!(b.connection_count(a.local_peer_id()), 2);
    assert_eq!(ekm(&*relay_1, &vault_id), ekm(&*relay_2, &vault_id));
    assert_ne!(ekm(&*relay_1, &vault_id), ekm(&*direct, &vault_id));
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn peer_is_remote_endpoint_id() {
    let a = local(local_cfg()).await;
    let b = local(local_cfg()).await;
    let mut sb = dial(&b, &a, PathPolicy::AllowRelay).await;
    sb.write_all(b"x").await.unwrap();
    let (_, sa) = accept(&a).await;
    assert_eq!(sa.peer(), b.local_peer_id());
    assert_eq!(sb.peer(), a.local_peer_id());
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn hint_of_another_peer_cannot_redirect() {
    let a = local(local_cfg()).await;
    let b = local(local_cfg()).await;
    let c = local(local_cfg()).await;
    let dialed = timeout(
        WAIT,
        b.connect(a.local_peer_id(), Some(hint(&c)), PathPolicy::AllowRelay),
    )
    .await
    .expect("the dial ends");
    assert!(dialed.is_err(), "C's address cannot pass for A");
    assert!(
        timeout(Duration::from_secs(1), c.accept()).await.is_err(),
        "C accepts nothing"
    );
    close_all(&[&a, &b, &c]).await;
}

#[tokio::test]
async fn wrong_alpn_is_refused() {
    let a = local(local_cfg()).await;
    let b = local(local_cfg()).await;
    let raw = iroh::Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .unwrap();
    let wrong = timeout(WAIT, raw.connect(a.endpoint().addr(), b"other"))
        .await
        .expect("the dial ends");
    assert!(wrong.is_err(), "A refuses another ALPN");
    let mut sb = dial(&b, &a, PathPolicy::AllowRelay).await;
    sb.write_all(b"x").await.unwrap();
    let (from, _sa) = accept(&a).await;
    assert_eq!(from, b.local_peer_id());
    raw.close().await;
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn accept_is_closed_after_close() {
    let a = local(local_cfg()).await;
    let b = local(local_cfg()).await;
    let mut sb = dial(&b, &a, PathPolicy::AllowRelay).await;
    sb.write_all(b"x").await.unwrap();
    let (from, _sa) = accept(&a).await;
    assert_eq!(from, b.local_peer_id());
    // The connection's accept loop and the endpoint's both end, so accept() reports Closed.
    a.close().await;
    match timeout(WAIT, a.accept()).await {
        Ok(Err(p2pass_core::TransportError::Closed)) => {}
        Ok(Err(e)) => panic!("accept after close: {e}"),
        Ok(Ok(_)) => panic!("accept after close returned a stream"),
        Err(_) => panic!("accept after close did not end"),
    }
    b.close().await;
}

// ---- path policy (local test relay on 127.0.0.1) ----

/// Upper bound of a `DirectOnly` connect: the 10 s upgrade window plus the dial.
const UPGRADE_WAIT: Duration = Duration::from_secs(12);

/// The local test relay (`https://127.0.0.1:<port>`, self-signed); keep the third value alive.
async fn relay_server() -> (RelayMap, RelayUrl, impl Sized) {
    iroh::test_utils::run_relay_server().await.unwrap()
}

/// An endpoint on 127.0.0.1 with the local relay as its only relay, online (home relay
/// connected), so its relay URL is known.
async fn relayed(map: &RelayMap, cfg: IrohConfig) -> Arc<IrohTransport> {
    let cfg = IrohConfig {
        relay: RelayChoice::Custom(map.clone()),
        ..cfg
    };
    let t = IrohTransport::bind_with(new_secret(), cfg, |b| {
        b.ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
    })
    .await
    .unwrap();
    timeout(WAIT, t.endpoint().online())
        .await
        .expect("online within 10 s");
    t
}

/// A hint that holds `t`'s relay URL and no IP address: the dial starts on the relay path.
fn relay_hint(t: &IrohTransport, url: &RelayUrl) -> AddrHint {
    let addr = EndpointAddr::from_parts(t.endpoint().id(), [TransportAddr::Relay(url.clone())]);
    let hint = encode_hint(&addr, true);
    assert_eq!(
        decode_hint(&hint, true),
        Some(vec![TransportAddr::Relay(url.clone())])
    );
    hint
}

/// The next `PathChanged` of `events` within `limit`.
async fn next_path_changed(
    events: &mut (impl futures::Stream<Item = TransportEvent> + Unpin),
    limit: Duration,
) -> Option<(PeerId, PathKind)> {
    timeout(limit, async {
        while let Some(event) = events.next().await {
            if let TransportEvent::PathChanged { peer, path } = event {
                return Some((peer, path));
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

#[tokio::test]
async fn direct_only_waits_for_upgrade() {
    let (map, url, _relay) = relay_server().await;
    let a = relayed(&map, local_cfg()).await;
    let b = relayed(&map, local_cfg()).await;
    let start = Instant::now();
    let mut sb = timeout(
        UPGRADE_WAIT,
        b.connect(
            a.local_peer_id(),
            Some(relay_hint(&a, &url)),
            PathPolicy::DirectOnly,
        ),
    )
    .await
    .expect("connect within the window")
    .expect("DirectOnly connects after the upgrade");
    eprintln!(
        "direct_only_waits_for_upgrade: connect after {:?}",
        start.elapsed()
    );
    assert_eq!(sb.path(), PathKind::Direct);
    sb.write_all(b"x").await.unwrap();
    let (from, sa) = accept(&a).await;
    assert_eq!(from, b.local_peer_id());
    assert_eq!(sa.path(), PathKind::Direct);
    close_all(&[&a, &b]).await;
}

/// Fail closed: B has no IP transport, so only the relay path exists. `DirectOnly` returns
/// `RelayOnly` when the window runs out, and no stream of it ever reaches A.
#[tokio::test]
async fn direct_only_opens_no_stream_on_a_relay_path() {
    let (map, url, _relay) = relay_server().await;
    let a = relayed(&map, local_cfg()).await;
    let window = Duration::from_secs(2);
    let b = IrohTransport::bind_with(
        new_secret(),
        IrohConfig {
            relay: RelayChoice::Custom(map.clone()),
            direct_upgrade_window: window,
            ..local_cfg()
        },
        |b| {
            b.ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .clear_ip_transports()
        },
    )
    .await
    .unwrap();
    timeout(WAIT, b.endpoint().online()).await.unwrap();
    let start = Instant::now();
    let dialed = timeout(
        window + Duration::from_secs(1),
        b.connect(
            a.local_peer_id(),
            Some(relay_hint(&a, &url)),
            PathPolicy::DirectOnly,
        ),
    )
    .await
    .expect("connect returns within the window + 1 s");
    assert_eq!(dialed.err(), Some(TransportError::RelayOnly));
    assert!(start.elapsed() >= window, "waited for the window");
    assert_eq!(
        b.connection_count(a.local_peer_id()),
        1,
        "kept, stream-less"
    );
    assert!(
        timeout(Duration::from_secs(1), a.accept()).await.is_err(),
        "A got no stream"
    );
    // The AllowRelay connection to the same peer runs on the relay.
    let mut s = timeout(
        WAIT,
        b.connect(
            a.local_peer_id(),
            Some(relay_hint(&a, &url)),
            PathPolicy::AllowRelay,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(s.path(), PathKind::Relayed);
    s.write_all(b"r").await.unwrap();
    let (_, sa) = accept(&a).await;
    assert_eq!(sa.path(), PathKind::Relayed);
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn accepted_stream_reports_direct_after_upgrade() {
    let (map, url, _relay) = relay_server().await;
    let a = relayed(&map, local_cfg()).await;
    let b = relayed(&map, local_cfg()).await;
    let mut sb = timeout(
        UPGRADE_WAIT,
        b.connect(
            a.local_peer_id(),
            Some(relay_hint(&a, &url)),
            PathPolicy::DirectOnly,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let done = Msg::Done { vector: vec![] };
    wire::write_msg(&mut sb, &done).await.unwrap();
    let (_, mut sa) = accept(&a).await;
    assert_eq!(sa.path(), PathKind::Direct, "when accept() returns it");
    let got = timeout(WAIT, wire::read_msg(&mut sa))
        .await
        .unwrap()
        .unwrap();
    assert!(got == done);
    assert_eq!(sa.path(), PathKind::Direct, "after the first frame");
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn path_changed_only_for_selected_path() {
    let (map, url, _relay) = relay_server().await;
    let a = relayed(&map, local_cfg()).await;
    let b = relayed(&map, local_cfg()).await;
    let mut events = a.events();
    let mut s1 = timeout(
        WAIT,
        b.connect(
            a.local_peer_id(),
            Some(relay_hint(&a, &url)),
            PathPolicy::AllowRelay,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    s1.write_all(b"1").await.unwrap();
    let (_, _a1) = accept(&a).await;
    // The first snapshot (relay path) is silent; the upgrade is one event.
    assert_eq!(
        next_path_changed(&mut events, WAIT).await,
        Some((b.local_peer_id(), PathKind::Direct))
    );
    // B's DirectOnly connection to the same peer: a second connection on A, same path.
    let mut s2 = timeout(
        UPGRADE_WAIT,
        b.connect(
            a.local_peer_id(),
            Some(relay_hint(&a, &url)),
            PathPolicy::DirectOnly,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    s2.write_all(b"2").await.unwrap();
    let (_, _a2) = accept(&a).await;
    assert_eq!(a.connection_count(b.local_peer_id()), 2);
    assert_eq!(
        next_path_changed(&mut events, Duration::from_secs(2)).await,
        None,
        "no second event"
    );
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn relay_only_connection_reports_direct_later() {
    let (map, url, _relay) = relay_server().await;
    // A keeps the 10 s window, so it closes the stream-less connection after about 20 s.
    let a = relayed(&map, local_cfg()).await;
    let b = relayed(
        &map,
        IrohConfig {
            direct_upgrade_window: Duration::ZERO,
            ..local_cfg()
        },
    )
    .await;
    let pa = a.local_peer_id();
    let mut events = b.events();
    let dialed = timeout(
        WAIT,
        b.connect(pa, Some(relay_hint(&a, &url)), PathPolicy::DirectOnly),
    )
    .await
    .expect("connect returns");
    let refused_at = Instant::now();
    assert_eq!(
        dialed.err(),
        Some(TransportError::RelayOnly),
        "the first path is the relay path"
    );
    assert_eq!(b.connection_count(pa), 1);
    assert_eq!(
        next_path_changed(&mut events, WAIT).await,
        Some((pa, PathKind::Direct))
    );
    eprintln!(
        "relay_only_connection_reports_direct_later: PathChanged(Direct) {:?} after RelayOnly",
        refused_at.elapsed()
    );
    let mut s = timeout(WAIT, b.connect(pa, None, PathPolicy::DirectOnly))
        .await
        .expect("connect returns")
        .expect("a stream on the upgraded connection");
    assert_eq!(b.connection_count(pa), 1, "the same connection");
    assert_eq!(s.path(), PathKind::Direct);
    s.write_all(b"x").await.unwrap();
    let (from, _sa) = accept(&a).await;
    assert_eq!(from, b.local_peer_id());
    close_all(&[&a, &b]).await;
}

/// The accepting side closes a connection that got no first stream after
/// `direct_upgrade_window + 10 s` (here 0 + 10 s), and its slots with it.
#[tokio::test]
async fn connection_without_a_first_stream_is_closed_by_the_acceptor() {
    let a = local(IrohConfig {
        direct_upgrade_window: Duration::ZERO,
        ..local_cfg()
    })
    .await;
    let b = local(local_cfg()).await;
    let pb = b.local_peer_id();
    // B holds a stream but writes nothing: A never sees a stream, B's idle close never starts.
    let _sb = dial(&b, &a, PathPolicy::AllowRelay).await;
    let start = Instant::now();
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert_eq!(a.connection_count(pb), 1, "still open before 10 s");
    wait_until(Duration::from_secs(3), "A closes it", || {
        a.connection_count(pb) == 0 && b.connection_count(a.local_peer_id()) == 0
    })
    .await;
    eprintln!(
        "connection_without_a_first_stream_is_closed_by_the_acceptor: closed after {:?}",
        start.elapsed()
    );
    close_all(&[&a, &b]).await;
}

// ---- inbound limits ----

/// `n` transports on 127.0.0.1 (one source address).
async fn dialers(n: usize, cfg: IrohConfig) -> Vec<Arc<IrohTransport>> {
    join_all((0..n).map(|_| local(cfg.clone()))).await
}

async fn try_dial(
    from: &IrohTransport,
    to: &IrohTransport,
) -> p2pass_core::TResult<Box<dyn Stream>> {
    timeout(
        WAIT,
        from.connect(to.local_peer_id(), Some(hint(to)), PathPolicy::AllowRelay),
    )
    .await
    .expect("the dial ends")
}

#[tokio::test]
async fn inbound_limit_per_source() {
    let a = local(local_cfg()).await;
    let ds = dialers(6, local_cfg()).await;
    // Four connections that wrote nothing: in flight on A.
    let mut streams = Vec::new();
    for d in &ds[..4] {
        streams.push(try_dial(d, &a).await.expect("one of the first 4"));
    }
    assert_eq!(
        try_dial(&ds[4], &a).await.err(),
        Some(TransportError::Unreachable),
        "the 5th is refused"
    );
    // One of the 4 writes; A hands its first stream to core: no longer in flight.
    streams[0].write_all(b"x").await.unwrap();
    let (from, _sa) = accept(&a).await;
    assert_eq!(from, ds[0].local_peer_id());
    let _s6 = try_dial(&ds[5], &a).await.expect("a 6th connects");
    drop(streams);
    for d in &ds {
        d.close().await;
    }
    a.close().await;
}

#[tokio::test]
async fn open_connections_per_source_are_capped() {
    let a = local(local_cfg()).await;
    let ds = dialers(
        10,
        IrohConfig {
            conn_idle_close: Duration::from_secs(1),
            ..local_cfg()
        },
    )
    .await;
    let mut dialed = Vec::new();
    let mut accepted = Vec::new();
    for d in &ds[..8] {
        let mut s = try_dial(d, &a).await.expect("one of the first 8");
        s.write_all(b"x").await.unwrap();
        let (from, sa) = accept(&a).await;
        assert_eq!(from, d.local_peer_id());
        dialed.push(s);
        accepted.push(sa);
    }
    assert_eq!(
        try_dial(&ds[8], &a).await.err(),
        Some(TransportError::Unreachable),
        "the 9th open is refused"
    );
    let open: usize = ds[..8]
        .iter()
        .map(|d| a.connection_count(d.local_peer_id()))
        .sum();
    assert_eq!(open, 8);
    // Dialer 0 ends its stream; its idle close (1 s) closes the connection, A's slot frees.
    let freed = Instant::now();
    drop(dialed.remove(0));
    let p0 = ds[0].local_peer_id();
    wait_until(Duration::from_secs(5), "A sees the close", || {
        a.connection_count(p0) == 0
    })
    .await;
    let _s10 = try_dial(&ds[9], &a).await.expect("a 10th connects");
    eprintln!(
        "open_connections_per_source_are_capped: slot free after {:?}",
        freed.elapsed()
    );
    drop((dialed, accepted));
    for d in &ds {
        d.close().await;
    }
    a.close().await;
}

/// A plain iroh endpoint on 127.0.0.1, no relay.
async fn raw_endpoint() -> iroh::Endpoint {
    iroh::Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .unwrap()
}

#[tokio::test]
async fn accept_survives_failed_incoming() {
    let a = local(local_cfg()).await;
    let b = local(local_cfg()).await;
    let raw = raw_endpoint().await;
    // Four failed handshakes from 127.0.0.1: as many as the in-flight limit of that source.
    for _ in 0..4 {
        let wrong = timeout(WAIT, raw.connect(a.endpoint().addr(), b"other"))
            .await
            .expect("the dial ends");
        assert!(wrong.is_err(), "A refuses another ALPN");
    }
    let mut sb = dial(&b, &a, PathPolicy::AllowRelay).await;
    sb.write_all(b"x").await.unwrap();
    match timeout(Duration::from_secs(1), a.accept()).await {
        Ok(Ok((from, _))) => assert_eq!(from, b.local_peer_id()),
        Ok(Err(e)) => panic!("accept failed: {e}"),
        Err(_) => panic!("B's stream not accepted within 1 s"),
    }
    raw.close().await;
    close_all(&[&a, &b]).await;
}

#[tokio::test]
async fn streams_per_connection_capped_at_32() {
    let a = local(local_cfg()).await;
    let raw = raw_endpoint().await;
    let conn = timeout(WAIT, raw.connect(a.endpoint().addr(), ALPN))
        .await
        .unwrap()
        .unwrap();
    let max = MAX_STREAMS_PER_CONNECTION as usize;
    let mut sends = Vec::new();
    for i in 0..max {
        let (mut send, recv) = timeout(WAIT, conn.open_bi()).await.unwrap().unwrap();
        send.write_all(&[i as u8]).await.unwrap();
        sends.push((send, recv));
    }
    let extra = tokio::spawn({
        let conn = conn.clone();
        async move {
            let (mut send, recv) = conn.open_bi().await.unwrap();
            send.write_all(&[max as u8]).await.unwrap();
            (send, recv)
        }
    });
    let mut accepted = Vec::new();
    for _ in 0..max {
        let (_, mut s) = accept(&a).await;
        let mut index = [0u8; 1];
        timeout(WAIT, s.read_exact(&mut index))
            .await
            .unwrap()
            .unwrap();
        accepted.push((index[0], s));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!extra.is_finished(), "the 33rd open_bi waits");
    // The raw side finishes a stream and A drops it. noq returns stream credit in batches, once
    // more than 32 / 8 = 4 streams ended (`StreamsState::queue_max_stream_id`): after 4 the
    // 33rd still waits, the 5th lets it through.
    let mut end_stream = |index: u8| {
        sends[index as usize].0.finish().unwrap();
        let pos = accepted.iter().position(|(i, _)| *i == index).unwrap();
        drop(accepted.remove(pos));
    };
    for index in 0..4 {
        end_stream(index);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!extra.is_finished(), "4 ended streams give no credit yet");
    end_stream(4);
    let (_send, _recv) = timeout(WAIT, extra)
        .await
        .expect("the 33rd open_bi completes")
        .unwrap();
    let (_, mut s) = accept(&a).await;
    let mut index = [0u8; 1];
    timeout(WAIT, s.read_exact(&mut index))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(index[0] as usize, max);
    drop((sends, accepted));
    raw.close().await;
    a.close().await;
}

// ---- hints (no network) ----

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> TransportAddr {
    TransportAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port))
}

fn v6(segments: [u16; 8], port: u16) -> TransportAddr {
    let [a, b, c, d, e, f, g, h] = segments;
    TransportAddr::Ip(SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h)),
        port,
    ))
}

fn relay(n: usize) -> TransportAddr {
    TransportAddr::Relay(
        format!("https://relay{n}.example.org./")
            .parse::<RelayUrl>()
            .unwrap(),
    )
}

fn some_id() -> iroh::EndpointId {
    iroh::SecretKey::generate().public()
}

#[test]
fn hint_roundtrip_and_garbage() {
    let addrs = vec![
        relay(1),
        v4(81, 2, 3, 4, 4433),
        v4(192, 168, 1, 20, 4433),
        v6([0x2a01, 0x4f8, 0, 0, 0, 0, 0, 1], 4434),
        v6([0xfd00, 0, 0, 0, 0, 0, 0, 2], 4434),
    ];
    let hint = encode_hint(&EndpointAddr::from_parts(some_id(), addrs.clone()), false);
    assert!(
        hint.0.len() <= 120,
        "a full hint is small: {} bytes",
        hint.0.len()
    );
    assert_eq!(decode_hint(&hint, false), Some(addrs));

    assert_eq!(decode_hint(&AddrHint(vec![1, 2, 3]), false), None);
    assert_eq!(decode_hint(&AddrHint(Vec::new()), false), None);
    // Version 2 of the same layout.
    let mut v2 = hint.0.clone();
    assert_eq!(v2[1], 0x01, "the version follows the array header");
    v2[1] = 0x02;
    assert_eq!(decode_hint(&AddrHint(v2), false), None);
    // Over the size limit, even when the content is a valid hint.
    let many: Vec<TransportAddr> = (0..200u16).map(|i| v4(81, 2, 3, 4, i + 1)).collect();
    let big = encode_like(&many);
    assert!(big.len() > MAX_HINT_BYTES);
    assert_eq!(decode_hint(&AddrHint(big), false), None);
    assert_eq!(
        decode_hint(&AddrHint(vec![0u8; MAX_HINT_BYTES + 1]), false),
        None
    );

    // Random bytes never panic; every result respects the caps.
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    for i in 0..10_000usize {
        let len = (rng.next() as usize) % (MAX_HINT_BYTES + 8);
        let mut bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // Every fourth string starts like a v1 hint, so the parser goes deeper.
        if i % 4 == 0 && bytes.len() >= 2 {
            bytes[0] = 0x83;
            bytes[1] = 0x01;
        }
        if let Some(addrs) = decode_hint(&AddrHint(bytes), false) {
            assert!(addrs.iter().filter(|a| a.is_relay()).count() <= MAX_RELAY_URLS);
            assert!(addrs.iter().filter(|a| a.is_ip()).count() <= MAX_DIRECT_ADDRS);
        }
    }
}

/// A v1 hint with every address, without the caps of `encode_hint` (for the size limit test).
fn encode_like(addrs: &[TransportAddr]) -> Vec<u8> {
    let mut ips = Vec::new();
    for a in addrs {
        if let TransportAddr::Ip(s) = a {
            let bytes = match s.ip() {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            ips.push((serde_bytes::ByteBuf::from(bytes), s.port()));
        }
    }
    p2pass_core::codec::to_canonical(&(1u8, Vec::<String>::new(), ips)).unwrap()
}

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn hint_caps_and_orders_addresses() {
    let public_a = v4(81, 2, 3, 4, 1);
    let public_b = v4(8, 8, 4, 4, 2);
    let private_a = v4(192, 168, 1, 20, 3);
    let private_b = v4(100, 64, 0, 9, 4);
    let global_a = v6([0x2a00, 0x1450, 0, 0, 0, 0, 0, 5], 5);
    let global_b = v6([0x2a01, 0x4f8, 0, 0, 0, 0, 0, 6], 6);
    let ula_a = v6([0xfd12, 0x3456, 0, 0, 0, 0, 0, 7], 7);
    let ula_b = v6([0xfc00, 0, 0, 0, 0, 0, 0, 8], 8);
    let ula_c = v6([0xfd00, 0, 0, 0, 0, 0, 0, 9], 9);
    let loop_4 = v4(127, 0, 0, 1, 10);
    let loop_6 = v6([0, 0, 0, 0, 0, 0, 0, 1], 11);
    let custom = TransportAddr::Custom((7u64, &b"x"[..]).into());

    // 5 relay URLs + 300 IP addresses: the ones above in a mixed order, between link-local,
    // unspecified, multicast, documentation, reserved and port-0 ones.
    let mut input: Vec<TransportAddr> = (1..=5).map(relay).collect();
    let keep = [
        ula_a.clone(),
        loop_4.clone(),
        private_a.clone(),
        global_a.clone(),
        public_a.clone(),
        ula_b.clone(),
        loop_6.clone(),
        private_b.clone(),
        global_b.clone(),
        custom.clone(),
        public_b.clone(),
        ula_c.clone(),
    ];
    let mut junk = 0u16;
    let mut next_junk = || {
        junk += 1;
        match junk % 9 {
            0 => v4(169, 254, (junk >> 8) as u8, junk as u8, 9),
            1 => v6([0xfe80, 0, 0, 0, 0, 0, 0, junk], 9),
            2 => v4(0, 0, 0, 0, junk),
            3 => v4(224, 0, 0, 251, junk),
            4 => v4(198, 51, 100, junk as u8, 9),
            5 => v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, junk], 9),
            6 => v4(240, 0, (junk >> 8) as u8, junk as u8, 9),
            7 => v4(9, 9, (junk >> 8) as u8, junk as u8, 0),
            _ => v6([0xff02, 0, 0, 0, 0, 0, 0, junk], 9),
        }
    };
    for k in &keep {
        input.push(next_junk());
        input.push(k.clone());
    }
    while input.iter().filter(|a| a.is_ip()).count() < 300 {
        input.push(next_junk());
    }

    // Discovery caps: 2 relay URLs, 8 addresses by rank; a rank keeps the input order.
    let best = vec![
        relay(1),
        relay(2),
        public_a.clone(),
        public_b.clone(),
        private_a.clone(),
        private_b.clone(),
        global_a.clone(),
        global_b.clone(),
        ula_a.clone(),
        ula_b.clone(),
    ];
    let capped = cap_addrs(input.clone(), MAX_RELAY_URLS, MAX_DIRECT_ADDRS, false);
    assert_eq!(capped, best);
    let with_loopback = cap_addrs(input.clone(), MAX_RELAY_URLS, MAX_DIRECT_ADDRS, true);
    assert_eq!(with_loopback, best, "loopback ranks last");
    let few = cap_addrs(
        vec![
            loop_6.clone(),
            custom.clone(),
            ula_c.clone(),
            loop_4.clone(),
        ],
        MAX_RELAY_URLS,
        MAX_DIRECT_ADDRS,
        true,
    );
    assert_eq!(few, vec![ula_c.clone(), loop_6.clone(), loop_4.clone()]);
    let none = cap_addrs(vec![loop_6.clone(), custom.clone()], 2, 8, false);
    assert_eq!(none, vec![]);

    // This device's own hint: 1 relay URL, 4 addresses. An EndpointAddr is a sorted set, so
    // within a rank the order is the set's order (8.8.4.4 before 81.2.3.4, 100.64.0.9 before
    // 192.168.1.20).
    let addr = EndpointAddr::from_parts(some_id(), input.clone());
    let own = decode_hint(&encode_hint(&addr, false), true).unwrap();
    assert_eq!(
        own,
        vec![
            relay(1),
            public_b.clone(),
            public_a.clone(),
            private_b.clone(),
            private_a.clone(),
        ]
    );
    assert_eq!(own.iter().filter(|a| a.is_relay()).count(), HINT_RELAY_URLS);
    assert_eq!(own.iter().filter(|a| a.is_ip()).count(), HINT_DIRECT_ADDRS);

    // Loopback addresses stay only with allow_loopback, on both ends.
    let looped = EndpointAddr::from_parts(some_id(), [loop_4.clone(), loop_6.clone()]);
    assert_eq!(
        decode_hint(&encode_hint(&looped, false), true),
        Some(vec![])
    );
    let looped_hint = encode_hint(&looped, true);
    assert_eq!(decode_hint(&looped_hint, false), Some(vec![]));
    assert_eq!(
        decode_hint(&looped_hint, true),
        Some(vec![loop_4.clone(), loop_6.clone()])
    );
}
