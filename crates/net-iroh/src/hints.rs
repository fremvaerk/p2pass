//! `AddrHint` wire format v1, address preference and caps (§3.1, SQ31).
//!
//! A hint is `to_canonical` of the CBOR array `[1, [relay URL text, ...], [[ip bytes, port], ...]]`
//! with IP bytes of length 4 (IPv4) or 16 (IPv6). It carries no endpoint id: `connect` dials the
//! `peer` argument, so a hint can only add addresses for that peer, and TLS checks the peer's key
//! at the far end.
//!
//! Preference order before any cap: public IPv4 (QAD and port-mapped addresses included), then
//! private IPv4 (10/8, 172.16/12, 192.168/16, 100.64/10), then global IPv6, then unique-local IPv6
//! (fc00::/7), then loopback (only with `allow_loopback`). Never port 0, link-local, unspecified,
//! multicast, broadcast, 0.0.0.0/8, 240.0.0.0/4, the documentation ranges (192.0.2/24,
//! 198.51.100/24, 203.0.113/24, 2001:db8::/32), the discard prefix 100::/64 or site-local
//! fec0::/10. An address of one rank keeps its input order.
//!
//! A relay URL is kept only with scheme `https` and a host (an IP-literal host is allowed: a local
//! test relay). An `http`/`ws` URL from a crafted invite would make this device send plaintext
//! requests to any host:port on every dial.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use iroh::{EndpointAddr, RelayUrl, TransportAddr};
use p2pass_core::AddrHint;
use p2pass_core::codec::{from_canonical, to_canonical};
use serde_bytes::ByteBuf;

pub const HINT_VERSION: u8 = 1;
/// A longer hint is refused before it is parsed.
pub const MAX_HINT_BYTES: usize = 1024;
/// Caps for the addresses of a peer from any discovery record or hint (SQ31).
pub const MAX_RELAY_URLS: usize = 2;
pub const MAX_DIRECT_ADDRS: usize = 8;
/// Caps for this device's own hint.
pub const HINT_RELAY_URLS: usize = 1;
pub const HINT_DIRECT_ADDRS: usize = 4;

/// The CBOR layout of a v1 hint: version, relay URLs, (IP bytes, port) pairs.
type WireV1 = (u8, Vec<String>, Vec<(ByteBuf, u16)>);

/// This device's hint for `addr`: at most 1 relay URL and 4 IP addresses, in preference order.
pub fn encode_hint(addr: &EndpointAddr, allow_loopback: bool) -> AddrHint {
    let mut relays = Vec::new();
    let mut ips = Vec::new();
    for a in cap_addrs(
        addr.addrs.iter().cloned(),
        HINT_RELAY_URLS,
        HINT_DIRECT_ADDRS,
        allow_loopback,
    ) {
        match a {
            TransportAddr::Relay(url) => relays.push(url.to_string()),
            TransportAddr::Ip(s) => {
                let bytes = match s.ip() {
                    IpAddr::V4(ip) => ip.octets().to_vec(),
                    IpAddr::V6(ip) => ip.octets().to_vec(),
                };
                ips.push((ByteBuf::from(bytes), s.port()));
            }
            _ => {} // cap_addrs drops every other kind
        }
    }
    let wire: WireV1 = (HINT_VERSION, relays, ips);
    // Strings, byte strings and small integers always encode.
    AddrHint(to_canonical(&wire).expect("a hint always encodes"))
}

/// The addresses of a hint, capped (2 relay URLs, 8 IP addresses) and in preference order. None for
/// garbage, another version or more than MAX_HINT_BYTES; never panics. A hint holds no endpoint id.
pub fn decode_hint(h: &AddrHint, allow_loopback: bool) -> Option<Vec<TransportAddr>> {
    if h.0.len() > MAX_HINT_BYTES {
        return None;
    }
    let (version, relays, ips): WireV1 = from_canonical(&h.0).ok()?;
    if version != HINT_VERSION {
        return None;
    }
    let relays = relays
        .iter()
        .filter_map(|text| RelayUrl::from_str(text).ok())
        .map(TransportAddr::Relay);
    let ips = ips.iter().filter_map(|(bytes, port)| {
        let ip = match bytes.len() {
            4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[..]).ok()?)),
            16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..]).ok()?)),
            _ => return None,
        };
        Some(TransportAddr::Ip(SocketAddr::new(ip, *port)))
    });
    Some(cap_addrs(
        relays.chain(ips),
        MAX_RELAY_URLS,
        MAX_DIRECT_ADDRS,
        allow_loopback,
    ))
}

/// Preference order and caps of Global Constraints; drops TransportAddr::Custom.
///
/// The result lists the first `max_relay` relay URLs with scheme `https` and a host, in input
/// order, then the best `max_ip` IP addresses by rank (a stable sort, so one rank keeps the input
/// order). The caps count only the addresses that pass the filters.
pub fn cap_addrs(
    addrs: impl IntoIterator<Item = TransportAddr>,
    max_relay: usize,
    max_ip: usize,
    allow_loopback: bool,
) -> Vec<TransportAddr> {
    let mut relays = Vec::new();
    let mut ips: Vec<(u8, SocketAddr)> = Vec::new();
    let mut seen = HashSet::new();
    for a in addrs {
        match a {
            TransportAddr::Relay(url) => {
                if relays.len() < max_relay && relay_allowed(&url) && !relays.contains(&url) {
                    relays.push(url);
                }
            }
            TransportAddr::Ip(s) => {
                if let Some(rank) = rank(s, allow_loopback)
                    && seen.insert(s)
                {
                    ips.push((rank, s));
                }
            }
            _ => {}
        }
    }
    ips.sort_by_key(|(rank, _)| *rank);
    relays
        .into_iter()
        .map(TransportAddr::Relay)
        .chain(
            ips.into_iter()
                .take(max_ip)
                .map(|(_, s)| TransportAddr::Ip(s)),
        )
        .collect()
}

/// A relay URL a dial may use: TLS (`https`) to a named or IP-literal host.
fn relay_allowed(url: &RelayUrl) -> bool {
    url.scheme() == "https" && url.host_str().is_some_and(|h| !h.is_empty())
}

/// The preference rank of an address (lower is better), or None for an address never used.
fn rank(addr: SocketAddr, allow_loopback: bool) -> Option<u8> {
    if addr.port() == 0 {
        return None;
    }
    match addr.ip().to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let documentation = matches!((a, b, c), (192, 0, 2) | (198, 51, 100) | (203, 0, 113));
            if a == 0 // 0.0.0.0/8, unspecified included
                || a >= 240 // 240.0.0.0/4, broadcast included
                || documentation
                || v4.is_multicast()
                || v4.is_link_local()
            {
                None
            } else if v4.is_loopback() {
                allow_loopback.then_some(4)
            } else if v4.is_private() || (a == 100 && (64..128).contains(&b)) {
                Some(1)
            } else {
                Some(0)
            }
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let documentation = seg[0] == 0x2001 && seg[1] == 0x0db8; // 2001:db8::/32
            let discard = seg[0] == 0x0100 && seg[1..4] == [0, 0, 0]; // 100::/64
            let site_local = seg[0] & 0xffc0 == 0xfec0; // fec0::/10
            if v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || documentation
                || discard
                || site_local
            {
                None
            } else if v6.is_loopback() {
                allow_loopback.then_some(4)
            } else if seg[0] & 0xfe00 == 0xfc00 {
                Some(3)
            } else {
                Some(2)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks() {
        let r = |s: &str, lo: bool| rank(SocketAddr::new(s.parse().unwrap(), 4433), lo);
        assert_eq!(r("1.2.3.4", false), Some(0));
        for private in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "100.64.0.1",
        ] {
            assert_eq!(r(private, false), Some(1), "{private}");
        }
        assert_eq!(r("100.128.0.1", false), Some(0));
        assert_eq!(r("172.32.0.1", false), Some(0));
        assert_eq!(r("2a00::1", false), Some(2));
        assert_eq!(r("fd00::1", false), Some(3));
        assert_eq!(r("fc00::1", false), Some(3));
        for never in [
            "169.254.1.1",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.251",
            "240.0.0.1",
            "250.1.2.3",
            "255.255.255.255",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.9",
            "fe80::1",
            "::",
            "ff02::1",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "100::1",
            "fec0::1",
            "feff::1",
            "::ffff:203.0.113.9",
        ] {
            assert_eq!(r(never, true), None, "{never}");
        }
        // Next to the dropped ranges, still used.
        assert_eq!(r("192.0.3.1", false), Some(0));
        assert_eq!(r("203.0.114.1", false), Some(0));
        assert_eq!(r("239.255.255.255", false), None); // multicast
        assert_eq!(r("2001:db9::1", false), Some(2));
        assert_eq!(r("100:0:0:1::1", false), Some(2));
        assert_eq!(r("fe00::1", false), Some(2));
        // Port 0 is never dialable.
        assert_eq!(rank("1.2.3.4:0".parse().unwrap(), true), None);
        assert_eq!(rank("[2a00::1]:0".parse().unwrap(), true), None);
        for lo in ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(r(lo, false), None, "{lo}");
            assert_eq!(r(lo, true), Some(4), "{lo}");
        }
        // An IPv4-mapped IPv6 address ranks as its IPv4 address.
        assert_eq!(r("::ffff:192.168.1.1", false), Some(1));
        assert_eq!(r("::ffff:169.254.1.1", true), None);
    }

    #[test]
    fn relay_urls_only_https_with_a_host() {
        let relay = |s: &str| TransportAddr::Relay(s.parse::<RelayUrl>().unwrap());
        for refused in [
            "http://relay.example.org./",
            "ws://relay.example.org./",
            "wss://relay.example.org./",
            "http://10.0.0.1:8080/",
            "file:///etc/passwd",
            "unix:/run/relay.sock",
            "data:text/plain,relay",
        ] {
            assert_eq!(cap_addrs([relay(refused)], 2, 8, true), vec![], "{refused}");
        }
        assert_eq!(
            cap_addrs([relay("https://127.0.0.1:3340/")], 2, 8, true),
            vec![relay("https://127.0.0.1:3340/")],
            "an IP-literal host is allowed (local test relay)"
        );
        // The caps count only kept URLs.
        let out = cap_addrs(
            [
                relay("http://a.example.org./"),
                relay("ws://b.example.org./"),
                relay("https://c.example.org./"),
                relay("http://d.example.org./"),
                relay("https://e.example.org./"),
                relay("https://f.example.org./"),
            ],
            2,
            8,
            false,
        );
        assert_eq!(
            out,
            vec![
                relay("https://c.example.org./"),
                relay("https://e.example.org./")
            ]
        );
        // Through a hint too.
        let wire: WireV1 = (
            1,
            vec![
                "http://internal.example.org.:8080/".into(),
                "https://r.example.org./".into(),
            ],
            vec![],
        );
        assert_eq!(
            decode_hint(&AddrHint(to_canonical(&wire).unwrap()), false),
            Some(vec![relay("https://r.example.org./")])
        );
    }

    #[test]
    fn duplicates_count_once() {
        let a: TransportAddr = TransportAddr::Ip("1.2.3.4:5".parse().unwrap());
        let url: RelayUrl = "https://r.example.org./".parse().unwrap();
        let out = cap_addrs(
            [
                a.clone(),
                a.clone(),
                TransportAddr::Relay(url.clone()),
                TransportAddr::Relay(url.clone()),
            ],
            2,
            8,
            false,
        );
        assert_eq!(out, vec![TransportAddr::Relay(url), a]);
    }

    #[test]
    fn a_bad_entry_is_dropped_not_the_hint() {
        let wire: WireV1 = (
            1,
            vec!["not a url".into(), "https://r.example.org./".into()],
            vec![
                (ByteBuf::from(vec![1, 2, 3]), 1),
                (ByteBuf::from(vec![1, 2, 3, 4]), 2),
            ],
        );
        let hint = AddrHint(to_canonical(&wire).unwrap());
        assert_eq!(
            decode_hint(&hint, false),
            Some(vec![
                TransportAddr::Relay("https://r.example.org./".parse().unwrap()),
                TransportAddr::Ip("1.2.3.4:2".parse().unwrap()),
            ])
        );
    }
}
