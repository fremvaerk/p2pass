//! Inbound connection limits (SQ31, SQ45; §3.1 "Remote-input limits"; Task 4 fix round 1).
//!
//! Fresh peer ids cost nothing, so core's per-`PeerId` limits cannot stop a stranger; these
//! limits count by source instead. The source of an incoming connection ([`Source`]):
//! - LAN IP (private IPv4 10/8, 172.16/12, 192.168/16; link-local; loopback; IPv6 ULA fc00::/7;
//!   an IPv6 address in the /64 of the local address the connection reached): the full address;
//! - internet IP (everything else, 100.64/10 CGNAT included): an IPv4 address in full, an IPv6
//!   address by its /64 prefix (one host or LAN gets a whole /64);
//! - relayed (the IP is hidden behind the relay): the endpoint id the relay reports, "known" when
//!   this transport dialed that id since it started.
//!
//! IP sources are counted only after address validation (QUIC retry), so a spoofed address
//! cannot fill another host's slots.
//!
//! Each admitted connection counts in several buckets, each with an in-flight and an open cap
//! (open = in flight and established together):
//! - its source: 4 / 8;
//! - its kind (LAN, internet, relayed): 64 / 128 each, so neither internet strangers nor
//!   strangers through a relay can take the slots that LAN connections need;
//! - internet IPv6 only, its /48 prefix: 8 / 16 (one tunnel-broker /48 holds 65,536 /64s);
//! - LAN IPv6 only, its /64 prefix: 16 / 32 (LAN addresses count in full, so several member
//!   devices on one home /64 do not block each other, but one device can mint many addresses in
//!   its /64);
//! - relayed ids this side never dialed, all together: 8 / 16 (a stranger can mint ids, but not
//!   make this side dial them).
//!
//! The counts are RAII guards: in flight from the `Incoming` until the connection's first stream
//! is handed to core (or the handshake, the first `accept_bi` or the wait fails); open from the
//! `Incoming` until the connection closes.
//!
//! Locks: one `std::sync::Mutex`, never held across an `.await`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// In-flight inbound connections per source.
pub const MAX_INBOUND_PER_SOURCE: usize = 4;
/// Open inbound connections (in flight and established) per source.
pub const MAX_OPEN_PER_SOURCE: usize = 8;
/// In-flight inbound connections from LAN sources, all together.
pub const MAX_INBOUND_LAN_TOTAL: usize = 64;
/// In-flight inbound connections from internet sources, all together.
pub const MAX_INBOUND_INTERNET_TOTAL: usize = 64;
/// In-flight inbound connections from relayed sources, all together.
pub const MAX_INBOUND_RELAYED_TOTAL: usize = 64;
/// Open inbound connections from LAN sources, all together.
pub const MAX_OPEN_LAN_TOTAL: usize = 128;
/// Open inbound connections from internet sources, all together.
pub const MAX_OPEN_INTERNET_TOTAL: usize = 128;
/// Open inbound connections from relayed sources, all together.
pub const MAX_OPEN_RELAYED_TOTAL: usize = 128;
/// In-flight inbound connections from internet IPv6 sources of one /48, all together.
pub const MAX_INBOUND_PER_48: usize = 8;
/// Open inbound connections from internet IPv6 sources of one /48, all together.
pub const MAX_OPEN_PER_48: usize = 16;
/// In-flight inbound connections from LAN IPv6 addresses of one /64, all together.
pub const MAX_INBOUND_PER_LAN_64: usize = 16;
/// Open inbound connections from LAN IPv6 addresses of one /64, all together.
pub const MAX_OPEN_PER_LAN_64: usize = 32;
/// In-flight inbound connections from relayed ids this side never dialed, all together.
pub const MAX_INBOUND_UNKNOWN_RELAYED: usize = 8;
/// Open inbound connections from relayed ids this side never dialed, all together.
pub const MAX_OPEN_UNKNOWN_RELAYED: usize = 16;

/// Where an incoming connection comes from, as the limits count it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    /// A LAN address, in full. Build it with [`Source::of_ip`].
    Lan(IpAddr),
    /// An internet address: IPv4 in full, IPv6 as its /64 prefix (host bits zero). Build it with
    /// [`Source::of_ip`].
    Internet(IpAddr),
    /// The relay-reported endpoint id of a relayed connection; `known` when this side dialed it.
    Relayed { id: iroh::EndpointId, known: bool },
}

/// The top `bits` bits of an IPv6 address.
fn prefix(v6: Ipv6Addr, bits: u32) -> u128 {
    v6.to_bits() & (!0u128 << (128 - bits))
}

/// A LAN address (see the module doc). `local` is the local address the connection reached.
fn is_lan(ip: IpAddr, local: Option<IpAddr>) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || matches!(
                    local.map(|l| l.to_canonical()),
                    Some(IpAddr::V6(l)) if !l.is_unspecified() && prefix(l, 64) == prefix(v6, 64)
                )
        }
    }
}

impl Source {
    /// The source of a validated IP address that reached the local address `local` (if known):
    /// a LAN address in full, an internet IPv4 address in full, an internet IPv6 address by its
    /// /64 prefix. An IPv4-mapped IPv6 address counts as IPv4.
    pub(crate) fn of_ip(ip: IpAddr, local: Option<IpAddr>) -> Source {
        let ip = ip.to_canonical();
        if is_lan(ip, local) {
            return Source::Lan(ip);
        }
        Source::Internet(match ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(prefix(v6, 64))),
        })
    }

    /// Every bucket this source counts in, with its in-flight and open caps.
    fn buckets(&self) -> Vec<(Bucket, usize, usize)> {
        let per_source = (MAX_INBOUND_PER_SOURCE, MAX_OPEN_PER_SOURCE);
        let mut buckets = Vec::with_capacity(3);
        match self {
            Source::Lan(ip) => {
                buckets.push((Bucket::Lan(*ip), per_source.0, per_source.1));
                buckets.push((
                    Bucket::Kind(Kind::Lan),
                    MAX_INBOUND_LAN_TOTAL,
                    MAX_OPEN_LAN_TOTAL,
                ));
                if let IpAddr::V6(v6) = ip {
                    buckets.push((
                        Bucket::LanPrefix64(prefix(*v6, 64)),
                        MAX_INBOUND_PER_LAN_64,
                        MAX_OPEN_PER_LAN_64,
                    ));
                }
            }
            Source::Internet(ip) => {
                buckets.push((Bucket::Internet(*ip), per_source.0, per_source.1));
                buckets.push((
                    Bucket::Kind(Kind::Internet),
                    MAX_INBOUND_INTERNET_TOTAL,
                    MAX_OPEN_INTERNET_TOTAL,
                ));
                if let IpAddr::V6(v6) = ip {
                    buckets.push((
                        Bucket::Prefix48(prefix(*v6, 48)),
                        MAX_INBOUND_PER_48,
                        MAX_OPEN_PER_48,
                    ));
                }
            }
            Source::Relayed { id, known } => {
                buckets.push((Bucket::Relayed(*id), per_source.0, per_source.1));
                buckets.push((
                    Bucket::Kind(Kind::Relayed),
                    MAX_INBOUND_RELAYED_TOTAL,
                    MAX_OPEN_RELAYED_TOTAL,
                ));
                if !known {
                    buckets.push((
                        Bucket::UnknownRelayed,
                        MAX_INBOUND_UNKNOWN_RELAYED,
                        MAX_OPEN_UNKNOWN_RELAYED,
                    ));
                }
            }
        }
        buckets
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Kind {
    Lan,
    Internet,
    Relayed,
}

/// One counted group of connections.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Bucket {
    Lan(IpAddr),
    Internet(IpAddr),
    /// A relayed id, known or not: one per-source count.
    Relayed(iroh::EndpointId),
    Kind(Kind),
    Prefix48(u128),
    LanPrefix64(u128),
    UnknownRelayed,
}

#[derive(Default)]
struct Count {
    in_flight: usize,
    open: usize,
}

/// The inbound counts: per bucket (source, kind, internet /48, unknown relayed ids) the
/// in-flight and the open connections; the kind buckets hold the per-kind open totals.
#[derive(Default)]
pub(crate) struct Inbound {
    counts: Mutex<HashMap<Bucket, Count>>,
}

impl Inbound {
    fn lock(&self) -> MutexGuard<'_, HashMap<Bucket, Count>> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// None when any bucket of `source` is at its cap: MAX_INBOUND_PER_SOURCE in flight or
    /// MAX_OPEN_PER_SOURCE open for the source; the in-flight or open total of its kind (LAN,
    /// internet, relayed: 64 / 128 each); for an internet IPv6 source, MAX_INBOUND_PER_48 or
    /// MAX_OPEN_PER_48 for its /48; for a LAN IPv6 source, MAX_INBOUND_PER_LAN_64 or
    /// MAX_OPEN_PER_LAN_64 for its /64; for a relayed id this side never dialed,
    /// MAX_INBOUND_UNKNOWN_RELAYED or MAX_OPEN_UNKNOWN_RELAYED for all such ids.
    /// The in-flight guard drops at the first stream hand-off; the open guard lives with the
    /// connection.
    pub(crate) fn admit(self: &Arc<Self>, source: Source) -> Option<(OpenGuard, InFlightGuard)> {
        let buckets = source.buckets();
        let mut counts = self.lock();
        let full = buckets.iter().any(|(bucket, max_in_flight, max_open)| {
            counts
                .get(bucket)
                .is_some_and(|c| c.in_flight >= *max_in_flight || c.open >= *max_open)
        });
        if full {
            return None;
        }
        for (bucket, _, _) in &buckets {
            let count = counts.entry(bucket.clone()).or_default();
            count.in_flight += 1;
            count.open += 1;
        }
        drop(counts);
        let buckets: Arc<[Bucket]> = buckets.into_iter().map(|(b, _, _)| b).collect();
        Some((
            OpenGuard {
                inbound: self.clone(),
                buckets: buckets.clone(),
            },
            InFlightGuard {
                inbound: self.clone(),
                buckets,
            },
        ))
    }

    /// Takes one in-flight (`in_flight`) or one open count back from each of `buckets`.
    fn release(&self, buckets: &[Bucket], in_flight: bool) {
        let mut counts = self.lock();
        for bucket in buckets {
            let Some(count) = counts.get_mut(bucket) else {
                continue;
            };
            let n = if in_flight {
                &mut count.in_flight
            } else {
                &mut count.open
            };
            *n = n.saturating_sub(1);
            if count.in_flight == 0 && count.open == 0 {
                counts.remove(bucket);
            }
        }
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

/// One open inbound connection; dropped when the connection closes.
pub(crate) struct OpenGuard {
    inbound: Arc<Inbound>,
    buckets: Arc<[Bucket]>,
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.inbound.release(&self.buckets, false);
    }
}

/// One in-flight inbound connection; dropped when its first stream is handed to core, or when the
/// handshake, the first `accept_bi` or the wait fails.
pub(crate) struct InFlightGuard {
    inbound: Arc<Inbound>,
    buckets: Arc<[Bucket]>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.inbound.release(&self.buckets, true);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// An IP source as seen on a local address with no IPv6 neighbours.
    fn ip(s: &str) -> Source {
        Source::of_ip(s.parse().unwrap(), None)
    }

    fn id(n: u16) -> iroh::EndpointId {
        let mut seed = [0u8; 32];
        seed[..2].copy_from_slice(&n.to_be_bytes());
        iroh::SecretKey::from_bytes(&seed).public()
    }

    fn known(n: u16) -> Source {
        Source::Relayed {
            id: id(n),
            known: true,
        }
    }

    fn unknown(n: u16) -> Source {
        Source::Relayed {
            id: id(n),
            known: false,
        }
    }

    /// Internet IPv4 sources 81.0.x.y.
    fn inet_n(n: usize) -> Source {
        ip(&format!("81.0.{}.{}", n / 256, n % 256))
    }

    /// LAN IPv4 sources 10.0.x.y.
    fn lan_n(n: usize) -> Source {
        ip(&format!("10.0.{}.{}", n / 256, n % 256))
    }

    /// Internet IPv6 /64s, one /48 each.
    fn inet6_48(n: usize) -> Source {
        ip(&format!("2a01:{n:x}:1:1::1"))
    }

    /// `per_source` admits of each of `sources`; with `keep_in_flight` false the in-flight guards
    /// are dropped at once (the connection's first stream was handed off).
    fn fill(
        inbound: &Arc<Inbound>,
        sources: impl IntoIterator<Item = Source>,
        per_source: usize,
        keep_in_flight: bool,
    ) -> Vec<(OpenGuard, Option<InFlightGuard>)> {
        let mut held = Vec::new();
        for source in sources {
            for _ in 0..per_source {
                let (open, in_flight) = inbound.admit(source.clone()).expect("admitted");
                held.push((open, keep_in_flight.then_some(in_flight)));
            }
        }
        held
    }

    #[test]
    fn sources_are_classified() {
        // LAN: private IPv4, link-local, loopback, ULA, in full.
        for lan in [
            "10.1.2.3",
            "172.16.0.9",
            "172.31.255.1",
            "192.168.1.20",
            "169.254.3.4",
            "127.0.0.1",
            "::1",
            "fd12:3456::7",
            "fe80::1",
            "::ffff:192.168.1.20",
        ] {
            assert!(matches!(ip(lan), Source::Lan(_)), "{lan}");
        }
        assert_eq!(ip("::ffff:192.168.1.20"), ip("192.168.1.20"));
        assert_ne!(ip("fd12:3456::7"), ip("fd12:3456::8"), "LAN IPv6 in full");
        // Internet: public IPv4 (CGNAT 100.64/10 included) in full, IPv6 by /64.
        for inet in ["81.2.3.4", "100.64.0.9", "172.32.0.1", "2a01:4f8::1"] {
            assert!(matches!(ip(inet), Source::Internet(_)), "{inet}");
        }
        assert_eq!(ip("2a01:4f8:1:2::1"), ip("2a01:4f8:1:2:ffff:ee:dd:5"));
        assert_ne!(ip("2a01:4f8:1:2::1"), ip("2a01:4f8:1:3::1"));
        assert_ne!(ip("81.0.0.1"), ip("81.0.0.2"));
        // A global IPv6 address in the /64 of the local address it reached is a LAN neighbour.
        let local: IpAddr = "2a01:4f8:1:2::1".parse().unwrap();
        let near = Source::of_ip("2a01:4f8:1:2::9".parse().unwrap(), Some(local));
        assert_eq!(near, Source::Lan("2a01:4f8:1:2::9".parse().unwrap()));
        let far = Source::of_ip("2a01:4f8:1:3::9".parse().unwrap(), Some(local));
        assert!(matches!(far, Source::Internet(_)));
        let v4_local = Source::of_ip(
            "2a01:4f8:1:2::9".parse().unwrap(),
            Some([10, 0, 0, 1].into()),
        );
        assert!(matches!(v4_local, Source::Internet(_)));
    }

    #[test]
    fn inbound_counts_per_source_and_total() {
        // In flight per source.
        let inbound = Arc::new(Inbound::default());
        let mut held = fill(&inbound, [ip("127.0.0.1")], MAX_INBOUND_PER_SOURCE, true);
        assert!(inbound.admit(ip("127.0.0.1")).is_none(), "5th in flight");
        let other = inbound.admit(ip("127.0.0.2")).expect("another source");
        // An in-flight guard dropped (first stream handed off) frees an in-flight slot.
        held[0].1 = None;
        let again = inbound
            .admit(ip("127.0.0.1"))
            .expect("a freed in-flight slot");
        drop((held, other, again));
        assert!(inbound.is_empty());

        // In-flight totals per kind: 64 relayed (16 known ids × 4) ...
        let inbound = Arc::new(Inbound::default());
        let relayed_held = fill(&inbound, (0..16).map(known), 4, true);
        assert_eq!(relayed_held.len(), MAX_INBOUND_RELAYED_TOTAL);
        assert!(
            inbound.admit(known(100)).is_none(),
            "65th relayed in flight"
        );
        let lan_ok = inbound
            .admit(ip("192.168.1.9"))
            .expect("LAN has its own total");
        let inet_ok = inbound
            .admit(ip("81.2.3.4"))
            .expect("internet has its own total");
        drop((relayed_held, lan_ok, inet_ok));
        // ... 64 internet (16 × 4) ...
        let inbound = Arc::new(Inbound::default());
        let inet_held = fill(&inbound, (0..16).map(inet_n), 4, true);
        assert_eq!(inet_held.len(), MAX_INBOUND_INTERNET_TOTAL);
        assert!(
            inbound.admit(ip("81.2.3.4")).is_none(),
            "65th internet in flight"
        );
        let lan_ok = inbound
            .admit(ip("192.168.1.9"))
            .expect("LAN has its own total");
        let relayed_ok = inbound
            .admit(known(100))
            .expect("relayed has its own total");
        drop((inet_held, lan_ok, relayed_ok));
        // ... and 64 LAN (16 × 4).
        let inbound = Arc::new(Inbound::default());
        let lan_held = fill(&inbound, (0..16).map(lan_n), 4, true);
        assert_eq!(lan_held.len(), MAX_INBOUND_LAN_TOTAL);
        assert!(
            inbound.admit(ip("192.168.1.9")).is_none(),
            "65th LAN in flight"
        );
        let inet_ok = inbound
            .admit(ip("81.2.3.4"))
            .expect("internet has its own total");
        drop((lan_held, inet_ok));
        assert!(inbound.is_empty());

        // Open per source: 8 with their in-flight guards dropped; the 9th waits for a close.
        let inbound = Arc::new(Inbound::default());
        let mut open = fill(&inbound, [ip("127.0.0.1")], MAX_OPEN_PER_SOURCE, false);
        assert!(inbound.admit(ip("127.0.0.1")).is_none(), "9th open");
        open.pop();
        let ninth = inbound
            .admit(ip("127.0.0.1"))
            .expect("a closed connection frees a slot");
        drop((open, ninth));
        assert!(inbound.is_empty());

        // Open totals per kind: 128 from internet sources (32 × 4) ...
        let inbound = Arc::new(Inbound::default());
        let inet_open = fill(&inbound, (0..32).map(inet_n), 4, false);
        assert_eq!(inet_open.len(), MAX_OPEN_INTERNET_TOTAL);
        assert!(
            inbound.admit(ip("81.2.3.4")).is_none(),
            "129th open internet"
        );
        let lan_ok = inbound
            .admit(ip("192.168.1.9"))
            .expect("LAN has its own open total");
        let relayed_ok = inbound
            .admit(known(100))
            .expect("relayed has its own open total");
        drop((inet_open, lan_ok, relayed_ok));
        // ... 128 from LAN sources ...
        let inbound = Arc::new(Inbound::default());
        let lan_open = fill(&inbound, (0..32).map(lan_n), 4, false);
        assert_eq!(lan_open.len(), MAX_OPEN_LAN_TOTAL);
        assert!(inbound.admit(ip("192.168.1.9")).is_none(), "129th open LAN");
        let inet_ok = inbound
            .admit(ip("81.2.3.4"))
            .expect("internet has its own open total");
        drop((lan_open, inet_ok));
        // ... and 128 from relayed sources.
        let inbound = Arc::new(Inbound::default());
        let relayed_open = fill(&inbound, (0..32).map(known), 4, false);
        assert_eq!(relayed_open.len(), MAX_OPEN_RELAYED_TOTAL);
        assert!(inbound.admit(known(100)).is_none(), "129th open relayed");
        let lan_ok = inbound
            .admit(ip("192.168.1.9"))
            .expect("LAN has its own open total");
        drop((relayed_open, lan_ok));
        assert!(inbound.is_empty());

        // Every guard dropped: nothing is counted any more.
        assert!(inbound.is_empty());
    }

    #[test]
    fn internet_ipv6_is_capped_per_48_and_lan_ipv6_counts_in_full() {
        // One /48: 8 in flight (two /64s × 4), then nothing more from that /48.
        let inbound = Arc::new(Inbound::default());
        let a = ip("2a01:4f8:1:1::1");
        let b = ip("2a01:4f8:1:2::1");
        let c = ip("2a01:4f8:1:3::1");
        let in_flight = fill(&inbound, [a.clone(), b.clone()], 4, true);
        assert!(
            inbound.admit(c.clone()).is_none(),
            "9th in flight from one /48"
        );
        let other_48 = inbound.admit(ip("2a01:4f8:2:1::1")).expect("another /48");
        drop((in_flight, other_48));
        // 16 open (two /64s × 8, in flight dropped): the 17th open from the /48 is refused.
        let open = fill(&inbound, [a, b], MAX_OPEN_PER_SOURCE, false);
        assert_eq!(open.len(), MAX_OPEN_PER_48);
        assert!(inbound.admit(c).is_none(), "17th open from one /48");
        let other_48 = inbound.admit(ip("2a01:4f8:2:1::1")).expect("another /48");
        drop((open, other_48));
        assert!(inbound.is_empty());

        // An internet flood from many /48s fills the internet totals, never a LAN source.
        let inbound = Arc::new(Inbound::default());
        let flood_in_flight = fill(&inbound, (0..16).map(inet6_48), 4, true);
        assert_eq!(flood_in_flight.len(), MAX_INBOUND_INTERNET_TOTAL);
        assert!(inbound.admit(inet6_48(100)).is_none());
        let lan = inbound
            .admit(ip("192.168.1.9"))
            .expect("LAN is not refused");
        let lan6 = inbound
            .admit(ip("fd00::9"))
            .expect("LAN IPv6 is not refused");
        drop((flood_in_flight, lan, lan6));
        let flood_open = fill(&inbound, (0..16).map(inet6_48), 8, false);
        assert_eq!(flood_open.len(), MAX_OPEN_INTERNET_TOTAL);
        assert!(inbound.admit(inet6_48(100)).is_none());
        let lan = inbound
            .admit(ip("192.168.1.9"))
            .expect("LAN is not refused");
        drop((flood_open, lan));
        assert!(inbound.is_empty());

        // Two LAN IPv6 addresses in one /64 are two sources.
        let inbound = Arc::new(Inbound::default());
        let held = fill(&inbound, [ip("fd00::1")], 4, true);
        assert!(inbound.admit(ip("fd00::1")).is_none());
        let neighbour = inbound.admit(ip("fd00::2")).expect("another LAN source");
        drop((held, neighbour));
        assert!(inbound.is_empty());
    }

    #[test]
    fn lan_ipv6_is_capped_per_64() {
        let lan6 = |n: usize| ip(&format!("fd00::{:x}", n + 1));
        // 16 in flight from 16 addresses of one /64: the 17th address waits.
        let inbound = Arc::new(Inbound::default());
        let in_flight = fill(&inbound, (0..16).map(lan6), 1, true);
        assert_eq!(in_flight.len(), MAX_INBOUND_PER_LAN_64);
        assert!(
            inbound.admit(lan6(16)).is_none(),
            "17th in flight from one LAN /64"
        );
        let other_64 = inbound.admit(ip("fd00:0:0:1::1")).expect("another LAN /64");
        let lan4 = inbound.admit(ip("192.168.1.9")).expect("IPv4 LAN");
        drop((in_flight, other_64, lan4));
        // 32 open from 32 addresses of one /64 (in flight dropped): the 33rd is refused.
        let open = fill(&inbound, (0..32).map(lan6), 1, false);
        assert_eq!(open.len(), MAX_OPEN_PER_LAN_64);
        assert!(
            inbound.admit(lan6(32)).is_none(),
            "33rd open from one LAN /64"
        );
        let other_64 = inbound.admit(ip("fd00:0:0:1::1")).expect("another LAN /64");
        let lan4 = inbound.admit(ip("192.168.1.9")).expect("IPv4 LAN");
        // A global address in the local address's /64 belongs to that /64's aggregate.
        let local: IpAddr = "2a01:4f8:1:2::1".parse().unwrap();
        let near = |n: usize| {
            Source::of_ip(
                format!("2a01:4f8:1:2::{:x}", n + 2).parse().unwrap(),
                Some(local),
            )
        };
        let near_open = fill(&inbound, (0..32).map(near), 1, false);
        assert!(
            inbound.admit(near(32)).is_none(),
            "33rd open from the local /64"
        );
        drop((open, other_64, lan4, near_open));
        assert!(inbound.is_empty());
    }

    #[test]
    fn unknown_relayed_ids_share_a_small_budget() {
        // Fresh ids (never dialed): 8 in flight in all, whatever the number of ids.
        let inbound = Arc::new(Inbound::default());
        let unknown_in_flight = fill(&inbound, (0..8).map(unknown), 1, true);
        assert!(
            inbound.admit(unknown(100)).is_none(),
            "9th unknown in flight"
        );
        let member = inbound.admit(known(200)).expect("a dialed id is admitted");
        drop((unknown_in_flight, member));
        // 16 open in all (in flight dropped).
        let unknown_open = fill(&inbound, (0..16).map(unknown), 1, false);
        assert!(inbound.admit(unknown(100)).is_none(), "17th unknown open");
        let members = fill(&inbound, (200..208).map(known), 4, false);
        assert_eq!(
            members.len(),
            32,
            "dialed ids use the rest of the relayed totals"
        );
        drop((unknown_open, members));
        // An id counted before and after this side dialed it: one per-source count.
        let before = fill(&inbound, [unknown(300)], 2, true);
        let after = fill(&inbound, [known(300)], 2, true);
        assert!(
            inbound.admit(known(300)).is_none(),
            "5th in flight of one id"
        );
        drop((before, after));
        assert!(inbound.is_empty());
    }
}
