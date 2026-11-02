//! Inbound connection limits (SQ31, SQ45; §3.1 "Remote-input limits").
//!
//! Fresh peer ids cost nothing, so core's per-`PeerId` limits cannot stop a stranger; these
//! limits count by source instead. The source of an incoming connection is the IP address it came
//! from (after address validation, so a spoofed address cannot fill another host's slots): an
//! IPv4 address in full, an IPv6 address by its /64 prefix (one host or LAN gets a whole /64). A
//! relayed connection hides its IP behind the relay; its source is the endpoint id the relay
//! reports. IP and relayed sources have separate totals, so strangers through a relay cannot
//! take the slots that LAN connections need.
//!
//! Two counts per source, each an RAII guard:
//! - in flight: from the `Incoming` until the connection's first stream is handed to core (or the
//!   handshake, the first `accept_bi` or the wait fails);
//! - open: from the `Incoming` until the connection closes (in flight and established together).
//!
//! Locks: one `std::sync::Mutex`, never held across an `.await`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// In-flight inbound connections per source.
pub const MAX_INBOUND_PER_SOURCE: usize = 4;
/// In-flight inbound connections from IP sources, all sources together.
pub const MAX_INBOUND_IP_TOTAL: usize = 64;
/// In-flight inbound connections from relayed sources, all sources together.
pub const MAX_INBOUND_RELAYED_TOTAL: usize = 64;
/// Open inbound connections (in flight and established) per source.
pub const MAX_OPEN_PER_SOURCE: usize = 8;
/// Open inbound connections from IP sources, all sources together.
pub const MAX_OPEN_IP_TOTAL: usize = 128;
/// Open inbound connections from relayed sources, all sources together.
pub const MAX_OPEN_RELAYED_TOTAL: usize = 128;

/// Where an incoming connection comes from, as the limits count it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    /// An IPv4 address, or an IPv6 /64 prefix (the host bits are zero). Build it with
    /// [`Source::of`].
    Ip(IpAddr),
    /// The relay-reported endpoint id of a relayed connection.
    Relayed(iroh::EndpointId),
}

impl Source {
    /// The source of an IP address: an IPv4 address in full (also when written as an IPv4-mapped
    /// IPv6 address), an IPv6 address by its /64 prefix.
    pub(crate) fn of(ip: IpAddr) -> Source {
        Source::Ip(match ip.to_canonical() {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (!0u128 << 64))),
        })
    }

    fn kind(&self) -> usize {
        match self {
            Source::Ip(_) => 0,
            Source::Relayed(_) => 1,
        }
    }
}

#[derive(Default)]
struct PerSource {
    in_flight: usize,
    open: usize,
}

/// The inbound counts: per source the in-flight and open connections; per kind (IP, relayed) the
/// in-flight totals and the per-kind open totals.
#[derive(Default)]
pub(crate) struct Inbound {
    counts: Mutex<Counts>,
}

#[derive(Default)]
struct Counts {
    sources: HashMap<Source, PerSource>,
    /// Index: `Source::kind`.
    in_flight: [usize; 2],
    open: [usize; 2],
}

const IN_FLIGHT_TOTAL: [usize; 2] = [MAX_INBOUND_IP_TOTAL, MAX_INBOUND_RELAYED_TOTAL];
const OPEN_TOTAL: [usize; 2] = [MAX_OPEN_IP_TOTAL, MAX_OPEN_RELAYED_TOTAL];

impl Inbound {
    fn lock(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// None when MAX_INBOUND_PER_SOURCE of `source` are in flight, the in-flight total of its kind
    /// (MAX_INBOUND_IP_TOTAL or MAX_INBOUND_RELAYED_TOTAL) is reached, MAX_OPEN_PER_SOURCE
    /// connections of `source` are open, or the open total of its kind (MAX_OPEN_IP_TOTAL or
    /// MAX_OPEN_RELAYED_TOTAL) is reached.
    /// The in-flight guard drops at the first stream hand-off; the open guard lives with the
    /// connection.
    pub(crate) fn admit(self: &Arc<Self>, source: Source) -> Option<(OpenGuard, InFlightGuard)> {
        let kind = source.kind();
        let mut counts = self.lock();
        let (in_flight, open) = counts
            .sources
            .get(&source)
            .map_or((0, 0), |s| (s.in_flight, s.open));
        if in_flight >= MAX_INBOUND_PER_SOURCE
            || counts.in_flight[kind] >= IN_FLIGHT_TOTAL[kind]
            || open >= MAX_OPEN_PER_SOURCE
            || counts.open[kind] >= OPEN_TOTAL[kind]
        {
            return None;
        }
        let entry = counts.sources.entry(source.clone()).or_default();
        entry.in_flight += 1;
        entry.open += 1;
        counts.in_flight[kind] += 1;
        counts.open[kind] += 1;
        drop(counts);
        Some((
            OpenGuard {
                inbound: self.clone(),
                source: source.clone(),
            },
            InFlightGuard {
                inbound: self.clone(),
                source,
            },
        ))
    }

    /// Takes one in-flight (`in_flight`) or one open count of `source` back.
    fn release(&self, source: &Source, in_flight: bool) {
        let kind = source.kind();
        let mut counts = self.lock();
        let Some(entry) = counts.sources.get_mut(source) else {
            return;
        };
        let count = if in_flight {
            &mut entry.in_flight
        } else {
            &mut entry.open
        };
        *count = count.saturating_sub(1);
        if entry.in_flight == 0 && entry.open == 0 {
            counts.sources.remove(source);
        }
        let total = if in_flight {
            &mut counts.in_flight[kind]
        } else {
            &mut counts.open[kind]
        };
        *total = total.saturating_sub(1);
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        let counts = self.lock();
        counts.sources.is_empty() && counts.in_flight == [0, 0] && counts.open == [0, 0]
    }
}

/// One open inbound connection of a source; dropped when the connection closes.
pub(crate) struct OpenGuard {
    inbound: Arc<Inbound>,
    source: Source,
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.inbound.release(&self.source, false);
    }
}

/// One in-flight inbound connection of a source; dropped when its first stream is handed to core,
/// or when the handshake, the first `accept_bi` or the wait fails.
pub(crate) struct InFlightGuard {
    inbound: Arc<Inbound>,
    source: Source,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.inbound.release(&self.source, true);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn ip(s: &str) -> Source {
        Source::of(s.parse().unwrap())
    }

    fn relayed(n: u16) -> Source {
        let mut seed = [0u8; 32];
        seed[..2].copy_from_slice(&n.to_be_bytes());
        Source::Relayed(iroh::SecretKey::from_bytes(&seed).public())
    }

    fn ip_n(n: usize) -> Source {
        ip(&format!("10.0.{}.{}", n / 256, n % 256))
    }

    /// `per_source` admits of each of `sources` sources; with `keep_in_flight` false the in-flight
    /// guards are dropped at once (the connection's first stream was handed off).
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

        // In-flight totals per kind: 64 relayed (16 ids × 4).
        let inbound = Arc::new(Inbound::default());
        let relayed_held = fill(&inbound, (0..16).map(relayed), 4, true);
        assert_eq!(relayed_held.len(), MAX_INBOUND_RELAYED_TOTAL);
        assert!(
            inbound.admit(relayed(100)).is_none(),
            "65th relayed in flight"
        );
        let ip_ok = inbound
            .admit(ip("192.168.1.9"))
            .expect("IP has its own total");
        drop((relayed_held, ip_ok));
        // ... and the other way round: 64 IP (16 sources × 4).
        let inbound = Arc::new(Inbound::default());
        let ip_held = fill(&inbound, (0..16).map(ip_n), 4, true);
        assert_eq!(ip_held.len(), MAX_INBOUND_IP_TOTAL);
        assert!(
            inbound.admit(ip("192.168.1.9")).is_none(),
            "65th IP in flight"
        );
        let relayed_ok = inbound
            .admit(relayed(100))
            .expect("relayed has its own total");
        drop((ip_held, relayed_ok));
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

        // Open totals per kind: 128 from IP sources (32 × 4) ...
        let inbound = Arc::new(Inbound::default());
        let ip_open = fill(&inbound, (0..32).map(ip_n), 4, false);
        assert_eq!(ip_open.len(), MAX_OPEN_IP_TOTAL);
        assert!(inbound.admit(ip("192.168.1.9")).is_none(), "129th open IP");
        let relayed_ok = inbound
            .admit(relayed(100))
            .expect("relayed has its own open total");
        drop((ip_open, relayed_ok));
        // ... and 128 from relayed sources.
        let inbound = Arc::new(Inbound::default());
        let relayed_open = fill(&inbound, (0..32).map(relayed), 4, false);
        assert_eq!(relayed_open.len(), MAX_OPEN_RELAYED_TOTAL);
        assert!(inbound.admit(relayed(100)).is_none(), "129th open relayed");
        let ip_ok = inbound
            .admit(ip("192.168.1.9"))
            .expect("IP has its own open total");
        drop((relayed_open, ip_ok));
        assert!(inbound.is_empty());

        // IPv6 by /64 prefix; IPv4 in full (also when written as IPv4-mapped IPv6).
        assert_eq!(ip("2a01:4f8:1:2::1"), ip("2a01:4f8:1:2:ffff:ee:dd:5"));
        assert_ne!(ip("2a01:4f8:1:2::1"), ip("2a01:4f8:1:3::1"));
        assert_ne!(ip("10.0.0.1"), ip("10.0.0.2"));
        assert_eq!(ip("::ffff:10.0.0.1"), ip("10.0.0.1"));
        let inbound = Arc::new(Inbound::default());
        let held = fill(&inbound, [ip("2a01:4f8:1:2::1")], 4, true);
        assert!(
            inbound.admit(ip("2a01:4f8:1:2::9")).is_none(),
            "same /64, same source"
        );
        let next_64 = inbound.admit(ip("2a01:4f8:1:3::1")).expect("another /64");
        drop((held, next_64));

        // Every guard dropped: nothing is counted any more.
        assert!(inbound.is_empty());
    }
}
