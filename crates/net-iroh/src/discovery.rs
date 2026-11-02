//! Discovery (§3.1, ADR 0021, SQ3, SQ31): topic tags in the discovery user data, mDNS events,
//! and the cap on every discovered address.
//!
//! - Topic tags: this device publishes `t=` and the comma-joined first 4 bytes (8 lowercase hex
//!   digits) of each joined topic, in tag order, as its user data (mDNS TXT and pkarr record).
//!   `UserData` holds at most 245 bytes (the mDNS TXT entry `user-data=` + 245 bytes is 255), so
//!   at most [`MAX_TAGS`] tags fit (`2 + 27 × 8 + 26 = 244`); the vaults of the tags left out
//!   rely on dialing their members by id (SQ3).
//! - `PeerSeen` ([`on_mdns`]): a peer that mDNS shows for the first time (or again after it
//!   expired), or whose matching topic changed. A refresh says nothing: core lifts its relay
//!   gate on every `PeerSeen` without a backoff. iroh-mdns sends `Discovered` only when a peer's
//!   record changed, and never for a peer that a lookup (a dial by id) waits for at that time.
//!   mDNS is not authenticated, so at most [`MAX_SEEN`] peers are kept: a new id above that is
//!   ignored until an expiry frees a place.
//! - mDNS service name [`MDNS_SERVICE`] (`_p2pass._udp.local`), not iroh's default `irohv1`: other
//!   iroh apps on the LAN are neither announced to nor seen.
//! - Caps ([`Capped`], [`CappedBuilder`]): iroh's `AddrFilter` filters only what this device
//!   publishes. Each lookup service that resolves (mDNS, pkarr, DNS) is wrapped, so every
//!   discovered address list passes through `hints::cap_addrs` (2 https relay URLs, 8 direct
//!   addresses, in preference order) before iroh uses it.

use std::collections::{BTreeSet, HashMap};
use std::pin::Pin;

use futures::StreamExt;
use iroh::Endpoint;
use iroh::EndpointId;
use iroh::address_lookup::{
    AddressLookup, AddressLookupBuilder, AddressLookupBuilderError, EndpointData, EndpointInfo,
    Error as LookupError, Item, UserData,
};
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup, MdnsAddressLookupBuilder};
use p2pass_core::{PeerId, Topic, TransportEvent};

use crate::hints::{MAX_DIRECT_ADDRS, MAX_RELAY_URLS, cap_addrs};

/// The most topic tags in this device's user data.
pub(crate) const MAX_TAGS: usize = 27;
/// The most peers that mDNS shows at once (`Seen`).
pub(crate) const MAX_SEEN: usize = 512;
/// The mDNS service name of p2pass.
pub(crate) const MDNS_SERVICE: &str = "p2pass";

/// The mDNS service builder: advertise on, the p2pass service name.
pub(crate) fn mdns_builder() -> MdnsAddressLookupBuilder {
    MdnsAddressLookup::builder().service_name(MDNS_SERVICE)
}

/// The tag of `topic`: its first 4 bytes in lowercase hex.
fn tag(topic: &Topic) -> String {
    topic.to_hex()[..8].to_string()
}

/// This device's user data for `topics`: `t=` and the lowest [`MAX_TAGS`] distinct tags,
/// ascending, comma-joined. None without a topic.
pub(crate) fn user_data_of<'a>(topics: impl IntoIterator<Item = &'a Topic>) -> Option<UserData> {
    let tags: BTreeSet<String> = topics.into_iter().map(tag).collect();
    if tags.is_empty() {
        return None;
    }
    let text = format!(
        "t={}",
        tags.into_iter()
            .take(MAX_TAGS)
            .collect::<Vec<_>>()
            .join(",")
    );
    // 2 + 27 × 8 + 26 = 244 bytes at most.
    Some(text.parse().expect("27 tags fit in UserData"))
}

/// The joined topic whose tag is in `data` (the lowest such tag), if any. Anything else in
/// `data` is ignored.
fn matching_topic(joined: &[Topic], data: Option<&UserData>) -> Option<Topic> {
    let tags = data?.as_ref().strip_prefix("t=")?;
    let tags: Vec<&str> = tags.split(',').collect();
    joined
        .iter()
        .filter(|t| tags.contains(&tag(t).as_str()))
        .min_by_key(|t| t.0)
        .copied()
}

/// The peers mDNS shows now (at most [`MAX_SEEN`]), each with its matching topic when it was
/// last reported.
#[derive(Default)]
pub(crate) struct Seen(HashMap<PeerId, Option<Topic>>);

/// The `PeerSeen` for one mDNS event: only for a peer not in `seen` (first sight, or again after
/// it expired) or whose matching topic changed; `Expired` forgets the peer. A new peer while
/// `seen` holds [`MAX_SEEN`] peers is ignored (not kept, no event).
pub(crate) fn on_mdns(
    seen: &mut Seen,
    joined: &[Topic],
    ev: DiscoveryEvent,
) -> Option<TransportEvent> {
    match ev {
        DiscoveryEvent::Discovered { endpoint_info, .. } => {
            let peer = PeerId(*endpoint_info.endpoint_id.as_bytes());
            let topic = matching_topic(joined, endpoint_info.data.user_data());
            if seen.0.len() >= MAX_SEEN && !seen.0.contains_key(&peer) {
                return None;
            }
            match seen.0.insert(peer, topic) {
                Some(last) if last == topic => None,
                _ => Some(TransportEvent::PeerSeen { peer, topic }),
            }
        }
        DiscoveryEvent::Expired { endpoint_id } => {
            seen.0.remove(&PeerId(*endpoint_id.as_bytes()));
            None
        }
        _ => None,
    }
}

/// `item` with its addresses capped (`cap_addrs` with `MAX_RELAY_URLS`, `MAX_DIRECT_ADDRS`);
/// its id, user data, provenance and time stay.
fn cap_item(item: Item, allow_loopback: bool) -> Item {
    let (provenance, last_updated) = (item.provenance(), item.last_updated());
    let info = EndpointInfo::from(item);
    let addrs = cap_addrs(
        info.data.addrs().cloned(),
        MAX_RELAY_URLS,
        MAX_DIRECT_ADDRS,
        allow_loopback,
    );
    let user_data = info.data.user_data().cloned();
    let info = EndpointInfo::from_parts(info.endpoint_id, EndpointData::new(addrs))
        .with_user_data(user_data);
    Item::new(info, provenance, last_updated)
}

/// A lookup service whose results are capped (SQ31); `publish` goes to the inner service as it
/// is.
#[derive(Debug, Clone)]
pub struct Capped<T> {
    inner: T,
    allow_loopback: bool,
}

impl<T> Capped<T> {
    /// `allow_loopback` as `IrohConfig::allow_loopback`.
    pub fn new(inner: T, allow_loopback: bool) -> Capped<T> {
        Capped {
            inner,
            allow_loopback,
        }
    }
}

type Results = Pin<Box<dyn futures::Stream<Item = Result<Item, LookupError>> + Send + 'static>>;

impl<T: AddressLookup> AddressLookup for Capped<T> {
    fn publish(&self, data: &EndpointData) {
        self.inner.publish(data);
    }

    fn resolve(&self, endpoint_id: EndpointId) -> Option<Results> {
        let allow_loopback = self.allow_loopback;
        let results = self.inner.resolve(endpoint_id)?;
        Some(Box::pin(
            results.map(move |r| r.map(|item| cap_item(item, allow_loopback))),
        ))
    }
}

/// A lookup builder whose service is built inside [`Capped`].
#[derive(Debug)]
pub struct CappedBuilder<B> {
    inner: B,
    allow_loopback: bool,
}

impl<B> CappedBuilder<B> {
    /// `allow_loopback` as `IrohConfig::allow_loopback`.
    pub fn new(inner: B, allow_loopback: bool) -> CappedBuilder<B> {
        CappedBuilder {
            inner,
            allow_loopback,
        }
    }
}

impl<B: AddressLookupBuilder> AddressLookupBuilder for CappedBuilder<B> {
    fn into_address_lookup(
        self,
        endpoint: &Endpoint,
    ) -> Result<impl AddressLookup, AddressLookupBuilderError> {
        Ok(Capped::new(
            self.inner.into_address_lookup(endpoint)?,
            self.allow_loopback,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::str::FromStr;

    use futures::StreamExt;
    use iroh::address_lookup::{AddressLookup, EndpointData, EndpointInfo, MemoryLookup, UserData};
    use iroh::{RelayUrl, TransportAddr};
    use iroh_mdns_address_lookup::DiscoveryEvent;
    use p2pass_core::{PeerId, Topic, TransportEvent};

    use super::*;

    fn topic(first: [u8; 4]) -> Topic {
        let mut t = [0x5a; 32];
        t[..4].copy_from_slice(&first);
        Topic(t)
    }

    #[test]
    fn user_data_fits_and_truncates() {
        assert_eq!(user_data_of(&[]), None, "no topic: no user data");
        let one = user_data_of(&[topic([0xab, 0xcd, 0x01, 0x23])]).unwrap();
        assert_eq!(one.as_ref(), "t=abcd0123");

        // 30 topics, given in descending tag order: the 27 lowest tags, ascending.
        let topics: Vec<Topic> = (0..30u8).rev().map(|i| topic([i, 0, 0, 0xff])).collect();
        let data = user_data_of(&topics).unwrap();
        assert!(
            data.as_ref().len() <= UserData::MAX_LENGTH,
            "{}",
            data.as_ref().len()
        );
        assert_eq!(data.as_ref().len(), 2 + 27 * 8 + 26);
        assert!(UserData::from_str(data.as_ref()).is_ok());
        let tags: Vec<&str> = data
            .as_ref()
            .strip_prefix("t=")
            .unwrap()
            .split(',')
            .collect();
        let want: Vec<String> = (0..27u8).map(|i| format!("{i:02x}0000ff")).collect();
        assert_eq!(tags, want);
        assert_eq!(MAX_TAGS, 27);
        // A topic given twice, or two topics with one tag, give one tag.
        let twice = user_data_of(&[topic([1, 2, 3, 4]), topic([1, 2, 3, 4])]).unwrap();
        assert_eq!(twice.as_ref(), "t=01020304");
    }

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> TransportAddr {
        TransportAddr::Ip(SocketAddr::from(([a, b, c, d], port)))
    }

    fn v6(text: &str, port: u16) -> TransportAddr {
        TransportAddr::Ip(SocketAddr::new(text.parse().unwrap(), port))
    }

    fn relay(text: &str) -> TransportAddr {
        TransportAddr::Relay(RelayUrl::from_str(text).unwrap())
    }

    #[tokio::test]
    async fn discovery_results_are_capped() {
        let id = iroh::SecretKey::generate().public();
        let relays = vec![
            relay("http://plain.example.org./"),
            relay("https://r1.example.org./"),
            relay("https://r2.example.org./"),
            relay("https://r3.example.org./"),
            relay("https://r4.example.org./"),
        ];
        let ips = vec![
            v4(169, 254, 0, 1, 1),
            v6("fe80::1", 2),
            v6("fd00::1", 3),
            v4(192, 168, 1, 1, 4),
            v4(81, 2, 3, 1, 5),
            v6("2a01:4f8::1", 6),
            v4(192, 168, 1, 2, 7),
            v4(81, 2, 3, 2, 8),
            v6("2a01:4f8::2", 9),
            v4(10, 0, 0, 1, 10),
            v4(81, 2, 3, 3, 11),
            v4(127, 0, 0, 1, 12),
            v4(169, 254, 0, 2, 13),
            v6("2a01:4f8::3", 14),
            v6("fd00::2", 15),
            v4(172, 16, 0, 1, 16),
            v4(81, 2, 3, 4, 17),
            v6("fe80::2", 18),
            v4(100, 64, 0, 1, 19),
            v4(81, 2, 3, 5, 20),
        ];
        assert_eq!(ips.len(), 20);
        let user_data = UserData::from_str("t=abcd0123").unwrap();
        let data = EndpointData::new(relays.into_iter().chain(ips).collect())
            .with_user_data(user_data.clone());
        let memory = MemoryLookup::with_provenance("test-lookup");
        memory.add_endpoint_info(EndpointInfo::from_parts(id, data));

        let items: Vec<_> = Capped::new(memory, false)
            .resolve(id)
            .expect("the memory lookup knows the id")
            .collect()
            .await;
        assert_eq!(items.len(), 1);
        let item = items.into_iter().next().unwrap().unwrap();
        assert_eq!(item.endpoint_id(), id);
        let want = vec![
            relay("https://r1.example.org./"),
            relay("https://r2.example.org./"),
            v4(81, 2, 3, 1, 5),
            v4(81, 2, 3, 2, 8),
            v4(81, 2, 3, 3, 11),
            v4(81, 2, 3, 4, 17),
            v4(81, 2, 3, 5, 20),
            v4(192, 168, 1, 1, 4),
            v4(192, 168, 1, 2, 7),
            v4(10, 0, 0, 1, 10),
        ];
        assert_eq!(item.addrs().cloned().collect::<Vec<_>>(), want);
        assert_eq!(item.user_data(), Some(user_data));
        assert_eq!(item.provenance(), "test-lookup");
        assert!(item.last_updated().is_some(), "kept from the inner item");

        // An unknown id: the inner lookup has nothing, and so has the wrapper.
        let other = iroh::SecretKey::generate().public();
        assert!(
            Capped::new(MemoryLookup::new(), false)
                .resolve(other)
                .is_none()
        );
    }

    /// Review (fix round 1): a LAN host can announce any number of fresh ids; `Seen` keeps at
    /// most `MAX_SEEN` and ignores new ones above that, while the known ones still report.
    #[test]
    fn seen_is_capped() {
        let joined = [topic([0xab, 0xcd, 0x01, 0x23])];
        let mut seen = Seen::default();
        let ids: Vec<iroh::EndpointId> = (0..MAX_SEEN)
            .map(|_| iroh::SecretKey::generate().public())
            .collect();
        for id in &ids {
            assert!(on_mdns(&mut seen, &joined, discovered(*id, 1, None)).is_some());
        }
        assert_eq!(seen.0.len(), MAX_SEEN);
        let late = iroh::SecretKey::generate().public();
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(late, 1, None)),
            None,
            "full: a new id is ignored"
        );
        assert_eq!(seen.0.len(), MAX_SEEN);
        assert!(!seen.0.contains_key(&PeerId(*late.as_bytes())));
        // A known peer's topic change still reports.
        assert_eq!(
            on_mdns(
                &mut seen,
                &joined,
                discovered(ids[0], 1, Some("t=abcd0123"))
            ),
            Some(TransportEvent::PeerSeen {
                peer: PeerId(*ids[0].as_bytes()),
                topic: Some(joined[0])
            })
        );
        // An expiry frees a place.
        on_mdns(
            &mut seen,
            &joined,
            DiscoveryEvent::Expired {
                endpoint_id: ids[1],
            },
        );
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(late, 1, None)),
            Some(TransportEvent::PeerSeen {
                peer: PeerId(*late.as_bytes()),
                topic: None
            })
        );
        assert_eq!(seen.0.len(), MAX_SEEN);
    }

    /// p2pass announces and looks for `_p2pass._udp.local`, not iroh's `irohv1`.
    #[test]
    fn mdns_uses_the_p2pass_service_name() {
        let shown = format!("{:?}", mdns_builder());
        assert!(shown.contains("service_name: \"p2pass\""), "{shown}");
        assert!(shown.contains("advertise: true"), "{shown}");
    }

    /// `CappedBuilder` wraps the service it builds: a lookup through the endpoint's own
    /// registry (what a dial by id uses) gives the capped list.
    #[tokio::test]
    async fn capped_builder_caps_the_built_service() {
        let id = iroh::SecretKey::generate().public();
        let ips: Vec<TransportAddr> = (1..=20u8).map(|i| v4(81, 2, 3, i, 1000)).collect();
        let relays: Vec<TransportAddr> = (1..=5)
            .map(|i| relay(&format!("https://r{i}.example.org./")))
            .collect();
        let memory = MemoryLookup::with_provenance("test-lookup");
        memory.add_endpoint_info(EndpointInfo::from_parts(
            id,
            EndpointData::new(ips.iter().chain(&relays).cloned().collect()),
        ));
        let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .relay_mode(iroh::RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .address_lookup(CappedBuilder::new(memory, false))
            .bind()
            .await
            .unwrap();
        let found: Vec<TransportAddr> = endpoint
            .address_lookup()
            .unwrap()
            .resolve(id)
            .filter_map(|r| async move { r.ok().and_then(Result::ok) })
            .flat_map(|item| futures::stream::iter(item.addrs().cloned().collect::<Vec<_>>()))
            .collect()
            .await;
        let want: Vec<TransportAddr> = relays[..2].iter().chain(&ips[..8]).cloned().collect();
        assert_eq!(found, want);
        endpoint.close().await;
    }

    fn discovered(id: iroh::EndpointId, port: u16, user_data: Option<&str>) -> DiscoveryEvent {
        let mut data = EndpointData::new(vec![v4(192, 168, 1, 9, port)]);
        data.set_user_data(user_data.map(|u| UserData::from_str(u).unwrap()));
        DiscoveryEvent::Discovered {
            endpoint_info: EndpointInfo::from_parts(id, data),
            last_updated: None,
        }
    }

    #[test]
    fn peer_seen_only_when_newly_seen() {
        let (p, q, r) = (
            iroh::SecretKey::generate().public(),
            iroh::SecretKey::generate().public(),
            iroh::SecretKey::generate().public(),
        );
        let (pp, pq, pr) = (
            PeerId(*p.as_bytes()),
            PeerId(*q.as_bytes()),
            PeerId(*r.as_bytes()),
        );
        let t = topic([0xab, 0xcd, 0x01, 0x23]);
        let t2 = topic([0x00, 0x00, 0x00, 0x07]);
        let not_joined = topic([0xee, 0xee, 0xee, 0xee]);
        let joined = [t, t2];
        let mut seen = Seen::default();
        let seen_p = Some(TransportEvent::PeerSeen {
            peer: pp,
            topic: Some(t),
        });

        let tagged = Some("t=11111111,abcd0123");
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(p, 1, tagged)),
            seen_p
        );
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(p, 1, tagged)),
            None,
            "a refresh"
        );
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(p, 2, tagged)),
            None,
            "other addresses, same topic"
        );
        assert_eq!(
            on_mdns(
                &mut seen,
                &joined,
                DiscoveryEvent::Expired { endpoint_id: p }
            ),
            None
        );
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(p, 2, tagged)),
            seen_p,
            "seen again after it expired"
        );

        // No tag, a tag of a topic this side has not joined, garbage: seen, without a topic.
        let seen_q = |topic| Some(TransportEvent::PeerSeen { peer: pq, topic });
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(q, 1, None)),
            seen_q(None)
        );
        let other = format!("t={}", &not_joined.to_hex()[..8]);
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(q, 1, Some(&other))),
            None
        );
        // The matching topic changes: seen again, with the topic.
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(q, 1, Some("t=00000007"))),
            seen_q(Some(t2))
        );
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(q, 1, None)),
            seen_q(None),
            "the topic went away"
        );
        let garbage = Some("t=,zz,abcd012,ABCD0123,abcd01234");
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(r, 1, garbage)),
            Some(TransportEvent::PeerSeen {
                peer: pr,
                topic: None
            })
        );
        // Two joined topics in the peer's tags: the one with the lowest tag, every time.
        let both = Some("t=00000007,abcd0123");
        let s = |topic| Some(TransportEvent::PeerSeen { peer: pr, topic });
        assert_eq!(
            on_mdns(&mut seen, &joined, discovered(r, 2, both)),
            s(Some(t2))
        );
        assert_eq!(on_mdns(&mut seen, &[t2, t], discovered(r, 3, both)), None);
        // An expiry of a peer never seen changes nothing.
        let unseen = iroh::SecretKey::generate().public();
        assert_eq!(
            on_mdns(
                &mut seen,
                &joined,
                DiscoveryEvent::Expired {
                    endpoint_id: unseen
                }
            ),
            None
        );
    }
}
