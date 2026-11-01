//! Hybrid logical clock (§4.4, ADR 0004). Persistence is the caller's job.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Error, Result};

/// How far ahead of local `now` a record's `wall_ms` may be (§4.4): one hour.
const MAX_AHEAD_MS: u64 = 3_600_000;

/// Source of the current time in unix milliseconds.
#[derive(Clone, Debug)]
pub enum Clock {
    /// The operating system clock.
    System,
    /// A clock the caller sets by hand (tests).
    Manual(Arc<AtomicU64>),
}

impl Clock {
    /// A manual clock at `ms`, and the handle that changes it.
    pub fn manual(ms: u64) -> (Clock, Arc<AtomicU64>) {
        let handle = Arc::new(AtomicU64::new(ms));
        (Clock::Manual(Arc::clone(&handle)), handle)
    }

    /// Current unix time in milliseconds. A system clock before the epoch reads 0.
    pub fn now_ms(&self) -> u64 {
        match self {
            Clock::System => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            Clock::Manual(ms) => ms.load(Ordering::SeqCst),
        }
    }
}

/// A hybrid logical timestamp. The derived order is `(wall_ms, counter)`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, Default)]
pub struct Hlc {
    pub wall_ms: u64,
    pub counter: u32,
}

// Encoded as the CBOR array `[wall_ms, counter]`, not as a map.
impl Serialize for Hlc {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        (self.wall_ms, self.counter).serialize(s)
    }
}

impl<'de> Deserialize<'de> for Hlc {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct HlcVisitor;

        impl<'de> Visitor<'de> for HlcVisitor {
            type Value = Hlc;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 2-element array [wall_ms, counter]")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Hlc, A::Error> {
                let wall_ms = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let counter = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(3, &self));
                }
                Ok(Hlc { wall_ms, counter })
            }
        }

        d.deserialize_tuple(2, HlcVisitor)
    }
}

/// The device clock state: the last timestamp issued or observed.
#[derive(Clone, Debug)]
pub struct HlcState {
    last: Hlc,
}

impl HlcState {
    /// Start from the last persisted timestamp.
    pub fn new(last: Hlc) -> Self {
        Self { last }
    }

    pub fn last(&self) -> Hlc {
        self.last
    }

    /// The stamp `stamp(now)` would issue, without changing the state.
    pub fn peek(&self, now: u64) -> Result<Hlc> {
        let wall_ms = now.max(self.last.wall_ms);
        let counter = if wall_ms == self.last.wall_ms {
            self.last
                .counter
                .checked_add(1)
                .ok_or(Error::ClockCounterOverflow)?
        } else {
            0
        };
        Ok(Hlc { wall_ms, counter })
    }

    /// Stamp a local write. State is unchanged if this returns an error.
    pub fn stamp(&mut self, now: u64) -> Result<Hlc> {
        self.last = self.peek(now)?;
        Ok(self.last)
    }

    /// Merge the timestamp of a received record. A record more than one hour
    /// ahead of `now` is rejected and the state is unchanged.
    pub fn observe(&mut self, h: Hlc, now: u64) -> Result<()> {
        Self::check_not_ahead(h, now)?;
        if h.wall_ms > self.last.wall_ms {
            self.last = h;
        } else if h.wall_ms == self.last.wall_ms {
            self.last.counter = self.last.counter.max(h.counter);
        }
        Ok(())
    }

    /// Reject a record more than one hour ahead of local `now`.
    pub fn check_not_ahead(h: Hlc, now: u64) -> Result<()> {
        if h.wall_ms > now.saturating_add(MAX_AHEAD_MS) {
            Err(Error::ClockTooFarAhead)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use crate::codec::{from_canonical, to_canonical};

    #[test]
    fn peek_is_the_next_stamp_and_changes_nothing() {
        let mut s = HlcState::new(Hlc {
            wall_ms: 100,
            counter: 5,
        });
        for now in [50, 100, 200] {
            let peeked = s.peek(now).unwrap();
            assert_eq!(
                s.last(),
                Hlc {
                    wall_ms: 100,
                    counter: 5
                }
            );
            assert_eq!(s.clone().stamp(now).unwrap(), peeked);
        }
        s.last.counter = u32::MAX;
        assert!(matches!(s.peek(100), Err(Error::ClockCounterOverflow)));
        assert_eq!(s.last.counter, u32::MAX);
    }

    #[test]
    fn stamp_rules() {
        let mut s = HlcState::new(Hlc {
            wall_ms: 100,
            counter: 5,
        });
        assert_eq!(
            s.stamp(100).unwrap(),
            Hlc {
                wall_ms: 100,
                counter: 6
            }
        );
        assert_eq!(
            s.stamp(90).unwrap(),
            Hlc {
                wall_ms: 100,
                counter: 7
            }
        ); // wall = max(now, last.wall)
        assert_eq!(
            s.stamp(200).unwrap(),
            Hlc {
                wall_ms: 200,
                counter: 0
            }
        );
    }

    #[test]
    fn observe_rules() {
        let mut s = HlcState::new(Hlc {
            wall_ms: 100,
            counter: 1,
        });
        s.observe(
            Hlc {
                wall_ms: 100,
                counter: 9,
            },
            100,
        )
        .unwrap();
        assert_eq!(
            s.last(),
            Hlc {
                wall_ms: 100,
                counter: 9
            }
        );
        s.observe(
            Hlc {
                wall_ms: 150,
                counter: 2,
            },
            100,
        )
        .unwrap();
        assert_eq!(
            s.last(),
            Hlc {
                wall_ms: 150,
                counter: 2
            }
        );
        s.observe(
            Hlc {
                wall_ms: 120,
                counter: 99,
            },
            100,
        )
        .unwrap();
        assert_eq!(
            s.last(),
            Hlc {
                wall_ms: 150,
                counter: 2
            }
        );
    }

    #[test]
    fn observe_rejects_too_far_ahead_and_keeps_state() {
        let last = Hlc {
            wall_ms: 100,
            counter: 1,
        };
        let mut s = HlcState::new(last);
        let far = Hlc {
            wall_ms: 3_600_001,
            counter: 0,
        };
        assert!(matches!(s.observe(far, 0), Err(Error::ClockTooFarAhead)));
        assert_eq!(s.last(), last);
        // Exactly at the bound is accepted.
        let edge = Hlc {
            wall_ms: 3_600_000,
            counter: 0,
        };
        s.observe(edge, 0).unwrap();
        assert_eq!(s.last(), edge);
    }

    #[test]
    fn drift_bound_is_exactly_one_hour() {
        assert!(
            HlcState::check_not_ahead(
                Hlc {
                    wall_ms: 3_600_000,
                    counter: 0
                },
                0
            )
            .is_ok()
        );
        assert!(matches!(
            HlcState::check_not_ahead(
                Hlc {
                    wall_ms: 3_600_001,
                    counter: 0
                },
                0
            ),
            Err(Error::ClockTooFarAhead)
        ));
    }

    #[test]
    fn drift_bound_saturates_near_u64_max() {
        let h = Hlc {
            wall_ms: u64::MAX,
            counter: 0,
        };
        assert!(HlcState::check_not_ahead(h, u64::MAX - 5).is_ok());
    }

    #[test]
    fn counter_overflow_is_error() {
        let mut s = HlcState::new(Hlc {
            wall_ms: 100,
            counter: u32::MAX,
        });
        assert!(matches!(s.stamp(100), Err(Error::ClockCounterOverflow)));
    }

    #[test]
    fn counter_overflow_leaves_state_unchanged() {
        let last = Hlc {
            wall_ms: 100,
            counter: u32::MAX,
        };
        let mut s = HlcState::new(last);
        assert!(s.stamp(100).is_err());
        assert_eq!(s.last(), last);
        // A later wall time resets the counter and succeeds.
        assert_eq!(
            s.stamp(101).unwrap(),
            Hlc {
                wall_ms: 101,
                counter: 0
            }
        );
    }

    #[test]
    fn restart_with_clock_moved_back_stays_monotonic() {
        let mut s = HlcState::new(Hlc {
            wall_ms: 0,
            counter: 0,
        });
        let a = s.stamp(10_000_000).unwrap();
        let mut restarted = HlcState::new(s.last()); // what Store reloads
        let b = restarted.stamp(10_000_000 - 3_600_000).unwrap();
        assert!(b > a);
    }

    #[test]
    fn order_is_wall_then_counter() {
        let a = Hlc {
            wall_ms: 1,
            counter: 9,
        };
        let b = Hlc {
            wall_ms: 2,
            counter: 0,
        };
        let c = Hlc {
            wall_ms: 2,
            counter: 1,
        };
        assert!(a < b && b < c);
        assert_eq!(
            Hlc::default(),
            Hlc {
                wall_ms: 0,
                counter: 0
            }
        );
    }

    #[test]
    fn serializes_as_two_element_array() {
        let h = Hlc {
            wall_ms: 1_700_000_000_000,
            counter: 3,
        };
        let bytes = to_canonical(&h).unwrap();
        assert_eq!(bytes[0], 0x82); // CBOR array of 2
        assert_eq!(from_canonical::<Hlc>(&bytes).unwrap(), h);
        let tuple: (u64, u32) = from_canonical(&bytes).unwrap();
        assert_eq!(tuple, (1_700_000_000_000, 3));
    }

    #[test]
    fn deserialize_rejects_wrong_array_length() {
        let short = to_canonical(&(1u64,)).unwrap();
        assert!(from_canonical::<Hlc>(&short).is_err());
        let long = to_canonical(&(1u64, 2u32, 3u32)).unwrap();
        assert!(from_canonical::<Hlc>(&long).is_err());
    }

    #[test]
    fn manual_clock_reads_and_follows_the_handle() {
        let (clock, handle) = Clock::manual(42);
        assert_eq!(clock.now_ms(), 42);
        handle.store(99, Ordering::SeqCst);
        assert_eq!(clock.clone().now_ms(), 99);
    }

    #[test]
    fn system_clock_is_after_2024() {
        assert!(Clock::System.now_ms() > 1_700_000_000_000);
    }
}
