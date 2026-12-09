//! Hybrid logical clock (HLC).
//!
//! Every op carries an [`Hlc`]. HLCs give a total order that respects
//! causality (an edit made after seeing another edit always sorts after it)
//! while staying close to wall-clock time, so "last writer wins" matches what
//! people expect even with mildly skewed device clocks.
//!
//! The clock never reads the system time itself: callers pass the physical
//! time in. That keeps the core deterministic and lets the simulator inject
//! clock skew.
//!
//! Reference: Kulkarni et al., "Logical Physical Clocks and Consistent
//! Snapshots in Globally Distributed Databases" (2014).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

/// A device's identity. Random, never derived from hardware.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeviceId(pub Uuid);

impl DeviceId {
    /// Builds a v4 UUID from 16 random bytes supplied by the caller.
    pub fn from_random_bytes(bytes: [u8; 16]) -> Self {
        Self(uuid::Builder::from_random_bytes(bytes).into_uuid())
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({})", &self.0.simple().to_string()[..8])
    }
}

/// A hybrid logical clock timestamp.
///
/// Ordering is lexicographic on `(wall_ms, counter, device)`, which is a
/// total order: two ops from different devices never compare equal.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Hlc {
    /// Milliseconds since the Unix epoch (logical; may run slightly ahead of
    /// the physical clock).
    pub wall_ms: u64,
    /// Tie-breaker for events within the same millisecond.
    pub counter: u32,
    /// The device that produced this timestamp.
    pub device: DeviceId,
}

impl Hlc {
    /// The smallest timestamp for a device. Useful as an initial value.
    pub const fn zero(device: DeviceId) -> Self {
        Self {
            wall_ms: 0,
            counter: 0,
            device,
        }
    }
}

impl fmt::Debug for Hlc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Hlc({}.{}@{:?})",
            self.wall_ms, self.counter, self.device
        )
    }
}

/// Errors from [`HlcClock::observe`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HlcError {
    /// The remote timestamp is further ahead of our physical clock than
    /// [`HlcClock::max_drift_ms`] allows. The op itself can still be applied;
    /// we just refuse to drag our clock into the future.
    #[error("remote clock is {ahead_ms} ms ahead of local time (limit {limit_ms} ms)")]
    ClockDrift {
        /// How far the remote timestamp is ahead of local physical time, in ms.
        ahead_ms: u64,
        /// The clock's drift limit in ms.
        limit_ms: u64,
    },
}

/// Default limit on how far a remote timestamp may pull our clock ahead.
pub const DEFAULT_MAX_DRIFT_MS: u64 = 24 * 60 * 60 * 1000;

/// A device-local hybrid logical clock.
#[derive(Debug, Clone)]
pub struct HlcClock {
    last: Hlc,
    max_drift_ms: u64,
}

impl HlcClock {
    /// A fresh clock for `device`, starting at [`Hlc::zero`] with the
    /// default drift limit ([`DEFAULT_MAX_DRIFT_MS`]).
    pub fn new(device: DeviceId) -> Self {
        Self {
            last: Hlc::zero(device),
            max_drift_ms: DEFAULT_MAX_DRIFT_MS,
        }
    }

    /// Restores a clock from the last timestamp it issued or observed
    /// (e.g. after an app restart).
    pub fn resume(last: Hlc) -> Self {
        Self {
            last,
            max_drift_ms: DEFAULT_MAX_DRIFT_MS,
        }
    }

    /// Sets how far ahead of local physical time (in ms) an observed remote
    /// timestamp may be before [`HlcClock::observe`] refuses it.
    pub fn with_max_drift_ms(mut self, max_drift_ms: u64) -> Self {
        self.max_drift_ms = max_drift_ms;
        self
    }

    /// The device this clock issues timestamps for.
    pub fn device(&self) -> DeviceId {
        self.last.device
    }

    /// The drift limit in ms (see [`HlcClock::with_max_drift_ms`]).
    pub fn max_drift_ms(&self) -> u64 {
        self.max_drift_ms
    }

    /// The last timestamp issued or observed.
    pub fn last(&self) -> Hlc {
        self.last
    }

    /// Issues a timestamp for a local event. Strictly greater than every
    /// timestamp this clock has issued or observed.
    pub fn now(&mut self, physical_ms: u64) -> Hlc {
        let wall = self.last.wall_ms.max(physical_ms);
        let counter = if wall == self.last.wall_ms {
            self.last.counter.checked_add(1)
        } else {
            Some(0)
        };
        self.last = match counter {
            Some(counter) => Hlc {
                wall_ms: wall,
                counter,
                device: self.device(),
            },
            // Counter exhausted within one millisecond: borrow the next one.
            None => Hlc {
                wall_ms: wall + 1,
                counter: 0,
                device: self.device(),
            },
        };
        self.last
    }

    /// Merges a timestamp received from another device, so that later local
    /// events sort after it.
    pub fn observe(&mut self, remote: Hlc, physical_ms: u64) -> Result<(), HlcError> {
        let limit = physical_ms.saturating_add(self.max_drift_ms);
        if remote.wall_ms > limit {
            return Err(HlcError::ClockDrift {
                ahead_ms: remote.wall_ms - physical_ms,
                limit_ms: self.max_drift_ms,
            });
        }
        // Remember the larger of (wall, counter). The next `now()` then issues
        // something strictly greater, regardless of device ids.
        if (remote.wall_ms, remote.counter) > (self.last.wall_ms, self.last.counter) {
            self.last = Hlc {
                wall_ms: remote.wall_ms,
                counter: remote.counter,
                device: self.device(),
            };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn dev(n: u8) -> DeviceId {
        DeviceId::from_random_bytes([n; 16])
    }

    #[test]
    fn now_is_strictly_monotonic_even_if_physical_clock_goes_back() {
        let mut c = HlcClock::new(dev(1));
        let a = c.now(1_000);
        let b = c.now(500);
        let d = c.now(1_000);
        assert!(a < b && b < d);
    }

    #[test]
    fn observe_pulls_clock_forward() {
        let mut a = HlcClock::new(dev(1));
        let mut b = HlcClock::new(dev(2));
        let ta = a.now(10_000); // a's clock runs fast
        b.observe(ta, 1_000).unwrap();
        let tb = b.now(1_000);
        assert!(tb > ta, "an edit made after seeing ta must sort after it");
    }

    #[test]
    fn observe_rejects_far_future() {
        let mut c = HlcClock::new(dev(1)).with_max_drift_ms(1_000);
        let remote = Hlc {
            wall_ms: 5_000,
            counter: 0,
            device: dev(2),
        };
        assert!(matches!(
            c.observe(remote, 1_000),
            Err(HlcError::ClockDrift { .. })
        ));
        assert_eq!(c.last(), Hlc::zero(dev(1)), "clock unchanged on rejection");
    }

    #[test]
    fn counter_overflow_borrows_next_millisecond() {
        let mut c = HlcClock::resume(Hlc {
            wall_ms: 7,
            counter: u32::MAX,
            device: dev(1),
        });
        let t = c.now(7);
        assert_eq!((t.wall_ms, t.counter), (8, 0));
    }

    proptest! {
        /// Any interleaving of local events and observed remote events yields
        /// strictly increasing local timestamps, each greater than everything
        /// observed before it.
        #[test]
        fn causality_holds(events in prop::collection::vec(
            (any::<bool>(), 0u64..100_000, 0u64..100_000, 0u32..5), 1..200)
        ) {
            let mut c = HlcClock::new(dev(1));
            let mut max_seen: Option<Hlc> = None;
            let mut last_issued: Option<Hlc> = None;
            for (local, phys, remote_wall, remote_ctr) in events {
                if local {
                    let t = c.now(phys);
                    if let Some(prev) = last_issued { prop_assert!(t > prev); }
                    if let Some(seen) = max_seen { prop_assert!(t > seen); }
                    last_issued = Some(t);
                } else {
                    let r = Hlc { wall_ms: remote_wall, counter: remote_ctr, device: dev(2) };
                    if c.observe(r, phys).is_ok() {
                        max_seen = Some(max_seen.map_or(r, |m| m.max(r)));
                    }
                }
            }
        }
    }
}
