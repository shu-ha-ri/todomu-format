//! Fractional indexing.
//!
//! An item's position is a [`FractionalIndex`]: a base-62 string read as a
//! fraction in (0, 1). To move an item between two neighbours we generate a
//! key that sorts strictly between theirs, so a reorder is a single field
//! write and concurrent reorders never conflict.
//!
//! Two devices inserting at the same spot at the same time could pick the
//! same key. [`FractionalIndex::between_jittered`] makes that unlikely, and
//! the model breaks any remaining tie by item id, so the order is always a
//! strict total order (see `docs/adr/0001-conflict-model.md`).
//!
//! Algorithm after David Greenspan, "Implementing Fractional Indexing" (2020).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::fmt;

/// Base-62 digits in ASCII order, so byte-wise string comparison is numeric
/// comparison.
const DIGITS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const BASE: u8 = 62;

fn digit_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'Z' => Some(c - b'A' + 10),
        b'a'..=b'z' => Some(c - b'a' + 36),
        _ => None,
    }
}

/// A position key. Valid keys are non-empty, use only base-62 digits and do
/// not end in `'0'` (so every key has exactly one spelling).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FractionalIndex(String);

/// Errors from parsing or generating keys.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OrderingError {
    /// The string is not a valid key (empty, longer than [`MAX_KEY_LEN`],
    /// ends in `'0'` or has a non-base-62 character). Carries the input.
    #[error("invalid fractional index {0:?}")]
    Invalid(String),
    /// [`FractionalIndex::between`] was given a lower bound that does not
    /// sort before the upper bound.
    #[error("lower bound {lower:?} is not below upper bound {upper:?}")]
    BoundsNotOrdered {
        /// The lower key; empty when there was no lower bound.
        lower: String,
        /// The upper key.
        upper: String,
    },
    /// No key of at most [`MAX_KEY_LEN`] digits fits between the bounds
    /// (many inserts at one spot). The list needs rebalancing.
    #[error("no room for a key between the bounds")]
    TooLong,
}

/// Longest valid key. Real keys stay far shorter; the cap stops a hostile
/// peer from planting huge keys that every device must process.
pub const MAX_KEY_LEN: usize = 512;

impl FractionalIndex {
    /// Parses and validates a key.
    pub fn parse(s: &str) -> Result<Self, OrderingError> {
        let valid = !s.is_empty()
            && s.len() <= MAX_KEY_LEN
            && !s.ends_with('0')
            && s.bytes().all(|c| digit_value(c).is_some());
        if valid {
            Ok(Self(s.to_owned()))
        } else {
            Err(OrderingError::Invalid(s.to_owned()))
        }
    }

    /// The key as a string of base-62 digits.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A key for the first item in an empty collection.
    pub fn first() -> Self {
        Self::between(None, None).expect("unbounded is always valid")
    }

    /// A key strictly between `lower` and `upper`. `None` means "no
    /// neighbour on that side". Deterministic: the same inputs always give the
    /// same key.
    pub fn between(lower: Option<&Self>, upper: Option<&Self>) -> Result<Self, OrderingError> {
        let a = lower.map_or(&[][..], |k| k.0.as_bytes());
        let b = upper.map(|k| k.0.as_bytes());
        if let Some(b) = b {
            if a >= b {
                return Err(OrderingError::BoundsNotOrdered {
                    lower: lower.map(|k| k.0.clone()).unwrap_or_default(),
                    upper: String::from_utf8_lossy(b).into_owned(),
                });
            }
        }
        let key = match (lower, b) {
            // Appending is the common case (new tasks go to the bottom), so
            // step forward instead of halving: keys grow by one digit per ~61
            // appends rather than one digit per ~6.
            (Some(_), None) => increment(a),
            (None, Some(b)) => decrement(b).unwrap_or_else(|| midpoint(a, Some(b))),
            _ => midpoint(a, b),
        };
        if key.len() > MAX_KEY_LEN {
            return Err(OrderingError::TooLong);
        }
        Ok(Self(
            String::from_utf8(key).expect("base-62 digits are ASCII"),
        ))
    }

    /// Like [`between`](Self::between), but steers the key using `entropy`
    /// so two devices inserting at the same spot almost never collide. Each
    /// bit of entropy halves the interval, so 16 bits give a 1 in 65,536
    /// chance of a tie (which the model then breaks by id).
    pub fn between_jittered(
        lower: Option<&Self>,
        upper: Option<&Self>,
        entropy: u16,
    ) -> Result<Self, OrderingError> {
        // At an open end, jitter inside the next one-step slot rather than
        // right next to the neighbour, so repeated appends keep moving
        // forward and keys stay short.
        let (mut lo, mut hi) = match (lower, upper) {
            (Some(l), Some(u)) => (l.clone(), u.clone()),
            (Some(l), None) => {
                let lo = Self::between(Some(l), None)?;
                let hi = Self::between(Some(&lo), None)?;
                (lo, hi)
            }
            (None, Some(u)) => {
                let hi = Self::between(None, Some(u))?;
                (Self::between(None, Some(&hi))?, hi)
            }
            (None, None) => {
                let hi = Self::first();
                (Self::between(None, Some(&hi))?, hi)
            }
        };
        let mut mid = Self::between(Some(&lo), Some(&hi))?;
        for bit in 0..16 {
            if entropy & (1 << bit) == 0 {
                hi = mid;
            } else {
                lo = mid;
            }
            mid = Self::between(Some(&lo), Some(&hi))?;
        }
        Ok(mid)
    }
}

/// The shortest key after `a` that keeps `a`'s leading run of `'z'`s:
/// bump the first digit that can be bumped and drop the rest.
fn increment(a: &[u8]) -> Vec<u8> {
    let i = a.iter().position(|&c| c != b'z').unwrap_or(a.len());
    let d = a.get(i).map_or(0, |&c| digit_value(c).expect("validated"));
    let mut out = a[..i].to_vec();
    out.push(DIGITS[usize::from(d + 1)]);
    out
}

/// A short key before `b` made by lowering its first non-zero digit, if that
/// doesn't leave a trailing zero.
fn decrement(b: &[u8]) -> Option<Vec<u8>> {
    let i = b.iter().position(|&c| c != b'0')?;
    let d = digit_value(b[i]).expect("validated");
    (d > 1).then(|| {
        let mut out = b[..i].to_vec();
        out.push(DIGITS[usize::from(d - 1)]);
        out
    })
}

/// Midpoint of two fractions written as base-62 digit strings, `a < b`.
/// `a` may be empty (zero); `b == None` means one. Iterative, so hostile
/// inputs can't exhaust the stack.
fn midpoint(a: &[u8], b: Option<&[u8]>) -> Vec<u8> {
    let digit_at = |s: &[u8], i: usize| s.get(i).map_or(0, |&c| digit_value(c).expect("validated"));
    let mut out = Vec::new();
    let (mut a, mut b) = (a, b);
    loop {
        if let Some(bb) = b {
            // Shared prefix (treating `a` as padded with zeros).
            let n = (0..bb.len())
                .take_while(|&i| digit_at(a, i) == digit_at(bb, i))
                .count();
            out.extend_from_slice(&bb[..n]);
            a = a.get(n..).unwrap_or(&[]);
            b = Some(&bb[n..]);
        }
        // The first digits now differ.
        let da = digit_at(a, 0);
        let db = b.map_or(BASE, |b| digit_at(b, 0));
        if db - da > 1 {
            out.push(DIGITS[usize::from(da + (db - da).div_ceil(2))]);
            return out;
        }
        if let Some(bb) = b.filter(|bb| bb.len() > 1) {
            // Digits are adjacent, but `b` continues: its first digit alone
            // is strictly between `a` and `b`.
            out.push(bb[0]);
            return out;
        }
        // Adjacent digits and nothing below `b` at this length: keep `a`'s
        // digit and go one level deeper.
        out.push(DIGITS[usize::from(da)]);
        a = a.get(1..).unwrap_or(&[]);
        b = None;
    }
}

impl fmt::Debug for FractionalIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FractionalIndex({:?})", self.0)
    }
}

impl fmt::Display for FractionalIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for FractionalIndex {
    type Error = OrderingError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<FractionalIndex> for String {
    fn from(k: FractionalIndex) -> Self {
        k.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn k(s: &str) -> FractionalIndex {
        FractionalIndex::parse(s).unwrap()
    }

    #[test]
    fn known_values() {
        assert_eq!(FractionalIndex::first().as_str(), "V");
        assert_eq!(
            FractionalIndex::between(Some(&k("V")), None)
                .unwrap()
                .as_str(),
            "W"
        );
        assert_eq!(
            FractionalIndex::between(Some(&k("zzk")), None)
                .unwrap()
                .as_str(),
            "zzl"
        );
        assert_eq!(
            FractionalIndex::between(Some(&k("zz")), None)
                .unwrap()
                .as_str(),
            "zz1"
        );
        assert_eq!(
            FractionalIndex::between(None, Some(&k("V")))
                .unwrap()
                .as_str(),
            "U"
        );
        assert_eq!(
            FractionalIndex::between(Some(&k("V")), Some(&k("z")))
                .unwrap()
                .as_str(),
            "k"
        );
        assert_eq!(
            FractionalIndex::between(None, Some(&k("1")))
                .unwrap()
                .as_str(),
            "0V"
        );
        assert_eq!(
            FractionalIndex::between(Some(&k("1")), Some(&k("2")))
                .unwrap()
                .as_str(),
            "1V"
        );
        assert_eq!(
            FractionalIndex::between(Some(&k("1")), Some(&k("2V")))
                .unwrap()
                .as_str(),
            "2"
        );
    }

    #[test]
    fn rejects_bad_keys_and_bounds() {
        for bad in ["", "10", "a-b", "é"] {
            assert!(FractionalIndex::parse(bad).is_err(), "{bad:?}");
        }
        assert!(FractionalIndex::between(Some(&k("b")), Some(&k("a"))).is_err());
        assert!(FractionalIndex::between(Some(&k("a")), Some(&k("a"))).is_err());
    }

    /// Repeatedly insert at random positions; the list stays strictly sorted
    /// and every key is valid.
    fn check_inserts(positions: &[(usize, u16)], jitter: bool) -> Result<(), TestCaseError> {
        let mut keys: Vec<FractionalIndex> = Vec::new();
        for &(pos, entropy) in positions {
            let i = if keys.is_empty() {
                0
            } else {
                pos % (keys.len() + 1)
            };
            let lo = i.checked_sub(1).map(|j| &keys[j]);
            let hi = keys.get(i);
            let key = if jitter {
                FractionalIndex::between_jittered(lo, hi, entropy).unwrap()
            } else {
                FractionalIndex::between(lo, hi).unwrap()
            };
            prop_assert!(FractionalIndex::parse(key.as_str()).is_ok());
            if let Some(lo) = lo {
                prop_assert!(*lo < key);
            }
            if let Some(hi) = hi {
                prop_assert!(key < *hi);
            }
            keys.insert(i, key);
        }
        prop_assert!(keys.windows(2).all(|w| w[0] < w[1]));
        Ok(())
    }

    proptest! {
        #[test]
        fn inserts_keep_strict_order(positions in prop::collection::vec((any::<usize>(), any::<u16>()), 1..300)) {
            check_inserts(&positions, false)?;
        }

        #[test]
        fn jittered_inserts_keep_strict_order(positions in prop::collection::vec((any::<usize>(), any::<u16>()), 1..150)) {
            check_inserts(&positions, true)?;
        }
    }

    #[test]
    fn hostile_keys_are_capped_and_never_recurse() {
        let long = format!("y{}", "z".repeat(MAX_KEY_LEN - 1));
        let lo = FractionalIndex::parse(&long).unwrap();
        let hi = k("z");
        // A key between needs one more digit than the cap allows.
        assert_eq!(
            FractionalIndex::between(Some(&lo), Some(&hi)),
            Err(OrderingError::TooLong)
        );
        assert!(FractionalIndex::parse(&"z".repeat(MAX_KEY_LEN + 1)).is_err());
        // Deep midpoints (well past any recursion limit) are fine internally.
        let deep_a = vec![b'z'; 200_000];
        assert_eq!(midpoint(&deep_a, None).len(), 200_001);
    }

    #[test]
    fn appending_stays_short() {
        let mut last = FractionalIndex::first();
        for _ in 0..1_000 {
            last = FractionalIndex::between(Some(&last), None).unwrap();
        }
        assert!(last.as_str().len() <= 20, "len {}", last.as_str().len());
        let mut first = FractionalIndex::first();
        for _ in 0..1_000 {
            first = FractionalIndex::between(None, Some(&first)).unwrap();
        }
        assert!(first.as_str().len() <= 40, "len {}", first.as_str().len());
        let mut last = FractionalIndex::first();
        for e in 0..1_000u16 {
            last = FractionalIndex::between_jittered(Some(&last), None, e.wrapping_mul(40503))
                .unwrap();
        }
        assert!(
            last.as_str().len() <= 40,
            "jittered len {}",
            last.as_str().len()
        );
    }
}
