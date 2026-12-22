//! Time values for the gate.
//!
//! [`Timestamp`] is milliseconds since the Unix epoch (UTC). The
//! gate never reads a clock: `now` is an input, supplied by the
//! caller, so a decision is a pure function of its arguments.
//! Millisecond resolution exists because the machine RoE carries a
//! minimum inter-request delay in milliseconds; window arithmetic
//! uses the same unit throughout.

use serde::{Deserialize, Serialize};

/// Milliseconds since the Unix epoch (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(pub i64);

impl Timestamp {
    /// The epoch itself; also the genesis timestamp of a fresh log.
    pub const ZERO: Timestamp = Timestamp(0);

    pub const fn from_unix_millis(millis: i64) -> Timestamp {
        Timestamp(millis)
    }

    pub const fn from_unix_seconds(seconds: i64) -> Timestamp {
        Timestamp(seconds * 1_000)
    }

    pub const fn unix_millis(self) -> i64 {
        self.0
    }

    /// `self + millis`, saturating at the representable bounds so
    /// arithmetic on adversarial inputs cannot overflow.
    pub fn add_millis(self, millis: i64) -> Timestamp {
        Timestamp(self.0.saturating_add(millis))
    }

    /// Milliseconds from `earlier` to `self`; negative if `self`
    /// precedes `earlier`. Saturating.
    pub fn millis_since(self, earlier: Timestamp) -> i64 {
        self.0.saturating_sub(earlier.0)
    }
}

impl std::fmt::Display for Timestamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A half-open time window: `start <= t < end`.
///
/// Half-open bounds make adjacent windows compose without overlap
/// or gaps, and make "resume at" arithmetic exact: the resume time
/// for a window refusal is the window's `start`, and for a blackout
/// refusal it is the blackout's `end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub start: Timestamp,
    pub end: Timestamp,
}

impl Window {
    pub const fn new(start: Timestamp, end: Timestamp) -> Window {
        Window { start, end }
    }

    /// A window is well-formed iff it is non-empty.
    pub fn is_valid(&self) -> bool {
        self.start < self.end
    }

    pub fn contains(&self, t: Timestamp) -> bool {
        self.start <= t && t < self.end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_is_half_open() {
        let w = Window::new(
            Timestamp::from_unix_seconds(100),
            Timestamp::from_unix_seconds(200),
        );
        assert!(w.contains(Timestamp::from_unix_seconds(100)));
        assert!(w.contains(Timestamp::from_unix_seconds(199)));
        assert!(!w.contains(Timestamp::from_unix_seconds(200)));
        assert!(!w.contains(Timestamp::from_unix_seconds(99)));
    }

    #[test]
    fn empty_or_inverted_window_is_invalid() {
        assert!(!Window::new(Timestamp(5), Timestamp(5)).is_valid());
        assert!(!Window::new(Timestamp(6), Timestamp(5)).is_valid());
        assert!(Window::new(Timestamp(5), Timestamp(6)).is_valid());
    }

    #[test]
    fn arithmetic_saturates() {
        assert_eq!(Timestamp(i64::MAX).add_millis(1), Timestamp(i64::MAX));
        assert_eq!(
            Timestamp(i64::MIN).millis_since(Timestamp(i64::MAX)),
            i64::MIN
        );
    }
}
