//! Caller-supplied time.
//!
//! This crate never reads a system clock (`TASK.md` § Forbidden changes). `Timestamp` is an
//! opaque ordinal the caller supplies with every reservation attempt; what unit or epoch it uses
//! is the caller's concern, as long as the caller is consistent, since only differences between
//! timestamps are ever computed here.

/// A point in time, as supplied by the caller.
///
/// No clock, no calendar, no timezone: just a `u64` the caller promises is monotonically
/// meaningful for computing a rolling window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    /// Wraps a raw ordinal.
    #[must_use]
    pub const fn from_u64(value: u64) -> Self {
        Self(value)
    }

    /// Unwraps to the raw ordinal.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    /// Returns whether `self` falls within `window` units before `now`.
    ///
    /// A timestamp at or after `now`, or one this crate cannot subtract from `now` at all, counts
    /// as within the window — clock skew between the caller and its own past calls should widen
    /// the window this crate applies, never narrow it, since narrowing it is what would let a
    /// reservation's daily contribution silently disappear.
    #[must_use]
    pub const fn is_within(self, now: Self, window: u64) -> bool {
        match now.0.checked_sub(self.0) {
            Some(age) => age <= window,
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Timestamp;

    #[test]
    fn within_window_at_the_exact_boundary() {
        let opened = Timestamp::from_u64(100);
        assert!(opened.is_within(Timestamp::from_u64(200), 100));
        assert!(!opened.is_within(Timestamp::from_u64(201), 100));
    }

    #[test]
    fn a_timestamp_after_now_counts_as_within_the_window() {
        let opened = Timestamp::from_u64(500);
        assert!(opened.is_within(Timestamp::from_u64(100), 100));
    }
}
