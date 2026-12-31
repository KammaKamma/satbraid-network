//! Monetary domain types.
//!
//! Amounts are never bare integers. [`Sat`] and [`Msat`] are distinct types with no implicit
//! conversion between them, so a millisatoshi value cannot be passed where a satoshi value is
//! expected. Every arithmetic operation is checked and returns [`MoneyError`] rather than
//! wrapping, saturating or panicking (invariant I-20).

use core::fmt;

use thiserror::Error;

/// Millisatoshis in one satoshi.
pub const MSATS_PER_SAT: u64 = 1_000;

/// Failure of a monetary operation.
///
/// Every variant is a refusal to produce a value, never a silently adjusted one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MoneyError {
    /// The result exceeds the representable range.
    #[error("monetary operation overflowed the representable range")]
    Overflow,
    /// The result would be negative. Amounts are unsigned.
    #[error("monetary subtraction would produce a negative amount")]
    Underflow,
    /// A millisatoshi amount was converted to satoshis exactly, but carried a remainder.
    ///
    /// Reported instead of rounding, so the caller has to choose a rounding direction
    /// deliberately. See [`Msat::to_sat_floor`] and [`Msat::to_sat_ceil`].
    #[error("{msats} msat is not a whole number of satoshis (remainder {remainder} msat)")]
    NotWholeSats {
        /// The amount that was converted.
        msats: u64,
        /// The leftover below one satoshi.
        remainder: u64,
    },
}

/// An amount in satoshis.
///
/// A plain quantity. Constructing one implies nothing about ownership, availability, or whether
/// any party has agreed to it.
///
/// UNRESOLVED: whether the type should refuse amounts above the Bitcoin supply cap. [`Sat::MAX`]
/// is currently the representational maximum, not an economic one. [`Sat::MAX_SUPPLY`] states the
/// economic figure for reference; it is not enforced by this type. That decision belongs with the
/// contract and risk layers, which know what a given amount is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Sat(u64);

impl Sat {
    /// Zero satoshis.
    pub const ZERO: Self = Self(0);

    /// The largest representable amount. Not an economic limit; see the type docs.
    pub const MAX: Self = Self(u64::MAX);

    /// The total Bitcoin supply cap, in satoshis (21,000,000 BTC).
    ///
    /// Informational only. This constant is **not** enforced anywhere in this type — a `Sat` may
    /// be constructed above it, because doing so is a representable, if economically meaningless,
    /// value. See the UNRESOLVED note on [`Sat`] for where an enforced bound would belong.
    pub const MAX_SUPPLY: Self = Self(2_100_000_000_000_000);

    /// Wraps a raw satoshi count.
    #[must_use]
    pub const fn from_u64(value: u64) -> Self {
        Self(value)
    }

    /// Unwraps to the raw satoshi count.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    /// Adds two amounts, refusing to overflow.
    pub fn checked_add(self, rhs: Self) -> Result<Self, MoneyError> {
        match self.0.checked_add(rhs.0) {
            Some(value) => Ok(Self(value)),
            None => Err(MoneyError::Overflow),
        }
    }

    /// Subtracts `rhs`, refusing to go negative.
    pub fn checked_sub(self, rhs: Self) -> Result<Self, MoneyError> {
        match self.0.checked_sub(rhs.0) {
            Some(value) => Ok(Self(value)),
            None => Err(MoneyError::Underflow),
        }
    }

    /// Multiplies by a scalar, refusing to overflow.
    ///
    /// The factor is a count, not an amount: multiplying two amounts together is meaningless.
    pub fn checked_mul(self, factor: u64) -> Result<Self, MoneyError> {
        match self.0.checked_mul(factor) {
            Some(value) => Ok(Self(value)),
            None => Err(MoneyError::Overflow),
        }
    }

    /// Converts to millisatoshis.
    ///
    /// Fallible: the conversion multiplies by [`MSATS_PER_SAT`] and can overflow near
    /// [`Sat::MAX`].
    pub fn to_msat(self) -> Result<Msat, MoneyError> {
        match self.0.checked_mul(MSATS_PER_SAT) {
            Some(value) => Ok(Msat(value)),
            None => Err(MoneyError::Overflow),
        }
    }
}

impl fmt::Display for Sat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} sat", self.0)
    }
}

/// An amount in millisatoshis.
///
/// The Lightning unit, and the finer of the two. Conversion down to [`Sat`] loses precision, so
/// there is deliberately no single `to_sat`: the caller picks [`Msat::to_sat_exact`],
/// [`Msat::to_sat_floor`] or [`Msat::to_sat_ceil`] and thereby states who absorbs the sub-satoshi
/// remainder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Msat(u64);

impl Msat {
    /// Zero millisatoshis.
    pub const ZERO: Self = Self(0);

    /// The largest representable amount.
    pub const MAX: Self = Self(u64::MAX);

    /// Wraps a raw millisatoshi count.
    #[must_use]
    pub const fn from_u64(value: u64) -> Self {
        Self(value)
    }

    /// Unwraps to the raw millisatoshi count.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    /// Adds two amounts, refusing to overflow.
    pub fn checked_add(self, rhs: Self) -> Result<Self, MoneyError> {
        match self.0.checked_add(rhs.0) {
            Some(value) => Ok(Self(value)),
            None => Err(MoneyError::Overflow),
        }
    }

    /// Subtracts `rhs`, refusing to go negative.
    pub fn checked_sub(self, rhs: Self) -> Result<Self, MoneyError> {
        match self.0.checked_sub(rhs.0) {
            Some(value) => Ok(Self(value)),
            None => Err(MoneyError::Underflow),
        }
    }

    /// Multiplies by a scalar, refusing to overflow.
    pub fn checked_mul(self, factor: u64) -> Result<Self, MoneyError> {
        match self.0.checked_mul(factor) {
            Some(value) => Ok(Self(value)),
            None => Err(MoneyError::Overflow),
        }
    }

    /// Converts to satoshis, refusing any amount that is not a whole number of satoshis.
    ///
    /// Use this wherever a remainder would mean the caller has misunderstood the amount.
    pub fn to_sat_exact(self) -> Result<Sat, MoneyError> {
        let remainder = self.remainder();
        if remainder == 0 {
            Ok(Sat(self.whole_sats()))
        } else {
            Err(MoneyError::NotWholeSats {
                msats: self.0,
                remainder,
            })
        }
    }

    /// Converts to satoshis, discarding any sub-satoshi remainder.
    ///
    /// The remainder is lost. Only use this where losing it is the intended, stated behavior.
    #[must_use]
    pub fn to_sat_floor(self) -> Sat {
        Sat(self.whole_sats())
    }

    /// Converts to satoshis, rounding a sub-satoshi remainder up.
    ///
    /// Cannot overflow: the division by [`MSATS_PER_SAT`] happens first, so the result is far
    /// below [`Sat::MAX`].
    #[must_use]
    pub fn to_sat_ceil(self) -> Sat {
        let whole = self.whole_sats();
        if self.remainder() == 0 {
            Sat(whole)
        } else {
            match whole.checked_add(1) {
                Some(value) => Sat(value),
                // Unreachable: `whole` is at most u64::MAX / MSATS_PER_SAT.
                None => Sat::MAX,
            }
        }
    }

    /// Whole satoshis contained in this amount.
    ///
    /// The checked division cannot fail — [`MSATS_PER_SAT`] is a non-zero constant — but it is
    /// written as a checked operation anyway so that no bare `/` appears on a monetary value.
    fn whole_sats(self) -> u64 {
        self.0.checked_div(MSATS_PER_SAT).unwrap_or_default()
    }

    /// Millisatoshis left over below one whole satoshi.
    ///
    /// Cannot fail, for the same reason as [`Msat::whole_sats`].
    fn remainder(self) -> u64 {
        self.0.checked_rem(MSATS_PER_SAT).unwrap_or_default()
    }
}

impl fmt::Display for Msat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} msat", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{MoneyError, Msat, Sat, MSATS_PER_SAT};

    #[test]
    fn sat_addition_refuses_to_overflow() {
        assert_eq!(
            Sat::MAX.checked_add(Sat::from_u64(1)),
            Err(MoneyError::Overflow)
        );
        assert_eq!(
            Sat::from_u64(2).checked_add(Sat::from_u64(3)),
            Ok(Sat::from_u64(5))
        );
    }

    #[test]
    fn sat_subtraction_refuses_to_go_negative() {
        assert_eq!(
            Sat::ZERO.checked_sub(Sat::from_u64(1)),
            Err(MoneyError::Underflow)
        );
        assert_eq!(
            Sat::from_u64(3).checked_sub(Sat::from_u64(3)),
            Ok(Sat::ZERO)
        );
    }

    #[test]
    fn sat_multiplication_refuses_to_overflow() {
        assert_eq!(Sat::MAX.checked_mul(2), Err(MoneyError::Overflow));
        assert_eq!(Sat::from_u64(7).checked_mul(0), Ok(Sat::ZERO));
    }

    #[test]
    fn msat_boundaries_behave_like_sat_boundaries() {
        assert_eq!(
            Msat::MAX.checked_add(Msat::from_u64(1)),
            Err(MoneyError::Overflow)
        );
        assert_eq!(
            Msat::ZERO.checked_sub(Msat::from_u64(1)),
            Err(MoneyError::Underflow)
        );
        assert_eq!(Msat::MAX.checked_mul(2), Err(MoneyError::Overflow));
    }

    #[test]
    fn sat_to_msat_overflows_near_the_maximum() {
        assert_eq!(Sat::MAX.to_msat(), Err(MoneyError::Overflow));
        assert_eq!(Sat::from_u64(3).to_msat(), Ok(Msat::from_u64(3_000)));
    }

    #[test]
    fn sat_to_msat_round_trips_for_whole_amounts() {
        // 21e6 BTC in satoshis: the largest amount that can exist, and it must survive the trip.
        let supply = Sat::MAX_SUPPLY;
        assert_eq!(supply.to_msat().and_then(Msat::to_sat_exact), Ok(supply));
    }

    #[test]
    fn max_supply_is_the_documented_figure_and_not_enforced() {
        // Informational constant only: a Sat above it is still constructible.
        assert_eq!(Sat::MAX_SUPPLY.to_u64(), 2_100_000_000_000_000);
        let above_supply = Sat::MAX_SUPPLY.checked_add(Sat::from_u64(1));
        assert_eq!(above_supply, Ok(Sat::from_u64(2_100_000_000_000_001)));
    }

    #[test]
    fn exact_conversion_refuses_a_remainder() {
        assert_eq!(
            Msat::from_u64(1_500).to_sat_exact(),
            Err(MoneyError::NotWholeSats {
                msats: 1_500,
                remainder: 500,
            })
        );
        assert_eq!(Msat::from_u64(2_000).to_sat_exact(), Ok(Sat::from_u64(2)));
    }

    #[test]
    fn rounding_direction_is_explicit() {
        let amount = Msat::from_u64(1_500);
        assert_eq!(amount.to_sat_floor(), Sat::from_u64(1));
        assert_eq!(amount.to_sat_ceil(), Sat::from_u64(2));

        let whole = Msat::from_u64(2_000);
        assert_eq!(whole.to_sat_floor(), Sat::from_u64(2));
        assert_eq!(whole.to_sat_ceil(), Sat::from_u64(2));
    }

    #[test]
    fn rounding_handles_the_representable_maximum() {
        // Dividing before rounding is what keeps ceil from overflowing.
        const FLOOR: u64 = u64::MAX / MSATS_PER_SAT;
        const CEIL: u64 = FLOOR + 1;

        assert_eq!(Msat::MAX.to_sat_floor(), Sat::from_u64(FLOOR));
        assert_eq!(Msat::MAX.to_sat_ceil(), Sat::from_u64(CEIL));
    }

    #[test]
    fn sub_satoshi_amounts_floor_to_zero_but_ceil_to_one() {
        let dust = Msat::from_u64(1);
        assert_eq!(dust.to_sat_floor(), Sat::ZERO);
        assert_eq!(dust.to_sat_ceil(), Sat::from_u64(1));
        assert_eq!(
            dust.to_sat_exact(),
            Err(MoneyError::NotWholeSats {
                msats: 1,
                remainder: 1,
            })
        );
    }

    // The following are the testable invariants T-1..T-3 from
    // `docs/security/SECURITY_INVARIANTS.md` § Testable invariants, restated as exhaustive
    // boundary tests rather than property-based tests (no property-test dependency has been added
    // — see HANDOFF.md). Each checks the boundary and one unit either side of it.

    #[test]
    fn t1_sat_checked_add_is_ok_iff_the_sum_fits() {
        // a + b <= u64::MAX: ordinary and overflowing sums.
        assert_eq!(
            Sat::from_u64(1).checked_add(Sat::from_u64(1)),
            Ok(Sat::from_u64(2))
        );
        assert_eq!(
            Sat::MAX.checked_add(Sat::ZERO),
            Ok(Sat::MAX),
            "the boundary itself must succeed"
        );
        assert_eq!(
            Sat::MAX.checked_add(Sat::from_u64(1)),
            Err(MoneyError::Overflow),
            "one past the boundary must fail"
        );
        assert_eq!(
            Sat::from_u64(u64::MAX - 1).checked_add(Sat::from_u64(1)),
            Ok(Sat::MAX)
        );
    }

    #[test]
    fn t2_sat_checked_sub_is_ok_iff_a_is_at_least_b() {
        // a >= b: ordinary, exact-zero, and underflowing differences.
        assert_eq!(
            Sat::from_u64(5).checked_sub(Sat::from_u64(3)),
            Ok(Sat::from_u64(2))
        );
        assert_eq!(
            Sat::from_u64(5).checked_sub(Sat::from_u64(5)),
            Ok(Sat::ZERO),
            "a == b is the boundary and must succeed"
        );
        assert_eq!(
            Sat::from_u64(5).checked_sub(Sat::from_u64(6)),
            Err(MoneyError::Underflow),
            "one past the boundary must fail"
        );
        assert_eq!(
            Sat::ZERO.checked_sub(Sat::from_u64(1)),
            Err(MoneyError::Underflow)
        );
    }

    #[test]
    fn t3_msat_to_sat_rounding_is_ordered_and_exact_iff_whole() {
        // to_sat_floor() <= to_sat_ceil() <= to_sat_floor() + 1, and to_sat_exact() is Ok iff the
        // amount is an exact multiple of MSATS_PER_SAT. Checked at zero, a whole amount, a
        // non-whole amount, one unit below a boundary, and the representable maximum.
        let cases = [
            Msat::ZERO,
            Msat::from_u64(1),                     // one below the first boundary
            Msat::from_u64(MSATS_PER_SAT - 1),     // one below 1 sat
            Msat::from_u64(MSATS_PER_SAT),         // exactly 1 sat
            Msat::from_u64(MSATS_PER_SAT + 1),     // one above 1 sat
            Msat::from_u64(2 * MSATS_PER_SAT - 1), // one below 2 sat
            Msat::MAX,
        ];

        for amount in cases {
            let floor = amount.to_sat_floor();
            let ceil = amount.to_sat_ceil();
            assert!(floor <= ceil, "floor must not exceed ceil for {amount}");
            let floor_plus_one = floor.checked_add(Sat::from_u64(1)).unwrap_or(Sat::MAX);
            assert!(
                ceil <= floor_plus_one,
                "ceil must not exceed floor + 1 for {amount}"
            );

            let is_whole = amount.to_u64() % MSATS_PER_SAT == 0;
            assert_eq!(
                amount.to_sat_exact().is_ok(),
                is_whole,
                "to_sat_exact() must be Ok iff whole, for {amount}"
            );
        }
    }
}
