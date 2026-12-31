//! Risk limit configuration.
//!
//! `RiskLimits` is pure data: constructing one performs no I/O, consults no history, and is not
//! influenced by any counterparty's past behavior (I-13, I-14, T-14). It exists so that
//! [`crate::ledger::RiskLedger`] has something to check reservations against.

use satbraid_protocol::money::Msat;

/// The six exposure limits a `RiskLedger` enforces.
///
/// Per `docs/security/ECONOMIC_SECURITY.md` § 3, these are a set, not a menu: `H_global` is the
/// limit that actually binds against a Sybil holding many identities, and no per-relationship
/// limit substitutes for it. All six are checked on every reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiskLimits {
    /// The largest amount a single payment authorization may cover.
    pub max_single_payment: Msat,
    /// The largest total exposure a single contract may carry.
    pub h_contract: Msat,
    /// The largest total exposure against a single counterparty, across all contracts with it.
    pub h_counterparty: Msat,
    /// The largest total exposure across the whole portfolio.
    pub h_global: Msat,
    /// The largest total exposure opened within the rolling daily window.
    pub h_daily: Msat,
    /// Above this amount, a reservation is refused so a human can decide instead.
    pub human_approval_threshold: Msat,
}

impl RiskLimits {
    /// Builds a limit set from its six values.
    ///
    /// Infallible: any combination of values is representable configuration, even nonsensical
    /// ones (e.g. `h_contract` above `h_global`). This type states limits; it does not judge
    /// whether they make sense — that is a deployment-configuration concern, not this crate's.
    #[must_use]
    pub const fn new(
        max_single_payment: Msat,
        h_contract: Msat,
        h_counterparty: Msat,
        h_global: Msat,
        h_daily: Msat,
        human_approval_threshold: Msat,
    ) -> Self {
        Self {
            max_single_payment,
            h_contract,
            h_counterparty,
            h_global,
            h_daily,
            human_approval_threshold,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RiskLimits;
    use satbraid_protocol::money::Msat;

    #[test]
    fn t14_limits_are_plain_data_with_no_history_input() {
        // Constructing a RiskLimits takes only the six configured amounts — there is no
        // parameter through which a counterparty id, trade count or history could enter.
        let limits = RiskLimits::new(
            Msat::from_u64(1),
            Msat::from_u64(2),
            Msat::from_u64(3),
            Msat::from_u64(4),
            Msat::from_u64(5),
            Msat::from_u64(6),
        );
        assert_eq!(limits.max_single_payment, Msat::from_u64(1));
        assert_eq!(limits.h_daily, Msat::from_u64(5));
    }
}
