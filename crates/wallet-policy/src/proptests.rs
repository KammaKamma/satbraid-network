//! Property tests generalizing T-4 and T-5 across a wide input space.
//!
//! `CLAUDE.md` § Development gate: "Property tests and fuzzing are expected additionally for ...
//! wallet policy (single-use authorization)." `crates/wallet-policy/src/tests.rs` already has a
//! named test per invariant at hand-picked values; this generalizes T-4/T-5 together across
//! randomly generated sequences of execution attempts, and does not replace the named tests.

#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use satbraid_protocol::{contract::ContractId, identity::AgentId, money::Msat};
use satbraid_risk::{ReservationRequest, RiskLedger, RiskLimits, Timestamp};

use crate::WalletPolicy;

fn generous_limits() -> RiskLimits {
    let big = Msat::from_u64(u64::MAX / 4);
    RiskLimits::new(big, big, big, big, big, big)
}

const AUTHORIZED_AMOUNT: u64 = 100;

proptest! {
    /// T-4/T-5, model-based: for a random sequence of execution attempts against one issued
    /// authorization — each attempt a random amount and either the correct or a wrong recipient —
    /// **at most one** attempt ever succeeds, and it is exactly the first attempt in the sequence
    /// whose amount is at most the authorized amount and whose recipient is correct. Every attempt
    /// after the first success fails with `AlreadyExecuted`, regardless of how valid it would
    /// otherwise have been.
    #[test]
    fn at_most_one_execution_attempt_succeeds_and_it_is_the_first_valid_one(
        attempts in prop::collection::vec((0u64..200, any::<bool>()), 1..20),
    ) {
        let correct_recipient = AgentId::from_bytes([1; 32]);
        let wrong_recipient = AgentId::from_bytes([2; 32]);
        let contract = ContractId::from_bytes([1; 32]);

        let reservation = RiskLedger::new(generous_limits())
            .try_reserve(
                ReservationRequest::new(contract, correct_recipient, Msat::from_u64(AUTHORIZED_AMOUNT)),
                Timestamp::from_u64(0),
            )
            .unwrap();
        let policy = WalletPolicy::new();
        let authorization = policy
            .issue(&reservation, Timestamp::from_u64(0), Timestamp::from_u64(1_000))
            .unwrap();

        let mut spent = false;
        for (amount, use_correct_recipient) in attempts {
            let recipient = if use_correct_recipient {
                correct_recipient
            } else {
                wrong_recipient
            };
            let would_be_valid = !spent && amount <= AUTHORIZED_AMOUNT && use_correct_recipient;

            let result = policy.execute(
                authorization.id(),
                Msat::from_u64(amount),
                recipient,
                Timestamp::from_u64(1),
            );

            prop_assert_eq!(
                result.is_ok(),
                would_be_valid,
                "execute({}, correct_recipient={}) after spent={} returned {:?}, expected ok={}",
                amount,
                use_correct_recipient,
                spent,
                result,
                would_be_valid
            );
            if result.is_ok() {
                spent = true;
            }
        }
    }
}
