//! Fuzzes `WalletPolicy::execute` with arbitrary sequences of execution attempts against one
//! issued authorization.
//!
//! Closes `CLAUDE.md` § Development gate's "wallet policy (single-use authorization)" fuzzing
//! requirement. The invariant checked is T-5 from `docs/security/WALLET_SECURITY.md`: however many
//! times `execute` is called, with whatever amounts and recipients, at most one call ever
//! succeeds — never zero-then-two, never a second success after expiry extends nothing, never a
//! success for more than the authorized amount or to a different recipient.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use satbraid_protocol::identity::AgentId;
use satbraid_protocol::money::Msat;
use satbraid_protocol::contract::ContractId;
use satbraid_risk::{ReservationRequest, RiskLedger, RiskLimits, Timestamp};
use satbraid_wallet_policy::WalletPolicy;

#[derive(Debug, Arbitrary)]
struct Attempt {
    amount: u64,
    recipient_idx: u8,
    now: u64,
}

#[derive(Debug, Arbitrary)]
struct Input {
    authorized_amount: u64,
    expires_at: u64,
    issue_now: u64,
    attempts: Vec<Attempt>,
}

fuzz_target!(|input: Input| {
    let limits = RiskLimits::new(
        Msat::from_u64(u64::MAX),
        Msat::from_u64(u64::MAX),
        Msat::from_u64(u64::MAX),
        Msat::from_u64(u64::MAX),
        Msat::from_u64(u64::MAX),
        Msat::from_u64(u64::MAX),
    );
    let ledger = RiskLedger::new(limits);
    let contract = ContractId::from_bytes([1; 32]);
    let counterparty = AgentId::from_bytes([2; 32]);

    let request = ReservationRequest::new(
        contract,
        counterparty,
        Msat::from_u64(input.authorized_amount),
    );
    let Ok(reservation) = ledger.try_reserve(request, Timestamp::from_u64(input.issue_now)) else {
        return;
    };

    let policy = WalletPolicy::new();
    let Ok(authorization) = policy.issue(
        &reservation,
        Timestamp::from_u64(input.issue_now),
        Timestamp::from_u64(input.expires_at),
    ) else {
        return;
    };

    let mut successes = 0u32;
    for attempt in input.attempts.into_iter().take(64) {
        let recipient = if attempt.recipient_idx % 2 == 0 {
            counterparty
        } else {
            AgentId::from_bytes([attempt.recipient_idx; 32])
        };
        let result = policy.execute(
            authorization.id(),
            Msat::from_u64(attempt.amount),
            recipient,
            Timestamp::from_u64(attempt.now),
        );
        if result.is_ok() {
            successes = successes.saturating_add(1);
            assert!(
                attempt.amount <= input.authorized_amount,
                "execute succeeded above the authorized amount"
            );
            assert_eq!(
                recipient, counterparty,
                "execute succeeded for a recipient other than the authorized one"
            );
        }
    }

    assert!(
        successes <= 1,
        "authorization executed more than once: {successes} successes"
    );
});
