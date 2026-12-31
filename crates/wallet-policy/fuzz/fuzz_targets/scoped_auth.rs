//! Scoped authorization model: no substitution, duplicate issuance or repeated permit.
#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use satbraid_protocol::{AgentId, ContentDigest, ContractId, MilestoneId, Msat};
use satbraid_risk::{ReservationRequest, RiskLedger, RiskLimits, Timestamp};
use satbraid_wallet_policy::{PaymentScope, WalletPolicy, WalletPolicyError};

#[derive(Debug, Arbitrary)]
struct Attempt {
    debit: u64,
    variant: u8,
    time: u64,
}

fuzz_target!(|attempts: Vec<Attempt>| {
    let max = Msat::from_u64(110);
    let ledger = RiskLedger::new(RiskLimits::new(max, max, max, max, max, max));
    let contract = ContractId::from_bytes([1; 32]);
    let recipient = AgentId::from_bytes([2; 32]);
    let Ok(reservation) = ledger.try_reserve(
        ReservationRequest::new(contract, recipient, max),
        Timestamp::from_u64(10),
    ) else {
        return;
    };
    let scope = PaymentScope {
        contract,
        milestone: MilestoneId::from_u32(3),
        invoice_digest: ContentDigest::from_bytes([4; 32]),
        payment_hash: [5; 32],
        recipient_amount: Msat::from_u64(100),
    };
    let policy = WalletPolicy::new();
    let Ok(auth) = policy.issue_scoped(
        &reservation,
        scope,
        Timestamp::from_u64(10),
        Timestamp::from_u64(100),
    ) else {
        return;
    };
    let mut spent = false;
    for attempt in attempts.into_iter().take(64) {
        let variant = attempt.variant % 8;
        let mut proposed = scope;
        match variant {
            0 => proposed.contract = ContractId::from_bytes([9; 32]),
            1 => proposed.milestone = MilestoneId::from_u32(9),
            2 => proposed.invoice_digest = ContentDigest::from_bytes([9; 32]),
            3 => proposed.payment_hash = [9; 32],
            4 => proposed.recipient_amount = Msat::from_u64(99),
            _ => {}
        }
        let result = if variant == 6 {
            policy.execute(
                auth.id(),
                Msat::from_u64(attempt.debit),
                recipient,
                Timestamp::from_u64(attempt.time),
            )
        } else {
            policy
                .execute_scoped(
                    auth.id(),
                    proposed,
                    Msat::from_u64(attempt.debit),
                    recipient,
                    Timestamp::from_u64(attempt.time),
                )
                .map(|_| ())
        };
        let valid = !spent
            && variant >= 5
            && variant != 6
            && (100..=110).contains(&attempt.debit)
            && (10..100).contains(&attempt.time);
        assert_eq!(result.is_ok(), valid);
        if result.is_ok() {
            spent = true;
        }
        assert_eq!(
            policy.issue(
                &reservation,
                Timestamp::from_u64(10),
                Timestamp::from_u64(100)
            ),
            Err(WalletPolicyError::ReservationAlreadyAuthorized)
        );
    }
});
