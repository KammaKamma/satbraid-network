#![allow(clippy::unwrap_used)]

use crate::{PaymentScope, WalletPolicy, WalletPolicyError as Error};
use proptest::prelude::*;
use satbraid_protocol::{AgentId, ContentDigest, ContractId, MilestoneId, Msat};
use satbraid_risk::{Reservation, ReservationRequest, RiskLedger, RiskLimits, Timestamp};
use std::sync::{Arc, Barrier};

fn now(v: u64) -> Timestamp {
    Timestamp::from_u64(v)
}
fn amount(v: u64) -> Msat {
    Msat::from_u64(v)
}
fn reservation() -> Reservation {
    let max = amount(1000);
    RiskLedger::new(RiskLimits::new(max, max, max, max, max, max))
        .try_reserve(
            ReservationRequest::new(
                ContractId::from_bytes([1; 32]),
                AgentId::from_bytes([2; 32]),
                amount(110),
            ),
            now(10),
        )
        .unwrap()
}
fn scope() -> PaymentScope {
    PaymentScope {
        contract: ContractId::from_bytes([1; 32]),
        milestone: MilestoneId::from_u32(3),
        invoice_digest: ContentDigest::from_bytes([4; 32]),
        payment_hash: [5; 32],
        recipient_amount: amount(100),
    }
}
fn altered(field: u8) -> PaymentScope {
    let mut s = scope();
    match field {
        0 => s.contract = ContractId::from_bytes([9; 32]),
        1 => s.milestone = MilestoneId::from_u32(9),
        2 => s.invoice_digest = ContentDigest::from_bytes([9; 32]),
        3 => s.payment_hash = [9; 32],
        _ => s.recipient_amount = amount(99),
    }
    s
}

#[test]
fn exact_scope_debit_and_recipient_are_enforced_without_consuming_on_refusal() {
    let r = reservation();
    let p = WalletPolicy::new();
    let auth = p.issue_scoped(&r, scope(), now(10), now(100)).unwrap();
    assert_eq!(auth.scope(), Some(scope()));
    for field in 0..5 {
        assert_eq!(
            p.execute_scoped(
                auth.id(),
                altered(field),
                amount(110),
                *r.counterparty(),
                now(11)
            )
            .err(),
            Some(Error::ScopeMismatch)
        );
    }
    assert_eq!(
        p.execute(auth.id(), amount(110), *r.counterparty(), now(11)),
        Err(Error::ScopeMismatch)
    );
    assert_eq!(
        p.execute_scoped(auth.id(), scope(), amount(99), *r.counterparty(), now(11))
            .err(),
        Some(Error::DebitBelowRecipientAmount)
    );
    assert!(matches!(
        p.execute_scoped(auth.id(), scope(), amount(111), *r.counterparty(), now(11)),
        Err(Error::AmountExceedsAuthorization { .. })
    ));
    assert!(matches!(
        p.execute_scoped(
            auth.id(),
            scope(),
            amount(110),
            AgentId::from_bytes([9; 32]),
            now(11)
        ),
        Err(Error::RecipientMismatch { .. })
    ));
    let permit = p
        .execute_scoped(auth.id(), scope(), amount(105), *r.counterparty(), now(11))
        .unwrap();
    assert_eq!(permit.scope(), scope());
    assert_eq!(permit.maximum_debit(), amount(105));
    assert_eq!(permit.authorization(), &auth);
    assert_eq!(
        p.execute_scoped(auth.id(), scope(), amount(110), *r.counterparty(), now(12))
            .err(),
        Some(Error::AlreadyExecuted)
    );
}

#[test]
fn scope_issuance_cannot_widen_reservation_and_legacy_cannot_upgrade() {
    let r = reservation();
    let p = WalletPolicy::new();
    assert_eq!(
        p.issue_scoped(&r, altered(0), now(10), now(100)),
        Err(Error::ScopeMismatch)
    );
    for recipient_amount in [amount(0), amount(111)] {
        let mut s = scope();
        s.recipient_amount = recipient_amount;
        assert_eq!(
            p.issue_scoped(&r, s, now(10), now(100)),
            Err(Error::ScopeMismatch)
        );
    }
    let auth = p.issue(&r, now(10), now(100)).unwrap();
    assert_eq!(
        p.execute_scoped(auth.id(), scope(), amount(100), *r.counterparty(), now(11))
            .err(),
        Some(Error::ScopeMismatch)
    );
    assert!(p
        .execute(auth.id(), amount(100), *r.counterparty(), now(11))
        .is_ok());
}

#[test]
fn scoped_time_is_exclusive_and_not_before_issuance() {
    let r = reservation();
    let p = WalletPolicy::new();
    let auth = p.issue_scoped(&r, scope(), now(10), now(100)).unwrap();
    assert_eq!(
        p.execute_scoped(auth.id(), scope(), amount(100), *r.counterparty(), now(9))
            .err(),
        Some(Error::BeforeIssuance)
    );
    assert!(matches!(
        p.execute_scoped(auth.id(), scope(), amount(100), *r.counterparty(), now(100)),
        Err(Error::Expired { .. })
    ));
    // Time is supplied by the trusted host; this object promises no clock-rollback protection.
    let fresh = WalletPolicy::new();
    let auth = fresh.issue_scoped(&r, scope(), now(10), now(100)).unwrap();
    assert!(fresh
        .execute_scoped(auth.id(), scope(), amount(100), *r.counterparty(), now(99))
        .is_ok());
}

#[test]
fn reservation_cannot_issue_twice_across_either_api_even_after_spending() {
    for scoped in [false, true] {
        let r = reservation();
        let p = WalletPolicy::new();
        let auth = if scoped {
            p.issue_scoped(&r, scope(), now(10), now(100))
        } else {
            p.issue(&r, now(10), now(100))
        }
        .unwrap();
        assert_eq!(
            p.issue(&r, now(10), now(100)),
            Err(Error::ReservationAlreadyAuthorized)
        );
        assert_eq!(
            p.issue_scoped(&r, scope(), now(10), now(100)),
            Err(Error::ReservationAlreadyAuthorized)
        );
        if scoped {
            p.execute_scoped(auth.id(), scope(), amount(100), *r.counterparty(), now(11))
                .unwrap();
        } else {
            p.execute(auth.id(), amount(100), *r.counterparty(), now(11))
                .unwrap();
        }
        assert_eq!(
            p.issue(&r, now(200), now(300)),
            Err(Error::ReservationAlreadyAuthorized)
        );
    }
}

#[test]
fn refused_issuance_does_not_consume_the_reservation() {
    let r = reservation();
    let p = WalletPolicy::new();
    assert!(matches!(
        p.issue_scoped(&r, scope(), now(10), now(10)),
        Err(Error::ExpiresInThePast { .. })
    ));
    assert!(p.issue_scoped(&r, scope(), now(10), now(100)).is_ok());
}

#[test]
fn concurrent_issuance_and_execution_each_succeed_once() {
    let r = reservation();
    let p = Arc::new(WalletPolicy::new());
    let barrier = Arc::new(Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let p = Arc::clone(&p);
            let b = Arc::clone(&barrier);
            std::thread::spawn(move || {
                b.wait();
                p.issue_scoped(&r, scope(), now(10), now(100))
            })
        })
        .collect();
    let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let auth = results.into_iter().find_map(Result::ok).unwrap();
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let p = Arc::clone(&p);
            let b = Arc::clone(&barrier);
            std::thread::spawn(move || {
                b.wait();
                p.execute_scoped(auth.id(), scope(), amount(110), *r.counterparty(), now(11))
            })
        })
        .collect();
    assert_eq!(
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .filter(|r| r.is_ok())
            .count(),
        1
    );
}

proptest! {
    #[test]
    fn scoped_sequences_issue_only_first_valid_permit(
        attempts in prop::collection::vec((0u64..150, 0u8..8, 0u64..120), 1..64)
    ) {
        let r = reservation(); let p = WalletPolicy::new();
        let auth = p.issue_scoped(&r, scope(), now(10), now(100)).unwrap();
        let mut spent = false;
        for (debit, variant, time) in attempts {
            let s = if variant < 5 { altered(variant) } else { scope() };
            let result = if variant == 6 {
                p.execute(auth.id(), amount(debit), *r.counterparty(), now(time)).map(|_| ())
            } else {
                p.execute_scoped(auth.id(), s, amount(debit), *r.counterparty(), now(time)).map(|_| ())
            };
            let valid = !spent && variant >= 5 && variant != 6 && (100..=110).contains(&debit) && (10..100).contains(&time);
            prop_assert_eq!(result.is_ok(), valid);
            if result.is_ok() { spent = true; }
            prop_assert_eq!(p.issue_scoped(&r, scope(), now(10), now(100)), Err(Error::ReservationAlreadyAuthorized));
        }
    }
}
