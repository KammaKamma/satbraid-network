//! Tests for `WalletPolicy`, including the testable invariants T-4..T-7 from
//! `docs/security/SECURITY_INVARIANTS.md` § Testable invariants.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use satbraid_protocol::{contract::ContractId, identity::AgentId, money::Msat};
use satbraid_risk::{Reservation, ReservationRequest, RiskLedger, RiskLimits, Timestamp};

use crate::{WalletPolicy, WalletPolicyError};

fn contract(byte: u8) -> ContractId {
    ContractId::from_bytes([byte; 32])
}

fn agent(byte: u8) -> AgentId {
    AgentId::from_bytes([byte; 32])
}

fn msat(v: u64) -> Msat {
    Msat::from_u64(v)
}

fn generous_limits() -> RiskLimits {
    let big = msat(u64::MAX / 4);
    RiskLimits::new(big, big, big, big, big, big)
}

/// Admits a reservation for `amount` from `contract`/`agent`, standing in for "the risk engine
/// already passed this" (T-7's precondition).
fn reserved(byte: u8, amount: u64) -> Reservation {
    RiskLedger::new(generous_limits())
        .try_reserve(
            ReservationRequest::new(contract(byte), agent(byte), msat(amount)),
            Timestamp::from_u64(0),
        )
        .expect("generous limits never reject in these tests")
}

#[test]
fn t7_no_authorization_exists_without_a_preceding_reservation() {
    // Structural, not behavioral: `WalletPolicy::issue` has no signature that accepts a bare
    // amount and recipient — a `Reservation` is a required parameter, so there is no call this
    // test (or any other caller) could make that skips it. This test documents that shape by
    // using the only constructor that exists.
    let reservation = reserved(1, 100);
    let policy = WalletPolicy::new();
    let authorization = policy
        .issue(&reservation, Timestamp::from_u64(0), Timestamp::from_u64(1))
        .expect("issuing from an admitted reservation succeeds");
    assert_eq!(authorization.amount(), msat(100));
    assert_eq!(authorization.recipient(), reservation.counterparty());
    assert_eq!(authorization.contract(), reservation.contract());
}

#[test]
fn issuing_with_an_expiry_not_after_now_is_refused() {
    let reservation = reserved(1, 100);
    let policy = WalletPolicy::new();
    let now = Timestamp::from_u64(10);
    assert_eq!(
        policy.issue(&reservation, now, now),
        Err(WalletPolicyError::ExpiresInThePast {
            now,
            expires_at: now,
        })
    );
    let before = Timestamp::from_u64(9);
    assert_eq!(
        policy.issue(&reservation, now, before),
        Err(WalletPolicyError::ExpiresInThePast {
            now,
            expires_at: before,
        })
    );
}

#[test]
fn t4_executing_for_more_than_authorized_is_refused_but_less_is_allowed() {
    let reservation = reserved(1, 100);
    let policy = WalletPolicy::new();
    let authorization = policy
        .issue(
            &reservation,
            Timestamp::from_u64(0),
            Timestamp::from_u64(100),
        )
        .unwrap();

    // Exactly the authorized amount succeeds.
    let policy_exact = WalletPolicy::new();
    let auth_exact = policy_exact
        .issue(
            &reservation,
            Timestamp::from_u64(0),
            Timestamp::from_u64(100),
        )
        .unwrap();
    assert!(policy_exact
        .execute(
            auth_exact.id(),
            msat(100),
            *reservation.counterparty(),
            Timestamp::from_u64(1)
        )
        .is_ok());

    // Less than authorized also succeeds (T-4 is an inequality, not an exact-match rule).
    let policy_less = WalletPolicy::new();
    let auth_less = policy_less
        .issue(
            &reservation,
            Timestamp::from_u64(0),
            Timestamp::from_u64(100),
        )
        .unwrap();
    assert!(policy_less
        .execute(
            auth_less.id(),
            msat(99),
            *reservation.counterparty(),
            Timestamp::from_u64(1)
        )
        .is_ok());

    // One unit more than authorized is refused.
    assert_eq!(
        policy.execute(
            authorization.id(),
            msat(101),
            *reservation.counterparty(),
            Timestamp::from_u64(1)
        ),
        Err(WalletPolicyError::AmountExceedsAuthorization {
            requested: msat(101),
            authorized: msat(100),
        })
    );
}

#[test]
fn t5_the_same_authorization_cannot_execute_twice() {
    let reservation = reserved(1, 100);
    let policy = WalletPolicy::new();
    let authorization = policy
        .issue(
            &reservation,
            Timestamp::from_u64(0),
            Timestamp::from_u64(100),
        )
        .unwrap();

    policy
        .execute(
            authorization.id(),
            msat(100),
            *reservation.counterparty(),
            Timestamp::from_u64(1),
        )
        .expect("first execution succeeds");

    assert_eq!(
        policy.execute(
            authorization.id(),
            msat(100),
            *reservation.counterparty(),
            Timestamp::from_u64(2)
        ),
        Err(WalletPolicyError::AlreadyExecuted)
    );
    // Even a smaller, otherwise-valid amount on the second attempt is still refused — spent is
    // spent, regardless of what the second attempt asks for.
    assert_eq!(
        policy.execute(
            authorization.id(),
            msat(1),
            *reservation.counterparty(),
            Timestamp::from_u64(3)
        ),
        Err(WalletPolicyError::AlreadyExecuted)
    );
}

#[test]
fn t6_an_expired_authorization_cannot_execute() {
    let reservation = reserved(1, 100);
    let policy = WalletPolicy::new();
    let expires_at = Timestamp::from_u64(100);
    let authorization = policy
        .issue(&reservation, Timestamp::from_u64(0), expires_at)
        .unwrap();

    // At the expiry instant itself, execution is still allowed...
    let policy_boundary = WalletPolicy::new();
    let auth_boundary = policy_boundary
        .issue(&reservation, Timestamp::from_u64(0), expires_at)
        .unwrap();
    assert!(policy_boundary
        .execute(
            auth_boundary.id(),
            msat(100),
            *reservation.counterparty(),
            expires_at
        )
        .is_ok());

    // ...but one unit of time past it, it is not (T-6).
    let one_past = Timestamp::from_u64(expires_at.to_u64() + 1);
    assert_eq!(
        policy.execute(
            authorization.id(),
            msat(100),
            *reservation.counterparty(),
            one_past
        ),
        Err(WalletPolicyError::Expired {
            now: one_past,
            expired_at: expires_at,
        })
    );
}

#[test]
fn executing_against_the_wrong_recipient_is_refused() {
    let reservation = reserved(1, 100);
    let policy = WalletPolicy::new();
    let authorization = policy
        .issue(
            &reservation,
            Timestamp::from_u64(0),
            Timestamp::from_u64(100),
        )
        .unwrap();

    let wrong_recipient = agent(2);
    assert_eq!(
        policy.execute(
            authorization.id(),
            msat(100),
            wrong_recipient,
            Timestamp::from_u64(1)
        ),
        Err(WalletPolicyError::RecipientMismatch {
            requested: wrong_recipient,
            authorized: *reservation.counterparty(),
        })
    );
}

#[test]
fn executing_an_unknown_authorization_id_is_refused() {
    let reservation = reserved(1, 100);
    let policy = WalletPolicy::new();
    // Issue and execute one real authorization so the id space is non-empty, then reuse its id
    // after it no longer identifies a claimable slot in a *different*, empty policy — i.e. an id
    // that was never issued in this particular policy instance.
    let other_policy = WalletPolicy::new();
    let authorization = other_policy
        .issue(
            &reservation,
            Timestamp::from_u64(0),
            Timestamp::from_u64(100),
        )
        .unwrap();

    assert_eq!(
        policy.execute(
            authorization.id(),
            msat(100),
            *reservation.counterparty(),
            Timestamp::from_u64(1)
        ),
        Err(WalletPolicyError::UnknownAuthorization)
    );
}

#[test]
fn issuing_never_widens_the_reservations_amount_or_recipient() {
    // ADR-0005's monotone-narrowing rule: there is no parameter on `issue` through which a caller
    // could request a larger amount or a different recipient than the reservation carries — the
    // authorization's amount and recipient are always exactly the reservation's.
    let reservation = reserved(1, 42);
    let policy = WalletPolicy::new();
    let authorization = policy
        .issue(&reservation, Timestamp::from_u64(0), Timestamp::from_u64(1))
        .unwrap();
    assert_eq!(authorization.amount(), reservation.amount());
    assert_eq!(authorization.recipient(), reservation.counterparty());
}
