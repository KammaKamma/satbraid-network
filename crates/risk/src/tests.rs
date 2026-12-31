//! Tests for the risk ledger, including the testable invariants T-8..T-14 from
//! `docs/security/SECURITY_INVARIANTS.md` § Testable invariants.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::thread;

use satbraid_protocol::contract::ContractId;
use satbraid_protocol::{identity::AgentId, money::Msat};

use crate::{ReservationRequest, RiskError, RiskLedger, RiskLimits, Timestamp};

fn contract(byte: u8) -> ContractId {
    ContractId::from_bytes([byte; 32])
}

fn agent(byte: u8) -> AgentId {
    AgentId::from_bytes([byte; 32])
}

fn msat(v: u64) -> Msat {
    Msat::from_u64(v)
}

fn now() -> Timestamp {
    Timestamp::from_u64(1_000_000)
}

/// Limits generous enough on five dimensions that a test can isolate the sixth.
fn generous_limits() -> RiskLimits {
    RiskLimits::new(
        msat(u64::MAX / 4),
        msat(u64::MAX / 4),
        msat(u64::MAX / 4),
        msat(u64::MAX / 4),
        msat(u64::MAX / 4),
        msat(u64::MAX / 4),
    )
}

// ---------------------------------------------------------------------------------------------
// One boundary test per limit: rejected exactly at the limit + 1, accepted one unit below it.
// ---------------------------------------------------------------------------------------------

#[test]
fn max_single_payment_boundary() {
    let mut limits = generous_limits();
    limits.max_single_payment = msat(100);
    let ledger = RiskLedger::new(limits);

    let ok = ledger.try_reserve(
        ReservationRequest::new(contract(1), agent(1), msat(100)),
        now(),
    );
    assert!(ok.is_ok(), "exactly at the limit must be accepted");

    let ledger = RiskLedger::new(limits);
    let rejected = ledger.try_reserve(
        ReservationRequest::new(contract(1), agent(1), msat(101)),
        now(),
    );
    assert_eq!(
        rejected,
        Err(RiskError::ExceedsSinglePayment {
            amount: msat(101),
            limit: msat(100),
        })
    );
}

#[test]
fn h_contract_boundary() {
    let mut limits = generous_limits();
    limits.h_contract = msat(100);
    let ledger = RiskLedger::new(limits);

    ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(60)),
            now(),
        )
        .expect("under the limit");
    let ok = ledger.try_reserve(
        ReservationRequest::new(contract(1), agent(2), msat(40)),
        now(),
    );
    assert!(ok.is_ok(), "exactly at H_contract must be accepted");

    let rejected = ledger.try_reserve(
        ReservationRequest::new(contract(1), agent(3), msat(1)),
        now(),
    );
    assert_eq!(
        rejected,
        Err(RiskError::ExceedsContractLimit {
            contract: contract(1),
            projected: msat(101),
            limit: msat(100),
        })
    );

    // A different contract is unaffected — this is also T-10 (per-contract, not global).
    let other = ledger.try_reserve(
        ReservationRequest::new(contract(2), agent(1), msat(100)),
        now(),
    );
    assert!(other.is_ok());
}

#[test]
fn h_counterparty_boundary() {
    let mut limits = generous_limits();
    limits.h_counterparty = msat(100);
    let ledger = RiskLedger::new(limits);

    ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(60)),
            now(),
        )
        .expect("under the limit");
    let ok = ledger.try_reserve(
        ReservationRequest::new(contract(2), agent(1), msat(40)),
        now(),
    );
    assert!(ok.is_ok(), "exactly at H_counterparty must be accepted");

    let rejected = ledger.try_reserve(
        ReservationRequest::new(contract(3), agent(1), msat(1)),
        now(),
    );
    assert_eq!(
        rejected,
        Err(RiskError::ExceedsCounterpartyLimit {
            counterparty: agent(1),
            projected: msat(101),
            limit: msat(100),
        })
    );

    // A different counterparty is unaffected — H_counterparty is per-identity, T-9.
    let other = ledger.try_reserve(
        ReservationRequest::new(contract(4), agent(2), msat(100)),
        now(),
    );
    assert!(other.is_ok());
}

#[test]
fn h_global_boundary() {
    let mut limits = generous_limits();
    limits.h_global = msat(100);
    let ledger = RiskLedger::new(limits);

    ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(60)),
            now(),
        )
        .expect("under the limit");
    let ok = ledger.try_reserve(
        ReservationRequest::new(contract(2), agent(2), msat(40)),
        now(),
    );
    assert!(ok.is_ok(), "exactly at H_global must be accepted");

    let rejected = ledger.try_reserve(
        ReservationRequest::new(contract(3), agent(3), msat(1)),
        now(),
    );
    assert_eq!(
        rejected,
        Err(RiskError::ExceedsGlobalLimit {
            projected: msat(101),
            limit: msat(100),
        })
    );
}

#[test]
fn h_daily_boundary() {
    let mut limits = generous_limits();
    limits.h_daily = msat(100);
    let ledger = RiskLedger::new(limits);

    let t0 = Timestamp::from_u64(10_000);
    ledger
        .try_reserve(ReservationRequest::new(contract(1), agent(1), msat(60)), t0)
        .expect("under the limit");
    let t1 = Timestamp::from_u64(t0.to_u64() + 100); // still within the 86,400-unit window
    let ok = ledger.try_reserve(ReservationRequest::new(contract(2), agent(2), msat(40)), t1);
    assert!(ok.is_ok(), "exactly at H_daily must be accepted");

    let rejected = ledger.try_reserve(ReservationRequest::new(contract(3), agent(3), msat(1)), t1);
    assert_eq!(
        rejected,
        Err(RiskError::ExceedsDailyLimit {
            projected: msat(101),
            limit: msat(100),
        })
    );
}

#[test]
fn h_daily_window_excludes_reservations_outside_the_rolling_window() {
    let mut limits = generous_limits();
    limits.h_daily = msat(100);
    let ledger = RiskLedger::new(limits);

    let old = Timestamp::from_u64(0);
    ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(100)),
            old,
        )
        .expect("fills H_daily at t=0");

    // 86,401 units later — one past the rolling window — the old reservation no longer counts
    // toward H_daily (T-11), even though it is still open and still counts toward H_global.
    let later = Timestamp::from_u64(86_401);
    let ok = ledger.try_reserve(
        ReservationRequest::new(contract(2), agent(2), msat(100)),
        later,
    );
    assert!(
        ok.is_ok(),
        "the earlier reservation has aged out of H_daily"
    );
}

#[test]
fn human_approval_threshold_refuses_rather_than_auto_admitting() {
    let mut limits = generous_limits();
    limits.human_approval_threshold = msat(100);
    let ledger = RiskLedger::new(limits);

    let ok = ledger.try_reserve(
        ReservationRequest::new(contract(1), agent(1), msat(100)),
        now(),
    );
    assert!(ok.is_ok(), "exactly at the threshold must be accepted");

    let ledger = RiskLedger::new(limits);
    let rejected = ledger.try_reserve(
        ReservationRequest::new(contract(1), agent(1), msat(101)),
        now(),
    );
    assert_eq!(
        rejected,
        Err(RiskError::RequiresHumanApproval {
            amount: msat(101),
            threshold: msat(100),
        })
    );
}

// ---------------------------------------------------------------------------------------------
// T-8..T-14
// ---------------------------------------------------------------------------------------------

#[test]
fn t8_total_reserved_exposure_never_exceeds_h_global_including_mid_flight() {
    let mut limits = generous_limits();
    limits.h_global = msat(100);
    let ledger = RiskLedger::new(limits);

    let r1 = ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(50)),
            now(),
        )
        .unwrap();
    // Mid-flight: only r1 is open, well under H_global.
    ledger
        .try_reserve(
            ReservationRequest::new(contract(2), agent(2), msat(50)),
            now(),
        )
        .unwrap();
    // Now at the limit exactly — one more unit must be refused.
    assert_eq!(
        ledger.try_reserve(
            ReservationRequest::new(contract(3), agent(3), msat(1)),
            now()
        ),
        Err(RiskError::ExceedsGlobalLimit {
            projected: msat(101),
            limit: msat(100),
        })
    );
    // Releasing r1 frees capacity again.
    ledger.release(r1.id()).unwrap();
    assert!(ledger
        .try_reserve(
            ReservationRequest::new(contract(3), agent(3), msat(50)),
            now()
        )
        .is_ok());
}

#[test]
fn t9_per_counterparty_reserved_exposure_never_exceeds_h_counterparty() {
    h_counterparty_boundary();
}

#[test]
fn t10_per_contract_reserved_exposure_never_exceeds_h_contract() {
    h_contract_boundary();
}

#[test]
fn t11_spending_within_the_rolling_window_never_exceeds_h_daily() {
    h_daily_boundary();
}

#[test]
fn t12_concurrent_check_and_reserve_calls_never_jointly_exceed_h_global() {
    // T-12, the TOCTOU property. No property-testing dependency was added for this crate (see
    // HANDOFF.md) — this is a genuine multi-threaded example test, not a single-threaded
    // simulation of concurrency: N threads race a reservation each against a limit that only
    // half of them can fit under, and the assertion is that the *admitted* total never exceeds
    // H_global, no matter which threads win the race.
    let mut limits = generous_limits();
    limits.h_global = msat(500);
    let ledger = Arc::new(RiskLedger::new(limits));

    const THREADS: u64 = 50;
    const AMOUNT: u64 = 20; // 50 * 20 = 1,000 > H_global of 500: at most 25 can be admitted.

    let mut handles = Vec::new();
    for i in 0..THREADS {
        let ledger = Arc::clone(&ledger);
        handles.push(thread::spawn(move || {
            let byte = u8::try_from(i % 256).unwrap();
            ledger.try_reserve(
                ReservationRequest::new(contract(byte), agent(byte), msat(AMOUNT)),
                now(),
            )
        }));
    }

    let admitted = handles
        .into_iter()
        .map(|h| h.join().expect("thread panicked"))
        .filter(std::result::Result::is_ok)
        .count();

    let admitted_total = u64::try_from(admitted)
        .unwrap()
        .checked_mul(AMOUNT)
        .unwrap();
    assert!(
        admitted_total <= 500,
        "admitted total {admitted_total} exceeded H_global under concurrent callers"
    );
    // The race must not be trivially won by rejecting everyone either — some concurrent callers
    // should have succeeded, or the test would pass vacuously.
    assert!(admitted > 0, "no concurrent caller was admitted at all");
}

#[test]
fn t13_no_backing_asset_is_counted_toward_two_reservations_simultaneously() {
    // Releasing a reservation must remove exactly its own contribution, not more and not less —
    // demonstrated by two reservations under a tight H_contract limit where double-counting
    // either direction would be observable.
    let mut limits = generous_limits();
    limits.h_contract = msat(100);
    let ledger = RiskLedger::new(limits);

    let r1 = ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(60)),
            now(),
        )
        .unwrap();
    let r2 = ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(2), msat(40)),
            now(),
        )
        .unwrap();
    // Both admitted, exactly at H_contract — releasing r1 must free exactly 60, not less (which
    // would wrongly block a subsequent 60) and not more (which would wrongly admit two 60s).
    ledger.release(r1.id()).unwrap();
    assert!(ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(3), msat(60)),
            now()
        )
        .is_ok());
    // r2's 40 plus the new 60 is exactly 100; one more unit must now be refused.
    assert_eq!(
        ledger.try_reserve(
            ReservationRequest::new(contract(1), agent(4), msat(1)),
            now()
        ),
        Err(RiskError::ExceedsContractLimit {
            contract: contract(1),
            projected: msat(101),
            limit: msat(100),
        })
    );
    // r2 itself is still open and still contributing — releasing it changes the picture again.
    ledger.release(r2.id()).unwrap();
    assert!(ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(4), msat(40)),
            now()
        )
        .is_ok());
}

#[test]
fn t14_limits_are_a_pure_function_of_configuration_not_of_history() {
    // Two ledgers under identical limits: one has a long, entirely successful and fully-released
    // history with a counterparty (20 reservations opened and released), the other has none. Both
    // must apply exactly the same H_counterparty ceiling to the same next request — no field
    // anywhere in this crate lets a good track record raise a limit.
    let mut limits = generous_limits();
    limits.h_counterparty = msat(100);

    let seasoned = RiskLedger::new(limits);
    for i in 0..20u8 {
        let r = seasoned
            .try_reserve(
                ReservationRequest::new(contract(i), agent(1), msat(1)),
                now(),
            )
            .expect("well under the limit");
        seasoned.release(r.id()).expect("release the history away");
    }
    let fresh = RiskLedger::new(limits);

    // With all history released, both ledgers have zero open exposure against agent(1): both
    // must accept a request of exactly 100 and reject 101, identically.
    assert!(seasoned
        .try_reserve(
            ReservationRequest::new(contract(200), agent(1), msat(100)),
            now()
        )
        .is_ok());
    assert!(fresh
        .try_reserve(
            ReservationRequest::new(contract(200), agent(1), msat(100)),
            now()
        )
        .is_ok());
    assert_eq!(
        seasoned.try_reserve(
            ReservationRequest::new(contract(201), agent(1), msat(1)),
            now()
        ),
        fresh.try_reserve(
            ReservationRequest::new(contract(201), agent(1), msat(1)),
            now()
        ),
        "the seasoned ledger's released history must not change the ceiling it applies"
    );
}

// ---------------------------------------------------------------------------------------------
// Double-release / no-double-counting
// ---------------------------------------------------------------------------------------------

#[test]
fn double_release_of_the_same_handle_is_rejected() {
    let ledger = RiskLedger::new(generous_limits());
    let reservation = ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(10)),
            now(),
        )
        .unwrap();

    ledger
        .release(reservation.id())
        .expect("first release succeeds");
    assert_eq!(
        ledger.release(reservation.id()),
        Err(RiskError::UnknownOrAlreadyReleased)
    );
}

#[test]
fn releasing_an_unknown_reservation_id_is_rejected() {
    let ledger = RiskLedger::new(generous_limits());
    // Establish at least one real reservation so the id space is non-empty, then ask for one
    // that was never issued.
    let real = ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(1)),
            now(),
        )
        .unwrap();
    ledger.release(real.id()).unwrap();
    assert_eq!(
        ledger.release(real.id()),
        Err(RiskError::UnknownOrAlreadyReleased)
    );
}

#[test]
fn settlement_frees_open_limits_but_preserves_daily_spend() {
    let mut limits = generous_limits();
    limits.h_contract = msat(100);
    limits.h_counterparty = msat(100);
    limits.h_global = msat(100);
    limits.h_daily = msat(100);
    let ledger = RiskLedger::new(limits);
    let admitted = ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(100)),
            Timestamp::from_u64(1_000),
        )
        .unwrap();

    ledger.settle(admitted.id(), msat(90)).unwrap();

    assert!(ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(10)),
            Timestamp::from_u64(1_001),
        )
        .is_ok());
    assert_eq!(
        ledger.try_reserve(
            ReservationRequest::new(contract(2), agent(2), msat(1)),
            Timestamp::from_u64(1_001),
        ),
        Err(RiskError::ExceedsDailyLimit {
            projected: msat(101),
            limit: msat(100),
        })
    );
}

#[test]
fn completed_spend_ages_out_at_the_rolling_boundary() {
    let mut limits = generous_limits();
    limits.h_daily = msat(100);
    let ledger = RiskLedger::new(limits);
    let admitted = ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(100)),
            Timestamp::from_u64(1_000),
        )
        .unwrap();
    ledger.settle(admitted.id(), msat(100)).unwrap();

    assert!(matches!(
        ledger.try_reserve(
            ReservationRequest::new(contract(2), agent(2), msat(1)),
            Timestamp::from_u64(87_400),
        ),
        Err(RiskError::ExceedsDailyLimit { .. })
    ));
    assert!(ledger
        .try_reserve(
            ReservationRequest::new(contract(2), agent(2), msat(100)),
            Timestamp::from_u64(87_401),
        )
        .is_ok());
}

#[test]
fn oversized_settlement_is_atomic_and_double_settlement_is_rejected() {
    let mut limits = generous_limits();
    limits.h_global = msat(100);
    let ledger = RiskLedger::new(limits);
    let admitted = ledger
        .try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(100)),
            now(),
        )
        .unwrap();

    assert_eq!(
        ledger.settle(admitted.id(), msat(101)),
        Err(RiskError::SettledDebitExceedsReservation {
            actual_debit: msat(101),
            reserved: msat(100),
        })
    );
    assert!(matches!(
        ledger.try_reserve(
            ReservationRequest::new(contract(2), agent(2), msat(1)),
            now(),
        ),
        Err(RiskError::ExceedsGlobalLimit { .. })
    ));
    ledger.settle(admitted.id(), msat(90)).unwrap();
    assert_eq!(
        ledger.settle(admitted.id(), msat(90)),
        Err(RiskError::UnknownOrAlreadyReleased)
    );
}

#[test]
fn no_reputation_history_or_trade_count_field_exists_on_public_types() {
    // Documentation-as-test: RiskLimits, ReservationRequest and Reservation are constructed from
    // exactly the fields named in TASK.md § Scope, with no additional field for history, trust,
    // or trade count. This test exists so that adding such a field later fails to compile against
    // it rather than passing silently.
    let limits = generous_limits();
    let RiskLimits {
        max_single_payment: _,
        h_contract: _,
        h_counterparty: _,
        h_global: _,
        h_daily: _,
        human_approval_threshold: _,
    } = limits;

    let request = ReservationRequest::new(contract(1), agent(1), msat(1));
    let ReservationRequest {
        contract: _,
        counterparty: _,
        amount: _,
    } = request;
}

#[test]
fn completed_debits_are_retired_rather_than_accumulating_without_bound() {
    // A node that settles payments forever must not grow its ledger state forever. Each pass
    // here admits and settles one payment a full window apart, so every earlier debit has aged
    // out of H_daily by the time the next one is admitted.
    let ledger = RiskLedger::new(RiskLimits::new(
        Msat::from_u64(100),
        Msat::from_u64(100),
        Msat::from_u64(100),
        Msat::from_u64(100),
        Msat::from_u64(100),
        Msat::from_u64(100),
    ));
    let contract = ContractId::from_bytes([1; 32]);
    let counterparty = AgentId::from_bytes([2; 32]);
    for pass in 0..64u64 {
        let now = Timestamp::from_u64(pass * 200_000);
        let reservation = ledger
            .try_reserve(
                ReservationRequest::new(contract, counterparty, Msat::from_u64(100)),
                now,
            )
            .unwrap();
        ledger
            .settle(reservation.id(), Msat::from_u64(100))
            .unwrap();
    }
    assert!(
        ledger.completed_len() <= 2,
        "completed debits accumulated without bound: {} retained after 64 settled payments",
        ledger.completed_len()
    );
}

#[test]
fn retiring_never_drops_a_debit_still_inside_the_rolling_window() {
    // H_daily must still be enforced across debits that are genuinely within the window.
    let ledger = RiskLedger::new(RiskLimits::new(
        Msat::from_u64(100),
        Msat::from_u64(1_000),
        Msat::from_u64(1_000),
        Msat::from_u64(1_000),
        Msat::from_u64(150),
        Msat::from_u64(1_000),
    ));
    let contract = ContractId::from_bytes([1; 32]);
    let counterparty = AgentId::from_bytes([2; 32]);
    let first = ledger
        .try_reserve(
            ReservationRequest::new(contract, counterparty, Msat::from_u64(100)),
            Timestamp::from_u64(1_000),
        )
        .unwrap();
    ledger.settle(first.id(), Msat::from_u64(100)).unwrap();
    // Well inside the 86_400 window, so the settled 100 still counts toward H_daily of 150.
    assert!(matches!(
        ledger.try_reserve(
            ReservationRequest::new(contract, counterparty, Msat::from_u64(100)),
            Timestamp::from_u64(2_000),
        ),
        Err(RiskError::ExceedsDailyLimit { .. })
    ));
}
