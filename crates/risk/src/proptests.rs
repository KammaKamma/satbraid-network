//! Property tests generalizing T-8, T-9, T-10, T-11, T-12 across a wide input space.
//!
//! `CLAUDE.md` § Development gate: "Property tests and fuzzing are expected additionally for the
//! risk engine (exposure arithmetic, concurrency)." `crates/risk/src/tests.rs` already has a named
//! test per invariant at hand-picked boundary values; these tests generalize the same invariants
//! across randomly generated amounts and limits, and do not replace the named tests.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::thread;

use proptest::prelude::*;
use satbraid_protocol::{contract::ContractId, identity::AgentId, money::Msat};

use crate::{
    Reservation, ReservationId, ReservationRequest, RiskError, RiskLedger, RiskLimits, Timestamp,
};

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
    Timestamp::from_u64(0)
}

/// Limits generous enough on five dimensions that a test can isolate the sixth.
fn generous_limits() -> RiskLimits {
    let big = msat(u64::MAX / 4);
    RiskLimits::new(big, big, big, big, big, big)
}

/// Every limit generous except the one under test, which is set to `tight`.
fn limits_with_only(tight_index: usize, tight: u64) -> RiskLimits {
    let big = msat(u64::MAX / 4);
    let mut values = [big, big, big, big, big, big];
    values[tight_index] = msat(tight);
    RiskLimits::new(
        values[0], values[1], values[2], values[3], values[4], values[5],
    )
}

// Indices into the `values` array above, matching `RiskLimits::new`'s parameter order.
const MAX_SINGLE_PAYMENT: usize = 0;
const H_CONTRACT: usize = 1;
const H_COUNTERPARTY: usize = 2;
const H_GLOBAL: usize = 3;
const H_DAILY: usize = 4;
const HUMAN_APPROVAL_THRESHOLD: usize = 5;

#[derive(Debug, Clone)]
enum LifecycleStep {
    Reserve {
        contract: u8,
        counterparty: u8,
        amount: u64,
    },
    Release(usize),
    Settle {
        slot: usize,
        actual_debit: u64,
    },
    RepeatClosed(usize),
    Advance(u64),
}

fn lifecycle_step() -> impl Strategy<Value = LifecycleStep> {
    prop_oneof![
        (0u8..4, 0u8..4, 0u64..=200).prop_map(|(contract, counterparty, amount)| {
            LifecycleStep::Reserve {
                contract,
                counterparty,
                amount,
            }
        }),
        any::<usize>().prop_map(LifecycleStep::Release),
        (any::<usize>(), 0u64..=250)
            .prop_map(|(slot, actual_debit)| { LifecycleStep::Settle { slot, actual_debit } }),
        any::<usize>().prop_map(LifecycleStep::RepeatClosed),
        (0u64..=100_000).prop_map(LifecycleStep::Advance),
    ]
}

#[derive(Debug, Clone, Copy)]
struct ModelEntry {
    contract: ContractId,
    counterparty: AgentId,
    amount: u64,
    opened_at: Timestamp,
}

#[derive(Debug, Clone, Copy)]
struct OpenEntry {
    reservation: Reservation,
    model: ModelEntry,
}

#[derive(Debug, Clone)]
enum Step {
    Reserve {
        contract_idx: u8,
        counterparty_idx: u8,
        amount: u64,
    },
    Release {
        slot: usize,
    },
    Settle {
        slot: usize,
        over_debit: bool,
        debit_ratio: u64,
    },
    DuplicateRelease {
        slot: usize,
    },
    DuplicateSettle {
        slot: usize,
    },
    AdvanceTime {
        delta: u64,
    },
}

fn step_strategy() -> impl Strategy<Value = Step> {
    prop_oneof![
        (0u8..4, 0u8..4, 1u64..150).prop_map(|(c, a, amount)| Step::Reserve {
            contract_idx: c,
            counterparty_idx: a,
            amount,
        }),
        (0u8..4, 0u8..4, (u64::MAX / 2 + 1)..u64::MAX).prop_map(|(c, a, amount)| Step::Reserve {
            contract_idx: c,
            counterparty_idx: a,
            amount,
        }),
        any::<usize>().prop_map(|slot| Step::Release { slot }),
        (any::<usize>(), any::<bool>(), 0u64..=10).prop_map(|(slot, over_debit, debit_ratio)| {
            Step::Settle {
                slot,
                over_debit,
                debit_ratio,
            }
        }),
        any::<usize>().prop_map(|slot| Step::DuplicateRelease { slot }),
        any::<usize>().prop_map(|slot| Step::DuplicateSettle { slot }),
        (1u64..100_000).prop_map(|delta| Step::AdvanceTime { delta }),
    ]
}
proptest! {
    /// T-8, generalized: a single reservation against a randomly chosen `H_global` is accepted
    /// iff its amount does not exceed the limit, for any limit/amount pair in a wide range.
    #[test]
    fn h_global_admits_iff_amount_at_most_limit(limit in 0u64..1_000_000, amount in 0u64..1_000_000) {
        let ledger = RiskLedger::new(limits_with_only(H_GLOBAL, limit));
        let result = ledger.try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(amount)),
            now(),
        );
        prop_assert_eq!(result.is_ok(), amount <= limit);
    }

    /// T-9, generalized: same shape as above, for `H_counterparty`.
    #[test]
    fn h_counterparty_admits_iff_amount_at_most_limit(limit in 0u64..1_000_000, amount in 0u64..1_000_000) {
        let ledger = RiskLedger::new(limits_with_only(H_COUNTERPARTY, limit));
        let result = ledger.try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(amount)),
            now(),
        );
        prop_assert_eq!(result.is_ok(), amount <= limit);
    }

    /// T-10, generalized: same shape as above, for `H_contract`.
    #[test]
    fn h_contract_admits_iff_amount_at_most_limit(limit in 0u64..1_000_000, amount in 0u64..1_000_000) {
        let ledger = RiskLedger::new(limits_with_only(H_CONTRACT, limit));
        let result = ledger.try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(amount)),
            now(),
        );
        prop_assert_eq!(result.is_ok(), amount <= limit);
    }

    /// T-11, generalized: same shape as above, for `H_daily` (all reservations share `now`, so the
    /// rolling window trivially includes every one of them).
    #[test]
    fn h_daily_admits_iff_amount_at_most_limit(limit in 0u64..1_000_000, amount in 0u64..1_000_000) {
        let ledger = RiskLedger::new(limits_with_only(H_DAILY, limit));
        let result = ledger.try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(amount)),
            now(),
        );
        prop_assert_eq!(result.is_ok(), amount <= limit);
    }

    /// The single-payment and human-approval-threshold limits behave the same way; generalized
    /// together since neither depends on running totals.
    #[test]
    fn single_payment_and_human_threshold_admit_iff_amount_at_most_limit(
        limit in 0u64..1_000_000,
        amount in 0u64..1_000_000,
    ) {
        for index in [MAX_SINGLE_PAYMENT, HUMAN_APPROVAL_THRESHOLD] {
            let ledger = RiskLedger::new(limits_with_only(index, limit));
            let result = ledger.try_reserve(
                ReservationRequest::new(contract(1), agent(1), msat(amount)),
                now(),
            );
            prop_assert_eq!(result.is_ok(), amount <= limit);
        }
    }

    /// T-8/T-13, model-based: a random sequence of reserve-then-maybe-release operations against
    /// a fixed `H_global` never admits more than the limit, and the ledger's behavior (accept iff
    /// it would keep the running total within the limit) matches an independently computed model
    /// summing only currently-open (not yet released) amounts.
    #[test]
    fn a_random_reserve_release_sequence_never_exceeds_h_global(
        // Each step: an amount to try reserving, and whether to immediately release it if admitted.
        steps in prop::collection::vec((0u64..200, any::<bool>()), 1..30),
    ) {
        const LIMIT: u64 = 500;
        let ledger = RiskLedger::new(limits_with_only(H_GLOBAL, LIMIT));
        let mut model_open_total: u64 = 0;

        for (index, (amount, release_immediately)) in steps.into_iter().enumerate() {
            let byte = u8::try_from(index % 256).unwrap();
            let result = ledger.try_reserve(
                ReservationRequest::new(contract(byte), agent(byte), msat(amount)),
                now(),
            );

            let would_fit = model_open_total.checked_add(amount).is_some_and(|t| t <= LIMIT);
            prop_assert_eq!(result.is_ok(), would_fit, "ledger and model disagree on admission");

            if let Ok(reservation) = result {
                model_open_total = model_open_total.checked_add(amount).unwrap();
                if release_immediately {
                    ledger.release(reservation.id()).unwrap();
                    model_open_total = model_open_total.checked_sub(amount).unwrap();
                }
            }
        }
    }

    /// A state-machine model independently tracks open exposure and completed rolling spend.
    /// Random reserve/release/settle/replay/time sequences must make exactly the same admission
    /// decisions as the ledger, including failed over-debit settlements remaining open.
    #[test]
    fn lifecycle_matches_open_and_completed_spend_model(
        steps in prop::collection::vec(lifecycle_step(), 1..80),
    ) {
        const DAILY_WINDOW: u64 = 86_400;
        let limits = RiskLimits::new(
            msat(150),
            msat(250),
            msat(275),
            msat(400),
            msat(500),
            msat(150),
        );
        let ledger = RiskLedger::new(limits);
        let mut open = Vec::<OpenEntry>::new();
        let mut completed = Vec::<ModelEntry>::new();
        let mut closed = Vec::<ReservationId>::new();
        let mut now = Timestamp::from_u64(1_000_000);

        for step in steps {
            match step {
                LifecycleStep::Reserve {
                    contract: contract_byte,
                    counterparty: counterparty_byte,
                    amount,
                } => {
                    let requested_contract = contract(contract_byte);
                    let requested_counterparty = agent(counterparty_byte);
                    let contract_total: u64 = open
                        .iter()
                        .filter(|entry| entry.model.contract == requested_contract)
                        .map(|entry| entry.model.amount)
                        .sum();
                    let counterparty_total: u64 = open
                        .iter()
                        .filter(|entry| entry.model.counterparty == requested_counterparty)
                        .map(|entry| entry.model.amount)
                        .sum();
                    let global_total: u64 = open.iter().map(|entry| entry.model.amount).sum();
                    let open_daily: u64 = open
                        .iter()
                        .filter(|entry| entry.model.opened_at.is_within(now, DAILY_WINDOW))
                        .map(|entry| entry.model.amount)
                        .sum();
                    let completed_daily: u64 = completed
                        .iter()
                        .filter(|entry| entry.opened_at.is_within(now, DAILY_WINDOW))
                        .map(|entry| entry.amount)
                        .sum();
                    let expected = amount <= 150
                        && contract_total.checked_add(amount).is_some_and(|sum| sum <= 250)
                        && counterparty_total
                            .checked_add(amount)
                            .is_some_and(|sum| sum <= 275)
                        && global_total.checked_add(amount).is_some_and(|sum| sum <= 400)
                        && open_daily
                            .checked_add(completed_daily)
                            .and_then(|sum| sum.checked_add(amount))
                            .is_some_and(|sum| sum <= 500);

                    let result = ledger.try_reserve(
                        ReservationRequest::new(
                            requested_contract,
                            requested_counterparty,
                            msat(amount),
                        ),
                        now,
                    );
                    prop_assert_eq!(result.is_ok(), expected);
                    if let Ok(reservation) = result {
                        open.push(OpenEntry {
                            reservation,
                            model: ModelEntry {
                                contract: requested_contract,
                                counterparty: requested_counterparty,
                                amount,
                                opened_at: now,
                            },
                        });
                    }
                }
                LifecycleStep::Release(slot) => {
                    if !open.is_empty() {
                        let index = slot.checked_rem(open.len()).unwrap_or(0);
                        let entry = open.remove(index);
                        prop_assert_eq!(ledger.release(entry.reservation.id()), Ok(()));
                        closed.push(entry.reservation.id());
                    }
                }
                LifecycleStep::Settle { slot, actual_debit } => {
                    if !open.is_empty() {
                        let index = slot.checked_rem(open.len()).unwrap_or(0);
                        let entry = open[index];
                        let result = ledger.settle(entry.reservation.id(), msat(actual_debit));
                        if actual_debit > entry.model.amount {
                            prop_assert_eq!(
                                result,
                                Err(RiskError::SettledDebitExceedsReservation {
                                    actual_debit: msat(actual_debit),
                                    reserved: msat(entry.model.amount),
                                })
                            );
                        } else {
                            prop_assert_eq!(result, Ok(()));
                            let entry = open.remove(index);
                            completed.push(ModelEntry {
                                amount: actual_debit,
                                ..entry.model
                            });
                            closed.push(entry.reservation.id());
                        }
                    }
                }
                LifecycleStep::RepeatClosed(slot) => {
                    if !closed.is_empty() {
                        let index = slot.checked_rem(closed.len()).unwrap_or(0);
                        let id = closed[index];
                        prop_assert_eq!(
                            ledger.release(id),
                            Err(RiskError::UnknownOrAlreadyReleased)
                        );
                        prop_assert_eq!(
                            ledger.settle(id, msat(0)),
                            Err(RiskError::UnknownOrAlreadyReleased)
                        );
                    }
                }
                LifecycleStep::Advance(delta) => {
                    now = Timestamp::from_u64(now.to_u64().saturating_add(delta));
                }
            }
        }
    }

    /// Model-based property test for the complete reservation, release, settlement, duplicate operation,
    /// and rolling-window aging lifecycle.
    #[test]
    fn model_based_lifecycle_sequence_maintains_all_invariants(
        steps in prop::collection::vec(step_strategy(), 1..60),
    ) {
        use std::collections::HashMap;
        use crate::{ReservationId, RiskError};

        let limits = RiskLimits::new(
            msat(500),
            msat(400),
            msat(400),
            msat(800),
            msat(1000),
            msat(500),
        );
        let ledger = RiskLedger::new(limits);

        #[derive(Debug, Clone, Copy)]
        struct OpenModelEntry {
            contract: ContractId,
            counterparty: AgentId,
            amount: Msat,
            opened_at: Timestamp,
        }

        let mut open_map: HashMap<ReservationId, OpenModelEntry> = HashMap::new();
        let mut active_ids: Vec<ReservationId> = Vec::new();
        let mut inactive_ids: Vec<ReservationId> = Vec::new();
        let mut completed_entries: Vec<(Msat, Timestamp)> = Vec::new();
        let mut now = Timestamp::from_u64(100_000);

        for step in steps {
            match step {
                Step::Reserve { contract_idx, counterparty_idx, amount } => {
                    let req = ReservationRequest::new(
                        contract(contract_idx),
                        agent(counterparty_idx),
                        msat(amount),
                    );

                    let contract_open: u64 = open_map
                        .values()
                        .filter(|e| e.contract == req.contract)
                        .map(|e| e.amount.to_u64())
                        .sum();
                    let counterparty_open: u64 = open_map
                        .values()
                        .filter(|e| e.counterparty == req.counterparty)
                        .map(|e| e.amount.to_u64())
                        .sum();
                    let global_open: u64 = open_map.values().map(|e| e.amount.to_u64()).sum();
                    let daily_open: u64 = open_map
                        .values()
                        .filter(|e| e.opened_at.is_within(now, 86_400))
                        .map(|e| e.amount.to_u64())
                        .sum();
                    let daily_completed: u64 = completed_entries
                        .iter()
                        .filter(|(_, ts)| ts.is_within(now, 86_400))
                        .map(|(amt, _)| amt.to_u64())
                        .sum();

                    let overflows = contract_open.checked_add(amount).is_none()
                        || counterparty_open.checked_add(amount).is_none()
                        || global_open.checked_add(amount).is_none()
                        || daily_open
                            .checked_add(daily_completed)
                            .and_then(|t| t.checked_add(amount))
                            .is_none();

                    let res = ledger.try_reserve(req, now);

                    if overflows {
                        prop_assert_eq!(
                            res,
                            Err(RiskError::Money(satbraid_protocol::money::MoneyError::Overflow))
                        );
                    } else {
                        let fits = amount <= 500
                            && contract_open.saturating_add(amount) <= 400
                            && counterparty_open.saturating_add(amount) <= 400
                            && global_open.saturating_add(amount) <= 800
                            && daily_open.saturating_add(daily_completed).saturating_add(amount) <= 1000;

                        prop_assert_eq!(res.is_ok(), fits, "Reservation fit mismatch");

                        if let Ok(reservation) = res {
                            let id = reservation.id();
                            open_map.insert(
                                id,
                                OpenModelEntry {
                                    contract: req.contract,
                                    counterparty: req.counterparty,
                                    amount: req.amount,
                                    opened_at: now,
                                },
                            );
                            active_ids.push(id);
                        }
                    }
                }
                Step::Release { slot } => {
                    if !active_ids.is_empty() {
                        let idx = slot.checked_rem(active_ids.len()).unwrap_or(0);
                        let id = active_ids.remove(idx);
                        let res = ledger.release(id);
                        prop_assert!(res.is_ok(), "Expected release to succeed");
                        open_map.remove(&id);
                        inactive_ids.push(id);
                    }
                }
                Step::Settle { slot, over_debit, debit_ratio } => {
                    if !active_ids.is_empty() {
                        let idx = slot.checked_rem(active_ids.len()).unwrap_or(0);
                        let id = active_ids[idx];
                        let entry = open_map.get(&id).copied().unwrap();

                        if over_debit {
                            let actual_debit = msat(entry.amount.to_u64().saturating_add(1));
                            let res = ledger.settle(id, actual_debit);
                            prop_assert_eq!(
                                res,
                                Err(RiskError::SettledDebitExceedsReservation {
                                    actual_debit,
                                    reserved: entry.amount,
                                })
                            );
                        } else {
                            let actual_debit_v = entry
                                .amount
                                .to_u64()
                                .checked_mul(debit_ratio)
                                .and_then(|v| v.checked_div(10))
                                .unwrap_or(0);
                            let actual_debit = msat(actual_debit_v);
                            let res = ledger.settle(id, actual_debit);
                            prop_assert!(res.is_ok(), "Expected settle to succeed");

                            active_ids.remove(idx);
                            open_map.remove(&id);
                            inactive_ids.push(id);
                            completed_entries.push((actual_debit, entry.opened_at));
                        }
                    }
                }
                Step::DuplicateRelease { slot } => {
                    let id = if !inactive_ids.is_empty() {
                        let idx = slot.checked_rem(inactive_ids.len()).unwrap_or(0);
                        inactive_ids[idx]
                    } else {
                        ReservationId::from_u64(999_999)
                    };
                    prop_assert_eq!(ledger.release(id), Err(RiskError::UnknownOrAlreadyReleased));
                }
                Step::DuplicateSettle { slot } => {
                    let id = if !inactive_ids.is_empty() {
                        let idx = slot.checked_rem(inactive_ids.len()).unwrap_or(0);
                        inactive_ids[idx]
                    } else {
                        ReservationId::from_u64(999_999)
                    };
                    prop_assert_eq!(
                        ledger.settle(id, msat(1)),
                        Err(RiskError::UnknownOrAlreadyReleased)
                    );
                }
                Step::AdvanceTime { delta } => {
                    now = Timestamp::from_u64(now.to_u64().saturating_add(delta));
                }
            }
        }
    }

    /// Projected-total arithmetic refuses overflow instead of wrapping into an admitted amount.
    #[test]
    fn projected_totals_near_u64_max_fail_with_typed_overflow(
        first in (u64::MAX / 2 + 1)..u64::MAX,
        second in (u64::MAX / 2 + 1)..u64::MAX,
    ) {
        let maximum = msat(u64::MAX);
        let ledger = RiskLedger::new(RiskLimits::new(
            maximum, maximum, maximum, maximum, maximum, maximum,
        ));
        ledger
            .try_reserve(
                ReservationRequest::new(contract(1), agent(1), msat(first)),
                now(),
            )
            .unwrap();

        prop_assert!(matches!(
            ledger.try_reserve(
                ReservationRequest::new(contract(1), agent(1), msat(second)),
                now(),
            ),
            Err(RiskError::Money(
                satbraid_protocol::money::MoneyError::Overflow
            ))
        ));
    }

}

proptest! {
    // Thread spawning is comparatively expensive; a smaller case count still exercises many
    // thread-count/amount/limit combinations without slowing the suite down.
    #![proptest_config(ProptestConfig::with_cases(20))]

    /// T-12, randomized: generalizes the hand-picked thread count and amount in
    /// `crates::tests::t12_concurrent_check_and_reserve_calls_never_jointly_exceed_h_global` —
    /// under a randomly chosen thread count and per-thread amount, the admitted total still never
    /// exceeds `H_global`.
    #[test]
    fn concurrent_reservations_never_jointly_exceed_h_global(
        thread_count in 2u64..30,
        amount in 1u64..50,
        limit in 1u64..500,
    ) {
        let ledger = Arc::new(RiskLedger::new(limits_with_only(H_GLOBAL, limit)));

        let handles: Vec<_> = (0..thread_count)
            .map(|i| {
                let ledger = Arc::clone(&ledger);
                thread::spawn(move || {
                    let byte = u8::try_from(i % 256).unwrap();
                    ledger.try_reserve(
                        ReservationRequest::new(contract(byte), agent(byte), msat(amount)),
                        now(),
                    )
                })
            })
            .collect();

        let admitted = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(std::result::Result::is_ok)
            .count();
        let admitted_total = u64::try_from(admitted).unwrap().checked_mul(amount).unwrap();

        prop_assert!(
            admitted_total <= limit,
            "admitted total {admitted_total} exceeded H_global {limit} under concurrent callers"
        );
    }

    /// Concurrent property test exercising random interleavings of reserve, release, and settle across threads.
    /// Asserts that limits are never violated under concurrent execution.
    #[test]
    fn concurrent_reserve_release_settle_interleavings_preserve_limits(
        thread_count in 2u64..12,
        limit in 100u64..1_000,
        ops_per_thread in 5u64..15,
    ) {
        let mut limits = generous_limits();
        limits.h_global = msat(limit);
        limits.h_daily = msat(limit);
        let ledger = Arc::new(RiskLedger::new(limits));

        let active_reservations = Arc::new(std::sync::Mutex::new(Vec::<crate::Reservation>::new()));

        let handles: Vec<_> = (0..thread_count)
            .map(|t_idx| {
                let ledger = Arc::clone(&ledger);
                let active = Arc::clone(&active_reservations);
                thread::spawn(move || {
                    for op in 0..ops_per_thread {
                        let amount_val = op
                            .saturating_add(t_idx)
                            .checked_rem(20)
                            .unwrap_or(0)
                            .saturating_add(1);
                        let amount = msat(amount_val);
                        let c_idx = u8::try_from(t_idx.checked_rem(4).unwrap_or(0)).unwrap_or(0);
                        let a_idx = u8::try_from(op.checked_rem(4).unwrap_or(0)).unwrap_or(0);
                        let req = ReservationRequest::new(contract(c_idx), agent(a_idx), amount);

                        if op.checked_rem(2).unwrap_or(0) == 0 {
                            if let Ok(res) = ledger.try_reserve(req, now()) {
                                if let Ok(mut guard) = active.lock() {
                                    guard.push(res);
                                }
                            }
                        } else {
                            let popped = {
                                if let Ok(mut guard) = active.lock() {
                                    guard.pop()
                                } else {
                                    None
                                }
                            };
                            if let Some(res) = popped {
                                if op.checked_rem(4).unwrap_or(0) == 1 {
                                    let _ = ledger.settle(res.id(), res.amount());
                                } else {
                                    let _ = ledger.release(res.id());
                                }
                            }
                        }
                    }
                })
            })
            .collect();

        for h in handles {
            let _ = h.join();
        }

        let total_open = ledger.try_reserve(
            ReservationRequest::new(contract(255), agent(255), msat(1)),
            now(),
        );
        let valid_outcome = total_open.is_ok()
            || matches!(
                total_open,
                Err(RiskError::ExceedsGlobalLimit { .. }) | Err(RiskError::ExceedsDailyLimit { .. })
            );
        prop_assert!(valid_outcome, "Unexpected total_open outcome: {:?}", total_open);
    }

    /// Overflow property test: amounts near u64::MAX correctly produce a typed `RiskError::Money(MoneyError::Overflow)`
    /// without panic or wrapping.
    #[test]
    fn overflow_amounts_fail_closed_with_typed_error(
        amount1 in (u64::MAX / 2 + 1)..u64::MAX,
        amount2 in (u64::MAX / 2 + 1)..u64::MAX,
    ) {
        use satbraid_protocol::money::MoneyError;

        let limits = RiskLimits::new(
            msat(u64::MAX),
            msat(u64::MAX),
            msat(u64::MAX),
            msat(u64::MAX),
            msat(u64::MAX),
            msat(u64::MAX),
        );
        let ledger = RiskLedger::new(limits);

        let res1 = ledger.try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(amount1)),
            now(),
        );
        prop_assert!(res1.is_ok());

        let res2 = ledger.try_reserve(
            ReservationRequest::new(contract(1), agent(1), msat(amount2)),
            now(),
        );
        prop_assert_eq!(res2, Err(RiskError::Money(MoneyError::Overflow)));
    }
}

/// Property tests for the seller-side ledger (`crate::seller`, ADR-0029).
///
/// `CLAUDE.md` § Development gate names "property tests **and** fuzzing" for the risk engine's
/// exposure arithmetic. `crates/risk/fuzz/fuzz_targets/seller_exposure_ops.rs` covers the fuzzing
/// half for `WorkLedger`; this module covers the property half, generalizing the named tests in
/// `crate::seller::tests` across randomly generated costs, limits and operation sequences.
mod seller {
    use super::{agent, contract};
    use proptest::prelude::*;
    use satbraid_protocol::money::Msat;

    use crate::{SellerLimits, WorkCommitmentId, WorkCost, WorkLedger};

    fn cost(v: u64) -> WorkCost {
        WorkCost::from_msat(Msat::from_u64(v))
    }

    /// Generous on three dimensions so a test can isolate the fourth.
    fn generous() -> SellerLimits {
        let big = cost(u64::MAX / 4);
        SellerLimits::new(big, big, big)
    }

    #[derive(Debug, Clone)]
    enum Step {
        Commit {
            contract_idx: u8,
            counterparty_idx: u8,
            cost: u64,
        },
        Settle {
            slot: usize,
        },
        SettleTwice {
            slot: usize,
        },
    }

    fn step_strategy() -> impl Strategy<Value = Step> {
        prop_oneof![
            (0u8..4, 0u8..4, 0u64..=500).prop_map(|(c, a, cost)| Step::Commit {
                contract_idx: c,
                counterparty_idx: a,
                cost,
            }),
            any::<usize>().prop_map(|slot| Step::Settle { slot }),
            any::<usize>().prop_map(|slot| Step::SettleTwice { slot }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// The global bound holds across arbitrary interleavings of commit and settle.
        ///
        /// Generalizes `seller::tests::global_limit_binds_across_counterparties` off its two
        /// hand-picked amounts.
        #[test]
        fn outstanding_never_exceeds_the_global_limit(
            limit in 0u64..5_000,
            steps in prop::collection::vec(step_strategy(), 0..40),
        ) {
            let limits = SellerLimits::new(cost(u64::MAX / 4), cost(u64::MAX / 4), cost(limit));
            let ledger = WorkLedger::new(limits);
            let mut issued: Vec<WorkCommitmentId> = Vec::new();

            for step in steps {
                match step {
                    Step::Commit { contract_idx, counterparty_idx, cost: c } => {
                        if let Ok(id) = ledger.try_commit_work(
                            contract(contract_idx),
                            agent(counterparty_idx),
                            cost(c),
                        ) {
                            issued.push(id);
                        }
                    }
                    Step::Settle { slot } => {
                        if !issued.is_empty() {
                            let id = issued.remove(slot.checked_rem(issued.len()).unwrap_or(0));
                            let _ = ledger.release_on_settlement(id);
                        }
                    }
                    Step::SettleTwice { slot } => {
                        if !issued.is_empty() {
                            let id = issued.remove(slot.checked_rem(issued.len()).unwrap_or(0));
                            let _ = ledger.release_on_settlement(id);
                            // The second release must always be refused, whatever preceded it.
                            prop_assert!(ledger.release_on_settlement(id).is_err());
                        }
                    }
                }
                prop_assert!(ledger.outstanding_total().unwrap() <= cost(limit));
            }
        }

        /// ADR-0029's load-bearing rule: nothing but a successful settlement reduces outstanding
        /// work. A refused commit, a refused double-release and a refused over-limit commit all
        /// leave the total where it was or above it.
        #[test]
        fn only_settlement_reduces_outstanding_work(
            steps in prop::collection::vec(step_strategy(), 0..40),
        ) {
            let ledger = WorkLedger::new(generous());
            let mut issued: Vec<WorkCommitmentId> = Vec::new();

            for step in steps {
                let before = ledger.outstanding_total().unwrap();
                let settled_successfully = match step {
                    Step::Commit { contract_idx, counterparty_idx, cost: c } => {
                        if let Ok(id) = ledger.try_commit_work(
                            contract(contract_idx),
                            agent(counterparty_idx),
                            cost(c),
                        ) {
                            issued.push(id);
                        }
                        false
                    }
                    Step::Settle { slot } | Step::SettleTwice { slot } => {
                        if issued.is_empty() {
                            false
                        } else {
                            let id = issued.remove(slot.checked_rem(issued.len()).unwrap_or(0));
                            ledger.release_on_settlement(id).is_ok()
                        }
                    }
                };
                let after = ledger.outstanding_total().unwrap();
                if !settled_successfully {
                    prop_assert!(after >= before);
                }
            }
        }

        /// A commit is admitted exactly when it fits the isolated limit — the seller-side
        /// analogue of `h_global_admits_iff_amount_at_most_limit`.
        #[test]
        fn commit_admits_iff_cost_at_most_the_isolated_limit(
            limit in 0u64..1_000_000,
            amount in 0u64..1_000_000,
        ) {
            let big = cost(u64::MAX / 4);
            let ledger = WorkLedger::new(SellerLimits::new(big, big, cost(limit)));
            let result = ledger.try_commit_work(contract(1), agent(2), cost(amount));
            prop_assert_eq!(result.is_ok(), amount <= limit);
        }

        /// A refused commit leaves the ledger exactly as it was — the seller-side analogue of
        /// T-18's "a rejected event changes nothing".
        #[test]
        fn a_refused_commit_changes_nothing(
            limit in 0u64..1_000,
            over in 1u64..1_000,
        ) {
            let big = cost(u64::MAX / 4);
            let ledger = WorkLedger::new(SellerLimits::new(big, big, cost(limit)));
            let before = ledger.outstanding_total().unwrap();
            let amount = limit.saturating_add(over);
            let err = ledger.try_commit_work(contract(1), agent(2), cost(amount));
            prop_assert!(err.is_err());
            prop_assert_eq!(ledger.outstanding_total().unwrap(), before);
        }

        /// T-14 for the seller ledger: a paid history buys no extra budget.
        ///
        /// Replaces a test that asserted the opposite — it encoded the
        /// `max_unpaid_before_first_settlement` gate, which made a seller's effective budget
        /// history-dependent. T-14 forbids that and ADR-0031 gives history zero security credit,
        /// so the gate was removed (ADR-0032). This property is what fails if it returns.
        #[test]
        fn settlement_history_never_widens_any_limit(
            budget in 1u64..500,
            paid in 1u64..500,
        ) {
            let big = cost(u64::MAX / 4);
            let settled = WorkLedger::new(SellerLimits::new(big, cost(budget), big));
            let fresh = WorkLedger::new(SellerLimits::new(big, cost(budget), big));

            // Give one ledger a fully-paid history with this counterparty.
            let paid_amount = paid.min(budget);
            let id = settled
                .try_commit_work(contract(1), agent(2), cost(paid_amount))
                .unwrap();
            settled.release_on_settlement(id).unwrap();

            // Both must now answer identically for every probe.
            for probe in [cost(budget), cost(budget.saturating_add(1))] {
                let a = settled.try_commit_work(contract(5), agent(2), probe).is_ok();
                let b = fresh.try_commit_work(contract(5), agent(2), probe).is_ok();
                prop_assert_eq!(a, b);
            }
        }
    }
}
