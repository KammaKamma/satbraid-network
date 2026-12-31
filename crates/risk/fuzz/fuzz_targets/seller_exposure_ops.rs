//! Fuzzes `WorkLedger::try_commit_work`/`release_on_settlement` with arbitrary op sequences.
//!
//! Extends `CLAUDE.md` § Development gate's "risk engine (exposure arithmetic, concurrency)"
//! fuzzing requirement to the seller-side ledger added by
//! `docs/ADR/0029-seller-side-exposure-bounding.md`. The sibling target `exposure_ops` covers
//! `RiskLedger` (buyer side) only; this one covers the same class of arithmetic on the quantity
//! that bounds a seller's loss.
//!
//! Two invariants are checked, both of which the ADR's argument depends on:
//!
//! 1. **The global bound holds unconditionally.** Total outstanding unpaid work never exceeds
//!    `max_unpaid_global`, whatever sequence of commits and settlements produced it. This is the
//!    limit the ADR names as the one that actually caps loss (the per-counterparty limit is
//!    explicitly not a Sybil defence).
//! 2. **Only settlement reduces outstanding work.** After an operation that is not a successful
//!    `release_on_settlement`, the outstanding total never decreases. This is the load-bearing
//!    rule of ADR-0029 — timeout, silence and failure release nothing (I-9) — expressed as a
//!    property over arbitrary sequences rather than the handful of cases the unit tests enumerate.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use satbraid_protocol::contract::ContractId;
use satbraid_protocol::identity::AgentId;
use satbraid_protocol::money::Msat;
use satbraid_risk::{SellerLimits, WorkCommitmentId, WorkCost, WorkLedger};

const MAX_GLOBAL: u64 = 1_000_000;

#[derive(Debug, Arbitrary)]
enum Op {
    CommitWork {
        contract_idx: u8,
        counterparty_idx: u8,
        cost: u64,
    },
    SettleOldest,
    /// Settle the oldest commitment twice in a row.
    ///
    /// `WorkCommitmentId` has no public constructor by design, so an id from thin air is not
    /// representable. The reachable version of "release something that is not outstanding" is a
    /// double settlement, which is the case that would actually double-count if the ledger got it
    /// wrong.
    SettleOldestTwice,
}

fn cost(v: u64) -> WorkCost {
    WorkCost::from_msat(Msat::from_u64(v))
}

fuzz_target!(|ops: Vec<Op>| {
    let limits = SellerLimits::new(cost(MAX_GLOBAL), cost(MAX_GLOBAL), cost(MAX_GLOBAL));
    let ledger = WorkLedger::new(limits);
    let mut outstanding_ids: Vec<WorkCommitmentId> = Vec::new();

    for op in ops {
        // Every read is a `Result`; a refusal to sum (overflow) is a typed error, never a panic.
        let before = match ledger.outstanding_total() {
            Ok(total) => total,
            Err(_) => continue,
        };

        let was_successful_settlement = match op {
            Op::CommitWork {
                contract_idx,
                counterparty_idx,
                cost: raw_cost,
            } => {
                let contract = ContractId::from_bytes([contract_idx; 32]);
                let counterparty = AgentId::from_bytes([counterparty_idx; 32]);
                if let Ok(id) = ledger.try_commit_work(contract, counterparty, cost(raw_cost)) {
                    outstanding_ids.push(id);
                }
                false
            }
            Op::SettleOldest => {
                if outstanding_ids.is_empty() {
                    false
                } else {
                    let id = outstanding_ids.remove(0);
                    ledger.release_on_settlement(id).is_ok()
                }
            }
            Op::SettleOldestTwice => {
                if outstanding_ids.is_empty() {
                    false
                } else {
                    let id = outstanding_ids.remove(0);
                    let first = ledger.release_on_settlement(id).is_ok();
                    let second = ledger.release_on_settlement(id);
                    assert!(
                        second.is_err(),
                        "a commitment settled twice must be refused the second time"
                    );
                    first
                }
            }
        };

        let after = match ledger.outstanding_total() {
            Ok(total) => total,
            Err(_) => continue,
        };

        // Invariant 1: the global bound is never exceeded.
        assert!(
            after <= cost(MAX_GLOBAL),
            "outstanding {after} exceeded the global limit {}",
            cost(MAX_GLOBAL)
        );

        // Invariant 2: nothing but a successful settlement ever reduces outstanding work.
        if !was_successful_settlement {
            assert!(
                after >= before,
                "outstanding work fell from {before} to {after} without a settlement"
            );
        }
    }
});
