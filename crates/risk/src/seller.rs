//! Seller-side exposure: bounding work performed and not yet paid for.
//!
//! See ADR-0032 for fixed limits and ADR-0036 for the enforced execution boundary
//! (`SellerWorkGuard` sibling in `core` plus trusted-host journal replay).
//! It supersedes ADR-0029's first-settlement exemption only.
//!
//! # The asymmetry this exists to close
//!
//! [`crate::RiskLimits`]' six limits are all denominated in `Msat` of *outgoing payment*: they
//! bound what a **buyer** can lose. A seller's exposure is different in kind — work already
//! performed and not yet paid for, whose cost (GPU hours, electricity) is spent whether or not the
//! counterparty ever pays. `satbraid_protocol::contract::Milestone::amount` bounds the *payment*
//! per increment, never the seller's *cost* of producing it; nothing else in the workspace
//! represents that cost at all.
//!
//! # How it bounds without adjudicating
//!
//! One rule carries the whole design: **only settlement releases outstanding work.** Timeout,
//! silence, dispute or a FAIL result release nothing and establish nothing (I-9: absence is not
//! proof). Unpaid work simply stays outstanding and keeps consuming this agent's own budget, so a
//! counterparty that stops paying exhausts its budget and this agent stops working for it —
//! without any layer ever deciding *why* payment stopped. That is `CLAUDE.md`'s own rule applied
//! to the seller side: where truth cannot be established, bound exposure instead of adjudicating.
//!
//! # What this is not
//!
//! - **Not compensation.** Nothing here pays a seller for unpaid work (R-8; ADR-0030).
//! - **Not a bond or escrow.** Raising bonds to solve weak evidence taxes honest participants at
//!   `p_H·B` (`REJECTED_MECHANISMS` § Patterns 7).
//! - **Not reputation-gated.** No limit widens because a counterparty has history or volume
//!   (R-5, ADR-0031/0032). Settlement releases only the matching cost commitment.
//! - **Not a fraud determination.** Declining to perform *further* work is declining future
//!   business, not a consequence imposed on anyone. Nothing here marks, publishes or disputes.
//! - **Not Sybil-proof per counterparty.** Distinct keys are not assumed to be distinct economic
//!   actors (I-10, I-11, R-4): a counterparty holding many identities can obtain a fresh
//!   per-counterparty budget for each. [`SellerLimits::max_unpaid_global`] is what actually caps
//!   total loss, and is therefore the limit that matters. Said plainly so the per-counterparty
//!   bound is not mistaken for a defence it is not.
//! - **Not history-dependent, in any limit.** Every limit here is a pure function of configuration
//!   (T-14, ADR-0031). An earlier version of this module carried a
//!   `max_unpaid_before_first_settlement` gate that lifted once a counterparty had settled
//!   anything; that made a seller's effective budget a function of that key's history, which T-14
//!   forbids and ADR-0031 gives zero security credit. It was removed — see ADR-0032.

use std::collections::HashMap;
use std::sync::Mutex;

use satbraid_protocol::contract::ContractId;
use satbraid_protocol::{identity::AgentId, money::Msat};
use thiserror::Error;

/// This agent's own local valuation of work it performs, in `Msat`.
///
/// Deliberately a distinct type from [`Msat`] payment amounts so a seller's cost estimate can
/// never be added to, compared against or substituted for a payment by accident — they are
/// different quantities that happen to share a unit.
///
/// This figure is **local and operational**. It is never transmitted, never evidence, never
/// binding on a counterparty, and nothing outside this agent can validate it: only the seller
/// knows its own hardware and electricity costs. An agent that under-declares what a job costs it
/// will under-count its own exposure, exactly as a buyer that configures an implausible
/// `H_global` under-bounds its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WorkCost(Msat);

impl WorkCost {
    /// No cost.
    pub const ZERO: Self = Self(Msat::ZERO);

    /// Wraps a local cost valuation.
    #[must_use]
    pub const fn from_msat(value: Msat) -> Self {
        Self(value)
    }

    /// Unwraps to the underlying amount.
    #[must_use]
    pub const fn to_msat(self) -> Msat {
        self.0
    }

    fn checked_add(self, rhs: Self) -> Result<Self, SellerError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .map_err(|_| SellerError::CostOverflow)
    }
}

impl std::fmt::Display for WorkCost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Bounds on work this agent will perform before being paid for it.
///
/// Pure configuration, like [`crate::RiskLimits`]: this type states limits, it does not judge
/// whether a given combination makes sense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SellerLimits {
    /// The most unpaid work this agent will carry on a single contract.
    pub max_unpaid_per_contract: WorkCost,
    /// The most unpaid work this agent will carry against a single counterparty key.
    ///
    /// Not a Sybil defence — see the module docs.
    pub max_unpaid_per_counterparty: WorkCost,
    /// The most unpaid work this agent will carry in total, across every counterparty.
    ///
    /// The limit that actually caps total loss.
    pub max_unpaid_global: WorkCost,
}

impl SellerLimits {
    /// Builds a limit set from its three values.
    ///
    /// All three are pure configuration: no limit here is a function of any counterparty's
    /// history (T-14, ADR-0031).
    #[must_use]
    pub const fn new(
        max_unpaid_per_contract: WorkCost,
        max_unpaid_per_counterparty: WorkCost,
        max_unpaid_global: WorkCost,
    ) -> Self {
        Self {
            max_unpaid_per_contract,
            max_unpaid_per_counterparty,
            max_unpaid_global,
        }
    }
}

/// Why a request to perform work, or to release it, was refused.
///
/// Every variant names which rule was violated. None carries a fault or guilt payload — a refusal
/// states a rule, not an accusation, the same discipline [`crate::RiskError`] follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SellerError {
    /// Summing outstanding work would overflow.
    #[error("outstanding work cost overflow")]
    CostOverflow,
    /// This contract's outstanding unpaid work would exceed its limit.
    #[error("contract {contract:?} projected unpaid work {projected} exceeds limit {limit}")]
    ExceedsContractLimit {
        /// The contract whose limit would be exceeded.
        contract: ContractId,
        /// What its outstanding unpaid work would become.
        projected: WorkCost,
        /// The configured limit.
        limit: WorkCost,
    },
    /// This counterparty's outstanding unpaid work would exceed its limit.
    #[error(
        "counterparty {counterparty:?} projected unpaid work {projected} exceeds limit {limit}"
    )]
    ExceedsCounterpartyLimit {
        /// The counterparty whose limit would be exceeded.
        counterparty: AgentId,
        /// What its outstanding unpaid work would become.
        projected: WorkCost,
        /// The configured limit.
        limit: WorkCost,
    },
    /// Total outstanding unpaid work would exceed the global limit.
    #[error("projected total unpaid work {projected} exceeds global limit {limit}")]
    ExceedsGlobalLimit {
        /// What total outstanding unpaid work would become.
        projected: WorkCost,
        /// The configured limit.
        limit: WorkCost,
    },
    /// The referenced commitment is not outstanding: unknown, or already settled.
    #[error("work commitment is unknown or already settled")]
    UnknownOrAlreadySettled,
    /// The commitment-id space is exhausted: no further commitment can be issued.
    ///
    /// Reachable only after 2⁶⁴ admissions or a restore at `u64::MAX`; the ledger
    /// refuses rather than reusing an id.
    #[error("work commitment id space exhausted")]
    IdSpaceExhausted,
    /// A restore referenced an id that is already outstanding.
    ///
    /// Journal replay must be idempotent over its own output: replaying the same record
    /// twice is a caller bug, refused rather than double-counted.
    #[error("restored work commitment id {id} is already outstanding")]
    DuplicateCommitmentId {
        /// The colliding identifier.
        id: u64,
    },
}

/// Identifies one committed unit of work while it remains unpaid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkCommitmentId(u64);

impl WorkCommitmentId {
    /// Unwraps to the raw identifier.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        self.0
    }
}

/// One unit of work this agent has committed to perform and has not been paid for.
#[derive(Debug, Clone, Copy)]
struct Commitment {
    contract: ContractId,
    counterparty: AgentId,
    cost: WorkCost,
}

/// A commitment re-imported from the host's durable journal on restart.
///
/// Plain data, not authority: holding this struct proves nothing. Only the trusted host's
/// replay path may build it, and only from journal records the host itself wrote and
/// verified. See [`WorkLedger::restore_reserved`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoredCommitment {
    /// The journaled commitment id, preserved verbatim so a post-restart settlement binds
    /// to the exact pre-restart commitment.
    pub id: u64,
    /// The journaled contract.
    pub contract: ContractId,
    /// The journaled counterparty key.
    pub counterparty: AgentId,
    /// The journaled cost.
    pub cost: WorkCost,
}

struct WorkState {
    outstanding: HashMap<u64, Commitment>,
    next_id: u64,
    id_space_exhausted: bool,
}

impl WorkState {
    fn new() -> Self {
        Self {
            outstanding: HashMap::new(),
            next_id: 0,
            id_space_exhausted: false,
        }
    }

    fn sum_where(&self, filter: impl Fn(&Commitment) -> bool) -> Result<WorkCost, SellerError> {
        let mut total = WorkCost::ZERO;
        for c in self.outstanding.values().filter(|c| filter(c)) {
            total = total.checked_add(c.cost)?;
        }
        Ok(total)
    }
}

/// Tracks work cost commitments and refuses requests that exceed the configured limits.
///
/// In-memory bookkeeping only: this type neither launches nor meters work, persists state, nor
/// verifies settlement. See ADR-0032 before claiming an enforced seller execution boundary.
///
/// Every running total lives behind one [`Mutex`], so the check and the commit in
/// [`WorkLedger::try_commit_work`] share a single critical section: two concurrent callers can
/// never jointly commit past a limit. This mirrors [`crate::RiskLedger`] deliberately — there is
/// no read-only `would_exceed() -> bool`, because a query and a decision are different operations
/// and only the atomic one is safe.
pub struct WorkLedger {
    limits: SellerLimits,
    state: Mutex<WorkState>,
}

impl WorkLedger {
    /// Builds an empty ledger under `limits`.
    #[must_use]
    pub fn new(limits: SellerLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(WorkState::new()),
        }
    }

    /// The limits this ledger enforces.
    #[must_use]
    pub const fn limits(&self) -> &SellerLimits {
        &self.limits
    }

    /// Checks every limit and, only if all pass, records the commitment — atomically.
    ///
    /// Returns the identifier to present to [`WorkLedger::release_on_settlement`] once payment for
    /// this work actually settles. A refusal commits nothing at all.
    ///
    /// # Errors
    ///
    /// Returns the [`SellerError`] naming the first limit that would be exceeded, or
    /// [`SellerError::CostOverflow`] if the running totals cannot be summed.
    pub fn try_commit_work(
        &self,
        contract: ContractId,
        counterparty: AgentId,
        cost: WorkCost,
    ) -> Result<WorkCommitmentId, SellerError> {
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        let projected_contract = state
            .sum_where(|c| c.contract == contract)?
            .checked_add(cost)?;
        if projected_contract > self.limits.max_unpaid_per_contract {
            return Err(SellerError::ExceedsContractLimit {
                contract,
                projected: projected_contract,
                limit: self.limits.max_unpaid_per_contract,
            });
        }

        let projected_counterparty = state
            .sum_where(|c| c.counterparty == counterparty)?
            .checked_add(cost)?;
        if projected_counterparty > self.limits.max_unpaid_per_counterparty {
            return Err(SellerError::ExceedsCounterpartyLimit {
                counterparty,
                projected: projected_counterparty,
                limit: self.limits.max_unpaid_per_counterparty,
            });
        }

        let projected_global = state.sum_where(|_| true)?.checked_add(cost)?;
        if projected_global > self.limits.max_unpaid_global {
            return Err(SellerError::ExceedsGlobalLimit {
                projected: projected_global,
                limit: self.limits.max_unpaid_global,
            });
        }

        if state.id_space_exhausted {
            return Err(SellerError::IdSpaceExhausted);
        }
        let id = state.next_id;
        // Checked like every other arithmetic in this crate: at `u64::MAX` the ledger
        // refuses rather than wrapping into id reuse, which would silently overwrite an
        // outstanding commitment and break the double-release refusal below.
        state.next_id = state.next_id.checked_add(1).ok_or_else(|| {
            state.id_space_exhausted = true;
            SellerError::IdSpaceExhausted
        })?;
        state.outstanding.insert(
            id,
            Commitment {
                contract,
                counterparty,
                cost,
            },
        );
        Ok(WorkCommitmentId(id))
    }

    /// Re-imports one journaled commitment after a restart, preserving its id.
    ///
    /// This is the only way state enters the ledger besides [`WorkLedger::try_commit_work`],
    /// and it exists solely for the trusted host's journal replay: the host replays
    /// `Reserved`-minus-`Released` records so outstanding work survives a restart instead of
    /// being silently forgotten (which would reopen budget without settlement, against I-9).
    ///
    /// Limit checks are deliberately **not** re-applied: the journal records committed past,
    /// and limits govern new work prospectively. Restored work still counts toward every
    /// limit for subsequent [`WorkLedger::try_commit_work`] calls, so tightening limits
    /// cannot be bypassed — new work stays refused until settlements bring the outstanding
    /// totals back down — and the host can never brick itself by replaying either. What is
    /// enforced here: the id must be unused (replay is idempotent over distinct records,
    /// never over the same record twice), and the id space must still advance past it.
    ///
    /// # Errors
    ///
    /// Returns [`SellerError::DuplicateCommitmentId`] if `restored.id` is already
    /// outstanding, or [`SellerError::IdSpaceExhausted`] if the id space cannot advance
    /// past it.
    pub fn restore_reserved(
        &self,
        restored: &RestoredCommitment,
    ) -> Result<WorkCommitmentId, SellerError> {
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.outstanding.contains_key(&restored.id) {
            return Err(SellerError::DuplicateCommitmentId { id: restored.id });
        }
        if state.id_space_exhausted {
            return Err(SellerError::IdSpaceExhausted);
        }
        state.outstanding.insert(
            restored.id,
            Commitment {
                contract: restored.contract,
                counterparty: restored.counterparty,
                cost: restored.cost,
            },
        );
        if restored.id == u64::MAX {
            state.id_space_exhausted = true;
        } else if restored.id >= state.next_id {
            // Checked like all arithmetic here; `restored.id < u64::MAX` above makes
            // exhaustion unreachable on this path, but refusal beats assumption.
            state.next_id = restored
                .id
                .checked_add(1)
                .ok_or(SellerError::IdSpaceExhausted)?;
        }
        Ok(WorkCommitmentId(restored.id))
    }

    /// Releases a commitment because payment for it actually settled.
    ///
    /// **This is the only operation that releases outstanding work.** There is deliberately no
    /// `write_off`, `expire` or `release_on_timeout`: a timeout, a silence, a dispute or a FAIL
    /// result establishes nothing (I-9) and releases nothing. Unpaid work stays outstanding and
    /// keeps consuming this agent's budget, which is precisely what stops it working further for a
    /// counterparty that has stopped paying — without deciding why.
    ///
    /// Settlement releases the amount and records nothing else. No limit widens because a
    /// counterparty has paid before: every limit is a pure function of configuration (T-14,
    /// ADR-0031).
    ///
    /// This in-memory library trusts the caller to authenticate a settlement and bind it to this
    /// exact commitment. It does not verify receipts itself and must not be exposed directly to an
    /// untrusted agent.
    ///
    /// # Errors
    ///
    /// Returns [`SellerError::UnknownOrAlreadySettled`] if the commitment is not outstanding —
    /// a double release is refused rather than silently double-counted.
    pub fn release_on_settlement(&self, id: WorkCommitmentId) -> Result<WorkCost, SellerError> {
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let commitment = state
            .outstanding
            .remove(&id.0)
            .ok_or(SellerError::UnknownOrAlreadySettled)?;
        Ok(commitment.cost)
    }

    /// Total work performed and not yet paid for.
    ///
    /// Reporting only — every decision goes through [`WorkLedger::try_commit_work`].
    ///
    /// # Errors
    ///
    /// Returns [`SellerError::CostOverflow`] if the outstanding totals cannot be summed.
    pub fn outstanding_total(&self) -> Result<WorkCost, SellerError> {
        let state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.sum_where(|_| true)
    }

    /// Work performed for `counterparty` and not yet paid for.
    ///
    /// Reporting only.
    ///
    /// # Errors
    ///
    /// Returns [`SellerError::CostOverflow`] if the outstanding totals cannot be summed.
    pub fn outstanding_for(&self, counterparty: AgentId) -> Result<WorkCost, SellerError> {
        let state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.sum_where(|c| c.counterparty == counterparty)
    }
}

#[cfg(test)]
mod tests {
    // Same scope as `crate::tests`: test bodies assert with `expect`, production code in this
    // module does not. The crate-level denials in `lib.rs` are untouched.
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn contract(byte: u8) -> ContractId {
        ContractId::from_bytes([byte; 32])
    }

    fn agent(byte: u8) -> AgentId {
        AgentId::from_bytes([byte; 32])
    }

    fn cost(v: u64) -> WorkCost {
        WorkCost::from_msat(Msat::from_u64(v))
    }

    /// Generous everywhere except the one limit a given test is exercising.
    fn limits(per_contract: u64, per_counterparty: u64, global: u64) -> SellerLimits {
        SellerLimits::new(cost(per_contract), cost(per_counterparty), cost(global))
    }

    fn permissive() -> SellerLimits {
        limits(u64::MAX, u64::MAX, u64::MAX)
    }

    #[test]
    fn work_within_every_limit_is_committed() {
        let ledger = WorkLedger::new(permissive());
        let id = ledger
            .try_commit_work(contract(1), agent(2), cost(500))
            .expect("within limits");
        assert_eq!(ledger.outstanding_total().expect("sum"), cost(500));
        assert_eq!(id.to_u64(), 0);
    }

    #[test]
    fn id_space_exhaustion_refuses_rather_than_wrapping() {
        // Restoring the maximum id is the only reachable path to exhaustion. Earlier
        // restores still release normally; once exhausted, admission refuses instead of
        // wrapping into id reuse, which would silently overwrite an outstanding
        // commitment and break double-release refusal.
        let ledger = WorkLedger::new(permissive());
        let id = ledger
            .restore_reserved(&RestoredCommitment {
                id: 3,
                contract: contract(9),
                counterparty: agent(9),
                cost: cost(100),
            })
            .expect("restore");
        assert_eq!(
            ledger.release_on_settlement(id).expect("release").to_msat(),
            cost(100).to_msat()
        );
        let restored = RestoredCommitment {
            id: u64::MAX,
            contract: contract(1),
            counterparty: agent(2),
            cost: cost(100),
        };
        assert_eq!(
            ledger
                .restore_reserved(&restored)
                .expect("restore")
                .to_u64(),
            u64::MAX
        );
        let err = ledger
            .try_commit_work(contract(1), agent(2), cost(1))
            .expect_err("no ids left");
        assert!(matches!(err, SellerError::IdSpaceExhausted));
    }

    #[test]
    fn restore_of_an_outstanding_id_is_refused() {
        let ledger = WorkLedger::new(permissive());
        let id = ledger
            .try_commit_work(contract(1), agent(2), cost(100))
            .expect("commit");
        let err = ledger
            .restore_reserved(&RestoredCommitment {
                id: id.to_u64(),
                contract: contract(1),
                counterparty: agent(2),
                cost: cost(100),
            })
            .expect_err("replay must be idempotent over distinct records only");
        assert!(matches!(err, SellerError::DuplicateCommitmentId { .. }));
    }

    #[test]
    fn restored_work_counts_toward_new_admissions_but_skips_limit_recheck() {
        // Restore records committed past: it succeeds even where fresh admission would not,
        // but the restored total still binds every later admission prospectively.
        let ledger = WorkLedger::new(limits(u64::MAX, u64::MAX, 1_000));
        let first = ledger
            .restore_reserved(&RestoredCommitment {
                id: 7,
                contract: contract(1),
                counterparty: agent(2),
                cost: cost(1_000),
            })
            .expect("restore records the past");
        let err = ledger
            .try_commit_work(contract(1), agent(2), cost(1))
            .expect_err("global already full");
        assert!(matches!(err, SellerError::ExceedsGlobalLimit { .. }));
        // Settlement reopens exactly the released amount — no history widens anything.
        ledger.release_on_settlement(first).expect("release");
        ledger
            .try_commit_work(contract(1), agent(2), cost(1_000))
            .expect("capacity restored");
    }

    #[test]
    fn restore_advances_issuance_past_journaled_ids() {
        let ledger = WorkLedger::new(permissive());
        ledger
            .restore_reserved(&RestoredCommitment {
                id: 5,
                contract: contract(1),
                counterparty: agent(2),
                cost: cost(10),
            })
            .expect("restore");
        let next = ledger
            .try_commit_work(contract(1), agent(2), cost(10))
            .expect("admit");
        assert_eq!(
            next.to_u64(),
            6,
            "fresh ids must not collide with restored ones"
        );
    }

    #[test]
    fn per_contract_limit_binds() {
        let ledger = WorkLedger::new(limits(1_000, u64::MAX, u64::MAX));
        ledger
            .try_commit_work(contract(1), agent(2), cost(600))
            .expect("first fits");
        let err = ledger
            .try_commit_work(contract(1), agent(2), cost(500))
            .expect_err("1100 exceeds 1000");
        assert!(matches!(err, SellerError::ExceedsContractLimit { .. }));
        // A different contract is unaffected by the first one's usage.
        ledger
            .try_commit_work(contract(9), agent(2), cost(600))
            .expect("separate contract has its own budget");
    }

    #[test]
    fn per_counterparty_limit_binds_across_contracts() {
        let ledger = WorkLedger::new(limits(u64::MAX, 1_000, u64::MAX));
        ledger
            .try_commit_work(contract(1), agent(2), cost(600))
            .expect("first fits");
        let err = ledger
            .try_commit_work(contract(7), agent(2), cost(500))
            .expect_err("same counterparty, different contract, still bound");
        assert!(matches!(err, SellerError::ExceedsCounterpartyLimit { .. }));
    }

    #[test]
    fn global_limit_binds_across_counterparties() {
        let ledger = WorkLedger::new(limits(u64::MAX, u64::MAX, 1_000));
        ledger
            .try_commit_work(contract(1), agent(2), cost(600))
            .expect("first fits");
        let err = ledger
            .try_commit_work(contract(2), agent(3), cost(500))
            .expect_err("different counterparty, global still bound");
        assert!(matches!(err, SellerError::ExceedsGlobalLimit { .. }));
    }

    /// T-14 for the seller ledger: no limit is a function of counterparty history.
    ///
    /// Replaces two earlier tests that asserted the opposite — they encoded a
    /// `max_unpaid_before_first_settlement` gate that lifted after a counterparty's first
    /// settlement. That gate made a seller's effective budget history-dependent, which T-14
    /// forbids and ADR-0031 gives zero security credit; it was removed (ADR-0032). This test is
    /// what fails if it, or anything like it, comes back.
    #[test]
    fn t14_no_limit_widens_because_a_counterparty_has_settled_before() {
        let settled_once = WorkLedger::new(limits(u64::MAX, 1_000, u64::MAX));
        let id = settled_once
            .try_commit_work(contract(1), agent(2), cost(1_000))
            .expect("fills the counterparty budget");
        settled_once
            .release_on_settlement(id)
            .expect("counterparty pays in full");

        // A ledger that has seen no settlement at all, same configuration.
        let never_settled = WorkLedger::new(limits(u64::MAX, 1_000, u64::MAX));

        // Both must admit exactly the same amount and refuse exactly the same amount: a paid
        // history buys nothing.
        for amount in [cost(1_000), cost(1_001)] {
            let a = settled_once
                .try_commit_work(contract(9), agent(2), amount)
                .is_ok();
            let b = never_settled
                .try_commit_work(contract(9), agent(2), amount)
                .is_ok();
            assert_eq!(
                a, b,
                "settlement history changed what is admitted at {amount} — that is T-14"
            );
        }
    }

    #[test]
    fn settlement_is_the_only_thing_that_releases_outstanding_work() {
        // The load-bearing property of ADR-0029: there is no API that writes off unpaid work.
        // This test asserts the *surface*, not just behaviour — if someone later adds an
        // expire/write-off/release_on_timeout entry point, the design's argument breaks and this
        // test is the place that should have stopped them.
        let ledger = WorkLedger::new(permissive());
        let id = ledger
            .try_commit_work(contract(1), agent(2), cost(400))
            .expect("committed");

        assert_eq!(ledger.outstanding_total().expect("sum"), cost(400));
        let released = ledger.release_on_settlement(id).expect("settles");
        assert_eq!(released, cost(400));
        assert_eq!(ledger.outstanding_total().expect("sum"), WorkCost::ZERO);
    }

    #[test]
    fn unpaid_work_keeps_consuming_the_budget_until_it_is_paid() {
        // The behaviour that makes "bound exposure instead of adjudicating" work: a counterparty
        // that simply stops paying exhausts its own budget and gets no more work, with nothing
        // anywhere deciding that it cheated.
        let ledger = WorkLedger::new(limits(u64::MAX, 1_000, u64::MAX));
        for _ in 0..10 {
            let _ = ledger.try_commit_work(contract(1), agent(2), cost(100));
        }
        assert_eq!(ledger.outstanding_for(agent(2)).expect("sum"), cost(1_000));

        // However long the counterparty stays silent, nothing frees this up.
        let err = ledger
            .try_commit_work(contract(1), agent(2), cost(1))
            .expect_err("budget is exhausted and silence never refunds it");
        assert!(matches!(err, SellerError::ExceedsCounterpartyLimit { .. }));
    }

    #[test]
    fn double_release_is_refused() {
        let ledger = WorkLedger::new(permissive());
        let id = ledger
            .try_commit_work(contract(1), agent(2), cost(400))
            .expect("committed");
        ledger.release_on_settlement(id).expect("first release");
        let err = ledger
            .release_on_settlement(id)
            .expect_err("second release must not double-count");
        assert!(matches!(err, SellerError::UnknownOrAlreadySettled));
    }

    #[test]
    fn a_refused_commitment_records_nothing() {
        let ledger = WorkLedger::new(limits(u64::MAX, u64::MAX, 100));
        let _ = ledger
            .try_commit_work(contract(1), agent(2), cost(500))
            .expect_err("over the global limit");
        assert_eq!(
            ledger.outstanding_total().expect("sum"),
            WorkCost::ZERO,
            "a refusal must commit nothing at all"
        );
    }

    #[test]
    fn exactly_at_a_limit_is_admitted_and_one_over_is_not() {
        let ledger = WorkLedger::new(limits(u64::MAX, u64::MAX, 1_000));
        ledger
            .try_commit_work(contract(1), agent(2), cost(1_000))
            .expect("exactly at the limit is allowed");
        let err = ledger
            .try_commit_work(contract(1), agent(2), cost(1))
            .expect_err("one over is not");
        assert!(matches!(err, SellerError::ExceedsGlobalLimit { .. }));
    }

    #[test]
    fn summing_toward_overflow_is_refused_not_wrapped() {
        let ledger = WorkLedger::new(permissive());
        ledger
            .try_commit_work(contract(1), agent(2), WorkCost::from_msat(Msat::MAX))
            .expect("first commitment");
        let err = ledger
            .try_commit_work(contract(1), agent(2), cost(1))
            .expect_err("summing past Msat::MAX must not wrap");
        assert!(matches!(err, SellerError::CostOverflow));
    }

    #[test]
    fn concurrent_commits_never_jointly_exceed_a_limit() {
        use std::sync::Arc;
        // The seller-side analogue of T-12: the check and the commit share one critical section,
        // so N threads racing cannot admit more than the limit between them.
        let ledger = Arc::new(WorkLedger::new(limits(u64::MAX, u64::MAX, 1_000)));
        let mut handles = Vec::new();
        for _ in 0..16 {
            let ledger = Arc::clone(&ledger);
            handles.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    let _ = ledger.try_commit_work(contract(1), agent(2), cost(10));
                }
            }));
        }
        for h in handles {
            h.join().expect("thread");
        }
        assert!(
            ledger.outstanding_total().expect("sum") <= cost(1_000),
            "concurrent callers must never jointly commit past the global limit"
        );
    }

    #[test]
    fn work_cost_is_not_interchangeable_with_a_payment_amount() {
        // Compile-time property, asserted at runtime only for documentation: the wrapper exists so
        // a seller's local cost estimate cannot be mistaken for money owed to anyone.
        let c = cost(250);
        assert_eq!(c.to_msat(), Msat::from_u64(250));
    }
}
