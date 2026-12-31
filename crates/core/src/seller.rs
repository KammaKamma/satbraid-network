//! Seller-side work admission for the deploying agent: the buyer-side [`Kernel`](crate::kernel::Kernel)'s
//! sibling, never its submodule.
//!
//! See ADR-0036 for the placement decision and the production contract this type is one half of.
//!
//! # Why a sibling, not a `Kernel` method
//!
//! The kernel's authorization path is buyer-side by construction: contract validation, exposure
//! reservation against *outgoing payment*, wallet authorization, rail dispatch. Seller exposure —
//! work already performed and not yet paid for — is a different quantity with different units
//! ([`WorkCost`](satbraid_risk::seller::WorkCost), never a payment amount) and different release
//! semantics. Folding it into `Kernel` would mix buyer and seller roles in one trusted surface,
//! and the kernel can neither meter a seller's cost nor authenticate a counterparty's settlement:
//! [`WorkCost`](satbraid_risk::seller::WorkCost) is caller-supplied and
//! [`release_on_settlement`](satbraid_risk::seller::WorkLedger::release_on_settlement) trusts its
//! caller. This guard therefore owns a [`WorkLedger`](satbraid_risk::seller::WorkLedger) beside the
//! kernel and narrows its API to exactly two operations — admission and authenticated release —
//! plus construction. There is no `would_exceed` query (a query and a decision are different
//! operations; only the atomic one is safe), no write-off, no expiry: timeout, silence, dispute
//! and FAIL release nothing (I-9).
//!
//! # Trust contract (enforced by the caller, documented here so misuse is reviewable)
//!
//! - **Settlement authenticity and exact binding are the host's duty.**
//!   [`SellerWorkGuard::release_on_authenticated_settlement`] releases whatever id it is given;
//!   the trusted host must authenticate the settlement (real receipt, exact preimage and amount
//!   match against the reservation's binding) before calling. Never expose this guard to the
//!   agent boundary.
//! - **Cost is an owner-approved bound, not a meter reading.** The `cost` argument must be an
//!   owner-approved ceiling fixed before work starts; the guard admits against it but cannot
//!   measure actual spend. Runtime enforcement (sandbox/cgroup, kill on overrun) lives with the
//!   executing host where the platform supports it — see ADR-0036.
//! - **One guard per host process.** The global budget is shared across worker threads through
//!   this single instance; never partition it per key (per-key is not Sybil defence, I-10/I-11).
//!
//! # What this type is not
//!
//! - **Not persistence.** Restart survival lives in the host journal that replays through
//!   [`SellerWorkGuard::restore`]; this guard is in-memory.
//! - **Not compensation, bond, reputation or adjudication.** See the
//!   [`seller`](satbraid_risk::seller) module docs: declining further work is declining future
//!   business, nothing more.

use satbraid_protocol::contract::ContractId;
use satbraid_protocol::identity::AgentId;
use satbraid_risk::seller::{
    RestoredCommitment, SellerError, SellerLimits, WorkCommitmentId, WorkCost, WorkLedger,
};

/// Admits seller-side work against fixed budgets and releases it on authenticated settlement.
///
/// The only seller-side choke point between the deploying agent's work loop and the
/// [`WorkLedger`](satbraid_risk::seller::WorkLedger): exactly two operations, both atomic.
pub struct SellerWorkGuard {
    ledger: WorkLedger,
}

impl SellerWorkGuard {
    /// Builds an empty guard under `limits`.
    #[must_use]
    pub fn new(limits: SellerLimits) -> Self {
        Self {
            ledger: WorkLedger::new(limits),
        }
    }

    /// Rebuilds a guard from the host journal's `Reserved`-minus-`Released` records.
    ///
    /// Fail-closed batch: the first record that cannot be restored aborts the whole
    /// reconstruction with its error, so the host never runs on a partially replayed
    /// budget. Returns the guard with the restored ids in input order — ids are preserved
    /// verbatim, so the host can rebuild its settlement bindings exactly. See
    /// [`WorkLedger::restore_reserved`] for why restored work counts toward later
    /// admissions without re-checking limits at restore time.
    ///
    /// # Errors
    ///
    /// Returns the first [`SellerError`] any record's restore reports (duplicate id or
    /// exhausted id space).
    pub fn restore(
        limits: SellerLimits,
        committed: &[RestoredCommitment],
    ) -> Result<(Self, Vec<WorkCommitmentId>), SellerError> {
        let guard = Self::new(limits);
        let mut ids = Vec::with_capacity(committed.len());
        for record in committed {
            ids.push(guard.ledger.restore_reserved(record)?);
        }
        Ok((guard, ids))
    }

    /// Admits one unit of work if every budget still covers it, atomically.
    ///
    /// Returns the commitment id the host must journal alongside its settlement binding
    /// (payment hash, amount, contract) and later present to
    /// [`SellerWorkGuard::release_on_authenticated_settlement`]. A refusal commits nothing.
    /// `cost` must be the owner-approved ceiling for this unit (see the module docs).
    ///
    /// # Errors
    ///
    /// Returns the [`SellerError`] naming the first exceeded budget, or refusal on
    /// overflow/exhaustion. Silence, timeout or dispute on other work never unblocks this.
    pub fn try_begin_work(
        &self,
        contract: ContractId,
        counterparty: AgentId,
        cost: WorkCost,
    ) -> Result<WorkCommitmentId, SellerError> {
        self.ledger.try_commit_work(contract, counterparty, cost)
    }

    /// Releases exactly the commitment the host authenticated a settlement for.
    ///
    /// The host must have verified a real settlement bound to this exact commitment id
    /// (receipt preimage and amount matched against the journaled binding) before calling:
    /// this method authenticates nothing itself. Partial settlement, paid-messages,
    /// timeouts and FAIL verdicts must never reach it (I-9).
    ///
    /// # Errors
    ///
    /// Returns [`SellerError::UnknownOrAlreadySettled`] for an unknown or already
    /// released id — a double release is refused rather than double-counted.
    pub fn release_on_authenticated_settlement(
        &self,
        id: WorkCommitmentId,
    ) -> Result<WorkCost, SellerError> {
        self.ledger.release_on_settlement(id)
    }
}

#[cfg(test)]
mod tests {
    // Same convention as the kernel crates: test bodies may expect, production code may not.
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use satbraid_protocol::money::Msat;

    fn contract(byte: u8) -> ContractId {
        ContractId::from_bytes([byte; 32])
    }

    fn agent(byte: u8) -> AgentId {
        AgentId::from_bytes([byte; 32])
    }

    fn cost(v: u64) -> WorkCost {
        WorkCost::from_msat(Msat::from_u64(v))
    }

    fn limits(per_contract: u64, per_counterparty: u64, global: u64) -> SellerLimits {
        SellerLimits::new(cost(per_contract), cost(per_counterparty), cost(global))
    }

    #[test]
    fn exhausted_budget_stops_work_and_only_settlement_reopens_it() {
        // The silence case: no settlement ever arrives for the second unit, so it stays
        // refused no matter how often it is retried.
        let guard = SellerWorkGuard::new(limits(1_000, 1_000, 1_000));
        let first = guard
            .try_begin_work(contract(1), agent(2), cost(1_000))
            .expect("first fits");
        for _ in 0..3 {
            assert!(guard
                .try_begin_work(contract(1), agent(2), cost(1))
                .is_err());
        }
        // Only an (host-authenticated) settlement reopens capacity, and only by exactly
        // what was released.
        guard
            .release_on_authenticated_settlement(first)
            .expect("release");
        guard
            .try_begin_work(contract(1), agent(2), cost(1_000))
            .expect("capacity restored");
    }

    #[test]
    fn settlement_on_one_key_never_widens_another_key() {
        // T-14 at the guard level: limits stay a pure function of configuration, so paying
        // key A cannot buy key B more budget.
        let guard = SellerWorkGuard::new(limits(u64::MAX, 500, u64::MAX));
        let a = guard
            .try_begin_work(contract(1), agent(1), cost(500))
            .expect("A fits");
        assert!(guard.try_begin_work(contract(2), agent(2), cost(1)).is_ok());
        guard
            .release_on_authenticated_settlement(a)
            .expect("A settles");
        let err = guard
            .try_begin_work(contract(2), agent(2), cost(500))
            .expect_err("B still bounded by its own 500");
        assert!(matches!(err, SellerError::ExceedsCounterpartyLimit { .. }));
    }

    #[test]
    fn restore_rebuilds_outstanding_and_keeps_release_binding() {
        let guard = SellerWorkGuard::new(limits(u64::MAX, u64::MAX, 1_000));
        let kept = guard
            .try_begin_work(contract(1), agent(2), cost(600))
            .expect("fits");
        let journaled = [
            RestoredCommitment {
                id: kept.to_u64(),
                contract: contract(1),
                counterparty: agent(2),
                cost: cost(600),
            },
            RestoredCommitment {
                id: 9,
                contract: contract(3),
                counterparty: agent(4),
                cost: cost(400),
            },
        ];
        let rebuilt = SellerWorkGuard::restore(limits(u64::MAX, u64::MAX, 1_000), &journaled)
            .expect("replay")
            .0;
        // 600 + 400 fills the global 1000: new work is refused until a settlement lands.
        assert!(rebuilt
            .try_begin_work(contract(5), agent(6), cost(1))
            .is_err());
        rebuilt
            .release_on_authenticated_settlement(kept)
            .expect("exact id releases");
        rebuilt
            .try_begin_work(contract(5), agent(6), cost(600))
            .expect("released capacity reusable");
    }

    #[test]
    fn restore_is_all_or_nothing() {
        let duplicate = [
            RestoredCommitment {
                id: 1,
                contract: contract(1),
                counterparty: agent(2),
                cost: cost(10),
            },
            RestoredCommitment {
                id: 1,
                contract: contract(1),
                counterparty: agent(2),
                cost: cost(10),
            },
        ];
        assert!(
            SellerWorkGuard::restore(limits(u64::MAX, u64::MAX, u64::MAX), &duplicate).is_err()
        );
    }
}
