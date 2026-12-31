//! The exposure ledger and its atomic check-and-reserve operation.

use std::collections::HashMap;
use std::sync::Mutex;

use satbraid_protocol::contract::ContractId;
use satbraid_protocol::{identity::AgentId, money::Msat};

use crate::error::RiskError;
use crate::limits::RiskLimits;
use crate::reservation::{Reservation, ReservationId, ReservationRequest};
use crate::time::Timestamp;
use crate::SignedPaymentApproval;

/// The rolling window `H_daily` is measured over, in the caller's own time unit.
///
/// A pure constant, not state: the window this crate applies to a reservation's timestamp never
/// changes, so nothing about "which day it is" is stored anywhere in this crate.
const DAILY_WINDOW: u64 = 86_400;

/// One admitted reservation's contribution to every running total it affects.
#[derive(Debug, Clone, Copy)]
struct Entry {
    contract: ContractId,
    counterparty: AgentId,
    amount: Msat,
    opened_at: Timestamp,
}

/// Everything the ledger mutates, behind one lock.
///
/// Keeping every running total inside the same `Mutex` as the reservation set — rather than, say,
/// a set of per-contract locks — is what makes `try_reserve` atomic (T-12): a concurrent caller
/// either observes the state entirely before this reservation or entirely after it, never a
/// partial update, because there is exactly one critical section that ever mutates anything.
struct LedgerState {
    reservations: HashMap<u64, Entry>,
    completed: Vec<Entry>,
    next_id: u64,
    /// Nonces of human approvals that have already admitted a reservation, with the expiry each
    /// one carried. A human approval is single-use: without this set, one signature admits an
    /// unbounded number of above-threshold reservations until it expires — which is exactly the
    /// bound the approval exists to impose. Entries are dropped once their own expiry has passed,
    /// since an expired approval is refused by `authenticate` anyway and keeping it would let the
    /// set grow without bound.
    consumed_approvals: HashMap<[u8; 32], u64>,
    /// The largest `now` any admission has ever supplied, used to retire completed debits.
    ///
    /// `completed` would otherwise be append-only and grow without bound for the lifetime of the
    /// process, making both memory and every `daily_total` scan grow linearly in the number of
    /// payments a node has ever settled. A debit is retired once this high-water mark has moved
    /// more than `DAILY_WINDOW` past its admission, which is exactly when `daily_total` stops
    /// counting it. Retiring against the high-water mark rather than the current call's `now`
    /// keeps the decision monotone, so one outlier timestamp cannot retire entries that later
    /// calls would still have counted.
    ///
    /// This is the one place the crate's "skew widens the window, never narrows it" rule is
    /// bounded: a caller whose clock jumps *backwards* by more than `DAILY_WINDOW` after a
    /// forward jump will not see already-retired debits counted again. Timestamps are documented
    /// as monotonically meaningful, so that is out of contract — and the alternative is unbounded
    /// growth, which is a hard availability failure rather than a rounding one.
    high_water: u64,
}

impl LedgerState {
    fn new() -> Self {
        Self {
            reservations: HashMap::new(),
            completed: Vec::new(),
            next_id: 0,
            consumed_approvals: HashMap::new(),
            high_water: 0,
        }
    }

    /// Sums the amounts of admitted reservations matching `filter`, refusing to overflow.
    fn sum_where(&self, filter: impl Fn(&Entry) -> bool) -> Result<Msat, RiskError> {
        let mut total = Msat::ZERO;
        for entry in self.reservations.values().filter(|entry| filter(entry)) {
            total = total.checked_add(entry.amount)?;
        }
        Ok(total)
    }

    /// Retires completed debits that have aged out of the rolling window for good.
    fn retire_aged_out(&mut self, now: Timestamp) {
        self.high_water = self.high_water.max(now.to_u64());
        let horizon = Timestamp::from_u64(self.high_water);
        self.completed
            .retain(|entry| entry.opened_at.is_within(horizon, DAILY_WINDOW));
    }

    fn daily_total(&self, now: Timestamp) -> Result<Msat, RiskError> {
        let open = self.sum_where(|entry| entry.opened_at.is_within(now, DAILY_WINDOW))?;
        let mut total = open;
        for entry in self
            .completed
            .iter()
            .filter(|entry| entry.opened_at.is_within(now, DAILY_WINDOW))
        {
            total = total.checked_add(entry.amount)?;
        }
        Ok(total)
    }
}

/// Tracks reserved exposure against a fixed [`RiskLimits`] configuration.
///
/// The only way to open exposure is [`RiskLedger::try_reserve`], which checks all six limits and
/// commits atomically; there is no read-only `check_limit() -> bool` entry point, deliberately —
/// see `docs/security/ECONOMIC_SECURITY.md` § 3.
pub struct RiskLedger {
    limits: RiskLimits,
    human_approver: Option<AgentId>,
    state: Mutex<LedgerState>,
}

impl RiskLedger {
    /// Creates an empty ledger under the given limits.
    #[must_use]
    pub fn new(limits: RiskLimits) -> Self {
        Self {
            limits,
            human_approver: None,
            state: Mutex::new(LedgerState::new()),
        }
    }

    /// Creates an empty ledger whose sole trusted approver may authorize exact above-threshold
    /// payment reservations. The key is fixed host configuration, never request input.
    #[must_use]
    pub fn with_human_approver(limits: RiskLimits, human_approver: AgentId) -> Self {
        Self {
            limits,
            human_approver: Some(human_approver),
            state: Mutex::new(LedgerState::new()),
        }
    }

    /// The limit configuration this ledger enforces.
    #[must_use]
    pub const fn limits(&self) -> &RiskLimits {
        &self.limits
    }

    /// Atomically checks a reservation request against all six limits and, if every one of them
    /// would still hold, commits it and returns a handle.
    ///
    /// `now` is supplied by the caller (see [`crate::time::Timestamp`]) — this crate never reads a
    /// clock. No partial commit is observable: either every running total this reservation affects
    /// is updated together, or none of them are (T-8..T-13).
    ///
    /// # Errors
    ///
    /// Returns the first limit found to be violated. Checking order is: single payment, human
    /// approval threshold, per-contract, per-counterparty, global, daily — but callers must not
    /// depend on that order, since which limit is reported first is not a stability guarantee.
    pub fn try_reserve(
        &self,
        request: ReservationRequest,
        now: Timestamp,
    ) -> Result<Reservation, RiskError> {
        self.try_reserve_inner(request, now, None)
    }

    /// Atomically verifies one exact human approval and reserves above-threshold exposure while
    /// still enforcing every other configured limit.
    ///
    /// # Errors
    /// Refuses absent host approver configuration, invalid/expired/mismatched signatures,
    /// below-threshold approvals, and every ordinary risk-limit violation.
    pub fn try_reserve_with_approval(
        &self,
        request: ReservationRequest,
        now: Timestamp,
        approval: &SignedPaymentApproval,
    ) -> Result<Reservation, RiskError> {
        self.try_reserve_inner(request, now, Some(approval))
    }

    fn try_reserve_inner(
        &self,
        request: ReservationRequest,
        now: Timestamp,
        approval: Option<&SignedPaymentApproval>,
    ) -> Result<Reservation, RiskError> {
        if request.amount > self.limits.max_single_payment {
            return Err(RiskError::ExceedsSinglePayment {
                amount: request.amount,
                limit: self.limits.max_single_payment,
            });
        }
        let mut consumed: Option<(_, u64)> = None;
        if request.amount > self.limits.human_approval_threshold {
            match (self.human_approver.as_ref(), approval) {
                (Some(approver), Some(approval)) => {
                    approval.authenticate(approver, request, now)?;
                    let body = approval.approval();
                    consumed = Some((body.nonce, body.expires_at));
                }
                (None, Some(_)) => return Err(RiskError::ApprovalNotConfigured),
                (_, None) => {
                    return Err(RiskError::RequiresHumanApproval {
                        amount: request.amount,
                        threshold: self.limits.human_approval_threshold,
                    });
                }
            }
        } else if approval.is_some() {
            return Err(RiskError::ApprovalNotRequired);
        }

        // Lock once for the whole check-then-commit: this is the entire atomicity mechanism.
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // Single-use check for the human approval, inside the same critical section that commits
        // the reservation: two concurrent callers replaying one approval cannot both pass, because
        // the check and the insert below are never separated by a lock release.
        if let Some((nonce, _)) = consumed {
            if state.consumed_approvals.contains_key(&nonce) {
                return Err(RiskError::ApprovalAlreadyUsed);
            }
        }

        let contract_total = state.sum_where(|e| e.contract == request.contract)?;
        let projected_contract = contract_total.checked_add(request.amount)?;
        if projected_contract > self.limits.h_contract {
            return Err(RiskError::ExceedsContractLimit {
                contract: request.contract,
                projected: projected_contract,
                limit: self.limits.h_contract,
            });
        }

        let counterparty_total = state.sum_where(|e| e.counterparty == request.counterparty)?;
        let projected_counterparty = counterparty_total.checked_add(request.amount)?;
        if projected_counterparty > self.limits.h_counterparty {
            return Err(RiskError::ExceedsCounterpartyLimit {
                counterparty: request.counterparty,
                projected: projected_counterparty,
                limit: self.limits.h_counterparty,
            });
        }

        let global_total = state.sum_where(|_| true)?;
        let projected_global = global_total.checked_add(request.amount)?;
        if projected_global > self.limits.h_global {
            return Err(RiskError::ExceedsGlobalLimit {
                projected: projected_global,
                limit: self.limits.h_global,
            });
        }

        state.retire_aged_out(now);
        let daily_total = state.daily_total(now)?;
        let projected_daily = daily_total.checked_add(request.amount)?;
        if projected_daily > self.limits.h_daily {
            return Err(RiskError::ExceedsDailyLimit {
                projected: projected_daily,
                limit: self.limits.h_daily,
            });
        }

        // Consumed only on a committed reservation: a request refused by a limit leaves the
        // human's approval usable, so a refusal cannot be used by the untrusted caller to burn an
        // approval the human already granted.
        if let Some((nonce, expires_at)) = consumed {
            state.consumed_approvals.insert(nonce, expires_at);
            // An approval past its own expiry is refused by `authenticate` regardless, so keeping
            // it here would only grow the map without bound.
            state
                .consumed_approvals
                .retain(|_, expiry| *expiry > now.to_u64());
        }

        let id = state.next_id;
        // Wrapping is unreachable in practice (2^64 reservations); on wraparound, refusing to
        // reserve rather than reusing an id is the only safe choice, so this is checked anyway.
        state.next_id = id.checked_add(1).ok_or(RiskError::IdSpaceExhausted)?;
        state.reservations.insert(
            id,
            Entry {
                contract: request.contract,
                counterparty: request.counterparty,
                amount: request.amount,
                opened_at: now,
            },
        );

        Ok(Reservation {
            id: ReservationId::from_u64(id),
            contract: request.contract,
            counterparty: request.counterparty,
            amount: request.amount,
            opened_at: now,
        })
    }

    /// How many completed debits the ledger is still retaining. Test-only observability for the
    /// retirement rule above; not part of the crate's public surface.
    #[cfg(test)]
    pub(crate) fn completed_len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .completed
            .len()
    }

    /// Releases a previously admitted reservation, removing its contribution from every running
    /// total it affected.
    ///
    /// # Errors
    ///
    /// Returns [`RiskError::UnknownOrAlreadyReleased`] if `id` names no currently admitted
    /// reservation — including a reservation that was already released once, which is what makes
    /// double-release a no-op refusal rather than freeing capacity twice (I-13 applied to release).
    pub fn release(&self, id: ReservationId) -> Result<(), RiskError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let raw_id = id.to_u64();
        match state.reservations.remove(&raw_id) {
            Some(_) => Ok(()),
            None => Err(RiskError::UnknownOrAlreadyReleased),
        }
    }

    /// Closes an open reservation after a validated successful payment while retaining the
    /// actual debit in the rolling daily total at the admission timestamp.
    ///
    /// Contract, counterparty and global limits measure unresolved/open exposure, so settlement
    /// frees those capacities. `H_daily` is a spend-rate limit and therefore continues to count
    /// `actual_debit` until the original admission ages out of the rolling window. The operation
    /// is atomic: a refusal leaves the reservation open and records no completed debit.
    ///
    /// # Errors
    ///
    /// Returns [`RiskError::UnknownOrAlreadyReleased`] for a non-open reservation and
    /// [`RiskError::SettledDebitExceedsReservation`] if a rail reports more than was reserved.
    pub fn settle(&self, id: ReservationId, actual_debit: Msat) -> Result<(), RiskError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let raw_id = id.to_u64();
        let entry = state
            .reservations
            .get(&raw_id)
            .copied()
            .ok_or(RiskError::UnknownOrAlreadyReleased)?;
        if actual_debit > entry.amount {
            return Err(RiskError::SettledDebitExceedsReservation {
                actual_debit,
                reserved: entry.amount,
            });
        }
        state.reservations.remove(&raw_id);
        state.completed.push(Entry {
            amount: actual_debit,
            ..entry
        });
        Ok(())
    }
}
