//! Journal-coupled operating budgets. Lock order: payment state, budget, journal.

use super::{Kernel, Rail};
use crate::persistence::JournalRecord;
use crate::KernelError;
use satbraid_protocol::{AgentId, ContractId, Msat};
use satbraid_risk::budget::{BudgetBook, BudgetError, BudgetTotals};
use satbraid_risk::budget_command::{BudgetConfig, SignedBudgetCommand};
use satbraid_risk::Timestamp;
use std::sync::MutexGuard;

#[derive(Clone)]
pub(super) struct BudgetState {
    config: BudgetConfig,
    book: BudgetBook,
    next_sequence: u64,
}

/// Read-only owner/agent display; no wallet or payment authority is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetStatus {
    /// Immutable owner policy and custody-layout declaration.
    pub config: BudgetConfig,
    /// Sequence the owner's next signed command must carry.
    pub next_sequence: u64,
    /// Conserved accounting totals, not independently observed wallet balances.
    pub totals: BudgetTotals,
}

pub(super) struct BudgetUpdate<'a> {
    current: MutexGuard<'a, Option<BudgetState>>,
    next: Option<BudgetState>,
    expiry: Timestamp,
}

impl BudgetUpdate<'_> {
    pub(super) fn commit(mut self) {
        *self.current = self.next.take();
    }
    pub(super) fn expiry(&self) -> Timestamp {
        self.expiry
    }
}

impl Kernel {
    /// Host-only budget activation, before any payment. Agents receive no configuration handle.
    /// The setup becomes immutable journal state; restarting without configuring again still
    /// enforces it. Repeating identical setup is harmless; a different setup is refused.
    /// Mock automatic-payment mode is deliberately unsupported; invoice/Spark paths are guarded.
    pub fn configure_budget(&self, config: BudgetConfig) -> Result<(), KernelError> {
        self.set_budget_config(config, true)
    }

    pub(super) fn set_budget_config(
        &self,
        config: BudgetConfig,
        persist: bool,
    ) -> Result<(), KernelError> {
        config.canonical_bytes()?;
        if matches!(self.rail, Rail::Mock(_)) {
            return Err(BudgetError::Scope.into());
        }
        let payments = self
            .payment_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut budget = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = budget.as_ref() {
            return if persist && existing.config == config {
                Ok(())
            } else {
                Err(BudgetError::Duplicate.into())
            };
        }
        if !payments.attempts.is_empty() {
            return Err(BudgetError::Scope.into());
        }
        if persist {
            if let Some(journal) = &self.journal {
                journal.append(&JournalRecord::BudgetConfigured(config))?;
            }
        }
        *budget = Some(BudgetState {
            config,
            book: BudgetBook::new(config.root, config.endowed),
            next_sequence: 0,
        });
        Ok(())
    }

    /// Authenticate a public owner command, stage all arithmetic, then persist before applying.
    /// Caller time is a trusted-host input; agents must use HardenedKernel instead.
    pub fn apply_budget_command(
        &self,
        signed: &SignedBudgetCommand,
        now: Timestamp,
    ) -> Result<(), KernelError> {
        self.apply_budget_command_inner(signed, now, true)
    }

    pub(super) fn apply_budget_command_inner(
        &self,
        signed: &SignedBudgetCommand,
        now: Timestamp,
        persist: bool,
    ) -> Result<(), KernelError> {
        let mut current = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = current.as_ref().ok_or(BudgetError::Unknown)?.clone();
        signed.authenticate(next.config, next.next_sequence, now)?;
        signed.command.action.apply(&mut next.book, now)?;
        next.next_sequence = next
            .next_sequence
            .checked_add(1)
            .ok_or(BudgetError::Amount)?;
        if persist {
            if let Some(journal) = &self.journal {
                journal.append(&JournalRecord::BudgetCommand {
                    signed: *signed,
                    applied_at: now,
                })?;
            }
        }
        *current = Some(next);
        Ok(())
    }

    /// Inspect reserve/operating/earmarked/held/spent totals without changing policy.
    pub fn budget_status(&self) -> Result<Option<BudgetStatus>, KernelError> {
        let budget = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        budget
            .as_ref()
            .map(|state| {
                Ok(BudgetStatus {
                    config: state.config,
                    next_sequence: state.next_sequence,
                    totals: state.book.totals()?,
                })
            })
            .transpose()
    }

    /// The returned guard remains held until the SAME payment-admission record is durable.
    /// Dropping a staged update after any prior refusal changes no operating budget.
    pub(super) fn stage_budget_charge(
        &self,
        contract: ContractId,
        seller: AgentId,
        hash: [u8; 32],
        maximum: Msat,
        now: Timestamp,
    ) -> Result<BudgetUpdate<'_>, KernelError> {
        let current = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = current.clone();
        let mut expiry = Timestamp::from_u64(u64::MAX);
        if let Some(state) = &mut next {
            state.book.charge(contract, seller, hash, maximum, now)?;
            expiry = state
                .book
                .terms(contract)
                .ok_or(BudgetError::Unknown)?
                .expires_at;
        }
        Ok(BudgetUpdate {
            current,
            next,
            expiry,
        })
    }

    pub(super) fn stage_budget_settlement(
        &self,
        hash: [u8; 32],
        debit: Msat,
    ) -> Result<BudgetUpdate<'_>, KernelError> {
        let current = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = current.clone();
        if let Some(state) = &mut next {
            state.book.settle(hash, debit)?;
        }
        Ok(BudgetUpdate {
            current,
            next,
            expiry: Timestamp::from_u64(u64::MAX),
        })
    }
}
