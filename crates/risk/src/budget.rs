//! Conserved operating allocations (ADR-0054), separate from the six exposure limits.
//!
//! This is a deterministic trusted-host state machine, not a wallet or authorization issuer.
//! Its owner operations MUST NOT be exposed to an agent. The host serializes transitions,
//! journals them before dispatch, authenticates owner instructions, and supplies trusted time.
//! Every child and every sponsored contract draws from one conserved initial endowment.
//! Unknown payment outcomes have no release transition; only a verified settlement can resolve
//! a charge. Persistence and receipt verification belong to the host, not to this pure book.

use std::collections::BTreeMap;

use satbraid_protocol::{AgentId, ContractId, Msat};
use thiserror::Error;

use crate::Timestamp;

/// Memory bound on owner-approved accounts; reaching it refuses, never evicts money state.
pub const MAX_BUDGET_ACCOUNTS: usize = 1_000;
/// Maximum retained grants and payment attempts per book. Never evicted to enable replay.
pub const MAX_BUDGET_RECORDS: usize = 100_000;

/// Conservative refusal; not an accusation against a counterparty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BudgetError {
    /// Invalid canonical command encoding or unsupported version.
    #[error("invalid budget command encoding")]
    Encoding,
    /// Invalid owner signature, expired command, ledger mismatch or stale sequence.
    #[error("budget owner authorization refused")]
    Authorization,
    /// Checked amount arithmetic failed or a requested amount was zero.
    #[error("invalid or overflowing budget amount")]
    Amount,
    /// A budget, grant or payment identifier is unknown.
    #[error("unknown budget account, grant or charge")]
    Unknown,
    /// An identifier already exists and may never reset spent capacity.
    #[error("budget identifier already used")]
    Duplicate,
    /// Operating funds, grant remainder or reserve cannot cover this operation.
    #[error("budget exhausted")]
    Exhausted,
    /// Account/record bound reached; financial records cannot be evicted.
    #[error("budget record capacity reached")]
    Capacity,
    /// Contract grant expired, was closed, or names another seller.
    #[error("budget grant scope refused")]
    Scope,
    /// Caller time moved below the book's high-water mark.
    #[error("budget time moved backward")]
    Rewind,
    /// Settlement exceeds its held ceiling or contradicts an earlier settlement.
    #[error("budget settlement mismatch")]
    Settlement,
}

/// Owner-bound scope for a funded contract. Cap includes all payment fees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractBudget {
    /// Agent whose operating allocation funds the contract.
    pub account: AgentId,
    /// Exact self-certifying contract identifier; not a free-form category.
    pub contract: ContractId,
    /// Exact seller who may receive the payments.
    pub seller: AgentId,
    /// Entire allocation, including worst-case fees across its milestones.
    pub cap: Msat,
    /// Exclusive expiry of new spending. Pending charges survive expiry.
    pub expires_at: Timestamp,
}

/// Read-only totals; they describe accounting, not observed wallet liquidity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetTotals {
    /// Initial owner-attributed endowment, conserved across every transition.
    pub endowed: Msat,
    /// Owner-only reserve, with no spending path.
    pub reserve: Msat,
    /// Sum of all parent/child unallocated operating balances.
    pub operating: Msat,
    /// Amount earmarked for contracts but not yet charged.
    pub earmarked: Msat,
    /// Unresolved fee-inclusive charges; never released because of timeout.
    pub held: Msat,
    /// Verified completed debit, including actual fees.
    pub spent: Msat,
}

#[derive(Debug, Clone)]
struct Grant {
    terms: ContractBudget,
    remaining: Msat,
    closed: bool,
}

#[derive(Debug, Clone)]
struct Charge {
    contract: ContractId,
    ceiling: Msat,
    settled: Option<Msat>,
}

/// Pure conserved allocation book. Only the trusted owner/host can mutate it.
///
/// Cloning is for host-side transactional staging and replay. An agent must receive only
/// snapshots, never this type or a mutation handle; it cannot produce a risk Reservation.
#[derive(Debug, Clone)]
pub struct BudgetBook {
    endowed: Msat,
    reserve: Msat,
    accounts: BTreeMap<AgentId, Msat>,
    grants: BTreeMap<ContractId, Grant>,
    charges: BTreeMap<[u8; 32], Charge>,
    high_water: Timestamp,
}

fn add(a: Msat, b: Msat) -> Result<Msat, BudgetError> {
    a.checked_add(b).map_err(|_| BudgetError::Amount)
}

fn subtract(a: Msat, b: Msat) -> Result<Msat, BudgetError> {
    a.checked_sub(b).map_err(|_| BudgetError::Exhausted)
}

fn positive(value: Msat) -> Result<(), BudgetError> {
    if value == Msat::ZERO {
        Err(BudgetError::Amount)
    } else {
        Ok(())
    }
}

impl BudgetBook {
    /// Attribute an initial endowment to an owner-controlled reserve. Operating starts at zero.
    /// This does not claim a wallet deposit happened; the owner must establish backing separately.
    #[must_use]
    pub fn new(root: AgentId, endowed: Msat) -> Self {
        let mut accounts = BTreeMap::new();
        accounts.insert(root, Msat::ZERO);
        Self {
            endowed,
            reserve: endowed,
            accounts,
            grants: BTreeMap::new(),
            charges: BTreeMap::new(),
            high_water: Timestamp::from_u64(0),
        }
    }

    /// Owner-only transfer from reserve into one known operating account.
    pub fn refill(&mut self, account: AgentId, amount: Msat) -> Result<(), BudgetError> {
        positive(amount)?;
        let current = *self.accounts.get(&account).ok_or(BudgetError::Unknown)?;
        let reserve = subtract(self.reserve, amount)?;
        let operating = add(current, amount)?;
        self.reserve = reserve;
        self.accounts.insert(account, operating);
        Ok(())
    }

    /// Narrowing transfer back to reserve; cannot touch earmarked or unresolved funds.
    pub fn sweep(&mut self, account: AgentId, amount: Msat) -> Result<(), BudgetError> {
        positive(amount)?;
        let current = *self.accounts.get(&account).ok_or(BudgetError::Unknown)?;
        let operating = subtract(current, amount)?;
        let reserve = add(self.reserve, amount)?;
        self.accounts.insert(account, operating);
        self.reserve = reserve;
        Ok(())
    }

    /// Owner-approved child/sponsored account carved out of the parent's available allocation.
    /// Duplicate identities never reset a balance, and the parent's reserve is inaccessible.
    pub fn delegate(
        &mut self,
        parent: AgentId,
        child: AgentId,
        amount: Msat,
    ) -> Result<(), BudgetError> {
        positive(amount)?;
        if self.accounts.contains_key(&child) {
            return Err(BudgetError::Duplicate);
        }
        if self.accounts.len() >= MAX_BUDGET_ACCOUNTS {
            return Err(BudgetError::Capacity);
        }
        let available = *self.accounts.get(&parent).ok_or(BudgetError::Unknown)?;
        let remaining = subtract(available, amount)?;
        self.accounts.insert(parent, remaining);
        self.accounts.insert(child, amount);
        Ok(())
    }

    /// Earmark a capped operating amount for an exact owner-approved contract and seller.
    /// This is additional restriction, not contract formation or a payment authorization.
    pub fn grant(&mut self, terms: ContractBudget, now: Timestamp) -> Result<(), BudgetError> {
        self.check_time(now)?;
        positive(terms.cap)?;
        if terms.expires_at <= now {
            return Err(BudgetError::Scope);
        }
        if self.grants.contains_key(&terms.contract) {
            return Err(BudgetError::Duplicate);
        }
        if self.grants.len() >= MAX_BUDGET_RECORDS {
            return Err(BudgetError::Capacity);
        }
        let available = *self
            .accounts
            .get(&terms.account)
            .ok_or(BudgetError::Unknown)?;
        let remaining = subtract(available, terms.cap)?;
        self.accounts.insert(terms.account, remaining);
        self.grants.insert(
            terms.contract,
            Grant {
                terms,
                remaining: terms.cap,
                closed: false,
            },
        );
        self.high_water = now;
        Ok(())
    }

    /// Close a grant, returning only unused earmarked funds. Uncertain charges remain held.
    /// Owner revocation and expiry are liveness decisions, never evidence of misconduct.
    pub fn close(&mut self, contract: ContractId) -> Result<(), BudgetError> {
        let grant = self.grants.get(&contract).ok_or(BudgetError::Unknown)?;
        let available = *self
            .accounts
            .get(&grant.terms.account)
            .ok_or(BudgetError::Unknown)?;
        let restored = add(available, grant.remaining)?;
        let account = grant.terms.account;
        let grant = self.grants.get_mut(&contract).ok_or(BudgetError::Unknown)?;
        grant.remaining = Msat::ZERO;
        grant.closed = true;
        self.accounts.insert(account, restored);
        Ok(())
    }

    /// Hold the maximum debit before dispatch. Hashes are never reusable, even after settlement.
    /// The host obtains this scope from a consumed wallet permit, not agent-supplied metadata.
    pub fn charge(
        &mut self,
        contract: ContractId,
        seller: AgentId,
        payment_hash: [u8; 32],
        maximum_debit: Msat,
        now: Timestamp,
    ) -> Result<(), BudgetError> {
        self.check_time(now)?;
        positive(maximum_debit)?;
        if self.charges.contains_key(&payment_hash) {
            return Err(BudgetError::Duplicate);
        }
        if self.charges.len() >= MAX_BUDGET_RECORDS {
            return Err(BudgetError::Capacity);
        }
        let grant = self.grants.get_mut(&contract).ok_or(BudgetError::Unknown)?;
        if grant.closed || grant.terms.expires_at <= now || grant.terms.seller != seller {
            return Err(BudgetError::Scope);
        }
        let remaining = subtract(grant.remaining, maximum_debit)?;
        grant.remaining = remaining;
        self.charges.insert(
            payment_hash,
            Charge {
                contract,
                ceiling: maximum_debit,
                settled: None,
            },
        );
        self.high_water = now;
        Ok(())
    }

    /// Record a host-verified receipt's actual debit; refund only the unused fee ceiling.
    /// Repeating the exact result is idempotent; contradictory results are refused.
    pub fn settle(
        &mut self,
        payment_hash: [u8; 32],
        actual_debit: Msat,
    ) -> Result<(), BudgetError> {
        positive(actual_debit)?;
        let charge = self
            .charges
            .get(&payment_hash)
            .ok_or(BudgetError::Unknown)?;
        if let Some(previous) = charge.settled {
            return if previous == actual_debit {
                Ok(())
            } else {
                Err(BudgetError::Settlement)
            };
        }
        let refund = charge
            .ceiling
            .checked_sub(actual_debit)
            .map_err(|_| BudgetError::Settlement)?;
        let contract = charge.contract;
        let grant = self.grants.get(&contract).ok_or(BudgetError::Unknown)?;
        let account = grant.terms.account;
        let restored = if grant.closed {
            add(
                *self.accounts.get(&account).ok_or(BudgetError::Unknown)?,
                refund,
            )?
        } else {
            add(grant.remaining, refund)?
        };
        if grant.closed {
            self.accounts.insert(account, restored);
        } else {
            self.grants
                .get_mut(&contract)
                .ok_or(BudgetError::Unknown)?
                .remaining = restored;
        }
        self.charges
            .get_mut(&payment_hash)
            .ok_or(BudgetError::Unknown)?
            .settled = Some(actual_debit);
        Ok(())
    }

    /// Read one operating balance; reserve and child funds are excluded.
    pub fn operating(&self, account: AgentId) -> Result<Msat, BudgetError> {
        self.accounts
            .get(&account)
            .copied()
            .ok_or(BudgetError::Unknown)
    }

    /// Read grant terms for host-side inspection without creating spending authority.
    pub fn terms(&self, contract: ContractId) -> Option<ContractBudget> {
        self.grants.get(&contract).map(|grant| grant.terms)
    }

    /// Checked conserved totals, suitable for a read-only dashboard.
    pub fn totals(&self) -> Result<BudgetTotals, BudgetError> {
        let mut totals = BudgetTotals {
            endowed: self.endowed,
            reserve: self.reserve,
            operating: Msat::ZERO,
            earmarked: Msat::ZERO,
            held: Msat::ZERO,
            spent: Msat::ZERO,
        };
        for available in self.accounts.values() {
            totals.operating = add(totals.operating, *available)?;
        }
        for grant in self.grants.values() {
            totals.earmarked = add(totals.earmarked, grant.remaining)?;
        }
        for charge in self.charges.values() {
            if let Some(spent) = charge.settled {
                totals.spent = add(totals.spent, spent)?;
            } else {
                totals.held = add(totals.held, charge.ceiling)?;
            }
        }
        Ok(totals)
    }

    fn check_time(&self, now: Timestamp) -> Result<(), BudgetError> {
        if now < self.high_water {
            Err(BudgetError::Rewind)
        } else {
            Ok(())
        }
    }
}
