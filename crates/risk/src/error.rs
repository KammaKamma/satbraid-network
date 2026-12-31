//! Refusals from the risk ledger.
//!
//! Every variant names which limit was violated. None of them carries a fault or guilt payload —
//! a rejected reservation states a rule, not an accusation (the same discipline
//! `crates/contracts` applies to `TransitionError`).

use satbraid_protocol::contract::ContractId;
use satbraid_protocol::{
    identity::AgentId,
    money::{MoneyError, Msat},
};
use thiserror::Error;

use crate::ApprovalError;

/// Why a reservation, or a release, was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RiskError {
    /// No trusted human approver was configured for this ledger.
    #[error("human payment approval is not configured")]
    ApprovalNotConfigured,
    /// A signed approval was supplied for an amount that does not require one.
    #[error("human payment approval supplied below the configured threshold")]
    ApprovalNotRequired,
    /// The human approval was malformed, expired, mismatched or incorrectly signed.
    #[error("human payment approval refused: {0}")]
    Approval(#[from] ApprovalError),
    /// This exact human approval has already admitted a reservation. One human signature
    /// authorizes exactly one above-threshold reservation; replaying it is refused rather than
    /// admitting a second one, the same single-use discipline
    /// `satbraid_wallet_policy::WalletPolicy` applies to a `PaymentAuthorization` (T-5).
    #[error("human payment approval has already been used")]
    ApprovalAlreadyUsed,
    /// The requested amount alone exceeds the maximum single payment.
    #[error("amount {amount} exceeds the maximum single payment of {limit}")]
    ExceedsSinglePayment {
        /// The amount requested.
        amount: Msat,
        /// The configured limit.
        limit: Msat,
    },
    /// Admitting this reservation would push the contract's total exposure over `H_contract`.
    #[error("contract {contract:?} projected exposure {projected} exceeds H_contract {limit}")]
    ExceedsContractLimit {
        /// The contract whose limit would be exceeded.
        contract: ContractId,
        /// What its total exposure would become if admitted.
        projected: Msat,
        /// The configured limit.
        limit: Msat,
    },
    /// Admitting this reservation would push the counterparty's total exposure over
    /// `H_counterparty`.
    #[error(
        "counterparty {counterparty:?} projected exposure {projected} exceeds H_counterparty {limit}"
    )]
    ExceedsCounterpartyLimit {
        /// The counterparty whose limit would be exceeded.
        counterparty: AgentId,
        /// What its total exposure would become if admitted.
        projected: Msat,
        /// The configured limit.
        limit: Msat,
    },
    /// Admitting this reservation would push total portfolio exposure over `H_global`.
    #[error("projected global exposure {projected} exceeds H_global {limit}")]
    ExceedsGlobalLimit {
        /// What total exposure would become if admitted.
        projected: Msat,
        /// The configured limit.
        limit: Msat,
    },
    /// Admitting this reservation would push exposure opened within the rolling window over
    /// `H_daily`.
    #[error("projected daily exposure {projected} exceeds H_daily {limit}")]
    ExceedsDailyLimit {
        /// What daily exposure would become if admitted.
        projected: Msat,
        /// The configured limit.
        limit: Msat,
    },
    /// The amount exceeds the human-approval threshold. This crate never auto-admits above it —
    /// it refuses, so a human decides, rather than approving on the caller's behalf.
    #[error("amount {amount} exceeds the human-approval threshold {threshold}")]
    RequiresHumanApproval {
        /// The amount requested.
        amount: Msat,
        /// The configured threshold.
        threshold: Msat,
    },
    /// The reservation id was not found among currently admitted reservations — either it never
    /// existed, or it has already been released. One variant covers both, deliberately: from the
    /// caller's perspective the reservation is not open either way, the same way
    /// `crates::contracts::TransitionError::NotAfterLastSequence` covers both replay and
    /// reordering.
    #[error("no admitted reservation with this id — unknown, or already released")]
    UnknownOrAlreadyReleased,
    /// A purported successful debit exceeds the amount admitted for the reservation. Refuse
    /// rather than widening exposure after authorization.
    #[error("settled debit {actual_debit} exceeds reserved amount {reserved}")]
    SettledDebitExceedsReservation {
        /// Debit reported by the payment rail.
        actual_debit: Msat,
        /// Maximum amount admitted by the risk engine.
        reserved: Msat,
    },
    /// The internal reservation-id counter is exhausted. Unreachable in practice (2^64
    /// reservations), kept as a typed refusal rather than a wrapping counter reusing an id.
    #[error("reservation id space exhausted")]
    IdSpaceExhausted,
    /// Summing amounts to compute a projected total overflowed.
    #[error("computing a projected total overflowed: {0}")]
    Money(#[from] MoneyError),
}
