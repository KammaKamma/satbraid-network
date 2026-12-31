//! `Kernel`'s own typed refusal, wrapping whichever stage refused.

use satbraid_contracts::{AuthenticationError, TransitionError};
use satbraid_payments::PaymentError;
use satbraid_risk::RiskError;
use satbraid_wallet_policy::WalletPolicyError;
use thiserror::Error;

use crate::journal::JournalError;

/// Why a [`crate::kernel::Kernel`] operation did not complete.
///
/// One variant per stage in the `docs/security/WALLET_SECURITY.md` § 1 order (`Contract
/// Validation → Risk Engine → Wallet Policy → Payment Adapter`), so a caller can tell which stage
/// refused rather than receiving one opaque failure. Never a `String`: every inner error is
/// already a typed value naming what rule was violated, and collapsing that into text would throw
/// away exactly the information a caller needs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum KernelError {
    /// Conserved operating budget or owner authorization refused before dispatch.
    #[error("operating budget refused: {0}")]
    Budget(#[from] satbraid_risk::budget::BudgetError),
    /// Trusted Unix time or its independent high-water anchor failed closed.
    #[error("trusted time refused: {0}")]
    TrustedTime(#[from] crate::TrustedTimeError),
    /// Durable journal open, replay or synchronization failed closed.
    #[error("persistent payment state refused: {0}")]
    Persistence(#[from] crate::PersistenceError),
    /// This operation requires invoice mode, not the legacy mock constructor.
    #[error("invoice payment mode required")]
    InvoiceModeRequired,
    /// This operation requires a Spark rail to be configured on this kernel.
    #[error("spark payment mode required")]
    SparkModeRequired,
    /// No live accepted milestone matches this request.
    #[error("milestone is not accepted in a live contract")]
    MilestoneNotPayable,
    /// Seller nomination failed authentication or exact invoice binding.
    #[error("seller binding rejected: {0}")]
    Binding(#[from] satbraid_payments::BindingError),
    /// Seller nomination failed authentication or exact Spark destination binding.
    #[error("seller spark binding rejected: {0}")]
    SparkBinding(#[from] satbraid_payments::SparkBindingError),
    /// This milestone already consumed an attempt, even if outcome is uncertain.
    #[error("milestone payment already attempted")]
    PaymentAlreadyAttempted,
    /// A previous admitted attempt used this payment hash anywhere in the kernel.
    #[error("payment hash already used")]
    PaymentHashAlreadyUsed,
    /// Reconciliation requested a milestone for which no payment was ever admitted.
    #[error("invoice payment was not admitted")]
    PaymentNotAdmitted,
    /// Recipient amount plus configured fee does not fit the money domain.
    #[error("fee-inclusive payment amount overflows")]
    PaymentAmountOverflow,
    /// Event authentication failed before any contract, risk, wallet or rail state was touched.
    #[error("event authentication rejected: {0}")]
    Authentication(#[from] AuthenticationError),
    /// The contract-log transition was rejected. No later stage (risk, wallet policy, the rail)
    /// was ever reached — see `Kernel::apply_event`.
    #[error("contract transition rejected: {0}")]
    Contract(#[from] TransitionError),
    /// The risk engine refused to reserve exposure for a milestone payment this transition would
    /// otherwise release. The contract-log transition itself already succeeded and is not rolled
    /// back — a milestone may be `Accepted` with its payment still unreserved-and-unpaid. See the
    /// module docs on why this is not treated as a bug.
    #[error("risk reservation refused: {0}")]
    Risk(#[from] RiskError),
    /// Wallet policy refused to issue or execute the authorization for an already-admitted
    /// reservation.
    #[error("wallet policy refused: {0}")]
    WalletPolicy(#[from] WalletPolicyError),
    /// The payment rail failed to execute an already-authorized payment.
    ///
    /// Per I-9, this is never evidence of counterparty misconduct — see
    /// `satbraid_payments::PaymentError`'s own docs, which this variant inherits unchanged.
    #[error("payment rail failed: {0}")]
    Rail(#[from] PaymentError),
    /// Persistent journal operation failed.
    #[error("persistent journal error: {0}")]
    Journal(#[from] JournalError),
}
