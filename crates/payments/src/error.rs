//! Payment failures.

use thiserror::Error;

/// Why a [`crate::rail::PaymentRail::pay`] call did not succeed.
///
/// Per `docs/security/WALLET_SECURITY.md` § 7, a Lightning payment failure carries **little
/// information**: no route, insufficient liquidity, an offline node, and a deliberate hold all
/// look similar from outside. These variants exist to name what a rail *reported*, never to imply
/// which of them reflects counterparty misconduct — I-9 applies to every one of them equally,
/// [`PaymentError::Timeout`] included. Absence or failure here must be handled as a liveness
/// signal at most, the same discipline `crates/contracts`'s `MilestoneTimedOut` uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PaymentError {
    /// Invoice validation failed before execution. No claim of misconduct.
    #[error("invoice validation failed")]
    InvalidInvoice,
    /// Destination validation failed before execution (e.g. a malformed or unsupported Spark
    /// address). No claim of misconduct — mirrors [`PaymentError::InvalidInvoice`] for rails whose
    /// destination is not a BOLT11 invoice.
    #[error("destination validation failed")]
    InvalidDestination,
    /// Reported result did not match the requested hash, amount or debit ceiling.
    #[error("payment receipt validation failed")]
    InvalidReceipt,
    /// No route to the recipient could be found.
    #[error("no route to the recipient was found")]
    RouteNotFound,
    /// A route existed but lacked the liquidity to carry the amount.
    #[error("insufficient liquidity along the available route")]
    InsufficientLiquidity,
    /// The recipient, or a node the payment depends on, did not respond.
    #[error("the recipient or an intermediate node was unreachable")]
    NodeUnreachable,
    /// The payment did not complete before the caller's deadline.
    ///
    /// Indistinguishable from the outside from a deliberate hold — see the type docs. A timeout
    /// is not evidence that the recipient withheld anything on purpose.
    #[error("the payment did not complete before the deadline")]
    Timeout,
    /// Payment status or reconciliation outcome remains uncertain.
    #[error("payment outcome remains uncertain")]
    Uncertain,
}
