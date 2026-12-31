//! The `PaymentRail` abstraction.

use crate::error::PaymentError;
use crate::request::{PaymentReceipt, PaymentRequest};

/// Executes a payment, however the concrete implementation actually moves money.
///
/// This crate defines the trait and [`crate::mock::MockPaymentRail`], an in-process test double.
/// A real rail (LND, CLN, NWC) is an `adapters/*` concern, outside the workspace today and outside
/// the economic kernel by architecture (`CLAUDE.md` § Architecture boundaries).
///
/// Implementing this trait grants no settlement *authority* — a `PaymentRail` executes a payment
/// it is told to make; it does not decide whether the payment should happen. That decision is
/// upstream (contract validation, the risk engine, wallet policy).
pub trait PaymentRail {
    /// Attempts to execute `request`, returning a receipt on success.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError`] on failure. See [`PaymentError`]'s docs: no variant, including
    /// [`PaymentError::Timeout`], may be treated as evidence of counterparty misconduct (I-9).
    fn pay(&self, request: PaymentRequest) -> Result<PaymentReceipt, PaymentError>;
}
