//! Scoped invoice rail contract. Real BOLT11 parsing and node access remain in adapters.

use crate::{AuthenticatedPaymentBinding, PaymentError};
use satbraid_protocol::Msat;
use satbraid_risk::Timestamp;
use satbraid_wallet_policy::{PaymentPermit, PaymentScope};
use sha2::{Digest, Sha256};

/// Read-only node view of an already-admitted payment hash.
///
/// Only [`InvoiceLookup::Succeeded`] can close conservative exposure, and only after the kernel
/// validates its receipt against the original scope. Every other state remains uncertain and must
/// never cause a retry or establish counterparty fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvoiceLookup {
    /// The node still reports an in-flight payment.
    Pending,
    /// The node has no conclusive successful record for this hash.
    NotFound,
    /// The node reports failure. This is not proof that no external payment occurred.
    Failed,
    /// The node reports success with a receipt that still requires kernel validation.
    Succeeded(InvoiceReceipt),
}

/// Local invoice resource bound shared by kernel and adapters, not a BOLT11 wire limit.
pub const MAX_INVOICE_BYTES: usize = 16_384;

/// Trusted adapter interface, separate from the legacy mock request rail.
pub trait InvoiceRail: Send + Sync {
    /// Validates exact BOLT11 fields/network and returns its exclusive expiry in Unix seconds.
    /// Must do no I/O or economic side effect and must not reenter the kernel.
    /// # Errors
    /// Return InvalidInvoice for malformed/mismatched/expired invoices.
    fn validate_invoice(
        &self,
        invoice: &str,
        binding: &AuthenticatedPaymentBinding,
        now: Timestamp,
    ) -> Result<Timestamp, PaymentError>;

    /// Executes an exact invoice under a consumed wallet permit.
    /// Must recheck expiry, invoice scope and debit ceiling before node dispatch. Must not
    /// reenter the kernel. Timeouts/errors never prove nonpayment or misconduct.
    /// # Errors
    /// Returns a typed rail failure; the kernel retains exposure on every error.
    fn pay_invoice(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError>;

    /// Performs a non-spending lookup keyed by payment hash.
    /// Must do no payment dispatch or retry. Returns a receipt if settled, or an error
    /// (e.g. `PaymentError::Uncertain`) if unknown, failed, or pending.
    /// # Errors
    /// Returns `PaymentError::Uncertain` or another typed rail failure if unconfirmed.
    fn lookup_invoice(&self, payment_hash: &[u8; 32]) -> Result<InvoiceReceipt, PaymentError> {
        let _ = payment_hash;
        Err(PaymentError::Uncertain)
    }
    /// Queries an existing payment by hash without dispatching or retrying it.
    ///
    /// # Errors
    /// A transport/query failure leaves the payment uncertain and its exposure open.
    fn lookup_payment(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError>;
}

/// Untrusted reported result, not evidence of work quality or independent proof this payer paid.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InvoiceReceipt {
    preimage: [u8; 32],
    amount_paid: Msat,
    total_debit: Msat,
}

impl std::fmt::Debug for InvoiceReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvoiceReceipt")
            .field("amount_paid", &self.amount_paid)
            .field("total_debit", &self.total_debit)
            .finish_non_exhaustive()
    }
}

impl InvoiceReceipt {
    /// Wraps a node report without validating or asserting payment occurred.
    #[must_use]
    pub const fn new(preimage: [u8; 32], amount_paid: Msat, total_debit: Msat) -> Self {
        Self {
            preimage,
            amount_paid,
            total_debit,
        }
    }
    /// Reported preimage. Do not log it automatically.
    #[must_use]
    pub const fn preimage(&self) -> &[u8; 32] {
        &self.preimage
    }
    /// Reported recipient amount.
    #[must_use]
    pub const fn amount_paid(&self) -> Msat {
        self.amount_paid
    }
    /// Reported debit including fees.
    #[must_use]
    pub const fn total_debit(&self) -> Msat {
        self.total_debit
    }
    /// Checks hash binding and exact amount/debit bounds. Does not authorize risk release.
    /// # Errors
    /// Returns InvalidReceipt for any mismatch.
    pub fn check(&self, scope: PaymentScope, maximum_debit: Msat) -> Result<(), PaymentError> {
        let hash: [u8; 32] = Sha256::digest(self.preimage).into();
        if hash != scope.payment_hash
            || self.amount_paid != scope.recipient_amount
            || self.total_debit < self.amount_paid
            || self.total_debit > maximum_debit
        {
            return Err(PaymentError::InvalidReceipt);
        }
        Ok(())
    }
}
