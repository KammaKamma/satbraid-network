//! Actual BOLT11 validation around the kernel's scoped invoice rail interface.
use crate::{InvoiceTerms, Network, ValidatedInvoice};
use lightning_invoice::Bolt11Invoice;
use satbraid_payments::{
    AuthenticatedPaymentBinding, InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentError,
};
use satbraid_protocol::encoding::content_digest;
use satbraid_protocol::Msat;
use satbraid_risk::Timestamp;
use satbraid_wallet_policy::{PaymentPermit, PaymentScope};

/// Trusted node executor behind invoice checks. Implementations must enforce permit expiry,
/// amount, invoice and fee limits when dispatching, and must never log credentials/preimages.
/// This trait alone provides no node transport; an implementation is still required.
pub trait InvoiceExecutor: Send + Sync {
    /// Fresh trusted host Unix seconds, never an agent-supplied timestamp.
    /// # Errors
    /// Return a typed failure if trusted time cannot be obtained.
    fn now(&self) -> Result<u64, PaymentError>;
    /// Consumes one permit and dispatches the exact invoice without widening any bound.
    /// # Errors
    /// Report node failure/timeout without assuming nonpayment.
    fn execute(&self, permit: PaymentPermit, invoice: &str)
        -> Result<InvoiceReceipt, PaymentError>;
    /// Queries a previously admitted hash without initiating a payment.
    /// # Errors
    /// Query failures leave the payment uncertain and must not trigger execution.
    fn lookup(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError>;
}

impl<T: InvoiceExecutor + ?Sized> InvoiceExecutor for std::sync::Arc<T> {
    fn now(&self) -> Result<u64, PaymentError> {
        (**self).now()
    }
    fn execute(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        (**self).execute(permit, invoice)
    }
    fn lookup(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        (**self).lookup(payment_hash)
    }
}

/// BOLT11-validating bridge to the kernel, with host-pinned non-mainnet network and description.
pub struct InvoiceAdapter<E> {
    network: Network,
    description_hash: [u8; 32],
    executor: E,
}

impl<E: InvoiceExecutor> InvoiceAdapter<E> {
    /// Configures the validator and trusted executor. No connection or payment occurs here.
    #[must_use]
    pub const fn new(network: Network, description_hash: [u8; 32], executor: E) -> Self {
        Self {
            network,
            description_hash,
            executor,
        }
    }

    fn validate_scope(
        &self,
        invoice: &str,
        scope: PaymentScope,
        fee: Msat,
        now: u64,
    ) -> Result<ValidatedInvoice, PaymentError> {
        if invoice.len() > crate::MAX_INVOICE_BYTES
            || content_digest(invoice.as_bytes()) != scope.invoice_digest
        {
            return Err(PaymentError::InvalidInvoice);
        }
        let parsed: Bolt11Invoice = invoice.parse().map_err(|_| PaymentError::InvalidInvoice)?;
        ValidatedInvoice::parse(
            invoice,
            InvoiceTerms {
                network: self.network,
                payee: parsed.get_payee_pub_key().serialize(),
                payment_hash: scope.payment_hash,
                amount: scope.recipient_amount,
                max_fee: fee,
                description_hash: self.description_hash,
            },
            now,
        )
        .map_err(|_| PaymentError::InvalidInvoice)
    }
}

impl<E: InvoiceExecutor> InvoiceRail for InvoiceAdapter<E> {
    fn validate_invoice(
        &self,
        invoice: &str,
        binding: &AuthenticatedPaymentBinding,
        now: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        if invoice.len() > crate::MAX_INVOICE_BYTES {
            return Err(PaymentError::InvalidInvoice);
        }
        binding
            .check_invoice(invoice, now.to_u64())
            .map_err(|_| PaymentError::InvalidInvoice)?;
        let b = binding.binding();
        let validated = self.validate_scope(
            invoice,
            PaymentScope {
                contract: b.contract,
                milestone: b.milestone,
                invoice_digest: b.invoice_digest,
                payment_hash: b.payment_hash,
                recipient_amount: b.amount,
            },
            Msat::ZERO,
            now.to_u64(),
        )?;
        Ok(Timestamp::from_u64(validated.expires_at()))
    }

    fn pay_invoice(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        let scope = permit.scope();
        let maximum = permit.maximum_debit();
        let fee = maximum
            .checked_sub(scope.recipient_amount)
            .map_err(|_| PaymentError::InvalidInvoice)?;
        let checked = self.validate_scope(invoice, scope, fee, self.executor.now()?)?;
        // Read time again after validation, immediately before delegating the actual dispatch.
        let dispatch_time = self.executor.now()?;
        checked
            .check_time(dispatch_time)
            .map_err(|_| PaymentError::InvalidInvoice)?;
        if dispatch_time >= permit.authorization().expires_at().to_u64() {
            return Err(PaymentError::InvalidInvoice);
        }
        let receipt = self.executor.execute(permit, invoice)?;
        receipt.check(scope, maximum)?;
        Ok(receipt)
    }

    fn lookup_invoice(&self, payment_hash: &[u8; 32]) -> Result<InvoiceReceipt, PaymentError> {
        match self.executor.lookup(*payment_hash)? {
            InvoiceLookup::Succeeded(receipt) => Ok(receipt),
            InvoiceLookup::Pending | InvoiceLookup::NotFound | InvoiceLookup::Failed => {
                Err(PaymentError::Uncertain)
            }
        }
    }

    fn lookup_payment(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        self.executor.lookup(payment_hash)
    }
}

impl<E: InvoiceExecutor> InvoiceAdapter<E> {
    /// Reconciles an uncertain payment status using a non-spending lookup keyed by the already-bound
    /// payment hash, and validates the returned receipt against the exact original scope and
    /// fee-inclusive maximum debit ceiling.
    ///
    /// Unknown status, failed lookup, timeout, malformed data, wrong preimage, wrong amount,
    /// or excessive debit remain uncertain (`Err(PaymentError::Uncertain)`) and MUST NEVER
    /// authorize or perform a fresh payment attempt.
    ///
    /// # Errors
    /// Returns `PaymentError::Uncertain` for any unconfirmed, failed, or invalid lookup result.
    pub fn reconcile_payment(
        &self,
        scope: PaymentScope,
        maximum_debit: Msat,
    ) -> Result<InvoiceReceipt, PaymentError> {
        let receipt = match self
            .executor
            .lookup(scope.payment_hash)
            .map_err(|_| PaymentError::Uncertain)?
        {
            InvoiceLookup::Succeeded(receipt) => receipt,
            InvoiceLookup::Pending | InvoiceLookup::NotFound | InvoiceLookup::Failed => {
                return Err(PaymentError::Uncertain);
            }
        };
        receipt
            .check(scope, maximum_debit)
            .map_err(|_| PaymentError::Uncertain)?;
        Ok(receipt)
    }
}
