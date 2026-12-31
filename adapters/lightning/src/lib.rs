//! BOLT11 validation outside the economic kernel. Validation never authorizes spending.
//!
//! No node access, signer, on-chain fallback or mainnet execution is provided here.
//! See ADR-0017 for the trust boundary and remaining operational payment requirements.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects, missing_docs)]

use bitcoin::hashes::{sha256, Hash};
use lightning_invoice::{
    Bolt11Invoice, Bolt11InvoiceDescriptionRef, Currency, RawTaggedField, SignedRawBolt11Invoice,
};
use satbraid_payments::{AuthenticatedPaymentBinding, BindingError, SignedPaymentBinding};
use satbraid_primitives::money::Msat;
use satbraid_protocol::Contract;
use thiserror::Error;

/// Local parser resource limit, not a BOLT11 protocol limit.
pub use satbraid_payments::MAX_INVOICE_BYTES;

mod bridge;
pub use bridge::{InvoiceAdapter, InvoiceExecutor};
mod cln;
pub use cln::{ClnConfigError, ClnRpcExecutor};

/// Networks enabled before durable, isolated mainnet execution is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Private Bitcoin regression testing.
    Regtest,
    /// Bitcoin signet.
    Signet,
    /// Bitcoin testnet.
    Testnet,
}

impl Network {
    fn currency(self) -> Currency {
        match self {
            Self::Regtest => Currency::Regtest,
            Self::Signet => Currency::Signet,
            Self::Testnet => Currency::BitcoinTestnet,
        }
    }
}

/// Trusted expectations for an invoice. Public construction conveys no payment authority.
///
/// The host must authenticate the seller's binding of these terms to the contract/milestone;
/// an untrusted agent supplying both invoice and expectations has proven no such binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvoiceTerms {
    /// Explicit selected network; never inferred from the invoice.
    pub network: Network,
    /// Compressed 33-byte Lightning node key, distinct from a SatBraid AgentId.
    pub payee: [u8; 33],
    /// Expected payment hash.
    pub payment_hash: [u8; 32],
    /// Exact nonzero recipient amount.
    pub amount: Msat,
    /// Explicit maximum routing fee, additional to the recipient amount.
    pub max_fee: Msat,
    /// SHA-256 of the expected description (also checked for direct descriptions).
    pub description_hash: [u8; 32],
}

/// Trusted host policy for an invoice nominated by the contract seller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvoicePolicy {
    /// Selected network, independent of the seller or untrusted agent.
    pub network: Network,
    /// Maximum routing fee in addition to the exact milestone amount.
    pub max_fee: Msat,
    /// Expected description digest, checked for both direct and hashed descriptions.
    pub description_hash: [u8; 32],
}

/// Sanitized validation refusal. Never includes raw invoices, preimages or node responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvoiceError {
    /// Seller nomination authentication or invoice-content binding failed.
    #[error("seller invoice binding rejected: {0}")]
    Binding(#[from] BindingError),
    /// Input exceeds the local resource bound.
    #[error("invoice exceeds local byte limit")]
    TooLong,
    /// BOLT11 syntax, signature or required features are invalid.
    #[error("invalid BOLT11 invoice")]
    Invalid,
    /// The invoice currency differs from the explicit network.
    #[error("invoice network mismatch")]
    NetworkMismatch,
    /// The recovered or explicit node key differs from the pinned destination.
    #[error("invoice payee mismatch")]
    PayeeMismatch,
    /// The payment hash differs from the pinned hash.
    #[error("invoice payment hash mismatch")]
    HashMismatch,
    /// Missing, zero or different amount.
    #[error("invoice requires the exact nonzero amount")]
    AmountMismatch,
    /// Description does not match the expected digest.
    #[error("invoice description mismatch")]
    DescriptionMismatch,
    /// Invoice timestamp is later than trusted current time.
    #[error("invoice timestamp is in the future")]
    FutureTimestamp,
    /// Expiry reached or unrepresentable.
    #[error("invoice has expired or expiry overflows")]
    Expired,
    /// Amount plus maximum fee does not fit the monetary domain.
    #[error("payment debit overflows")]
    DebitOverflow,
    /// Returned preimage fails SHA-256 binding.
    #[error("payment preimage mismatch")]
    PreimageMismatch,
    /// Reported recipient amount is not the exact invoice amount.
    #[error("reported payment amount mismatch")]
    PaidAmountMismatch,
    /// Node reported a debit below the amount or above the fee-inclusive ceiling.
    #[error("reported total debit outside invoice and fee bounds")]
    DebitOutOfBounds,
}

/// Immutable validated invoice, **not** a wallet authorization or proof of payment.
///
/// Deliberately has no Debug implementation: raw invoice metadata should not enter logs.
pub struct ValidatedInvoice {
    encoded: String,
    terms: InvoiceTerms,
    maximum_debit: Msat,
    expires_at: u64,
    created_at: u64,
    binding: Option<AuthenticatedPaymentBinding>,
}

impl ValidatedInvoice {
    /// Effective exclusive expiry in Unix seconds, including binding narrowing when present.
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
    /// Validates the exact invoice nominated by the seller of the trusted contract document.
    ///
    /// The caller must use the admitted kernel contract, not an agent-provided document. The
    /// seller signature nominates the invoice's node key; no AgentId/node-key equivalence is
    /// assumed. Success is not buyer consent or wallet authorization.
    ///
    /// # Errors
    /// Rejects bad seller bindings, invoice substitutions and all normal invoice errors.
    pub fn parse_bound(
        encoded: &str,
        signed: &SignedPaymentBinding,
        contract: &Contract,
        policy: InvoicePolicy,
        now: u64,
    ) -> Result<Self, InvoiceError> {
        if encoded.len() > MAX_INVOICE_BYTES {
            return Err(InvoiceError::TooLong);
        }
        let authenticated = signed.authenticate(contract, now)?;
        authenticated.check_invoice(encoded, now)?;
        let body = authenticated.binding();
        // The seller signed these exact bytes, including the invoice's recovered node key.
        let invoice: Bolt11Invoice = encoded.parse().map_err(|_| InvoiceError::Invalid)?;
        let terms = InvoiceTerms {
            network: policy.network,
            payee: invoice.get_payee_pub_key().serialize(),
            payment_hash: body.payment_hash,
            amount: body.amount,
            max_fee: policy.max_fee,
            description_hash: policy.description_hash,
        };
        let mut validated = Self::parse(encoded, terms, now)?;
        validated.expires_at = validated.expires_at.min(body.expires_at);
        validated.binding = Some(authenticated);
        Ok(validated)
    }

    /// Seller nomination retained by parse_bound; raw parse does not establish one.
    #[must_use]
    pub const fn binding(&self) -> Option<&AuthenticatedPaymentBinding> {
        self.binding.as_ref()
    }

    /// Validates a BOLT11 invoice against independent trusted expectations and Unix seconds.
    ///
    /// # Errors
    /// Returns a typed refusal for any mismatching term or invalid invoice. No I/O occurs.
    pub fn parse(encoded: &str, terms: InvoiceTerms, now: u64) -> Result<Self, InvoiceError> {
        if encoded.len() > MAX_INVOICE_BYTES {
            return Err(InvoiceError::TooLong);
        }
        let signed: SignedRawBolt11Invoice = encoded.parse().map_err(|_| InvoiceError::Invalid)?;
        // The library preserves malformed fixed-length fields as unknown extensions. BOLT11
        // requires failure for malformed p/h/s/n fields even alongside a valid instance.
        for field in &signed.raw_invoice().data.tagged_fields {
            if let RawTaggedField::UnknownSemantics(data) = field {
                if data
                    .first()
                    .is_some_and(|tag| matches!(u8::from(*tag), 1 | 23 | 16 | 19))
                {
                    return Err(InvoiceError::Invalid);
                }
            }
        }
        let invoice = Bolt11Invoice::from_signed(signed).map_err(|_| InvoiceError::Invalid)?;
        invoice
            .check_signature()
            .map_err(|_| InvoiceError::Invalid)?;
        if invoice.currency() != terms.network.currency() {
            return Err(InvoiceError::NetworkMismatch);
        }
        if invoice.get_payee_pub_key().serialize() != terms.payee {
            return Err(InvoiceError::PayeeMismatch);
        }
        if invoice.payment_hash().to_byte_array() != terms.payment_hash {
            return Err(InvoiceError::HashMismatch);
        }
        if terms.amount == Msat::ZERO
            || invoice.amount_milli_satoshis() != Some(terms.amount.to_u64())
        {
            return Err(InvoiceError::AmountMismatch);
        }
        let description_hash = match invoice.description() {
            Bolt11InvoiceDescriptionRef::Direct(description) => {
                sha256::Hash::hash(description.to_string().as_bytes()).to_byte_array()
            }
            Bolt11InvoiceDescriptionRef::Hash(hash) => hash.0.to_byte_array(),
        };
        if description_hash != terms.description_hash {
            return Err(InvoiceError::DescriptionMismatch);
        }
        let maximum_debit = terms
            .amount
            .checked_add(terms.max_fee)
            .map_err(|_| InvoiceError::DebitOverflow)?;
        let result = Self {
            encoded: encoded.to_owned(),
            terms,
            maximum_debit,
            expires_at: invoice.expires_at().ok_or(InvoiceError::Expired)?.as_secs(),
            created_at: invoice.duration_since_epoch().as_secs(),
            binding: None,
        };
        result.check_time(now)?;
        Ok(result)
    }

    /// Recheck against trusted current Unix seconds immediately before a later dispatch.
    ///
    /// # Errors
    /// Refuses before creation time or at/after expiry. Does not protect host clock rollback.
    pub fn check_time(&self, now: u64) -> Result<(), InvoiceError> {
        if now < self.created_at {
            return Err(InvoiceError::FutureTimestamp);
        }
        if now >= self.expires_at {
            return Err(InvoiceError::Expired);
        }
        Ok(())
    }

    /// The exact validated BOLT11 string for the future trusted node executor.
    #[must_use]
    pub fn encoded(&self) -> &str {
        &self.encoded
    }

    /// Validated expectations, returned by value so they cannot widen this invoice.
    #[must_use]
    pub const fn terms(&self) -> InvoiceTerms {
        self.terms
    }

    /// Maximum total debit, including routing fees. Must be reserved before dispatch.
    #[must_use]
    pub const fn maximum_debit(&self) -> Msat {
        self.maximum_debit
    }

    /// Checks a node's successful result; this is not independently a proof this payer paid.
    ///
    /// A preimage may arrive after invoice expiry for a payment already in flight. This method
    /// therefore checks the binding and reported amounts, not the current time. Failed checks
    /// must retain uncertain exposure, never trigger automatic repayment or release.
    ///
    /// # Errors
    /// Rejects wrong preimages, recipient amounts, underreported debits and fee overruns.
    pub fn check_result(
        &self,
        preimage: &[u8; 32],
        amount_paid: Msat,
        total_debit: Msat,
    ) -> Result<(), InvoiceError> {
        if sha256::Hash::hash(preimage).to_byte_array() != self.terms.payment_hash {
            return Err(InvoiceError::PreimageMismatch);
        }
        if amount_paid != self.terms.amount {
            return Err(InvoiceError::PaidAmountMismatch);
        }
        if total_debit < amount_paid || total_debit > self.maximum_debit {
            return Err(InvoiceError::DebitOutOfBounds);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
