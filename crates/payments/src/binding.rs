//! Seller nomination of an exact invoice for a contract milestone (ADR-0018).
//! Authentication is not buyer consent, settlement authority or replay protection.

use satbraid_protocol::encoding::domain::contract_to_value;
use satbraid_protocol::encoding::signature::verify_schnorr;
use satbraid_protocol::encoding::{content_digest, encode, tagged_hash, Value};
use satbraid_protocol::{AgentId, ContentDigest, Contract, ContractId, MilestoneId, Msat};
use thiserror::Error;

/// Distinct BIP-340 signing domain, specified in PAYMENT_BINDING_V0.md.
pub const PAYMENT_BINDING_TAG: &[u8] = b"satbraid/v0/sig/payment-binding";

/// Untrusted nomination of an invoice. Construction confers no authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentBinding {
    /// Declared contract identifier.
    pub contract: ContractId,
    /// Digest of the full canonical contract, since declared ids alone are insufficient.
    pub contract_digest: ContentDigest,
    /// Milestone being paid.
    pub milestone: MilestoneId,
    /// Seller's SatBraid identity, distinct from the invoice's node key.
    pub seller: AgentId,
    /// Exact nonzero recipient amount in millisatoshis, excluding host-controlled fees.
    pub amount: Msat,
    /// Content digest of the exact invoice UTF-8 bytes.
    pub invoice_digest: ContentDigest,
    /// Invoice payment hash (raw SHA-256, unlike content digests).
    pub payment_hash: [u8; 32],
    /// Exclusive expiry in Unix seconds.
    pub expires_at: u64,
}

/// Sanitized refusal to authenticate or match a seller invoice binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BindingError {
    /// The canonical document or body could not be encoded within resource limits.
    #[error("payment binding encoding refused")]
    Encoding,
    /// The claimed seller signature is malformed or does not verify.
    #[error("invalid payment binding signature")]
    InvalidSignature,
    /// Contract id or full document digest differs from the admitted contract.
    #[error("payment binding contract mismatch")]
    ContractMismatch,
    /// Signer differs from the contract seller.
    #[error("payment binding seller mismatch")]
    SellerMismatch,
    /// The contract does not contain the milestone.
    #[error("payment binding milestone not found")]
    UnknownMilestone,
    /// Amount is zero or not the exact milestone amount.
    #[error("payment binding amount mismatch")]
    AmountMismatch,
    /// Binding expiry has been reached.
    #[error("payment binding expired")]
    Expired,
    /// Actual invoice bytes differ from the seller's nomination.
    #[error("payment binding invoice mismatch")]
    InvoiceMismatch,
}

impl PaymentBinding {
    /// Computes the digest of the entire canonical contract document.
    ///
    /// # Errors
    /// Refuses a document that exceeds the canonical encoder's resource limits.
    pub fn document_digest(contract: &Contract) -> Result<ContentDigest, BindingError> {
        let bytes = encode(&contract_to_value(contract)).map_err(|_| BindingError::Encoding)?;
        Ok(content_digest(&bytes))
    }

    /// Canonical body bytes for an external signer; does not imply validation.
    ///
    /// # Errors
    /// Returns Encoding if the canonical encoder refuses this body.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, BindingError> {
        let fields = vec![
            (
                Value::Uint(0),
                Value::Bytes(self.contract.as_bytes().to_vec()),
            ),
            (
                Value::Uint(1),
                Value::Bytes(self.contract_digest.as_bytes().to_vec()),
            ),
            (
                Value::Uint(2),
                Value::Uint(u64::from(self.milestone.to_u32())),
            ),
            (
                Value::Uint(3),
                Value::Bytes(self.seller.as_bytes().to_vec()),
            ),
            (Value::Uint(4), Value::Uint(self.amount.to_u64())),
            (
                Value::Uint(5),
                Value::Bytes(self.invoice_digest.as_bytes().to_vec()),
            ),
            (Value::Uint(6), Value::Bytes(self.payment_hash.to_vec())),
            (Value::Uint(7), Value::Uint(self.expires_at)),
        ];
        encode(&Value::Map(fields)).map_err(|_| BindingError::Encoding)
    }

    /// Domain-separated 32-byte message to sign with the seller's separate trusted signer.
    ///
    /// # Errors
    /// Returns Encoding if canonical encoding fails. No signing or private-key access occurs.
    pub fn signing_digest(&self) -> Result<[u8; 32], BindingError> {
        Ok(tagged_hash(PAYMENT_BINDING_TAG, &self.canonical_bytes()?))
    }
}

/// An untrusted body and signature. Only authenticate can produce an authenticated binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedPaymentBinding {
    binding: PaymentBinding,
    signature: [u8; 64],
}

impl SignedPaymentBinding {
    /// Wraps a claimed signature without signing or verifying.
    #[must_use]
    pub const fn new(binding: PaymentBinding, signature: [u8; 64]) -> Self {
        Self { binding, signature }
    }

    /// The untrusted body, returned by value.
    #[must_use]
    pub const fn binding(&self) -> PaymentBinding {
        self.binding
    }

    /// Claimed signature bytes.
    #[must_use]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// Authenticates seller nomination against the trusted host's contract and Unix time.
    ///
    /// This does not prove the supplied document was opened, accepted or risk-admitted by a
    /// kernel. The host must supply its admitted document, not an agent-selected substitute.
    ///
    /// # Errors
    /// Rejects forged signatures, wrong document/role/milestone/amount and expired nominations.
    pub fn authenticate(
        &self,
        contract: &Contract,
        now: u64,
    ) -> Result<AuthenticatedPaymentBinding, BindingError> {
        let b = self.binding;
        if !verify_schnorr(&b.seller, &b.signing_digest()?, &self.signature)
            .map_err(|_| BindingError::InvalidSignature)?
        {
            return Err(BindingError::InvalidSignature);
        }
        if b.contract != *contract.id()
            || b.contract_digest != PaymentBinding::document_digest(contract)?
        {
            return Err(BindingError::ContractMismatch);
        }
        if b.seller != *contract.seller() {
            return Err(BindingError::SellerMismatch);
        }
        let milestone = contract
            .milestones()
            .iter()
            .find(|m| m.id() == b.milestone)
            .ok_or(BindingError::UnknownMilestone)?;
        if b.amount == Msat::ZERO || b.amount != milestone.amount() {
            return Err(BindingError::AmountMismatch);
        }
        if now >= b.expires_at {
            return Err(BindingError::Expired);
        }
        Ok(AuthenticatedPaymentBinding { binding: b })
    }
}

/// Immutable seller nomination authenticated against a supplied contract, not spending authority.
///
/// Replaying this value does not authorize another payment. Global payment-hash reuse and durable
/// single-use execution must be enforced by the host. There is no public constructor.
///
/// ```compile_fail
/// use satbraid_payments::{AuthenticatedPaymentBinding, PaymentBinding};
/// fn forge(binding: PaymentBinding) -> AuthenticatedPaymentBinding {
///     AuthenticatedPaymentBinding { binding }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedPaymentBinding {
    binding: PaymentBinding,
}

impl AuthenticatedPaymentBinding {
    /// Authenticated fields, returned by value to preserve this object's immutability.
    #[must_use]
    pub const fn binding(&self) -> PaymentBinding {
        self.binding
    }

    /// Checks exact invoice bytes and current Unix seconds again before a later dispatch.
    ///
    /// # Errors
    /// Refuses expired bindings or any invoice-byte substitution.
    pub fn check_invoice(&self, invoice: &str, now: u64) -> Result<(), BindingError> {
        if now >= self.binding.expires_at {
            return Err(BindingError::Expired);
        }
        if content_digest(invoice.as_bytes()) != self.binding.invoice_digest {
            return Err(BindingError::InvoiceMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
