//! Spark-native payment rail contract (ADR-0038, Option B, dual-rail).
//!
//! Mirrors [`crate::invoice`]'s three-stage shape (validate → pay → lookup) and
//! [`crate::binding`]'s authenticated-nomination pattern, but named and typed around a bare Spark
//! address: unlike a BOLT11 invoice, a Spark destination carries no embedded amount, hash or
//! expiry of its own (`docs/ADR/0038-spark-native-payment-rail-proposal.md`) — every one of those
//! fields is supplied by the buyer's signed nomination below, exactly as this crate's BOLT11 path
//! already supplies exact terms via [`crate::binding::PaymentBinding`].
//!
//! Every Spark send this project ever dispatches MUST be HTLC-mode (a `payment_hash` commitment
//! with a receiver-revealed preimage) — see ADR-0038's non-negotiable recommendation. A plain,
//! unconditional Spark transfer has nothing for this crate's receipt-checking discipline to verify
//! and must never be accepted as a completed payment; a rail implementation must enforce that
//! itself (already true of `adapters/breez::BreezExecutor::send_spark_htlc`/`lookup_spark_htlc`,
//! reused — not reimplemented — by the real backing for this trait).
//!
//! Reuses [`crate::InvoiceReceipt`] and [`crate::InvoiceLookup`] rather than defining parallel
//! types: the shape a Spark HTLC's receipt needs to prove (preimage, amount paid, total debit) is
//! identical to a Lightning receipt's, and the existing type carries no BOLT11-specific field —
//! only its name is invoice-flavored. A byte-for-byte duplicate type here would cost real
//! maintenance for no safety benefit.

use crate::invoice::{InvoiceLookup, InvoiceReceipt};
use crate::PaymentError;
use satbraid_protocol::encoding::domain::contract_to_value;
use satbraid_protocol::encoding::signature::verify_schnorr;
use satbraid_protocol::encoding::{content_digest, encode, tagged_hash, Value};
use satbraid_protocol::{AgentId, ContentDigest, Contract, ContractId, MilestoneId, Msat};
use satbraid_risk::Timestamp;
use satbraid_wallet_policy::PaymentPermit;
use thiserror::Error;

/// Distinct BIP-340 signing domain for Spark destination nominations — deliberately separate from
/// [`crate::binding::PAYMENT_BINDING_TAG`] even though the two binding structs are field-for-field
/// parallel, so a signature over one can never be replayed as valid over the other.
pub const SPARK_PAYMENT_BINDING_TAG: &[u8] = b"satbraid/v0/sig/spark-payment-binding";

/// Local Spark-destination resource bound shared by kernel and adapters — not a Spark protocol
/// wire limit (a bare address is a short string; this only bounds what this project accepts).
pub const MAX_DESTINATION_BYTES: usize = 4_096;

/// Untrusted nomination of a Spark destination and its HTLC terms. Construction confers no
/// authority. Field-for-field parallel to [`crate::binding::PaymentBinding`]; see the module docs
/// for why it is a distinct type rather than a reinterpretation of that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparkPaymentBinding {
    /// Declared contract identifier.
    pub contract: ContractId,
    /// Digest of the full canonical contract, since declared ids alone are insufficient.
    pub contract_digest: ContentDigest,
    /// Milestone being paid.
    pub milestone: MilestoneId,
    /// Seller's SatBraid identity, distinct from the Spark address's own key material.
    pub seller: AgentId,
    /// Exact nonzero recipient amount in millisatoshis, excluding host-controlled fees.
    pub amount: Msat,
    /// Content digest of the exact destination-address UTF-8 bytes.
    pub destination_digest: ContentDigest,
    /// HTLC payment hash (raw SHA-256, unlike content digests) — chosen off-band by the buyer,
    /// exactly like this project's existing Lightning payment hashes.
    pub payment_hash: [u8; 32],
    /// Exclusive expiry in Unix seconds.
    pub expires_at: u64,
}

/// Sanitized refusal to authenticate or match a seller Spark-destination binding. Field-for-field
/// parallel to [`crate::binding::BindingError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SparkBindingError {
    /// The canonical document or body could not be encoded within resource limits.
    #[error("spark payment binding encoding refused")]
    Encoding,
    /// The claimed seller signature is malformed or does not verify.
    #[error("invalid spark payment binding signature")]
    InvalidSignature,
    /// Contract id or full document digest differs from the admitted contract.
    #[error("spark payment binding contract mismatch")]
    ContractMismatch,
    /// Signer differs from the contract seller.
    #[error("spark payment binding seller mismatch")]
    SellerMismatch,
    /// The contract does not contain the milestone.
    #[error("spark payment binding milestone not found")]
    UnknownMilestone,
    /// Amount is zero or not the exact milestone amount.
    #[error("spark payment binding amount mismatch")]
    AmountMismatch,
    /// Binding expiry has been reached.
    #[error("spark payment binding expired")]
    Expired,
    /// Actual destination bytes differ from the seller's nomination.
    #[error("spark payment binding destination mismatch")]
    DestinationMismatch,
}

impl SparkPaymentBinding {
    /// Computes the digest of the entire canonical contract document.
    ///
    /// # Errors
    /// Refuses a document that exceeds the canonical encoder's resource limits.
    pub fn document_digest(contract: &Contract) -> Result<ContentDigest, SparkBindingError> {
        let bytes =
            encode(&contract_to_value(contract)).map_err(|_| SparkBindingError::Encoding)?;
        Ok(content_digest(&bytes))
    }

    /// Canonical body bytes for an external signer; does not imply validation.
    ///
    /// # Errors
    /// Returns Encoding if the canonical encoder refuses this body.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, SparkBindingError> {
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
                Value::Bytes(self.destination_digest.as_bytes().to_vec()),
            ),
            (Value::Uint(6), Value::Bytes(self.payment_hash.to_vec())),
            (Value::Uint(7), Value::Uint(self.expires_at)),
        ];
        encode(&Value::Map(fields)).map_err(|_| SparkBindingError::Encoding)
    }

    /// Domain-separated 32-byte message to sign with the seller's separate trusted signer.
    ///
    /// # Errors
    /// Returns Encoding if canonical encoding fails. No signing or private-key access occurs.
    pub fn signing_digest(&self) -> Result<[u8; 32], SparkBindingError> {
        Ok(tagged_hash(
            SPARK_PAYMENT_BINDING_TAG,
            &self.canonical_bytes()?,
        ))
    }
}

/// An untrusted body and signature. Only authenticate can produce an authenticated binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedSparkPaymentBinding {
    binding: SparkPaymentBinding,
    signature: [u8; 64],
}

impl SignedSparkPaymentBinding {
    /// Wraps a claimed signature without signing or verifying.
    #[must_use]
    pub const fn new(binding: SparkPaymentBinding, signature: [u8; 64]) -> Self {
        Self { binding, signature }
    }

    /// The untrusted body, returned by value.
    #[must_use]
    pub const fn binding(&self) -> SparkPaymentBinding {
        self.binding
    }

    /// Claimed signature bytes.
    #[must_use]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// Authenticates seller nomination against the trusted host's contract and Unix time.
    ///
    /// # Errors
    /// Rejects forged signatures, wrong document/role/milestone/amount and expired nominations.
    pub fn authenticate(
        &self,
        contract: &Contract,
        now: u64,
    ) -> Result<AuthenticatedSparkPaymentBinding, SparkBindingError> {
        let b = self.binding;
        if !verify_schnorr(&b.seller, &b.signing_digest()?, &self.signature)
            .map_err(|_| SparkBindingError::InvalidSignature)?
        {
            return Err(SparkBindingError::InvalidSignature);
        }
        if b.contract != *contract.id()
            || b.contract_digest != SparkPaymentBinding::document_digest(contract)?
        {
            return Err(SparkBindingError::ContractMismatch);
        }
        if b.seller != *contract.seller() {
            return Err(SparkBindingError::SellerMismatch);
        }
        let milestone = contract
            .milestones()
            .iter()
            .find(|m| m.id() == b.milestone)
            .ok_or(SparkBindingError::UnknownMilestone)?;
        if b.amount == Msat::ZERO || b.amount != milestone.amount() {
            return Err(SparkBindingError::AmountMismatch);
        }
        if now >= b.expires_at {
            return Err(SparkBindingError::Expired);
        }
        Ok(AuthenticatedSparkPaymentBinding { binding: b })
    }
}

/// Immutable seller nomination authenticated against a supplied contract, not spending authority.
///
/// Replaying this value does not authorize another payment. Global payment-hash reuse and durable
/// single-use execution must be enforced by the host, across *both* rails — `crates/core::Kernel`
/// tracks one shared (contract, milestone) attempt map and one shared payment-hash set across
/// invoice and Spark admission for exactly this reason: without that sharing, the same milestone
/// could be admitted once per rail, paying a seller twice for one deliverable. There is no public
/// constructor.
///
/// ```compile_fail
/// use satbraid_payments::{AuthenticatedSparkPaymentBinding, SparkPaymentBinding};
/// fn forge(binding: SparkPaymentBinding) -> AuthenticatedSparkPaymentBinding {
///     AuthenticatedSparkPaymentBinding { binding }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedSparkPaymentBinding {
    binding: SparkPaymentBinding,
}

impl AuthenticatedSparkPaymentBinding {
    /// Authenticated fields, returned by value to preserve this object's immutability.
    #[must_use]
    pub const fn binding(&self) -> SparkPaymentBinding {
        self.binding
    }

    /// Checks exact destination bytes and current Unix seconds again before a later dispatch.
    ///
    /// # Errors
    /// Refuses expired bindings or any destination-byte substitution.
    pub fn check_destination(&self, destination: &str, now: u64) -> Result<(), SparkBindingError> {
        if now >= self.binding.expires_at {
            return Err(SparkBindingError::Expired);
        }
        if content_digest(destination.as_bytes()) != self.binding.destination_digest {
            return Err(SparkBindingError::DestinationMismatch);
        }
        Ok(())
    }
}

/// Trusted adapter interface for Spark-native HTLC payments. Structurally mirrors
/// [`crate::invoice::InvoiceRail`]'s three-stage shape; see the module docs for why this is a
/// separate trait rather than a generalization of that one (ADR-0038, Option B).
pub trait SparkPaymentRail: Send + Sync {
    /// Validates the destination against the authenticated binding and returns this rail's own
    /// expiry ceiling in Unix seconds. A Spark address carries no embedded expiry of its own (see
    /// module docs), so this is the rail's own dispatch-policy ceiling — e.g. the longest HTLC
    /// hold time it is willing to request — not something parsed out of `destination`. Must do no
    /// I/O with economic side effect and must not reenter the kernel.
    ///
    /// # Errors
    /// Return `PaymentError::InvalidDestination` for a malformed or unsupported destination.
    fn validate_destination(
        &self,
        destination: &str,
        binding: &AuthenticatedSparkPaymentBinding,
        now: Timestamp,
    ) -> Result<Timestamp, PaymentError>;

    /// Executes an exact HTLC-mode Spark transfer under a consumed wallet permit.
    ///
    /// Must recheck expiry, destination scope and debit ceiling before dispatch, must always
    /// request HTLC terms (never a plain, non-atomic transfer — ADR-0038's non-negotiable
    /// recommendation), and must not reenter the kernel. Timeouts/errors never prove nonpayment or
    /// misconduct.
    ///
    /// # Errors
    /// Returns a typed rail failure; the kernel retains exposure on every error.
    fn pay(&self, permit: PaymentPermit, destination: &str)
        -> Result<InvoiceReceipt, PaymentError>;

    /// Performs a non-spending lookup keyed by payment hash, filtered to Spark HTLC payments only.
    /// Must do no payment dispatch or retry.
    ///
    /// # Errors
    /// Returns `PaymentError::Uncertain` or another typed rail failure if unconfirmed.
    fn lookup_payment(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError>;
}

/// Lets one shared, already-connected rail implementation back a [`SparkPaymentRail`] slot without
/// being consumed by value — the same pattern `adapters/lightning::bridge`'s blanket
/// `impl<T: InvoiceExecutor> InvoiceExecutor for Arc<T>` already establishes for the Lightning
/// side. `SparkPaymentRail`'s methods all take `&self`, so forwarding through a shared `Arc<T>` adds
/// no interior mutability and no new concurrency hazard beyond whatever `T` itself already commits
/// to under concurrent `&self` calls (`T: Send + Sync` is already required above).
impl<T: SparkPaymentRail + ?Sized> SparkPaymentRail for std::sync::Arc<T> {
    fn validate_destination(
        &self,
        destination: &str,
        binding: &AuthenticatedSparkPaymentBinding,
        now: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        (**self).validate_destination(destination, binding, now)
    }

    fn pay(
        &self,
        permit: PaymentPermit,
        destination: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        (**self).pay(permit, destination)
    }

    fn lookup_payment(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        (**self).lookup_payment(payment_hash)
    }
}

#[cfg(test)]
mod tests;
