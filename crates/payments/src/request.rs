//! Payment requests and receipts.

use satbraid_protocol::{identity::AgentId, money::Msat};

/// Length of the opaque payment-hash / preimage values this crate uses.
pub const HASH_LEN: usize = 32;

/// A request to pay a specific recipient a specific amount, identified by an opaque hash.
///
/// Structure only: constructing one asserts nothing about a real payment occurring, and it
/// carries no link to a specific contract or milestone — that binding belongs to whatever calls
/// [`crate::rail::PaymentRail::pay`], not to this crate.
///
/// `payment_hash` stands in for a Lightning-style payment hash (`docs/TECHNICAL_KNOWLEDGE.md` §
/// Payment mechanics) but is opaque bytes on this request: constructing it performs no hashing
/// or cryptography, and the caller is responsible for whatever meaning the bytes carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentRequest {
    recipient: AgentId,
    amount: Msat,
    payment_hash: [u8; HASH_LEN],
}

impl PaymentRequest {
    /// Builds a request from its three fields.
    #[must_use]
    pub const fn new(recipient: AgentId, amount: Msat, payment_hash: [u8; HASH_LEN]) -> Self {
        Self {
            recipient,
            amount,
            payment_hash,
        }
    }

    /// The intended recipient.
    #[must_use]
    pub const fn recipient(&self) -> &AgentId {
        &self.recipient
    }

    /// The amount requested.
    #[must_use]
    pub const fn amount(&self) -> Msat {
        self.amount
    }

    /// The opaque payment-hash-shaped identifier.
    #[must_use]
    pub const fn payment_hash(&self) -> &[u8; HASH_LEN] {
        &self.payment_hash
    }
}

/// Evidence a [`crate::rail::PaymentRail`] returns after successfully executing a payment.
///
/// Structure only, same caution as [`PaymentRequest`]: this type asserts nothing beyond "the mock
/// (or rail) reported success" — whether a preimage-shaped value here binds to any real payment,
/// contract, or milestone is `OPEN` per `docs/TECHNICAL_KNOWLEDGE.md` § Receipts. The canonical
/// encoding and signature envelope this binding would need are no longer blocked (Task 2 is
/// done, including `satbraid_protocol::encoding::signature`) — what remains open is a design
/// decision (how a receipt is actually bound to a contract/milestone), not a missing primitive.
/// Do not treat this as a settlement proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentReceipt {
    preimage: [u8; HASH_LEN],
    amount_paid: Msat,
}

impl PaymentReceipt {
    /// Builds a receipt from its two fields.
    #[must_use]
    pub const fn new(preimage: [u8; HASH_LEN], amount_paid: Msat) -> Self {
        Self {
            preimage,
            amount_paid,
        }
    }

    /// The opaque preimage-shaped value.
    #[must_use]
    pub const fn preimage(&self) -> &[u8; HASH_LEN] {
        &self.preimage
    }

    /// The amount actually paid.
    #[must_use]
    pub const fn amount_paid(&self) -> Msat {
        self.amount_paid
    }
}
