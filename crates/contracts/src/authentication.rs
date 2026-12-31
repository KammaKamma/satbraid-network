//! Signed event envelope for the mandatory kernel authentication boundary (ADR-0016).
//! The signature is external to the event body, preserving canonical bytes and EventId.

use thiserror::Error;

use crate::{verify_event_signature, ContractEvent, VerificationError};

/// Untrusted event and claimed signature. Construction does not imply successful authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedContractEvent {
    event: ContractEvent,
    signature: [u8; 64],
}

impl SignedContractEvent {
    /// Wraps an event with its claimed BIP-340 signature. Performs no signing or verification.
    #[must_use]
    pub const fn new(event: ContractEvent, signature: [u8; 64]) -> Self {
        Self { event, signature }
    }

    /// The exact event body; no mutable accessor is provided.
    #[must_use]
    pub const fn event(&self) -> &ContractEvent {
        &self.event
    }

    /// The claimed signature, external to the body and its EventId.
    #[must_use]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// Verifies the author's signature over the canonical event body using the existing tag.
    ///
    /// # Errors
    /// Returns a typed refusal on encoding failure, malformed key/signature or mismatch.
    /// Success establishes authenticity only, never role, sequence, performance or legality.
    pub fn authenticate(&self) -> Result<(), AuthenticationError> {
        if verify_event_signature(&self.event, &self.signature)? {
            Ok(())
        } else {
            Err(AuthenticationError::InvalidSignature)
        }
    }
}

/// Why a signed event failed authentication; rejection must have no economic effect.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthenticationError {
    /// Well-formed signature does not authenticate the event's author and canonical body.
    #[error("event signature does not match the claimed author and body")]
    InvalidSignature,
    /// Existing codec or BIP-340 verifier rejected malformed input.
    #[error("event authentication failed: {0}")]
    Verification(#[from] VerificationError),
}
