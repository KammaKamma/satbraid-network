//! Refusals from wallet policy.
//!
//! As in `satbraid-risk::RiskError`, every variant names which rule was violated, never who is at
//! fault.

use satbraid_protocol::{identity::AgentId, money::Msat};
use satbraid_risk::Timestamp;
use thiserror::Error;

/// Why an authorization could not be issued or executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum WalletPolicyError {
    /// This reservation already issued an authorization in this policy instance.
    #[error("reservation already authorized")]
    ReservationAlreadyAuthorized,
    /// Invoice scope differs, is absent, or does not fit the reservation.
    #[error("payment scope mismatch")]
    ScopeMismatch,
    /// Total debit would not cover the exact recipient amount.
    #[error("total debit is below recipient amount")]
    DebitBelowRecipientAmount,
    /// Scoped execution precedes issuance.
    #[error("execution precedes authorization issuance")]
    BeforeIssuance,
    /// The requested expiry is not strictly after the issuance time — an authorization that is
    /// already expired the moment it is created can never be executed, so issuing one at all
    /// would be a silent no-op dressed up as success.
    #[error("expiry {expires_at:?} is not after issuance time {now:?}")]
    ExpiresInThePast {
        /// The issuance time supplied.
        now: Timestamp,
        /// The requested expiry.
        expires_at: Timestamp,
    },
    /// No authorization exists with this id — it was never issued.
    #[error("no authorization with this id was ever issued")]
    UnknownAuthorization,
    /// This authorization has already been executed once (T-5: single-use).
    #[error("authorization already executed")]
    AlreadyExecuted,
    /// The authorization's expiry has passed (T-6).
    #[error("authorization expired at {expired_at:?}, execution attempted at {now:?}")]
    Expired {
        /// When execution was attempted.
        now: Timestamp,
        /// When the authorization expired.
        expired_at: Timestamp,
    },
    /// The amount to execute exceeds what was authorized (T-4: executed ≤ authorized).
    #[error("requested amount {requested} exceeds authorized amount {authorized}")]
    AmountExceedsAuthorization {
        /// The amount execution was attempted for.
        requested: Msat,
        /// The amount actually authorized.
        authorized: Msat,
    },
    /// The recipient to execute against does not match the authorization's bound recipient.
    #[error("requested recipient does not match the authorized recipient")]
    RecipientMismatch {
        /// The recipient execution was attempted against.
        requested: AgentId,
        /// The recipient actually authorized.
        authorized: AgentId,
    },
    /// The internal authorization-id counter is exhausted. Unreachable in practice (2^64
    /// authorizations), kept as a typed refusal rather than a wrapping counter reusing an id.
    #[error("authorization id space exhausted")]
    IdSpaceExhausted,
}
