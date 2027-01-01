//! Economic contract state machine.
//!
//! See `docs/ARCHITECTURE.md` for this crate's role and boundaries, and `docs/ADR/0004` for the
//! design this crate implements: contract state is a fold over an ordered sequence of events.
//! State is derived, never transmitted; only events are.
//!
//! # What this crate is not
//!
//! It decides whether a transition is legal. It does not touch exposure, payment, or
//! authorization — those are `satbraid-risk` and `satbraid-wallet-policy`. It has no clock, no
//! network, and no randomness, so it cannot detect a timeout itself; a timeout is an event someone
//! submits, and this crate only checks that the event is structurally plausible, never that a
//! deadline actually passed.
//!
//! [`SignedContractEvent`] carries a claimed signature outside the canonical event body.
//! Its authentication method uses the existing BIP-340 verifier. ADR-0016 requires the economic
//! kernel to authenticate every submission before mutation. [`state::ContractLog::apply`] remains
//! a raw role/sequence/state validator, useful for deterministic folding and simulation; it does
//! not authenticate its input or independently authorize payments. Signature validity proves
//! neither independent economic control nor the truth of a performance claim.
//!
//! # Load-bearing choices
//!
//! - [`state::ContractLog::apply`] is total and, on a rejected event, leaves state completely
//!   unchanged — an invalid transition has zero economic effect (I-9's cousin at the state-machine
//!   layer; ADR-0004 point 3).
//! - [`state::MilestoneState::TimedOut`] is not terminal: a later acceptance or dispute on the same
//!   milestone remains legal. A timeout changes liveness, never establishes fault (I-9,
//!   `docs/security/REJECTED_MECHANISMS.md` R-7).
//! - [`state::MilestoneState::Disputed`] is not terminal: the seller may deliver again up to
//!   [`state::MAX_REDELIVERIES`] times. From then on only the buyer can accept, never a verifier
//!   (ADR-0061).
//! - A duplicate or out-of-order `sequence` is rejected without changing state, which is what makes
//!   replaying an event idempotent (I-21).
//! - [`encoding::derive_event_id`] implements `docs/PROTOCOL_ENCODING_V0.md` § 3.3 (Task 2, part
//!   3): a self-certifying `EventId` over an event's full body. Encoding-direction only — no
//!   decode-from-bytes parser exists yet.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod authentication;
pub mod encoding;
pub mod event;
pub mod formation;
pub mod state;

pub use authentication::{AuthenticationError, SignedContractEvent};
pub use encoding::{derive_event_id, verify_event_signature, VerificationError};
pub use event::{ContractEvent, EventKind};
pub use formation::{
    form_contract, opening_event, AgreedContract, AgreementError, FormationError,
    NegotiationMessage, NegotiationTranscript,
};
pub use state::{ContractLog, ContractState, MilestoneState, TransitionError};

#[cfg(test)]
mod proptests;
