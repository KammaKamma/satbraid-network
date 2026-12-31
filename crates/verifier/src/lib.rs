//! Verification of objectively reproducible outcomes.
//!
//! See `docs/ARCHITECTURE.md` for this crate's role and `docs/security/VERIFICATION_LIMITS.md`
//! V-1 for the case this crate is scoped to: outcomes that can be independently recomputed and
//! compared deterministically.
//!
//! # What this crate is
//!
//! [`digest::verify_digest`] — the first, simplest V-1 verifier: compares an expected
//! [`satbraid_protocol::ContentDigest`] against what was actually observed and reports a
//! [`satbraid_protocol::Verdict`] via a `satbraid_evidence::ObjectiveSettlementProof`.
//! [`exit_status::verify_exit_status`] follows the identical shape for a process/test-suite exit
//! status — see its own docs for why it cannot enforce environment pinning (L-13).
//! [`signature::verify_signature`] provides a third V-1 verifier for BIP-340 Schnorr signatures.
//!
//! # What this crate is not
//!
//! - **Not a general adjudicator.** Per `docs/security/VERIFICATION_LIMITS.md` L-9, this crate
//!   never produces a verdict from subjective or probabilistic input — everything here builds its
//!   evidence as [`satbraid_protocol::evidence::Deterministic`] or
//!   [`satbraid_protocol::evidence::Cryptographic`], the classes settlement-grade evidence belongs
//!   to.
//! - **Not wired into settlement.** No dependency exists from `satbraid-contracts` or
//!   `satbraid-risk` to this crate, and this crate does not decide what economic consequence
//!   follows a `Fail` or `Unknown` verdict — see `docs/ADR/0010-evidence-vocabulary-and-objective-
//!   settlement-proof.md`.
//! - **Not a source of "more verification is more security."** Per L-6, agreement among many
//!   observers running this crate's verifier is not additional evidence — correlated observation
//!   does not defeat Sybil control.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod digest;
pub mod exit_status;
pub mod signature;

pub use digest::verify_digest;
pub use exit_status::verify_exit_status;
pub use signature::verify_signature;
