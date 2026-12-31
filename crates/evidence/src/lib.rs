//! Evidence classes and their type-level separation.
//!
//! See `docs/ARCHITECTURE.md` for this crate's role and `docs/ADR/0010-evidence-vocabulary-and-
//! objective-settlement-proof.md` for the decision this crate implements.
//!
//! # What this crate is
//!
//! [`proof::ObjectiveSettlementProof`] — the *output* of a verifier, constructible only from
//! [`satbraid_protocol::evidence::Evidence`] whose class implements
//! [`satbraid_protocol::evidence::SettlementGrade`]. This is a fifth concept alongside the four
//! evidence classes, not a class itself (ADR-0010).
//!
//! # What this crate is not
//!
//! - **Not where the evidence classes live.** `Cryptographic`, `Deterministic`, `Probabilistic`,
//!   `Subjective` and `Evidence<C, T>` itself stay in `satbraid_protocol::evidence`, unchanged by
//!   ADR-0010 and untouched by this crate. This crate re-exports nothing from there beyond what
//!   [`proof::ObjectiveSettlementProof`]'s own signature needs — import evidence classes directly
//!   from `satbraid_protocol::evidence`.
//! - **Not a verifier.** This crate holds the *type* a verifier's conclusion takes; producing one
//!   is `satbraid-verifier`'s job.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod proof;

pub use proof::ObjectiveSettlementProof;
