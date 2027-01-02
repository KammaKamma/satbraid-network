//! Marketplace discovery and indexing. No settlement authority.
//!
//! See `docs/ARCHITECTURE.md` for this crate's role and boundaries, and
//! `docs/security/WALLET_SECURITY.md` § 1 for why this crate's dependency list itself is a
//! security property, not an implementation detail.
//!
//! # What this crate is
//!
//! [`index::OfferIndex`] holds published `satbraid_protocol::offer::Offer`s and supports
//! publish/withdraw/lookup plus simple search (description substring) and filter (max price).
//!
//! [`index::OfferIndex`] can operate purely in-memory (constructed via [`index::OfferIndex::new`])
//! or backed by a file snapshot (constructed via [`index::OfferIndex::with_persistence`]). When file
//! persistence is enabled, a single-JSON snapshot file preserves offer records across process restarts.
//! Missing or corrupted persistence snapshot files are handled gracefully on construction by starting
//! with an empty index, ensuring system resilience.
//!
//! # What this crate is not, structurally
//!
//! This crate depends on `satbraid-protocol` only. It has **no dependency edge** to
//! `satbraid-wallet-policy`, `satbraid-payments`, `satbraid-risk`, or `satbraid-core` — so it is
//! *incapable* of producing a `PaymentAuthorization`, reserving exposure, or calling a payment
//! rail, rather than merely refraining from doing so by convention (I-15). Check `Cargo.toml`
//! before adding any dependency to this crate; adding one of the four above would silently delete
//! this guarantee.
//!
//! [`pledge`] adds the coordination half of ADR-0043's default threshold-funding path: signed,
//! expiring pledges and a count of them. Deliberately in this crate and not lower — a pledge
//! coordinates, it never settles, and a reached threshold carries zero security weight. Its
//! module docs say what that means in detail.
//!
//! [`refund`] writes and checks a voluntary refund as a contract in the other direction.
//! [`terms`] does the same for what happens when the work is wrong.
//! [`settlement`] reads and writes the settlement methods an offer states. They are claims like the
//! rest of the offer.
//!
//! A search or filter match here means an offer matched a query — never evidence of the offering
//! party's capacity, honesty, or trustworthiness (I-10, I-11). This crate performs no reputation
//! or history-based ranking.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod goal;
pub mod index;
pub mod pledge;
pub mod refund;
pub mod service;
pub mod settlement;
pub mod terms;

pub use index::{load_snapshot_bytes, OfferIndex, PublishError, PublishOutcome, MAX_OFFERS};
pub use pledge::{
    Admitted, FundingRound, Pledge, PledgeError, SignedPledge, MAX_PLEDGES_PER_ROUND,
    PLEDGE_SIG_TAG,
};

#[cfg(test)]
mod tests;
