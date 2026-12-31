//! Exposure accounting and risk limits.
//!
//! See `docs/ARCHITECTURE.md` for this crate's role and boundaries, and
//! `docs/security/ECONOMIC_SECURITY.md` § 3 for the specification this crate implements.
//!
//! # What this crate is
//!
//! Six configured limits ([`limits::RiskLimits`]) and one atomic entry point
//! ([`ledger::RiskLedger::try_reserve`]) that checks a reservation request against all six and
//! either commits it everywhere at once or rejects it everywhere, naming which limit was
//! violated. There is deliberately no read-only `check_limit() -> bool` API — a query and a
//! decision are two different operations, and only the atomic one is safe under concurrent
//! callers (I-32, T-12).
//!
//! # What this crate is not
//!
//! - **Not a reputation system, in [`ledger::RiskLedger`].** No buyer limit grows because a
//!   counterparty behaved well, and no buyer API accepts a history, trade count or trust score
//!   as input (I-13, I-14, T-14). ADR-0031
//!   resolves C-2: reputation and estimated future rent receive zero security credit, including
//!   when adapters prepare configuration for this crate.
//! - **Not a clock.** Every operation that needs "now" takes it as an explicit parameter from the
//!   caller. This crate never reads a system clock.
//! - **Not seller-side, in [`ledger::RiskLedger`].** Every limit in [`limits::RiskLimits`] is
//!   denominated in `Msat` of *outgoing payment*: they bound what a buyer can lose. Work performed
//!   and not yet paid for is a different quantity and is bounded separately by
//!   [`seller::WorkLedger`] — see `docs/ADR/0029-seller-side-exposure-bounding.md`. Its first-settlement
//!   gate is an unresolved integration conflict with ADR-0031; see `HANDOFF.md`.
//! - **Not sibling-aware.** This crate does not depend on `satbraid-verification`, and nothing
//!   here reasons about identity count as economic independence (I-10, I-11) — `H_global`, not a
//!   per-identity limit, is what actually binds against a Sybil holding many ids.
//!
//! # Load-bearing choices
//!
//! - [`ledger::RiskLedger`] holds every running total behind a single [`std::sync::Mutex`]. One
//!   critical section for the entire check-then-commit is the whole atomicity mechanism (T-12):
//!   there is no interleaving in which two concurrent `try_reserve` calls can jointly admit more
//!   than a limit allows, because no reservation is ever committed without the lock held across
//!   both the check and the commit.
//! - [`time::Timestamp`] is an opaque caller-supplied ordinal. `H_daily`'s rolling window is
//!   computed by comparing each admitted reservation's timestamp against the caller-supplied
//!   `now` at check time — a pure function of the reservations already tracked and `now`, with no
//!   separate day-boundary state owned by this crate.
//! - [`error::RiskError`] names which rule was violated, never who is at fault — the same
//!   discipline `satbraid-contracts::TransitionError` uses.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod approval;
pub mod budget;
pub mod budget_command;
pub mod error;
pub mod ledger;
pub mod limits;
pub mod reservation;
pub mod seller;
pub mod time;

pub use approval::{ApprovalError, PaymentApproval, SignedPaymentApproval, PAYMENT_APPROVAL_TAG};
pub use error::RiskError;
pub use ledger::RiskLedger;
pub use limits::RiskLimits;
pub use reservation::{Reservation, ReservationId, ReservationRequest};
pub use seller::{SellerError, SellerLimits, WorkCommitmentId, WorkCost, WorkLedger};
pub use time::Timestamp;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod proptests;
