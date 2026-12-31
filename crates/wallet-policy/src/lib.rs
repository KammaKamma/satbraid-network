//! Wallet authorization policy: the boundary between an intent to pay and the signer.
//!
//! See `docs/ARCHITECTURE.md` for this crate's role and boundaries, and
//! `docs/security/WALLET_SECURITY.md` plus `docs/ADR/0005-llm-outside-economic-authorization-
//! boundary.md` for the specification this crate implements.
//!
//! # What this crate is
//!
//! [`policy::WalletPolicy`] issues a [`authorization::PaymentAuthorization`] only from an
//! already-admitted `satbraid_risk::Reservation` (T-7), and executes one at most once (T-5), for
//! no more than its authorized amount (T-4), before its expiry (T-6), to no recipient other than
//! the one it was bound to. Per ADR-0005's monotone-narrowing rule, issuing never widens what the
//! reservation already permitted: the authorization's amount and recipient are copied from the
//! reservation, never separately supplied.
//!
//! # What this crate is not
//!
//! - **Not a signer.** It authorizes; it does not hold keys, sign, or move money. That is
//!   `crates/payments` and whatever wallet or signer sits behind it.
//! - **Not cross-process replay protection.** Replay protection over a *signed wire message*
//!   carrying an authorization needs domain separation over the canonical encoding
//!   (`docs/security/WALLET_SECURITY.md` § 2) — no longer blocked (Task 2 is done, including
//!   `satbraid_protocol::encoding::signature`'s domain-separated tags), but not wired into this
//!   crate: `PaymentAuthorization` has no signature envelope of its own yet. This crate protects
//!   the in-process properties T-4 through T-7 name — the same precedent `crates/contracts` set
//!   for signature verification versus role-checking (see `docs/TASK_QUEUE.md` § C-6 for the
//!   equivalent still-open mandatory-authentication policy question).
//! - **Not a risk engine.** It does not decide whether an amount is acceptable against any of the
//!   six exposure limits — that already happened, and is recorded in the `Reservation` this crate
//!   requires as input.
//!
//! # Load-bearing choices
//!
//! - [`policy::WalletPolicy`] holds every authorization behind a single [`std::sync::Mutex`], the
//!   same one-critical-section discipline `satbraid_risk::RiskLedger` uses, so issuing and
//!   executing cannot race into an inconsistent state.
//! - [`error::WalletPolicyError`] names which rule was violated, never who is at fault.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod authorization;
pub mod error;
pub mod policy;

pub use authorization::{AuthorizationId, PaymentAuthorization, PaymentPermit, PaymentScope};
pub use error::WalletPolicyError;
pub use policy::WalletPolicy;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod proptests;

#[cfg(test)]
mod scoped_tests;
