//! Economic kernel host: composes the kernel crates behind one in-process API.
//!
//! See `docs/ARCHITECTURE.md` for this crate's role and boundaries, and
//! `docs/ADR/0009-agent-kernel-boundary-transport.md` for the transport/process decision this
//! crate's scope follows.
//!
//! # What this crate is
//!
//! [`kernel::Kernel`] wires `satbraid_contracts::ContractLog`, `satbraid_risk::RiskLedger`,
//! `satbraid_wallet_policy::WalletPolicy` and either a concrete mock rail or scoped InvoiceRail.
//! apply_event authenticates contract transitions (ADR-0016); invoice-mode pay_invoice separately
//! requires accepted state and seller nomination before fee-inclusive risk admission and a scoped
//! wallet permit. See ADR-0020 for ordering, replay and conservative exposure retention.
//!
//! # What this crate is not
//!
//! - **Not a network service.** Per ADR-0009, no socket, no listener, no IPC code exists here yet
//!   — that is deferred until Task 2 (canonical encoding) unblocks a message format. This crate is
//!   a plain Rust API today.
//! - **Not an anchor service.** The hardened persistent constructor accepts an independently
//!   durable [`RollbackAnchor`]; this crate defines and enforces the continuity protocol but does
//!   not pretend a same-filesystem implementation could detect filesystem rollback.
//! - **Not a time service.** [`HardenedKernel`] owns a host-supplied [`TrustedTimeSource`] and
//!   independently durable [`TrustedTimeAnchor`], so callers cannot choose economic timestamps;
//!   concrete authenticated-time infrastructure remains a deployment responsibility.
//! - **Not a bypass path.** There is no method on [`kernel::Kernel`] that reaches wallet policy or
//!   the rail without a preceding successful contract-log transition and risk-ledger reservation
//!   (I-15, ADR-0005) — see [`kernel::Kernel`]'s own docs.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod error;
pub mod journal;
pub mod kernel;
mod persistence;
pub mod seller;
mod trusted_time;

pub use error::KernelError;
pub use journal::{Journal, JournalError, JournalRecord};
pub use kernel::{
    InvoicePaymentRecord, InvoicePaymentStatus, Kernel, KernelOutcome, SparkPaymentRecord,
    SparkPaymentStatus,
};
pub use persistence::{AnchorError, JournalCheckpoint, PersistenceError, RollbackAnchor};
pub use seller::SellerWorkGuard;
pub use trusted_time::{
    HardenedKernel, HardenedKernelConfig, TrustedTimeAnchor, TrustedTimeError, TrustedTimeSource,
    MAX_AUTHORIZATION_LIFETIME_SECS,
};

#[cfg(test)]
mod tests;
