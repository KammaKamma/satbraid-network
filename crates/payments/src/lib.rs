//! Payment rail abstraction and mock rail.
//!
//! See `docs/ARCHITECTURE.md` for this crate's role and boundaries, and
//! `docs/security/WALLET_SECURITY.md` § 7 for the rail semantics this crate encodes.
//!
//! # What this crate is
//!
//! [`rail::PaymentRail`] is one method — execute a payment, report a receipt or a failure — so
//! that everything built above it can be tested against [`mock::MockPaymentRail`], which supports
//! **deliberately scripted failures and timeouts**, not just a cooperative always-succeeds double.
//! [`binding`] additionally authenticates seller nomination of an exact invoice for an exact
//! contract document and milestone. It is not a buyer authorization or proof of execution.
//!
//! # What this crate is not
//!
//! - **Not a real rail.** No network I/O, no Lightning node, no signing happens here. A real rail
//!   (LND, CLN, NWC) belongs in `adapters/*`, outside the workspace today and outside the economic
//!   kernel by architecture.
//! - **Not settlement authority.** A `PaymentRail` executes a payment it is told to make. It does
//!   not decide whether the payment should happen — that decision is upstream (contract
//!   validation, the risk engine, wallet policy).
//! - **Not evidence.** Per I-9, no [`error::PaymentError`] variant — [`error::PaymentError::
//!   Timeout`] included — may be treated as proof of counterparty misconduct. A Lightning payment
//!   failure carries little information: no route, insufficient liquidity, an offline node, and a
//!   deliberate hold look alike from outside (`docs/security/WALLET_SECURITY.md` § 7).
//! - **Not a settlement receipt binding to a contract or milestone.** [`request::PaymentReceipt`]
//!   is a bare (preimage-shaped value, amount) pair; whether it can bind to a specific contract is
//!   `OPEN` per `docs/TECHNICAL_KNOWLEDGE.md` § Receipts, pending the canonical-encoding decision.
//! - **Not trustless escrow.** Preimage exchange can make delivery of a committed artifact atomic;
//!   it establishes nothing about whether the artifact satisfies the task. Hold invoices are not
//!   universal trustless escrow. Neither claim is made anywhere in this crate.
//!
//! # Load-bearing choices
//!
//! - The trait is synchronous. The workspace has no async runtime dependency, and ADR-0007 sets a
//!   high bar for adding one; this task does not clear that bar.
//! - [`mock::MockPaymentRail`] scripts outcomes as a FIFO queue behind one [`std::sync::Mutex`],
//!   defaulting to success once the script is exhausted — deliberately, so a test only needs to
//!   script the calls it cares about.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod binding;
pub mod error;
pub mod invoice;
pub mod mock;
pub mod rail;
pub mod request;
pub mod spark;

pub use binding::{
    AuthenticatedPaymentBinding, BindingError, PaymentBinding, SignedPaymentBinding,
};
pub use error::PaymentError;
pub use invoice::{InvoiceLookup, InvoiceRail, InvoiceReceipt, MAX_INVOICE_BYTES};
pub use mock::{MockPaymentRail, RailOutcome};
pub use rail::PaymentRail;
pub use request::{PaymentReceipt, PaymentRequest, HASH_LEN};
pub use spark::{
    AuthenticatedSparkPaymentBinding, SignedSparkPaymentBinding, SparkBindingError,
    SparkPaymentBinding, SparkPaymentRail, MAX_DESTINATION_BYTES, SPARK_PAYMENT_BINDING_TAG,
};

#[cfg(test)]
mod tests;
