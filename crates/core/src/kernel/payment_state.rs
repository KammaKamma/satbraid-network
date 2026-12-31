//! Shared cross-rail payment admission state.
//!
//! `InvoicePaymentRecord` (kernel/invoice.rs) and `SparkPaymentRecord` (kernel/spark.rs) are
//! tracked in **one** shared `(ContractId, MilestoneId) -> AttemptEntry` map and **one** shared
//! payment-hash set, not two independent per-rail maps.
//!
//! This sharing is load-bearing, not a style choice: if invoice-mode and Spark-mode each kept
//! their own attempt map, a buyer (or a confused/compromised caller) could admit an invoice
//! payment for milestone M *and* a Spark payment for the same milestone M before either
//! reservation settled — two separate risk reservations, two separate wallet-policy
//! authorizations, two separate rail dispatches, and a seller paid twice for one deliverable. A
//! single milestone must be attempted through at most one rail, once, ever — sharing this map is
//! what a dual-rail kernel needs to keep the same single-attempt guarantee `crates/core/src/kernel/
//! invoice.rs` already provided when only one rail existed.

use std::collections::{HashMap, HashSet};

use satbraid_protocol::{ContractId, MilestoneId};
use satbraid_risk::ReservationId;

use super::invoice::InvoicePaymentRecord;
use super::spark::SparkPaymentRecord;

/// Which rail an admitted attempt used, and that rail's own record shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AttemptRecord {
    Invoice(InvoicePaymentRecord),
    Spark(SparkPaymentRecord),
}

#[derive(Clone, Copy)]
pub(super) struct AttemptEntry {
    pub(super) record: AttemptRecord,
    pub(super) reservation_id: ReservationId,
}

/// Shared admission tracking across every rail one `Kernel` instance holds.
#[derive(Default)]
pub(super) struct PaymentState {
    pub(super) attempts: HashMap<(ContractId, MilestoneId), AttemptEntry>,
    pub(super) hashes: HashSet<[u8; 32]>,
}
