//! An in-process test double for [`crate::rail::PaymentRail`].

use std::collections::VecDeque;
use std::sync::Mutex;

use crate::error::PaymentError;
use crate::rail::PaymentRail;
use crate::request::{PaymentReceipt, PaymentRequest};

/// What [`MockPaymentRail::pay`] should do for one scripted call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RailOutcome {
    /// Succeed, returning a receipt for the full requested amount.
    Success,
    /// Fail with the given error.
    Failure(PaymentError),
}

/// A `PaymentRail` that never touches a network, a node, or real money.
///
/// By default every call succeeds. A test that needs an unreliable rail — which
/// `docs/security/WALLET_SECURITY.md` § 7 says every layer above this crate MUST be tested
/// against — calls [`MockPaymentRail::queue_outcome`] (or [`MockPaymentRail::queue_outcomes`])
/// beforehand to script one or more calls' results in order; once the script is exhausted, calls
/// go back to succeeding.
///
/// A "successful" mock payment establishes nothing about any real payment ever occurring — see
/// [`PaymentReceipt`]'s docs.
#[derive(Debug)]
pub struct MockPaymentRail {
    scripted: Mutex<VecDeque<RailOutcome>>,
}

impl Default for MockPaymentRail {
    fn default() -> Self {
        Self::new()
    }
}

impl MockPaymentRail {
    /// Creates a mock rail with no scripted outcomes: every call succeeds until configured
    /// otherwise.
    #[must_use]
    pub fn new() -> Self {
        Self {
            scripted: Mutex::new(VecDeque::new()),
        }
    }

    /// Appends one scripted outcome to the end of the queue.
    pub fn queue_outcome(&self, outcome: RailOutcome) {
        self.scripted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(outcome);
    }

    /// Appends several scripted outcomes, in the order they should be consumed.
    pub fn queue_outcomes(&self, outcomes: impl IntoIterator<Item = RailOutcome>) {
        let mut scripted = self
            .scripted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        scripted.extend(outcomes);
    }
}

impl PaymentRail for MockPaymentRail {
    fn pay(&self, request: PaymentRequest) -> Result<PaymentReceipt, PaymentError> {
        let next = self
            .scripted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front();

        match next.unwrap_or(RailOutcome::Success) {
            RailOutcome::Success => {
                // Not a real preimage: this mock performs no cryptography. Echoing the payment
                // hash back is a deterministic, inspectable stand-in for tests, nothing more.
                Ok(PaymentReceipt::new(
                    *request.payment_hash(),
                    request.amount(),
                ))
            }
            RailOutcome::Failure(error) => Err(error),
        }
    }
}
