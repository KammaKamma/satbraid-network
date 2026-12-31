//! `Kernel`: composes `contracts`, `risk`, `wallet-policy` and `payments` behind one API.

use std::collections::HashMap;
use std::sync::Mutex;

use satbraid_contracts::{ContractLog, EventKind, SignedContractEvent};
use satbraid_payments::{MockPaymentRail, PaymentError, PaymentRail, PaymentRequest};
use satbraid_protocol::contract::ContractId;
use satbraid_risk::{ReservationRequest, RiskLedger, RiskLimits, Timestamp};
use satbraid_wallet_policy::{PaymentAuthorization, WalletPolicy};

use crate::error::KernelError;
use crate::persistence::{JournalRecord, PaymentJournal};

mod budget;
mod invoice;
pub use budget::BudgetStatus;
mod payment_state;
mod spark;
pub use invoice::{InvoicePaymentRecord, InvoicePaymentStatus};
pub use spark::{SparkPaymentRecord, SparkPaymentStatus};

use payment_state::PaymentState;

/// Auto-pay behavior on milestone acceptance. `Mock` pays immediately inside `apply_event`;
/// `Deferred` covers every other mode (invoice, Spark, or both configured at once) — acceptance is
/// recorded and a separate `pay_invoice`/`pay_spark` call performs admission and dispatch. Which
/// *optional explicit* rail(s) are configured lives in `Kernel::invoice_rail`/`Kernel::spark_rail`
/// below, not in this enum — a kernel can hold zero, one or both simultaneously.
enum Rail {
    Mock(Box<MockPaymentRail>),
    Deferred,
}

struct InvoiceRailSlot {
    rail: Box<dyn satbraid_payments::InvoiceRail>,
    max_fee: satbraid_protocol::Msat,
}

struct SparkRailSlot {
    rail: Box<dyn satbraid_payments::SparkPaymentRail>,
    max_fee: satbraid_protocol::Msat,
}

/// What applying one event through the [`Kernel`] produced.
#[derive(Debug)]
pub enum KernelOutcome {
    /// The contract log advanced. No milestone payment was triggered by this event.
    ContractUpdated,
    /// Invoice-mode acceptance was recorded; pay_invoice performs separate admission.
    MilestoneAccepted {
        /// Accepted contract.
        contract: ContractId,
        /// Accepted milestone.
        milestone: satbraid_protocol::MilestoneId,
    },
    /// The event accepted a milestone, and its payment was reserved, authorized and executed.
    MilestonePaid {
        /// The authorization that was issued and executed.
        authorization: Box<PaymentAuthorization>,
        /// The rail's receipt for the executed payment.
        receipt: satbraid_payments::PaymentReceipt,
    },
}

/// Composes the economic kernel's crates behind one in-process API.
///
/// Per ADR-0009, this is deliberately **not** a network service: no socket, no listener, no
/// transport code exists in this crate. Task 2 (canonical encoding) is done, so a wire message
/// format now exists to build an IPC shim around this type on — that shim itself is a separate,
/// not-yet-started task.
///
/// Invoice mode can be explicitly in-memory, backed by ADR-0022's synchronized single-writer
/// journal, or additionally checked against ADR-0024's host-supplied independent rollback anchor.
/// Persistent constructors restore contract, replay and conservative risk state.
///
/// # The structural guarantee this type exists to provide
///
/// Mock mode pays only through authenticated apply_event. Invoice mode records acceptance there,
/// then pay_invoice requires the admitted accepted contract, authenticated exact seller invoice,
/// fee-inclusive risk reservation and scoped wallet permit. Neither path bypasses contract or
/// risk validation. Invoice adapters cannot receive legacy placeholder hashes (ADR-0020).
pub struct Kernel {
    contracts: Mutex<HashMap<ContractId, ContractLog>>,
    risk: RiskLedger,
    wallet_policy: WalletPolicy,
    rail: Rail,
    invoice_rail: Option<InvoiceRailSlot>,
    spark_rail: Option<SparkRailSlot>,
    payment_state: Mutex<PaymentState>,
    journal: Option<PaymentJournal>,
    budget: Mutex<Option<budget::BudgetState>>,
}

impl Kernel {
    /// Creates a kernel with no contracts yet, under `limits`, executing payments through `rail`.
    ///
    /// This legacy automatic-payment constructor is explicitly mock-only. Invoice adapters
    /// must use with_invoice_rail; they cannot receive the placeholder contract-id payment hash.
    ///
    /// ```compile_fail
    /// use satbraid_core::Kernel;
    /// use satbraid_payments::PaymentRail;
    /// use satbraid_risk::RiskLimits;
    /// fn arbitrary_legacy_rail(limits: RiskLimits, rail: Box<dyn PaymentRail + Send + Sync>) {
    ///     let _ = Kernel::new(limits, rail);
    /// }
    /// ```
    #[must_use]
    pub fn new(limits: RiskLimits, rail: Box<MockPaymentRail>) -> Self {
        Self {
            contracts: Mutex::new(HashMap::new()),
            risk: RiskLedger::new(limits),
            wallet_policy: WalletPolicy::new(),
            rail: Rail::Mock(rail),
            invoice_rail: None,
            spark_rail: None,
            payment_state: Mutex::new(PaymentState::default()),
            budget: Mutex::new(None),
            journal: None,
        }
    }

    /// Authenticates and records a signed event. In mock mode, acceptance additionally reserves,
    /// authorizes and executes the mock payment. In invoice mode it returns MilestoneAccepted;
    /// pay_invoice handles separate admission using the seller's nominated invoice.
    ///
    /// "Accepts a milestone" covers both roads `satbraid_contracts` provides to the same
    /// `Accepted` state: a buyer's `MilestoneAccepted`, and an independent verifier's
    /// `MilestoneVerified` reporting `Verdict::Pass` (`docs/ADR/0011-independent-verifier-role.md`)
    /// — either event permits the same payment path. Acceptance is not proof of payment.
    ///
    /// `now` is used for the risk reservation and the authorization's issuance time.
    /// `authorization_expires_at` must be strictly after `now`; it is this call's only opinion on
    /// how long an authorization should live, since `Kernel` has no clock and no built-in expiry
    /// policy of its own (the same "no invented policy" discipline `satbraid_risk` and
    /// `satbraid_wallet_policy` already follow).
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::Authentication`] before any state change for a malformed or invalid
    /// event signature. Every event kind requires authentication (ADR-0016).
    /// Returns [`KernelError::Contract`] if the event itself is illegal — in which case **no**
    /// later stage is ever reached: no reservation is created, wallet policy is never called, and
    /// the rail is never called. If the contract transition succeeds but the event does not
    /// accept a milestone, this returns `Ok(KernelOutcome::ContractUpdated)` and again none of the
    /// payment stages run.
    ///
    /// In mock mode, if the event accepts a milestone, [`KernelError::Risk`], [`KernelError::WalletPolicy`] or
    /// [`KernelError::Rail`] may follow. **The contract-log transition that already succeeded is
    /// not rolled back** on any of these — a milestone can be `Accepted` in the log with no
    /// payment yet made. Whether the *risk reservation* survives the failure depends on whether
    /// the payment could possibly have happened: a [`KernelError::WalletPolicy`] failure, or a
    /// [`KernelError::Rail`] failure other than a definite non-delivery, means the rail was never
    /// reached or never confirmed anything, so the reservation is released — the exposure did not
    /// happen and must not permanently lock capacity with no retry path (I-19). A
    /// `PaymentError::Timeout`/`PaymentError::Uncertain` rail failure is the one exception: it is
    /// indistinguishable from a payment that actually went through, so the reservation stays held
    /// rather than risk a double-spend by freeing capacity that might already be spent. Treat any
    /// of these three errors as "the acceptance was recorded; the payment still needs to be
    /// retried or investigated," never as "nothing happened."
    /// An unsigned event cannot be submitted through this boundary:
    ///
    /// ```compile_fail
    /// use satbraid_core::Kernel;
    /// use satbraid_contracts::ContractEvent;
    /// use satbraid_risk::Timestamp;
    /// fn unsigned(kernel: &Kernel, event: &ContractEvent, now: Timestamp) {
    ///     let _ = kernel.apply_event(event, now, now);
    /// }
    /// ```
    pub fn apply_event(
        &self,
        signed: &SignedContractEvent,
        now: Timestamp,
        authorization_expires_at: Timestamp,
    ) -> Result<KernelOutcome, KernelError> {
        // Mandatory for every kind and before even creating an empty contract-log entry.
        signed.authenticate()?;
        if let Some(journal) = &self.journal {
            journal.ensure_writable()?;
        }
        let event = signed.event();
        // `MilestoneVerified` also included: if the transition below succeeds at all for this
        // event kind, the verdict must have been `Verdict::Pass` (`satbraid_contracts::state`
        // rejects `Fail`/`Unknown` outright, before any state change) — so reaching this point
        // with a `MilestoneVerified` event is exactly as good a signal of "this milestone just
        // settled" as `MilestoneAccepted` already is.
        let accepted_milestone = match event.kind() {
            EventKind::MilestoneAccepted(id) | EventKind::MilestoneVerified(id, _) => Some(*id),
            _ => None,
        };

        let payment_input = {
            let mut contracts = self
                .contracts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut next = contracts
                .get(&event.contract())
                .cloned()
                .unwrap_or_default();
            // Validate against an isolated candidate before the event reaches durable storage.
            // A rejected event must have zero in-memory *and* persistent effect: journaling first
            // would make the next restart replay attacker-controlled invalid history and refuse
            // to start, even though this call correctly returned a transition error.
            next.apply(event)?;
            if let Some(journal) = &self.journal {
                journal.append(&JournalRecord::ContractEvent(signed.clone()))?;
            }
            contracts.insert(event.contract(), next);
            let log = contracts
                .get(&event.contract())
                .ok_or(crate::PersistenceError::Corrupt)?;

            match accepted_milestone {
                None => None,
                Some(milestone_id) => {
                    // `apply` just succeeded, so `state()` is populated and the milestone exists
                    // (an `Accepted` transition requires it to — see `satbraid_contracts::state`).
                    log.state().and_then(|state| {
                        state
                            .contract()
                            .milestones()
                            .iter()
                            .find(|milestone| milestone.id() == milestone_id)
                            .map(|milestone| {
                                (
                                    *state.contract().seller(),
                                    milestone.amount(),
                                    *state.contract().id(),
                                    milestone_id,
                                )
                            })
                    })
                }
            }
        };

        let Some((seller, amount, contract_id, milestone_id)) = payment_input else {
            return Ok(KernelOutcome::ContractUpdated);
        };

        let Rail::Mock(rail) = &self.rail else {
            // Deferred covers invoice mode, Spark mode, and both configured together: whichever
            // explicit rail(s) are set, acceptance is recorded here and a separate
            // pay_invoice/pay_spark call performs admission and dispatch.
            return Ok(KernelOutcome::MilestoneAccepted {
                contract: contract_id,
                milestone: milestone_id,
            });
        };

        let reservation = self
            .risk
            .try_reserve(ReservationRequest::new(contract_id, seller, amount), now)?;
        let authorization =
            match self
                .wallet_policy
                .issue(&reservation, now, authorization_expires_at)
            {
                Ok(authorization) => authorization,
                Err(error) => {
                    // Issuance is atomic: on refusal no authorization exists and the rail has
                    // never been reached. Only this pre-authorization reservation can be released.
                    self.risk.release(reservation.id())?;
                    return Err(error.into());
                }
            };
        // From here on, any failure must still release the reservation: leaving it open would
        // permanently lock exposure capacity against this counterparty/contract/global limit for
        // a milestone whose event has already been irreversibly applied to the contract log
        // (sequence consumed, state already `Accepted`) — there is no retry path that could ever
        // release it otherwise. Mirrors invoice mode's `settle`/`mark_uncertain` discipline: a
        // payment attempt's failure must not become a permanent, silent DoS on the buyer's own
        // future capacity (I-19).
        if let Err(error) =
            self.wallet_policy
                .execute(authorization.id(), authorization.amount(), seller, now)
        {
            self.risk.release(reservation.id())?;
            return Err(error.into());
        }

        // Not a real payment hash: this mirrors the contract id, the same deliberate stand-in
        // `satbraid_payments`'s own mock uses — see that crate's docs.
        let request = PaymentRequest::new(seller, authorization.amount(), *contract_id.as_bytes());
        let receipt = match rail.pay(request) {
            Ok(receipt) => receipt,
            // `Timeout`/`Uncertain` are indistinguishable from the outside from a payment that
            // actually went through (see `PaymentError`'s own docs and
            // `timeout_keeps_exposure_reserved_and_cannot_be_replayed`) — releasing here would
            // let the same exposure be reserved again while the first payment might still land,
            // a double-spend risk. Only a definite non-delivery (route/liquidity/reachability
            // failures, or a rejected receipt/invoice) is safe to release.
            Err(error @ (PaymentError::Timeout | PaymentError::Uncertain)) => {
                return Err(error.into());
            }
            Err(error) => {
                self.risk.release(reservation.id())?;
                return Err(error.into());
            }
        };

        Ok(KernelOutcome::MilestonePaid {
            authorization: Box::new(authorization),
            receipt,
        })
    }
}
