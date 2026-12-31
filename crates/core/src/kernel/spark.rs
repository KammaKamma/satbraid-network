//! Spark-mode admission, dispatch and non-dispatching reconciliation (ADR-0038, Option B).
//!
//! Structurally mirrors [`super::invoice`]'s three-stage admit → dispatch → reconcile shape, but
//! against [`satbraid_payments::SparkPaymentRail`] rather than [`satbraid_payments::InvoiceRail`].
//! Every admitted attempt is recorded in the **shared** `payment_state::PaymentState` map — see
//! that module's docs for why a separate per-rail map would be unsafe (it would let the same
//! milestone be paid twice, once per rail).
//!
//! Participates in the durable payment journal (`crate::persistence::PaymentJournal`) exactly like
//! invoice mode: `JournalRecord::SparkPaymentAdmitted` records fee-inclusive admission before the
//! wallet permit is issued, and settlement reuses the existing rail-agnostic
//! `JournalRecord::PaymentSucceeded` (see that variant's docs for why one record type suffices for
//! both rails). A kernel opened with a plain (non-persistent) Spark constructor has no journal and
//! stays in-memory only, same as invoice mode's own in-memory constructors.

use super::payment_state::{AttemptEntry, AttemptRecord, PaymentState};
use super::{InvoiceRailSlot, Kernel, Rail, SparkRailSlot};
use crate::persistence::{JournalRecord, PaymentJournal, RollbackAnchor};
use crate::{KernelError, PersistenceError};
use satbraid_contracts::MilestoneState;
use satbraid_payments::{
    InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentError, SignedSparkPaymentBinding,
    SparkPaymentBinding, SparkPaymentRail, MAX_DESTINATION_BYTES,
};
use satbraid_protocol::{ContractId, MilestoneId, Msat};
use satbraid_risk::{ReservationRequest, RiskLedger, RiskLimits, Timestamp};
use satbraid_wallet_policy::{PaymentScope, WalletPolicy, WalletPolicyError};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

/// Observed status of an admitted Spark payment. Field-for-field parallel to
/// [`super::invoice::InvoicePaymentStatus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SparkPaymentStatus {
    /// Permit consumed; dispatch may be running or may have unwound. Never retry blindly.
    InFlight,
    /// The rail reported success, receipt checks passed and completed spend was recorded.
    Succeeded,
    /// Dispatch or lookup is inconclusive; exposure remains reserved.
    Uncertain,
}

/// Read-only snapshot of Spark admission. No destination, private key or preimage is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparkPaymentRecord {
    /// Authenticated seller nomination.
    pub binding: SparkPaymentBinding,
    /// Fee-inclusive ceiling admitted for this attempt.
    pub reserved_amount: Msat,
    /// Current reported status.
    pub status: SparkPaymentStatus,
}

impl Kernel {
    /// Creates an in-memory kernel with only a Spark rail configured. Host fixes the fee ceiling;
    /// no per-request value can widen it.
    #[must_use]
    pub fn with_spark_rail(
        limits: RiskLimits,
        max_fee: Msat,
        rail: Box<dyn SparkPaymentRail>,
    ) -> Self {
        Self {
            contracts: Mutex::new(HashMap::new()),
            risk: RiskLedger::new(limits),
            wallet_policy: WalletPolicy::new(),
            rail: Rail::Deferred,
            invoice_rail: None,
            spark_rail: Some(SparkRailSlot { rail, max_fee }),
            payment_state: Mutex::new(PaymentState::default()),
            budget: Mutex::new(None),
            journal: None,
        }
    }

    /// Creates an in-memory kernel holding **both** an invoice rail and a Spark rail at once
    /// (ADR-0038, dual-rail). Which rail a given payment uses is chosen per call
    /// (`pay_invoice`/`pay_spark`), never fixed at construction — a single accepted milestone can
    /// still only ever be paid once, through whichever rail wins admission first (enforced by the
    /// shared `payment_state` map).
    #[must_use]
    pub fn with_invoice_and_spark_rails(
        limits: RiskLimits,
        invoice_max_fee: Msat,
        invoice_rail: Box<dyn InvoiceRail>,
        spark_max_fee: Msat,
        spark_rail: Box<dyn SparkPaymentRail>,
    ) -> Self {
        Self {
            contracts: Mutex::new(HashMap::new()),
            risk: RiskLedger::new(limits),
            wallet_policy: WalletPolicy::new(),
            rail: Rail::Deferred,
            invoice_rail: Some(InvoiceRailSlot {
                rail: invoice_rail,
                max_fee: invoice_max_fee,
            }),
            spark_rail: Some(SparkRailSlot {
                rail: spark_rail,
                max_fee: spark_max_fee,
            }),
            payment_state: Mutex::new(PaymentState::default()),
            budget: Mutex::new(None),
            journal: None,
        }
    }

    /// Opens a non-mainnet Spark kernel backed by an exclusive durable journal.
    ///
    /// Startup replays and re-authenticates every contract event and payment admission. Any
    /// admitted Spark payment without a durable success record is restored as uncertain with
    /// exposure reserved and its milestone/hash permanently consumed — same discipline
    /// [`Kernel::with_persistent_invoice_rail`] already provides for invoice mode.
    ///
    /// # Errors
    /// Refuses lock contention, corrupt/unsupported history, invalid replay, incompatible limits
    /// or any filesystem synchronization failure.
    pub fn with_persistent_spark_rail(
        path: impl AsRef<Path>,
        limits: RiskLimits,
        max_fee: Msat,
        rail: Box<dyn SparkPaymentRail>,
    ) -> Result<Self, KernelError> {
        let (journal, records) = PaymentJournal::open(path.as_ref())?;
        let kernel = Self {
            contracts: Mutex::new(HashMap::new()),
            risk: RiskLedger::new(limits),
            wallet_policy: WalletPolicy::new(),
            rail: Rail::Deferred,
            invoice_rail: None,
            spark_rail: Some(SparkRailSlot { rail, max_fee }),
            payment_state: Mutex::new(PaymentState::default()),
            budget: Mutex::new(None),
            journal: Some(journal),
        };
        kernel.replay_journal(records)?;
        Ok(kernel)
    }

    /// Opens a non-mainnet dual-rail kernel (both invoice and Spark rails) backed by one shared
    /// exclusive durable journal and one shared `payment_state` map, exactly as
    /// [`Kernel::with_invoice_and_spark_rails`] shares them in memory.
    ///
    /// # Errors
    /// Refuses the same journal, replay and configuration errors as
    /// [`Kernel::with_persistent_invoice_rail`]/[`Kernel::with_persistent_spark_rail`].
    pub fn with_persistent_invoice_and_spark_rails(
        path: impl AsRef<Path>,
        limits: RiskLimits,
        invoice_max_fee: Msat,
        invoice_rail: Box<dyn InvoiceRail>,
        spark_max_fee: Msat,
        spark_rail: Box<dyn SparkPaymentRail>,
    ) -> Result<Self, KernelError> {
        let (journal, records) = PaymentJournal::open(path.as_ref())?;
        let kernel = Self {
            contracts: Mutex::new(HashMap::new()),
            risk: RiskLedger::new(limits),
            wallet_policy: WalletPolicy::new(),
            rail: Rail::Deferred,
            invoice_rail: Some(InvoiceRailSlot {
                rail: invoice_rail,
                max_fee: invoice_max_fee,
            }),
            spark_rail: Some(SparkRailSlot {
                rail: spark_rail,
                max_fee: spark_max_fee,
            }),
            payment_state: Mutex::new(PaymentState::default()),
            budget: Mutex::new(None),
            journal: Some(journal),
        };
        kernel.replay_journal(records)?;
        Ok(kernel)
    }

    /// Opens a hardened Spark kernel whose journal continuity is checked against an independently
    /// durable rollback anchor. Field-for-field parallel to
    /// [`Kernel::with_anchored_persistent_invoice_rail`]; see that constructor's docs for the
    /// anchor's exact trust contract.
    ///
    /// # Errors
    /// Refuses every error of [`Kernel::with_persistent_spark_rail`], an unavailable anchor, an
    /// anchor/journal mismatch, or a compare-and-advance conflict.
    pub fn with_anchored_persistent_spark_rail(
        path: impl AsRef<Path>,
        anchor: Box<dyn RollbackAnchor>,
        limits: RiskLimits,
        max_fee: Msat,
        rail: Box<dyn SparkPaymentRail>,
    ) -> Result<Self, KernelError> {
        let (journal, records) = PaymentJournal::open_anchored(path.as_ref(), anchor)?;
        let kernel = Self {
            contracts: Mutex::new(HashMap::new()),
            risk: RiskLedger::new(limits),
            wallet_policy: WalletPolicy::new(),
            rail: Rail::Deferred,
            invoice_rail: None,
            spark_rail: Some(SparkRailSlot { rail, max_fee }),
            payment_state: Mutex::new(PaymentState::default()),
            budget: Mutex::new(None),
            journal: Some(journal),
        };
        kernel.replay_journal(records)?;
        Ok(kernel)
    }

    /// Opens a hardened dual-rail kernel (both invoice and Spark rails) whose journal continuity is
    /// checked against one independently durable rollback anchor shared by both rails.
    ///
    /// # Errors
    /// Refuses every error of [`Kernel::with_persistent_invoice_and_spark_rails`], an unavailable
    /// anchor, an anchor/journal mismatch, or a compare-and-advance conflict.
    pub fn with_anchored_persistent_invoice_and_spark_rails(
        path: impl AsRef<Path>,
        anchor: Box<dyn RollbackAnchor>,
        limits: RiskLimits,
        invoice_max_fee: Msat,
        invoice_rail: Box<dyn InvoiceRail>,
        spark_max_fee: Msat,
        spark_rail: Box<dyn SparkPaymentRail>,
    ) -> Result<Self, KernelError> {
        let (journal, records) = PaymentJournal::open_anchored(path.as_ref(), anchor)?;
        let kernel = Self {
            contracts: Mutex::new(HashMap::new()),
            risk: RiskLedger::new(limits),
            wallet_policy: WalletPolicy::new(),
            rail: Rail::Deferred,
            invoice_rail: Some(InvoiceRailSlot {
                rail: invoice_rail,
                max_fee: invoice_max_fee,
            }),
            spark_rail: Some(SparkRailSlot {
                rail: spark_rail,
                max_fee: spark_max_fee,
            }),
            payment_state: Mutex::new(PaymentState::default()),
            budget: Mutex::new(None),
            journal: Some(journal),
        };
        kernel.replay_journal(records)?;
        Ok(kernel)
    }

    pub(crate) fn replay_spark_payment_admission(
        &self,
        signed: SignedSparkPaymentBinding,
        reserved_amount: Msat,
        admitted_at: Timestamp,
    ) -> Result<(), KernelError> {
        let body = signed.binding();
        if reserved_amount < body.amount {
            return Err(PersistenceError::Corrupt.into());
        }
        let contracts = self
            .contracts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = contracts
            .get(&body.contract)
            .and_then(|log| log.state())
            .ok_or(PersistenceError::Corrupt)?;
        signed.authenticate(state.contract(), admitted_at.to_u64())?;
        if state.is_cancelled()
            || state.milestone_state(body.milestone) != Some(MilestoneState::Accepted)
        {
            return Err(PersistenceError::Corrupt.into());
        }
        let mut payments = self
            .payment_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (body.contract, body.milestone);
        if payments.attempts.contains_key(&key) || payments.hashes.contains(&body.payment_hash) {
            return Err(PersistenceError::Corrupt.into());
        }
        let request = ReservationRequest::new(body.contract, body.seller, reserved_amount);
        // Replay must not restore spent capacity: the charge is re-applied from the record.
        let budget = self.stage_budget_charge(
            body.contract,
            body.seller,
            body.payment_hash,
            reserved_amount,
            admitted_at,
        )?;
        let reservation = self.risk.try_reserve(request, admitted_at)?;
        budget.commit();
        payments.hashes.insert(body.payment_hash);
        payments.attempts.insert(
            key,
            AttemptEntry {
                record: AttemptRecord::Spark(SparkPaymentRecord {
                    binding: body,
                    reserved_amount,
                    status: SparkPaymentStatus::Uncertain,
                }),
                reservation_id: reservation.id(),
            },
        );
        Ok(())
    }

    /// Reads a Spark payment admission record. `None` means no Spark attempt was admitted for this
    /// milestone — including when the milestone was instead admitted through the invoice rail.
    #[must_use]
    pub fn spark_payment(
        &self,
        contract: ContractId,
        milestone: MilestoneId,
    ) -> Option<SparkPaymentRecord> {
        self.payment_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempts
            .get(&(contract, milestone))
            .and_then(|attempt| match attempt.record {
                AttemptRecord::Spark(record) => Some(record),
                AttemptRecord::Invoice(_) => None,
            })
    }

    /// Pays an already accepted milestone through the configured Spark rail, using the seller's
    /// exact nominated destination.
    ///
    /// # Errors
    /// Rejects missing acceptance, forged binding, no Spark rail configured, an already-attempted
    /// milestone/payment hash (shared across both rails), and any destination/risk/wallet/rail
    /// error. A post-admission error leaves the attempt uncertain and does not authorize retry.
    pub fn pay_spark(
        &self,
        signed: &SignedSparkPaymentBinding,
        destination: &str,
        now: Timestamp,
        authorization_expires_at: Timestamp,
    ) -> Result<InvoiceReceipt, KernelError> {
        self.pay_spark_with_dispatch_time(
            signed,
            destination,
            now,
            authorization_expires_at,
            || Ok(now),
        )
    }

    pub(crate) fn pay_spark_with_dispatch_time<F>(
        &self,
        signed: &SignedSparkPaymentBinding,
        destination: &str,
        now: Timestamp,
        authorization_expires_at: Timestamp,
        dispatch_time: F,
    ) -> Result<InvoiceReceipt, KernelError>
    where
        F: FnOnce() -> Result<Timestamp, KernelError>,
    {
        let Some(SparkRailSlot { rail, max_fee }) = &self.spark_rail else {
            return Err(KernelError::SparkModeRequired);
        };
        if destination.len() > MAX_DESTINATION_BYTES {
            return Err(PaymentError::InvalidDestination.into());
        }
        let body = signed.binding();
        let key = (body.contract, body.milestone);
        let contracts = self
            .contracts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = contracts
            .get(&body.contract)
            .and_then(|log| log.state())
            .ok_or(KernelError::MilestoneNotPayable)?;
        let authenticated = signed.authenticate(state.contract(), now.to_u64())?;
        if state.is_cancelled()
            || state.milestone_state(body.milestone) != Some(MilestoneState::Accepted)
        {
            return Err(KernelError::MilestoneNotPayable);
        }
        authenticated.check_destination(destination, now.to_u64())?;
        let mut payments = self
            .payment_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if payments.attempts.contains_key(&key) {
            return Err(KernelError::PaymentAlreadyAttempted);
        }
        if payments.hashes.contains(&body.payment_hash) {
            return Err(KernelError::PaymentHashAlreadyUsed);
        }
        let destination_expiry = rail.validate_destination(destination, &authenticated, now)?;
        let expiry = authorization_expires_at
            .min(destination_expiry)
            .min(Timestamp::from_u64(body.expires_at));
        if expiry <= now {
            return Err(WalletPolicyError::ExpiresInThePast {
                now,
                expires_at: expiry,
            }
            .into());
        }
        let total = body
            .amount
            .checked_add(*max_fee)
            .map_err(|_| KernelError::PaymentAmountOverflow)?;
        let request = ReservationRequest::new(body.contract, body.seller, total);
        // Spark dispatch is charged against the operating budget before any permit is issued,
        // exactly as the invoice rail is (ADR-0054 § 5). A rail that skipped this would let a
        // configured cap be bypassed by choosing the other rail.
        let budget =
            self.stage_budget_charge(body.contract, body.seller, body.payment_hash, total, now)?;
        let expiry = expiry.min(budget.expiry());
        let reservation = self.risk.try_reserve(request, now)?;
        let scope = spark_payment_scope(body);
        let authorization = match self
            .wallet_policy
            .issue_scoped(&reservation, scope, now, expiry)
        {
            Ok(authorization) => authorization,
            Err(error) => {
                self.risk.release(reservation.id())?;
                return Err(error.into());
            }
        };

        if let Some(journal) = &self.journal {
            let record = JournalRecord::SparkPaymentAdmitted {
                signed: *signed,
                reserved_amount: total,
                admitted_at: now,
            };
            if let Err(error) = journal.append(&record) {
                self.risk.release(reservation.id())?;
                return Err(error.into());
            }
        }
        budget.commit();
        payments.hashes.insert(body.payment_hash);
        payments.attempts.insert(
            key,
            AttemptEntry {
                record: AttemptRecord::Spark(SparkPaymentRecord {
                    binding: body,
                    reserved_amount: total,
                    status: SparkPaymentStatus::InFlight,
                }),
                reservation_id: reservation.id(),
            },
        );
        drop(payments);
        drop(contracts);

        let dispatch_now = match dispatch_time() {
            Ok(dispatch_now) => dispatch_now,
            Err(error) => {
                self.mark_spark_uncertain(key);
                return Err(error);
            }
        };
        let permit = match self.wallet_policy.execute_scoped(
            authorization.id(),
            scope,
            total,
            body.seller,
            dispatch_now,
        ) {
            Ok(permit) => permit,
            Err(error) => {
                self.mark_spark_uncertain(key);
                return Err(error.into());
            }
        };
        let receipt = match rail.pay(permit, destination) {
            Ok(receipt) => receipt,
            Err(error) => {
                self.mark_spark_uncertain(key);
                return Err(error.into());
            }
        };
        if let Err(error) = self.record_spark_success(key, receipt) {
            self.mark_spark_uncertain(key);
            return Err(error);
        }
        Ok(receipt)
    }

    /// Reconciles one admitted Spark payment by hash without issuing a permit or dispatching
    /// payment.
    ///
    /// Only a valid successful receipt can move the attempt to succeeded. Pending, failed, missing
    /// or unavailable lookup results remain uncertain with exposure open.
    ///
    /// # Errors
    /// Refuses no Spark rail configured, an unknown attempt (including one admitted through the
    /// invoice rail instead), invalid receipt, lookup failure or risk-settlement failure.
    pub fn reconcile_spark_payment(
        &self,
        contract: ContractId,
        milestone: MilestoneId,
    ) -> Result<SparkPaymentStatus, KernelError> {
        let Some(SparkRailSlot { rail, .. }) = &self.spark_rail else {
            return Err(KernelError::SparkModeRequired);
        };
        let key = (contract, milestone);
        let record = self
            .payment_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempts
            .get(&key)
            .and_then(|attempt| match attempt.record {
                AttemptRecord::Spark(record) => Some(record),
                AttemptRecord::Invoice(_) => None,
            })
            .ok_or(KernelError::PaymentNotAdmitted)?;
        if record.status == SparkPaymentStatus::Succeeded {
            return Ok(SparkPaymentStatus::Succeeded);
        }
        match rail.lookup_payment(record.binding.payment_hash) {
            Ok(InvoiceLookup::Succeeded(receipt)) => {
                if let Err(error) = self.record_spark_success(key, receipt) {
                    self.mark_spark_uncertain(key);
                    return Err(error);
                }
                Ok(SparkPaymentStatus::Succeeded)
            }
            Ok(InvoiceLookup::Pending | InvoiceLookup::NotFound | InvoiceLookup::Failed) => {
                self.mark_spark_uncertain(key);
                Ok(SparkPaymentStatus::Uncertain)
            }
            Err(error) => {
                self.mark_spark_uncertain(key);
                Err(error.into())
            }
        }
    }

    fn record_spark_success(
        &self,
        key: (ContractId, MilestoneId),
        receipt: InvoiceReceipt,
    ) -> Result<(), KernelError> {
        let mut payments = self
            .payment_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let attempt = payments
            .attempts
            .get_mut(&key)
            .ok_or(KernelError::PaymentNotAdmitted)?;
        let (binding, reserved_amount, already_succeeded) = match &attempt.record {
            AttemptRecord::Spark(record) => (
                record.binding,
                record.reserved_amount,
                record.status == SparkPaymentStatus::Succeeded,
            ),
            AttemptRecord::Invoice(_) => return Err(KernelError::SparkModeRequired),
        };
        receipt.check(spark_payment_scope(binding), reserved_amount)?;
        if already_succeeded {
            return Ok(());
        }
        let budget = self.stage_budget_settlement(binding.payment_hash, receipt.total_debit())?;
        if let Some(journal) = &self.journal {
            journal.append(&JournalRecord::PaymentSucceeded {
                contract: key.0,
                milestone: key.1,
                payment_hash: binding.payment_hash,
                total_debit: receipt.total_debit(),
            })?;
        }
        self.risk
            .settle(attempt.reservation_id, receipt.total_debit())?;
        budget.commit();
        if let AttemptRecord::Spark(record) = &mut attempt.record {
            record.status = SparkPaymentStatus::Succeeded;
        }
        Ok(())
    }

    fn mark_spark_uncertain(&self, key: (ContractId, MilestoneId)) {
        if let Some(attempt) = self
            .payment_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempts
            .get_mut(&key)
        {
            if let AttemptRecord::Spark(record) = &mut attempt.record {
                if record.status != SparkPaymentStatus::Succeeded {
                    record.status = SparkPaymentStatus::Uncertain;
                }
            }
        }
    }
}

fn spark_payment_scope(binding: SparkPaymentBinding) -> PaymentScope {
    // `PaymentScope::invoice_digest` is reused for the destination digest rather than duplicated
    // as a parallel field: `crates/payments::spark`'s own module docs establish this reuse
    // convention (`InvoiceReceipt`/`InvoiceLookup`), and neither `InvoiceReceipt::check` nor
    // `WalletPolicy` gives this field any BOLT11-specific meaning — it is carried opaquely and
    // compared for exact equality between `issue_scoped` and `execute_scoped` either way.
    PaymentScope {
        contract: binding.contract,
        milestone: binding.milestone,
        invoice_digest: binding.destination_digest,
        payment_hash: binding.payment_hash,
        recipient_amount: binding.amount,
    }
}
