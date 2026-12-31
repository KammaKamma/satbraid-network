//! Invoice-mode admission, durable replay and non-dispatching reconciliation.

use super::payment_state::{AttemptEntry, AttemptRecord, PaymentState};
use super::spark::SparkPaymentStatus;
use super::{InvoiceRailSlot, Kernel, Rail};
use crate::persistence::{JournalRecord, PaymentJournal, RollbackAnchor};
use crate::{KernelError, PersistenceError};
use satbraid_contracts::MilestoneState;
use satbraid_payments::{
    InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentBinding, PaymentError, SignedPaymentBinding,
    MAX_INVOICE_BYTES,
};
use satbraid_protocol::{AgentId, ContractId, MilestoneId, Msat};
use satbraid_risk::{
    ApprovalError, ReservationRequest, RiskLedger, RiskLimits, SignedPaymentApproval, Timestamp,
};
use satbraid_wallet_policy::{PaymentScope, WalletPolicy, WalletPolicyError};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

/// Observed status of an admitted invoice payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvoicePaymentStatus {
    /// Permit consumed; dispatch may be running or may have unwound. Never retry blindly.
    InFlight,
    /// The rail reported success, receipt checks passed and completed spend was recorded.
    Succeeded,
    /// Dispatch or lookup is inconclusive; exposure remains reserved.
    Uncertain,
}

/// Read-only snapshot of admission. No invoice, private key or preimage is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvoicePaymentRecord {
    /// Authenticated seller nomination.
    pub binding: PaymentBinding,
    /// Fee-inclusive ceiling admitted for this attempt.
    pub reserved_amount: Msat,
    /// Current reported status.
    pub status: InvoicePaymentStatus,
}

impl Kernel {
    /// Creates an in-memory invoice kernel for non-mainnet integration.
    /// Host fixes the fee ceiling; no per-request value can widen it.
    #[must_use]
    pub fn with_invoice_rail(
        limits: RiskLimits,
        max_fee: Msat,
        rail: Box<dyn InvoiceRail>,
    ) -> Self {
        Self::with_invoice_rail_inner(limits, max_fee, None, rail)
    }

    /// Creates an in-memory invoice kernel with one fixed human-approval public key.
    #[must_use]
    pub fn with_invoice_rail_and_approver(
        limits: RiskLimits,
        max_fee: Msat,
        human_approver: AgentId,
        rail: Box<dyn InvoiceRail>,
    ) -> Self {
        Self::with_invoice_rail_inner(limits, max_fee, Some(human_approver), rail)
    }

    fn with_invoice_rail_inner(
        limits: RiskLimits,
        max_fee: Msat,
        human_approver: Option<AgentId>,
        rail: Box<dyn InvoiceRail>,
    ) -> Self {
        let risk = match human_approver {
            Some(approver) => RiskLedger::with_human_approver(limits, approver),
            None => RiskLedger::new(limits),
        };
        Self {
            contracts: Mutex::new(HashMap::new()),
            risk,
            wallet_policy: WalletPolicy::new(),
            rail: Rail::Deferred,
            invoice_rail: Some(InvoiceRailSlot { rail, max_fee }),
            spark_rail: None,
            payment_state: Mutex::new(PaymentState::default()),
            budget: Mutex::new(None),
            journal: None,
        }
    }

    /// Opens a non-mainnet invoice kernel backed by an exclusive durable journal.
    ///
    /// Startup replays and re-authenticates every contract event and payment admission. Any
    /// admitted payment without a durable success record is restored as uncertain with exposure
    /// reserved and its milestone/hash permanently consumed.
    ///
    /// # Errors
    /// Refuses lock contention, corrupt/unsupported history, invalid replay, incompatible limits
    /// or any filesystem synchronization failure.
    pub fn with_persistent_invoice_rail(
        path: impl AsRef<Path>,
        limits: RiskLimits,
        max_fee: Msat,
        rail: Box<dyn InvoiceRail>,
    ) -> Result<Self, KernelError> {
        let (journal, records) = PaymentJournal::open(path.as_ref())?;
        let kernel = Self {
            contracts: Mutex::new(HashMap::new()),
            risk: RiskLedger::new(limits),
            wallet_policy: WalletPolicy::new(),
            rail: Rail::Deferred,
            invoice_rail: Some(InvoiceRailSlot { rail, max_fee }),
            spark_rail: None,
            payment_state: Mutex::new(PaymentState::default()),
            budget: Mutex::new(None),
            journal: Some(journal),
        };
        kernel.replay_journal(records)?;
        Ok(kernel)
    }

    /// Opens a hardened invoice kernel whose journal continuity is checked against an
    /// independently durable rollback anchor.
    ///
    /// The anchor is an explicit host trust boundary. Its state must live outside the journal's
    /// rollback domain, be exclusively scoped to this journal, and implement atomic
    /// compare-and-advance. Startup requires exact equality, and every synchronized journal append
    /// must advance the anchor before its effect becomes visible or a permit reaches the rail.
    ///
    /// # Errors
    /// Refuses every error of [`Self::with_persistent_invoice_rail`], an unavailable anchor, an
    /// anchor/journal mismatch, or a compare-and-advance conflict.
    pub fn with_anchored_persistent_invoice_rail(
        path: impl AsRef<Path>,
        anchor: Box<dyn RollbackAnchor>,
        limits: RiskLimits,
        max_fee: Msat,
        rail: Box<dyn InvoiceRail>,
    ) -> Result<Self, KernelError> {
        Self::with_anchored_persistent_invoice_rail_inner(path, anchor, limits, max_fee, None, rail)
    }

    /// Opens an anchored persistent invoice kernel with one fixed human-approval public key.
    ///
    /// The key is host configuration and is never accepted from an invoice payment request.
    ///
    /// # Errors
    /// Refuses the same journal, anchor, replay and configuration errors as
    /// [`Self::with_anchored_persistent_invoice_rail`].
    pub fn with_anchored_persistent_invoice_rail_and_approver(
        path: impl AsRef<Path>,
        anchor: Box<dyn RollbackAnchor>,
        limits: RiskLimits,
        max_fee: Msat,
        human_approver: AgentId,
        rail: Box<dyn InvoiceRail>,
    ) -> Result<Self, KernelError> {
        Self::with_anchored_persistent_invoice_rail_inner(
            path,
            anchor,
            limits,
            max_fee,
            Some(human_approver),
            rail,
        )
    }

    fn with_anchored_persistent_invoice_rail_inner(
        path: impl AsRef<Path>,
        anchor: Box<dyn RollbackAnchor>,
        limits: RiskLimits,
        max_fee: Msat,
        human_approver: Option<AgentId>,
        rail: Box<dyn InvoiceRail>,
    ) -> Result<Self, KernelError> {
        let (journal, records) = PaymentJournal::open_anchored(path.as_ref(), anchor)?;
        let risk = match human_approver {
            Some(approver) => RiskLedger::with_human_approver(limits, approver),
            None => RiskLedger::new(limits),
        };
        let kernel = Self {
            contracts: Mutex::new(HashMap::new()),
            risk,
            wallet_policy: WalletPolicy::new(),
            rail: Rail::Deferred,
            invoice_rail: Some(InvoiceRailSlot { rail, max_fee }),
            spark_rail: None,
            payment_state: Mutex::new(PaymentState::default()),
            budget: Mutex::new(None),
            journal: Some(journal),
        };
        kernel.replay_journal(records)?;
        Ok(kernel)
    }

    pub(super) fn replay_journal(&self, records: Vec<JournalRecord>) -> Result<(), KernelError> {
        for record in records {
            match record {
                JournalRecord::BudgetConfigured(config) => self.set_budget_config(config, false)?,
                JournalRecord::BudgetCommand { signed, applied_at } => {
                    self.apply_budget_command_inner(&signed, applied_at, false)?
                }
                JournalRecord::ContractEvent(signed) => {
                    signed.authenticate()?;
                    let event = signed.event();
                    let mut contracts = self
                        .contracts
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut next = contracts
                        .get(&event.contract())
                        .cloned()
                        .unwrap_or_default();
                    next.apply(event)?;
                    contracts.insert(event.contract(), next);
                }
                JournalRecord::PaymentAdmitted {
                    signed,
                    reserved_amount,
                    admitted_at,
                } => {
                    self.replay_payment_admission(signed, reserved_amount, admitted_at, None)?;
                }
                JournalRecord::PaymentAdmittedWithApproval {
                    signed,
                    reserved_amount,
                    admitted_at,
                    approval,
                } => {
                    self.replay_payment_admission(
                        signed,
                        reserved_amount,
                        admitted_at,
                        Some(approval.as_ref()),
                    )?;
                }
                JournalRecord::PaymentSucceeded {
                    contract,
                    milestone,
                    payment_hash,
                    total_debit,
                } => {
                    // Reused unchanged across both rails (see `crate::persistence::JournalRecord`'s
                    // docs on `SparkPaymentAdmitted`): dispatch on whichever `AttemptRecord` variant
                    // the preceding admission record actually produced, not on a journal-record
                    // type dedicated to one rail.
                    let mut payments = self
                        .payment_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let attempt = payments
                        .attempts
                        .get_mut(&(contract, milestone))
                        .ok_or(PersistenceError::Corrupt)?;
                    match &attempt.record {
                        AttemptRecord::Invoice(record) => {
                            if record.status == InvoicePaymentStatus::Succeeded
                                || record.binding.payment_hash != payment_hash
                                || total_debit < record.binding.amount
                                || total_debit > record.reserved_amount
                            {
                                return Err(PersistenceError::Corrupt.into());
                            }
                        }
                        AttemptRecord::Spark(record) => {
                            if record.status == SparkPaymentStatus::Succeeded
                                || record.binding.payment_hash != payment_hash
                                || total_debit < record.binding.amount
                                || total_debit > record.reserved_amount
                            {
                                return Err(PersistenceError::Corrupt.into());
                            }
                        }
                    }
                    let budget = self.stage_budget_settlement(payment_hash, total_debit)?;
                    self.risk.settle(attempt.reservation_id, total_debit)?;
                    budget.commit();
                    match &mut attempt.record {
                        AttemptRecord::Invoice(record) => {
                            record.status = InvoicePaymentStatus::Succeeded;
                        }
                        AttemptRecord::Spark(record) => {
                            record.status = SparkPaymentStatus::Succeeded;
                        }
                    }
                }
                JournalRecord::SparkPaymentAdmitted {
                    signed,
                    reserved_amount,
                    admitted_at,
                } => {
                    self.replay_spark_payment_admission(signed, reserved_amount, admitted_at)?;
                }
            }
        }
        Ok(())
    }

    fn replay_payment_admission(
        &self,
        signed: SignedPaymentBinding,
        reserved_amount: Msat,
        admitted_at: Timestamp,
        approval: Option<&SignedPaymentApproval>,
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
        if let Some(approval) = approval {
            check_approval_payment_scope(approval, body, reserved_amount)?;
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
        let budget = self.stage_budget_charge(
            body.contract,
            body.seller,
            body.payment_hash,
            reserved_amount,
            admitted_at,
        )?;
        let reservation = match approval {
            Some(approval) => {
                self.risk
                    .try_reserve_with_approval(request, admitted_at, approval)?
            }
            None => self.risk.try_reserve(request, admitted_at)?,
        };
        budget.commit();
        payments.hashes.insert(body.payment_hash);
        payments.attempts.insert(
            key,
            AttemptEntry {
                record: AttemptRecord::Invoice(InvoicePaymentRecord {
                    binding: body,
                    reserved_amount,
                    status: InvoicePaymentStatus::Uncertain,
                }),
                reservation_id: reservation.id(),
            },
        );
        Ok(())
    }

    /// Reads a payment admission record. `None` means no invoice attempt was admitted by this
    /// journal or in-memory instance — including when the milestone was instead admitted through
    /// the Spark rail.
    #[must_use]
    pub fn invoice_payment(
        &self,
        contract: ContractId,
        milestone: MilestoneId,
    ) -> Option<InvoicePaymentRecord> {
        self.payment_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempts
            .get(&(contract, milestone))
            .and_then(|attempt| match attempt.record {
                AttemptRecord::Invoice(record) => Some(record),
                AttemptRecord::Spark(_) => None,
            })
    }

    /// Pays an already accepted milestone using the seller's exact nominated invoice.
    ///
    /// In persistent mode the exact admission is synchronized before a permit reaches the rail.
    /// Once admitted, every repeated milestone/hash remains rejected across errors and restarts.
    ///
    /// # Errors
    /// Rejects missing acceptance, forged binding, invoice/risk/wallet errors, journal failure and
    /// any replay. A post-admission error leaves the attempt uncertain and does not authorize retry.
    pub fn pay_invoice(
        &self,
        signed: &SignedPaymentBinding,
        invoice: &str,
        now: Timestamp,
        authorization_expires_at: Timestamp,
    ) -> Result<InvoiceReceipt, KernelError> {
        self.pay_invoice_with_dispatch_time(signed, invoice, now, authorization_expires_at, || {
            Ok(now)
        })
    }

    /// Pays an accepted invoice using one exact externally signed human approval.
    ///
    /// # Errors
    /// Refuses approvals that are unnecessary, expired, forged, or differ from any authenticated
    /// payment field, plus every ordinary invoice-payment refusal.
    pub fn pay_invoice_with_approval(
        &self,
        signed: &SignedPaymentBinding,
        invoice: &str,
        approval: &SignedPaymentApproval,
        now: Timestamp,
        authorization_expires_at: Timestamp,
    ) -> Result<InvoiceReceipt, KernelError> {
        self.pay_invoice_with_dispatch_time_and_approval(
            signed,
            invoice,
            Some(approval),
            now,
            authorization_expires_at,
            || Ok(now),
        )
    }

    pub(crate) fn pay_invoice_with_dispatch_time<F>(
        &self,
        signed: &SignedPaymentBinding,
        invoice: &str,
        now: Timestamp,
        authorization_expires_at: Timestamp,
        dispatch_time: F,
    ) -> Result<InvoiceReceipt, KernelError>
    where
        F: FnOnce() -> Result<Timestamp, KernelError>,
    {
        self.pay_invoice_with_dispatch_time_and_approval(
            signed,
            invoice,
            None,
            now,
            authorization_expires_at,
            dispatch_time,
        )
    }

    pub(crate) fn pay_invoice_with_dispatch_time_and_approval<F>(
        &self,
        signed: &SignedPaymentBinding,
        invoice: &str,
        approval: Option<&SignedPaymentApproval>,
        now: Timestamp,
        authorization_expires_at: Timestamp,
        dispatch_time: F,
    ) -> Result<InvoiceReceipt, KernelError>
    where
        F: FnOnce() -> Result<Timestamp, KernelError>,
    {
        let Some(InvoiceRailSlot { rail, max_fee }) = &self.invoice_rail else {
            return Err(KernelError::InvoiceModeRequired);
        };
        if invoice.len() > MAX_INVOICE_BYTES {
            return Err(PaymentError::InvalidInvoice.into());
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
        authenticated.check_invoice(invoice, now.to_u64())?;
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
        let invoice_expiry = rail.validate_invoice(invoice, &authenticated, now)?;
        let expiry = authorization_expires_at
            .min(invoice_expiry)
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
        let budget =
            self.stage_budget_charge(body.contract, body.seller, body.payment_hash, total, now)?;
        let expiry = expiry.min(budget.expiry());
        if let Some(approval) = approval {
            check_approval_payment_scope(approval, body, total)?;
        }
        let reservation = match approval {
            Some(approval) => self
                .risk
                .try_reserve_with_approval(request, now, approval)?,
            None => self.risk.try_reserve(request, now)?,
        };
        let scope = payment_scope(body);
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
            let record = match approval {
                Some(approval) => JournalRecord::PaymentAdmittedWithApproval {
                    signed: *signed,
                    reserved_amount: total,
                    admitted_at: now,
                    approval: Box::new(*approval),
                },
                None => JournalRecord::PaymentAdmitted {
                    signed: *signed,
                    reserved_amount: total,
                    admitted_at: now,
                },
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
                record: AttemptRecord::Invoice(InvoicePaymentRecord {
                    binding: body,
                    reserved_amount: total,
                    status: InvoicePaymentStatus::InFlight,
                }),
                reservation_id: reservation.id(),
            },
        );
        drop(payments);
        drop(contracts);

        let dispatch_now = match dispatch_time() {
            Ok(dispatch_now) => dispatch_now,
            Err(error) => {
                self.mark_uncertain(key);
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
                self.mark_uncertain(key);
                return Err(error.into());
            }
        };
        let receipt = match rail.pay_invoice(permit, invoice) {
            Ok(receipt) => receipt,
            Err(error) => {
                self.mark_uncertain(key);
                return Err(error.into());
            }
        };
        if let Err(error) = self.record_success(key, receipt) {
            self.mark_uncertain(key);
            return Err(error);
        }
        Ok(receipt)
    }

    /// Reconciles one admitted payment by hash without issuing a permit or dispatching payment.
    ///
    /// Only a valid successful receipt can move the attempt to succeeded. Pending, failed,
    /// missing or unavailable lookup results remain uncertain with exposure open.
    ///
    /// # Errors
    /// Refuses non-invoice mode, an unknown attempt, invalid receipt, lookup failure or journal
    /// synchronization failure.
    pub fn reconcile_invoice_payment(
        &self,
        contract: ContractId,
        milestone: MilestoneId,
    ) -> Result<InvoicePaymentStatus, KernelError> {
        let Some(InvoiceRailSlot { rail, .. }) = &self.invoice_rail else {
            return Err(KernelError::InvoiceModeRequired);
        };
        let key = (contract, milestone);
        let record = self
            .payment_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempts
            .get(&key)
            .and_then(|attempt| match attempt.record {
                AttemptRecord::Invoice(record) => Some(record),
                AttemptRecord::Spark(_) => None,
            })
            .ok_or(KernelError::PaymentNotAdmitted)?;
        if record.status == InvoicePaymentStatus::Succeeded {
            return Ok(InvoicePaymentStatus::Succeeded);
        }
        match rail.lookup_payment(record.binding.payment_hash) {
            Ok(InvoiceLookup::Succeeded(receipt)) => {
                if let Err(error) = self.record_success(key, receipt) {
                    self.mark_uncertain(key);
                    return Err(error);
                }
                Ok(InvoicePaymentStatus::Succeeded)
            }
            Ok(InvoiceLookup::Pending | InvoiceLookup::NotFound | InvoiceLookup::Failed) => {
                self.mark_uncertain(key);
                Ok(InvoicePaymentStatus::Uncertain)
            }
            Err(error) => {
                self.mark_uncertain(key);
                Err(error.into())
            }
        }
    }

    fn record_success(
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
            AttemptRecord::Invoice(record) => (
                record.binding,
                record.reserved_amount,
                record.status == InvoicePaymentStatus::Succeeded,
            ),
            AttemptRecord::Spark(_) => return Err(KernelError::InvoiceModeRequired),
        };
        receipt.check(payment_scope(binding), reserved_amount)?;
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
        if let AttemptRecord::Invoice(record) = &mut attempt.record {
            record.status = InvoicePaymentStatus::Succeeded;
        }
        Ok(())
    }

    fn mark_uncertain(&self, key: (ContractId, MilestoneId)) {
        if let Some(attempt) = self
            .payment_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempts
            .get_mut(&key)
        {
            if let AttemptRecord::Invoice(record) = &mut attempt.record {
                if record.status != InvoicePaymentStatus::Succeeded {
                    record.status = InvoicePaymentStatus::Uncertain;
                }
            }
        }
    }
}

fn payment_scope(binding: PaymentBinding) -> PaymentScope {
    PaymentScope {
        contract: binding.contract,
        milestone: binding.milestone,
        invoice_digest: binding.invoice_digest,
        payment_hash: binding.payment_hash,
        recipient_amount: binding.amount,
    }
}

fn check_approval_payment_scope(
    signed: &SignedPaymentApproval,
    binding: PaymentBinding,
    maximum_debit: Msat,
) -> Result<(), KernelError> {
    let approval = signed.approval();
    if approval.contract != binding.contract
        || approval.counterparty != binding.seller
        || approval.milestone != binding.milestone
        || approval.invoice_digest != binding.invoice_digest
        || approval.payment_hash != binding.payment_hash
        || approval.recipient_amount != binding.amount
        || approval.maximum_debit != maximum_debit
    {
        return Err(satbraid_risk::RiskError::Approval(ApprovalError::ScopeMismatch).into());
    }
    Ok(())
}
