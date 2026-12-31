//! Trusted Unix time and independently durable high-water continuity.

use std::sync::Mutex;

use satbraid_contracts::SignedContractEvent;
use satbraid_payments::{
    InvoiceRail, InvoiceReceipt, SignedPaymentBinding, SignedSparkPaymentBinding, SparkPaymentRail,
};
use satbraid_protocol::{AgentId, ContractId, MilestoneId, Msat};
use satbraid_risk::{RiskLimits, SignedPaymentApproval, Timestamp};
use thiserror::Error;

use crate::{
    InvoicePaymentRecord, InvoicePaymentStatus, Kernel, KernelError, RollbackAnchor,
    SparkPaymentRecord, SparkPaymentStatus,
};

/// Maximum host-configured life of one hardened wallet authorization.
pub const MAX_AUTHORIZATION_LIFETIME_SECS: u64 = 3_600;

/// Failure of the trusted Unix-time boundary or its independent high-water anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TrustedTimeError {
    /// The configured source cannot currently authenticate Unix time.
    #[error("trusted time source is unavailable")]
    SourceUnavailable,
    /// The independently durable time anchor cannot currently prove or store its state.
    #[error("trusted time anchor is unavailable")]
    AnchorUnavailable,
    /// Atomic high-water advancement found a different current value.
    #[error("trusted time anchor compare-and-advance conflicted")]
    AnchorConflict,
    /// The source returned a value below the independently anchored high-water mark.
    #[error("trusted time moved backward")]
    Rewind,
    /// Authorization lifetime is zero or exceeds the hardened maximum.
    #[error("hardened authorization lifetime is outside the supported range")]
    InvalidAuthorizationLifetime,
    /// Adding the configured authorization lifetime exceeded Unix-time representation.
    #[error("trusted time arithmetic overflowed")]
    Overflow,
}

/// Host source of authenticated Unix seconds.
///
/// Implementations are an explicit trust assumption and must fail rather than guess. The hardened
/// kernel independently checks every result against [`TrustedTimeAnchor`], including after restart.
pub trait TrustedTimeSource: Send {
    /// Returns the current authenticated Unix second.
    fn unix_seconds(&mut self) -> Result<u64, TrustedTimeError>;
}

/// Independently durable monotone storage for one trusted-time high-water mark.
///
/// The host must scope one slot exclusively to one hardened kernel and keep it outside the local
/// journal's rollback domain. `compare_and_advance` must atomically store `next` only if the current
/// value exactly equals `expected`, including `None`; a conflict must change nothing.
pub trait TrustedTimeAnchor: Send {
    /// Loads the high-water Unix second, or `None` only for a never-initialized slot.
    fn load(&mut self) -> Result<Option<u64>, TrustedTimeError>;

    /// Atomically advances the exact expected high-water value.
    fn compare_and_advance(
        &mut self,
        expected: Option<u64>,
        next: u64,
    ) -> Result<(), TrustedTimeError>;
}

struct TrustedClockState {
    source: Box<dyn TrustedTimeSource>,
    anchor: Box<dyn TrustedTimeAnchor>,
    high_water: u64,
}

struct TrustedClock {
    state: Mutex<TrustedClockState>,
}

impl TrustedClock {
    fn open(
        mut source: Box<dyn TrustedTimeSource>,
        mut anchor: Box<dyn TrustedTimeAnchor>,
    ) -> Result<Self, TrustedTimeError> {
        let observed = source.unix_seconds()?;
        let anchored = anchor.load()?;
        match anchored {
            Some(high_water) if observed < high_water => return Err(TrustedTimeError::Rewind),
            Some(high_water) if observed > high_water => {
                anchor.compare_and_advance(Some(high_water), observed)?;
            }
            Some(_) => {}
            None => anchor.compare_and_advance(None, observed)?,
        }
        Ok(Self {
            state: Mutex::new(TrustedClockState {
                source,
                anchor,
                high_water: observed,
            }),
        })
    }

    fn observe(&self) -> Result<Timestamp, TrustedTimeError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let observed = state.source.unix_seconds()?;
        if observed < state.high_water {
            return Err(TrustedTimeError::Rewind);
        }
        if observed > state.high_water {
            let previous = state.high_water;
            state.anchor.compare_and_advance(Some(previous), observed)?;
            state.high_water = observed;
        }
        Ok(Timestamp::from_u64(observed))
    }
}

/// Rollback-anchored payment kernel with internally owned trusted time.
///
/// This wrapper deliberately exposes no `Kernel`, `Deref`, `AsRef` or caller-timestamp operation.
/// Economic methods can therefore use only time observed and high-water anchored here.
///
/// ```compile_fail
/// use satbraid_contracts::SignedContractEvent;
/// use satbraid_core::HardenedKernel;
/// use satbraid_risk::Timestamp;
/// fn caller_time(kernel: &HardenedKernel, event: &SignedContractEvent, now: Timestamp) {
///     let _ = kernel.apply_event(event, now);
/// }
/// ```
pub struct HardenedKernel {
    kernel: Kernel,
    clock: TrustedClock,
    authorization_lifetime_secs: u64,
}

/// Fixed host policy for a hardened payment kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardenedKernelConfig {
    authorization_lifetime_secs: u64,
    limits: RiskLimits,
    max_fee: Msat,
    human_approver: Option<AgentId>,
}

impl HardenedKernelConfig {
    /// Creates fixed risk, fee and authorization-lifetime policy.
    #[must_use]
    pub const fn new(authorization_lifetime_secs: u64, limits: RiskLimits, max_fee: Msat) -> Self {
        Self {
            authorization_lifetime_secs,
            limits,
            max_fee,
            human_approver: None,
        }
    }

    /// Fixes the sole BIP-340 public key trusted for exact above-threshold payment approvals.
    #[must_use]
    pub const fn with_human_approver(mut self, human_approver: AgentId) -> Self {
        self.human_approver = Some(human_approver);
        self
    }
}

impl HardenedKernel {
    /// Trusted host activation of a conserved operating budget. Never expose as an agent tool.
    pub fn configure_budget(
        &self,
        config: satbraid_risk::budget_command::BudgetConfig,
    ) -> Result<(), KernelError> {
        self.kernel.configure_budget(config)
    }

    /// Apply an exact owner-signed allocation command under internally observed trusted time.
    pub fn apply_budget_command(
        &self,
        signed: &satbraid_risk::budget_command::SignedBudgetCommand,
    ) -> Result<(), KernelError> {
        self.kernel
            .apply_budget_command(signed, self.clock.observe()?)
    }

    /// Read accounting without exposing reserve keys or mutation authority.
    pub fn budget_status(&self) -> Result<Option<crate::kernel::BudgetStatus>, KernelError> {
        self.kernel.budget_status()
    }
    /// Opens the journal/rollback anchor and trusted-time boundary for hardened payment use.
    ///
    /// # Errors
    /// Refuses journal/rollback-anchor errors, unavailable or rewound time, time-anchor conflicts,
    /// and zero or overlong authorization lifetimes.
    pub fn open(
        path: impl AsRef<std::path::Path>,
        journal_anchor: Box<dyn RollbackAnchor>,
        time_source: Box<dyn TrustedTimeSource>,
        time_anchor: Box<dyn TrustedTimeAnchor>,
        config: HardenedKernelConfig,
        rail: Box<dyn InvoiceRail>,
    ) -> Result<Self, KernelError> {
        validate_authorization_lifetime(config.authorization_lifetime_secs)?;
        let kernel = match config.human_approver {
            Some(approver) => Kernel::with_anchored_persistent_invoice_rail_and_approver(
                path,
                journal_anchor,
                config.limits,
                config.max_fee,
                approver,
                rail,
            )?,
            None => Kernel::with_anchored_persistent_invoice_rail(
                path,
                journal_anchor,
                config.limits,
                config.max_fee,
                rail,
            )?,
        };
        let clock = TrustedClock::open(time_source, time_anchor)?;
        Ok(Self {
            kernel,
            clock,
            authorization_lifetime_secs: config.authorization_lifetime_secs,
        })
    }

    /// Opens the journal/rollback anchor and trusted-time boundary for a hardened Spark-only
    /// kernel. Field-for-field parallel to [`Self::open`]; see that constructor's docs for the
    /// exact trust contract of the journal, anchor and time components.
    ///
    /// `config.human_approver` has no effect here: Spark payment admission has no human-approval
    /// flow yet (see `crate::kernel::spark`'s module docs) — a value set there is silently unused
    /// rather than rejected, since it is host configuration a caller may share across both a
    /// Spark-only and an invoice-mode `HardenedKernelConfig` without it being an error either way.
    ///
    /// # Errors
    /// Refuses journal/rollback-anchor errors, unavailable or rewound time, time-anchor conflicts,
    /// and zero or overlong authorization lifetimes.
    pub fn open_spark(
        path: impl AsRef<std::path::Path>,
        journal_anchor: Box<dyn RollbackAnchor>,
        time_source: Box<dyn TrustedTimeSource>,
        time_anchor: Box<dyn TrustedTimeAnchor>,
        config: HardenedKernelConfig,
        rail: Box<dyn SparkPaymentRail>,
    ) -> Result<Self, KernelError> {
        validate_authorization_lifetime(config.authorization_lifetime_secs)?;
        let kernel = Kernel::with_anchored_persistent_spark_rail(
            path,
            journal_anchor,
            config.limits,
            config.max_fee,
            rail,
        )?;
        let clock = TrustedClock::open(time_source, time_anchor)?;
        Ok(Self {
            kernel,
            clock,
            authorization_lifetime_secs: config.authorization_lifetime_secs,
        })
    }

    /// Opens the journal/rollback anchor and trusted-time boundary for a hardened dual-rail kernel
    /// (both invoice and Spark rails, ADR-0038). One shared journal and rollback anchor cover both
    /// rails, exactly as [`Kernel::with_anchored_persistent_invoice_and_spark_rails`] shares them —
    /// a single milestone can still only ever be paid once, through whichever rail admits it first.
    ///
    /// `config.human_approver` has no effect here; see [`Self::open_spark`]'s docs for why.
    /// `config.max_fee` is used as the fee-inclusive ceiling for **both** rails —
    /// `HardenedKernelConfig` carries one fee policy, not a per-rail pair; giving invoice and Spark
    /// independent ceilings would need extending that type, not attempted here.
    ///
    /// # Errors
    /// Refuses journal/rollback-anchor errors, unavailable or rewound time, time-anchor conflicts,
    /// and zero or overlong authorization lifetimes.
    #[allow(clippy::too_many_arguments)]
    pub fn open_dual_rail(
        path: impl AsRef<std::path::Path>,
        journal_anchor: Box<dyn RollbackAnchor>,
        time_source: Box<dyn TrustedTimeSource>,
        time_anchor: Box<dyn TrustedTimeAnchor>,
        config: HardenedKernelConfig,
        invoice_rail: Box<dyn InvoiceRail>,
        spark_rail: Box<dyn SparkPaymentRail>,
    ) -> Result<Self, KernelError> {
        validate_authorization_lifetime(config.authorization_lifetime_secs)?;
        let kernel = Kernel::with_anchored_persistent_invoice_and_spark_rails(
            path,
            journal_anchor,
            config.limits,
            config.max_fee,
            invoice_rail,
            config.max_fee,
            spark_rail,
        )?;
        let clock = TrustedClock::open(time_source, time_anchor)?;
        Ok(Self {
            kernel,
            clock,
            authorization_lifetime_secs: config.authorization_lifetime_secs,
        })
    }

    /// Authenticates and records an event using one internally observed trusted timestamp.
    ///
    /// # Errors
    /// Refuses trusted-time, authentication, transition, persistence and downstream policy errors.
    pub fn apply_event(
        &self,
        signed: &SignedContractEvent,
    ) -> Result<crate::KernelOutcome, KernelError> {
        let now = self.clock.observe()?;
        let expires_at = self.authorization_expiry(now)?;
        self.kernel.apply_event(signed, now, expires_at)
    }

    /// Pays an accepted seller-bound invoice without accepting caller-owned time.
    ///
    /// A second trusted observation occurs after durable admission and immediately before permit
    /// consumption. Failure there leaves the attempt uncertain and permanently non-retryable.
    ///
    /// # Errors
    /// Refuses trusted-time, binding, invoice, risk, wallet, persistence and rail errors.
    pub fn pay_invoice(
        &self,
        signed: &SignedPaymentBinding,
        invoice: &str,
    ) -> Result<InvoiceReceipt, KernelError> {
        let now = self.clock.observe()?;
        let expires_at = self.authorization_expiry(now)?;
        self.kernel
            .pay_invoice_with_dispatch_time(signed, invoice, now, expires_at, || {
                self.clock.observe().map_err(KernelError::from)
            })
    }

    /// Pays one accepted invoice using an exact approval signed by the configured human key.
    ///
    /// The approval is public relay data. No signing key or signing operation enters the kernel.
    ///
    /// # Errors
    /// Refuses trusted-time, approval, binding, invoice, risk, wallet, persistence and rail errors.
    pub fn pay_invoice_with_approval(
        &self,
        signed: &SignedPaymentBinding,
        invoice: &str,
        approval: &SignedPaymentApproval,
    ) -> Result<InvoiceReceipt, KernelError> {
        let now = self.clock.observe()?;
        let expires_at = self.authorization_expiry(now)?;
        self.kernel.pay_invoice_with_dispatch_time_and_approval(
            signed,
            invoice,
            Some(approval),
            now,
            expires_at,
            || self.clock.observe().map_err(KernelError::from),
        )
    }

    /// Reconciles an admitted payment by hash after first checking trusted-time continuity.
    ///
    /// # Errors
    /// Refuses trusted-time failures and the underlying non-dispatching reconciliation errors.
    pub fn reconcile_invoice_payment(
        &self,
        contract: ContractId,
        milestone: MilestoneId,
    ) -> Result<InvoicePaymentStatus, KernelError> {
        let _ = self.clock.observe()?;
        self.kernel.reconcile_invoice_payment(contract, milestone)
    }

    /// Reads one payment record without exposing the underlying kernel or clock.
    #[must_use]
    pub fn invoice_payment(
        &self,
        contract: ContractId,
        milestone: MilestoneId,
    ) -> Option<InvoicePaymentRecord> {
        self.kernel.invoice_payment(contract, milestone)
    }

    /// Pays an accepted seller-bound Spark destination without accepting caller-owned time.
    /// Field-for-field parallel to [`Self::pay_invoice`]: a second trusted observation occurs
    /// after durable admission and immediately before permit consumption, and failure there
    /// leaves the attempt uncertain and permanently non-retryable.
    ///
    /// # Errors
    /// Refuses trusted-time, binding, destination, risk, wallet, persistence and rail errors.
    pub fn pay_spark(
        &self,
        signed: &SignedSparkPaymentBinding,
        destination: &str,
    ) -> Result<InvoiceReceipt, KernelError> {
        let now = self.clock.observe()?;
        let expires_at = self.authorization_expiry(now)?;
        self.kernel
            .pay_spark_with_dispatch_time(signed, destination, now, expires_at, || {
                self.clock.observe().map_err(KernelError::from)
            })
    }

    /// Reconciles an admitted Spark payment by hash after first checking trusted-time continuity.
    ///
    /// # Errors
    /// Refuses trusted-time failures and the underlying non-dispatching reconciliation errors.
    pub fn reconcile_spark_payment(
        &self,
        contract: ContractId,
        milestone: MilestoneId,
    ) -> Result<SparkPaymentStatus, KernelError> {
        let _ = self.clock.observe()?;
        self.kernel.reconcile_spark_payment(contract, milestone)
    }

    /// Reads one Spark payment record without exposing the underlying kernel or clock.
    #[must_use]
    pub fn spark_payment(
        &self,
        contract: ContractId,
        milestone: MilestoneId,
    ) -> Option<SparkPaymentRecord> {
        self.kernel.spark_payment(contract, milestone)
    }

    fn authorization_expiry(&self, now: Timestamp) -> Result<Timestamp, TrustedTimeError> {
        now.to_u64()
            .checked_add(self.authorization_lifetime_secs)
            .map(Timestamp::from_u64)
            .ok_or(TrustedTimeError::Overflow)
    }
}

fn validate_authorization_lifetime(value: u64) -> Result<(), TrustedTimeError> {
    if value == 0 || value > MAX_AUTHORIZATION_LIFETIME_SECS {
        Err(TrustedTimeError::InvalidAuthorizationLifetime)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::collections::VecDeque;
    use std::sync::Arc;

    struct SequenceSource {
        values: Arc<Mutex<VecDeque<Result<u64, TrustedTimeError>>>>,
    }

    impl TrustedTimeSource for SequenceSource {
        fn unix_seconds(&mut self) -> Result<u64, TrustedTimeError> {
            self.values
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(TrustedTimeError::SourceUnavailable))
        }
    }

    #[derive(Default)]
    struct AnchorState {
        value: Option<u64>,
        failure: Option<TrustedTimeError>,
    }

    struct SharedAnchor(Arc<Mutex<AnchorState>>);

    impl TrustedTimeAnchor for SharedAnchor {
        fn load(&mut self) -> Result<Option<u64>, TrustedTimeError> {
            let state = self.0.lock().unwrap();
            if let Some(error) = state.failure {
                Err(error)
            } else {
                Ok(state.value)
            }
        }

        fn compare_and_advance(
            &mut self,
            expected: Option<u64>,
            next: u64,
        ) -> Result<(), TrustedTimeError> {
            let mut state = self.0.lock().unwrap();
            if let Some(error) = state.failure {
                return Err(error);
            }
            if state.value != expected {
                return Err(TrustedTimeError::AnchorConflict);
            }
            state.value = Some(next);
            Ok(())
        }
    }

    fn source(values: Vec<Result<u64, TrustedTimeError>>) -> Box<dyn TrustedTimeSource> {
        Box::new(SequenceSource {
            values: Arc::new(Mutex::new(values.into())),
        })
    }

    fn anchor(state: &Arc<Mutex<AnchorState>>) -> Box<dyn TrustedTimeAnchor> {
        Box::new(SharedAnchor(Arc::clone(state)))
    }

    #[test]
    fn equality_and_forward_movement_are_accepted_and_anchored() {
        let state = Arc::new(Mutex::new(AnchorState::default()));
        let clock =
            TrustedClock::open(source(vec![Ok(100), Ok(100), Ok(101)]), anchor(&state)).unwrap();
        assert_eq!(clock.observe().unwrap(), Timestamp::from_u64(100));
        assert_eq!(clock.observe().unwrap(), Timestamp::from_u64(101));
        assert_eq!(state.lock().unwrap().value, Some(101));
    }

    #[test]
    fn in_process_and_restart_rewind_are_refused() {
        let state = Arc::new(Mutex::new(AnchorState::default()));
        let clock = TrustedClock::open(source(vec![Ok(100), Ok(99)]), anchor(&state)).unwrap();
        assert_eq!(clock.observe(), Err(TrustedTimeError::Rewind));
        drop(clock);
        assert!(matches!(
            TrustedClock::open(source(vec![Ok(98)]), anchor(&state)),
            Err(TrustedTimeError::Rewind)
        ));
        assert_eq!(state.lock().unwrap().value, Some(100));
    }

    #[test]
    fn source_and_anchor_failures_are_typed_and_do_not_advance() {
        let state = Arc::new(Mutex::new(AnchorState::default()));
        assert!(matches!(
            TrustedClock::open(
                source(vec![Err(TrustedTimeError::SourceUnavailable)]),
                anchor(&state)
            ),
            Err(TrustedTimeError::SourceUnavailable)
        ));
        let clock = TrustedClock::open(source(vec![Ok(100), Ok(101)]), anchor(&state)).unwrap();
        state.lock().unwrap().failure = Some(TrustedTimeError::AnchorUnavailable);
        assert_eq!(clock.observe(), Err(TrustedTimeError::AnchorUnavailable));
        assert_eq!(state.lock().unwrap().value, Some(100));
    }

    #[test]
    fn initialization_compare_and_advance_conflict_is_refused() {
        let state = Arc::new(Mutex::new(AnchorState {
            value: None,
            failure: Some(TrustedTimeError::AnchorConflict),
        }));
        assert!(matches!(
            TrustedClock::open(source(vec![Ok(100)]), anchor(&state)),
            Err(TrustedTimeError::AnchorConflict)
        ));
    }

    #[test]
    fn authorization_lifetime_is_bounded_at_both_edges() {
        assert_eq!(
            validate_authorization_lifetime(0),
            Err(TrustedTimeError::InvalidAuthorizationLifetime)
        );
        assert_eq!(validate_authorization_lifetime(1), Ok(()));
        assert_eq!(
            validate_authorization_lifetime(MAX_AUTHORIZATION_LIFETIME_SECS),
            Ok(())
        );
        assert_eq!(
            validate_authorization_lifetime(MAX_AUTHORIZATION_LIFETIME_SECS.saturating_add(1)),
            Err(TrustedTimeError::InvalidAuthorizationLifetime)
        );
    }
}
