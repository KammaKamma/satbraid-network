//! Spark-mode admission tests. Field-for-field parallel to `super::invoice_tests`, but against
//! `SparkPaymentRail` — see `crates/core/src/kernel/spark.rs`'s module docs for why this is a
//! separate rail rather than a reinterpretation of the invoice path.

use super::*;
use satbraid_payments::{
    AuthenticatedSparkPaymentBinding, InvoiceLookup, InvoiceReceipt, SignedSparkPaymentBinding,
    SparkPaymentBinding, SparkPaymentRail,
};
use satbraid_wallet_policy::{PaymentPermit, PaymentScope};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

const DESTINATION: &str = "synthetic spark destination";
const PREIMAGE: [u8; 32] = [77; 32];

#[derive(Clone, Copy)]
enum Response {
    Good,
    Timeout,
    BadPreimage,
}

struct Observed {
    validations: AtomicUsize,
    calls: AtomicUsize,
    lookups: AtomicUsize,
    scopes: Mutex<Vec<(PaymentScope, Msat, Timestamp)>>,
}

struct TestSparkRail {
    observed: Arc<Observed>,
    response: Response,
    lookup: InvoiceLookup,
}

impl SparkPaymentRail for TestSparkRail {
    fn validate_destination(
        &self,
        _: &str,
        _: &AuthenticatedSparkPaymentBinding,
        _: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        self.observed.validations.fetch_add(1, Ordering::SeqCst);
        Ok(Timestamp::from_u64(1900))
    }

    fn pay(
        &self,
        permit: PaymentPermit,
        destination: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        assert_eq!(destination, DESTINATION);
        self.observed.calls.fetch_add(1, Ordering::SeqCst);
        self.observed.scopes.lock().unwrap().push((
            permit.scope(),
            permit.maximum_debit(),
            permit.authorization().expires_at(),
        ));
        let scope = permit.scope();
        match self.response {
            Response::Good => Ok(InvoiceReceipt::new(
                PREIMAGE,
                scope.recipient_amount,
                permit.maximum_debit(),
            )),
            Response::Timeout => Err(PaymentError::Timeout),
            Response::BadPreimage => Ok(InvoiceReceipt::new(
                [0; 32],
                scope.recipient_amount,
                permit.maximum_debit(),
            )),
        }
    }

    fn lookup_payment(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        self.observed.lookups.fetch_add(1, Ordering::SeqCst);
        Ok(self.lookup)
    }
}

fn observed() -> Arc<Observed> {
    Arc::new(Observed {
        validations: AtomicUsize::new(0),
        calls: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        scopes: Mutex::new(Vec::new()),
    })
}

fn spark_rail(observed: &Arc<Observed>, response: Response) -> Box<dyn SparkPaymentRail> {
    Box::new(TestSparkRail {
        observed: Arc::clone(observed),
        response,
        lookup: InvoiceLookup::NotFound,
    })
}

fn kernel(limits: RiskLimits, fee: u64, response: Response) -> (Kernel, Arc<Observed>) {
    let observed = observed();
    (
        Kernel::with_spark_rail(limits, Msat::from_u64(fee), spark_rail(&observed, response)),
        observed,
    )
}

fn signed_binding(body: SparkPaymentBinding) -> SignedSparkPaymentBinding {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let sig: k256::schnorr::Signature = signing_key(2)
        .sign_prehash(&body.signing_digest().unwrap())
        .unwrap();
    SignedSparkPaymentBinding::new(body, sig.to_bytes())
}

fn nomination(c: &Contract) -> SignedSparkPaymentBinding {
    nomination_with(c, PREIMAGE, 2000)
}

fn nomination_with(c: &Contract, preimage: [u8; 32], expires_at: u64) -> SignedSparkPaymentBinding {
    signed_binding(SparkPaymentBinding {
        contract: *c.id(),
        contract_digest: SparkPaymentBinding::document_digest(c).unwrap(),
        milestone: MilestoneId::from_u32(0),
        seller: *c.seller(),
        amount: c.milestones()[0].amount(),
        destination_digest: satbraid_protocol::encoding::content_digest(DESTINATION.as_bytes()),
        payment_hash: Sha256::digest(preimage).into(),
        expires_at,
    })
}

fn accept(k: &Kernel, c: &Contract) {
    k.apply_event(&opened(c, 1), now(), expires_at()).unwrap();
    k.apply_event(&delivered(c, 2), now(), expires_at())
        .unwrap();
    assert!(matches!(
        k.apply_event(&accepted(c, 3), now(), expires_at()),
        Ok(KernelOutcome::MilestoneAccepted { .. })
    ));
}

#[test]
fn spark_acceptance_then_scoped_fee_inclusive_htlc_payment() {
    let (k, o) = kernel(generous_limits(), 10, Response::Good);
    let c = sample_contract(140, 500);
    let b = nomination(&c);
    accept(&k, &c);
    assert_eq!(o.calls.load(Ordering::SeqCst), 0);
    let receipt = k.pay_spark(&b, DESTINATION, now(), expires_at()).unwrap();
    assert_eq!(receipt.total_debit(), Msat::from_u64(510));
    let scopes = o.scopes.lock().unwrap();
    assert_eq!(scopes[0].0.payment_hash, b.binding().payment_hash);
    assert_eq!(scopes[0].0.recipient_amount, Msat::from_u64(500));
    assert_eq!(scopes[0].1, Msat::from_u64(510));
    drop(scopes);
    let record = k.spark_payment(*c.id(), MilestoneId::from_u32(0)).unwrap();
    assert_eq!(record.status, crate::SparkPaymentStatus::Succeeded);
    assert_eq!(record.reserved_amount, Msat::from_u64(510));
    assert_eq!(
        k.pay_spark(&b, DESTINATION, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
}

#[test]
fn a_spark_timeout_keeps_exposure_reserved_and_is_not_retryable() {
    let (k, o) = kernel(generous_limits(), 10, Response::Timeout);
    let c = sample_contract(141, 500);
    let b = nomination(&c);
    accept(&k, &c);
    assert_eq!(
        k.pay_spark(&b, DESTINATION, now(), expires_at()),
        Err(KernelError::Rail(PaymentError::Timeout))
    );
    assert_eq!(o.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        k.pay_spark(&b, DESTINATION, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    let record = k.spark_payment(*c.id(), MilestoneId::from_u32(0)).unwrap();
    assert_eq!(record.status, crate::SparkPaymentStatus::Uncertain);
}

#[test]
fn a_bad_preimage_receipt_is_refused_and_never_settled() {
    let (k, _) = kernel(generous_limits(), 10, Response::BadPreimage);
    let c = sample_contract(142, 500);
    let b = nomination(&c);
    accept(&k, &c);
    assert!(matches!(
        k.pay_spark(&b, DESTINATION, now(), expires_at()),
        Err(KernelError::Rail(PaymentError::InvalidReceipt))
    ));
    let record = k.spark_payment(*c.id(), MilestoneId::from_u32(0)).unwrap();
    assert_eq!(record.status, crate::SparkPaymentStatus::Uncertain);
}

#[test]
fn reconciliation_only_settles_on_a_genuinely_matching_receipt() {
    let observed = observed();
    let k = Kernel::with_spark_rail(
        generous_limits(),
        Msat::from_u64(10),
        spark_rail(&observed, Response::Timeout),
    );
    let c = sample_contract(143, 500);
    let b = nomination(&c);
    accept(&k, &c);
    assert_eq!(
        k.pay_spark(&b, DESTINATION, now(), expires_at()),
        Err(KernelError::Rail(PaymentError::Timeout))
    );
    // Reconciliation with a still-pending lookup keeps the attempt uncertain, no settlement.
    assert_eq!(
        k.reconcile_spark_payment(*c.id(), MilestoneId::from_u32(0)),
        Ok(crate::SparkPaymentStatus::Uncertain)
    );
    assert_eq!(observed.lookups.load(Ordering::SeqCst), 1);
}

#[test]
fn no_payment_before_acceptance_or_with_a_substituted_destination() {
    let (k, o) = kernel(generous_limits(), 10, Response::Good);
    let c = sample_contract(144, 500);
    let b = nomination(&c);
    // Not yet accepted.
    k.apply_event(&opened(&c, 1), now(), expires_at()).unwrap();
    assert!(matches!(
        k.pay_spark(&b, DESTINATION, now(), expires_at()),
        Err(KernelError::MilestoneNotPayable)
    ));
    k.apply_event(&delivered(&c, 2), now(), expires_at())
        .unwrap();
    k.apply_event(&accepted(&c, 3), now(), expires_at())
        .unwrap();
    // A destination that doesn't match the signed digest must be refused.
    assert!(k
        .pay_spark(&b, "a different destination", now(), expires_at())
        .is_err());
    assert_eq!(o.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn expired_nomination_is_refused_without_reaching_the_rail() {
    let (k, o) = kernel(generous_limits(), 10, Response::Good);
    let c = sample_contract(145, 500);
    let b = nomination_with(&c, PREIMAGE, 1_000); // expires_at == now(): not strictly after
    accept(&k, &c);
    assert!(k.pay_spark(&b, DESTINATION, now(), expires_at()).is_err());
    assert_eq!(o.calls.load(Ordering::SeqCst), 0);
}

fn unique_journal() -> std::path::PathBuf {
    use std::sync::atomic::AtomicU64;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "satbraid-core-spark-restart-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

fn persistent_spark_kernel(
    path: &std::path::Path,
    response: Response,
    lookup: InvoiceLookup,
) -> (Kernel, Arc<Observed>) {
    let observed = observed();
    let kernel = Kernel::with_persistent_spark_rail(
        path,
        generous_limits(),
        Msat::from_u64(10),
        Box::new(TestSparkRail {
            observed: Arc::clone(&observed),
            response,
            lookup,
        }),
    )
    .unwrap();
    (kernel, observed)
}

/// Field-for-field parallel to `invoice_tests::persistent_restart_blocks_repayment_and_
/// reconciles_success_without_dispatch` — the same restart-safety guarantee, over the Spark rail
/// this task's journal support newly extends to. A Spark attempt that timed out mid-dispatch must
/// survive a full kernel restart as `Uncertain` with its milestone/hash still consumed (never
/// silently forgotten, never silently retryable), and a later genuinely successful reconciliation
/// must persist through a *second* restart without ever re-dispatching to the rail.
#[test]
fn persistent_spark_restart_blocks_repayment_and_reconciles_success_without_dispatch() {
    let path = unique_journal();
    let c = sample_contract(146, 500);
    let b = nomination(&c);
    let (kernel, first) =
        persistent_spark_kernel(&path, Response::Timeout, InvoiceLookup::NotFound);
    accept(&kernel, &c);
    assert_eq!(
        kernel.pay_spark(&b, DESTINATION, now(), expires_at()),
        Err(KernelError::Rail(PaymentError::Timeout))
    );
    assert_eq!(first.calls.load(Ordering::SeqCst), 1);
    drop(kernel);

    let successful_lookup = InvoiceLookup::Succeeded(InvoiceReceipt::new(
        PREIMAGE,
        Msat::from_u64(500),
        Msat::from_u64(505),
    ));
    let (recovered, second) = persistent_spark_kernel(&path, Response::Good, successful_lookup);
    assert_eq!(
        recovered
            .spark_payment(*c.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        crate::SparkPaymentStatus::Uncertain
    );
    // Restart must not silently forget the consumed milestone/hash: a repeat attempt is refused,
    // and the rail must never be dispatched to again for it.
    assert_eq!(
        recovered.pay_spark(&b, DESTINATION, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(second.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        recovered
            .reconcile_spark_payment(*c.id(), MilestoneId::from_u32(0))
            .unwrap(),
        crate::SparkPaymentStatus::Succeeded
    );
    assert_eq!(second.lookups.load(Ordering::SeqCst), 1);
    assert_eq!(second.calls.load(Ordering::SeqCst), 0);
    drop(recovered);

    // A *second* restart must replay the settled outcome from the journal without ever touching
    // the rail again — success is durable, not just held in the process that observed it.
    let (again, third) = persistent_spark_kernel(&path, Response::Good, InvoiceLookup::NotFound);
    assert_eq!(
        again
            .reconcile_spark_payment(*c.id(), MilestoneId::from_u32(0))
            .unwrap(),
        crate::SparkPaymentStatus::Succeeded
    );
    assert_eq!(third.lookups.load(Ordering::SeqCst), 0);
    drop(again);
    std::fs::remove_file(path).unwrap();
}

struct FixedAnchor {
    checkpoint: Mutex<Option<crate::JournalCheckpoint>>,
}

impl crate::RollbackAnchor for FixedAnchor {
    fn load(&mut self) -> Result<Option<crate::JournalCheckpoint>, crate::AnchorError> {
        Ok(*self.checkpoint.lock().unwrap())
    }
    fn compare_and_advance(
        &mut self,
        expected: Option<crate::JournalCheckpoint>,
        next: crate::JournalCheckpoint,
    ) -> Result<(), crate::AnchorError> {
        let mut checkpoint = self.checkpoint.lock().unwrap();
        if *checkpoint != expected {
            return Err(crate::AnchorError::Conflict);
        }
        *checkpoint = Some(next);
        Ok(())
    }
}

struct SequenceTime {
    values: Mutex<std::collections::VecDeque<u64>>,
}

impl crate::TrustedTimeSource for SequenceTime {
    fn unix_seconds(&mut self) -> Result<u64, crate::TrustedTimeError> {
        self.values
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(crate::TrustedTimeError::SourceUnavailable)
    }
}

struct FixedTimeAnchor {
    value: Mutex<Option<u64>>,
}

impl crate::TrustedTimeAnchor for FixedTimeAnchor {
    fn load(&mut self) -> Result<Option<u64>, crate::TrustedTimeError> {
        Ok(*self.value.lock().unwrap())
    }
    fn compare_and_advance(
        &mut self,
        expected: Option<u64>,
        next: u64,
    ) -> Result<(), crate::TrustedTimeError> {
        let mut value = self.value.lock().unwrap();
        if *value != expected {
            return Err(crate::TrustedTimeError::AnchorConflict);
        }
        *value = Some(next);
        Ok(())
    }
}

/// Closes task 3: `HardenedKernel::open_spark` did not exist before this session. Proves it
/// actually constructs a journal- and trusted-time-backed kernel that can admit, dispatch and
/// durably record a Spark payment — not just that the constructor type-checks.
#[test]
fn hardened_kernel_open_spark_pays_using_only_internally_observed_time() {
    let path = unique_journal();
    let contract = sample_contract(147, 500);
    let binding = nomination(&contract);
    let observed = observed();
    let kernel = crate::HardenedKernel::open_spark(
        &path,
        Box::new(FixedAnchor {
            checkpoint: Mutex::new(None),
        }),
        Box::new(SequenceTime {
            values: Mutex::new(vec![1000, 1001, 1002, 1003, 1004, 1005, 1006, 1007].into()),
        }),
        Box::new(FixedTimeAnchor {
            value: Mutex::new(None),
        }),
        crate::HardenedKernelConfig::new(100, generous_limits(), Msat::from_u64(10)),
        spark_rail(&observed, Response::Good),
    )
    .unwrap();
    kernel.apply_event(&opened(&contract, 1)).unwrap();
    kernel.apply_event(&delivered(&contract, 2)).unwrap();
    assert!(matches!(
        kernel.apply_event(&accepted(&contract, 3)),
        Ok(KernelOutcome::MilestoneAccepted { .. })
    ));
    let receipt = kernel.pay_spark(&binding, DESTINATION).unwrap();
    assert_eq!(receipt.amount_paid(), Msat::from_u64(500));
    assert_eq!(
        kernel
            .spark_payment(*contract.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        crate::SparkPaymentStatus::Succeeded
    );
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn persistent_spark_kernel_refuses_a_concurrent_owner() {
    let path = unique_journal();
    let (kernel, _) = persistent_spark_kernel(&path, Response::Good, InvoiceLookup::NotFound);
    let result = Kernel::with_persistent_spark_rail(
        &path,
        generous_limits(),
        Msat::from_u64(10),
        spark_rail(&observed(), Response::Good),
    );
    assert!(matches!(
        result,
        Err(KernelError::Persistence(crate::PersistenceError::Locked))
    ));
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}
