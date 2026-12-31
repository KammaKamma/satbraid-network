//! Dual-rail `Kernel` construction and routing (ADR-0038, Option B).
//!
//! This is the security-relevant surface `TASK.md`/the owner's decision call out specifically:
//! which rail a payment settles through is chosen per call, and a milestone admitted through one
//! rail must never be payable a second time through the other. These tests exercise exactly that,
//! independent of `invoice_tests`/`spark_tests`, which each only exercise a single-rail kernel.

use super::*;
use satbraid_payments::{
    AuthenticatedPaymentBinding, AuthenticatedSparkPaymentBinding, InvoiceLookup, InvoiceRail,
    InvoiceReceipt, PaymentBinding, SignedPaymentBinding, SignedSparkPaymentBinding,
    SparkPaymentBinding, SparkPaymentRail,
};
use satbraid_wallet_policy::PaymentPermit;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};

const INVOICE: &str = "dual rail synthetic invoice";
const DESTINATION: &str = "dual rail synthetic spark destination";
const INVOICE_PREIMAGE: [u8; 32] = [11; 32];
const SPARK_PREIMAGE: [u8; 32] = [22; 32];

/// A minimal always-succeeds `InvoiceRail` double, counting only how many times `pay_invoice` was
/// actually reached — the property these tests care about is call count, not receipt shape.
#[derive(Default)]
struct CountingInvoiceRail {
    calls: AtomicUsize,
}

impl InvoiceRail for CountingInvoiceRail {
    fn validate_invoice(
        &self,
        _: &str,
        _: &AuthenticatedPaymentBinding,
        _: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        Ok(Timestamp::from_u64(1900))
    }
    fn pay_invoice(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        assert_eq!(invoice, INVOICE);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let scope = permit.scope();
        Ok(InvoiceReceipt::new(
            INVOICE_PREIMAGE,
            scope.recipient_amount,
            permit.maximum_debit(),
        ))
    }
    fn lookup_payment(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        Ok(InvoiceLookup::NotFound)
    }
}

/// A minimal always-succeeds `SparkPaymentRail` double, symmetric to `CountingInvoiceRail`.
#[derive(Default)]
struct CountingSparkRail {
    calls: AtomicUsize,
}

impl SparkPaymentRail for CountingSparkRail {
    fn validate_destination(
        &self,
        _: &str,
        _: &AuthenticatedSparkPaymentBinding,
        _: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        Ok(Timestamp::from_u64(1900))
    }
    fn pay(
        &self,
        permit: PaymentPermit,
        destination: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        assert_eq!(destination, DESTINATION);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let scope = permit.scope();
        Ok(InvoiceReceipt::new(
            SPARK_PREIMAGE,
            scope.recipient_amount,
            permit.maximum_debit(),
        ))
    }
    fn lookup_payment(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        Ok(InvoiceLookup::NotFound)
    }
}

fn invoice_binding(c: &Contract) -> SignedPaymentBinding {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let body = PaymentBinding {
        contract: *c.id(),
        contract_digest: PaymentBinding::document_digest(c).unwrap(),
        milestone: MilestoneId::from_u32(0),
        seller: *c.seller(),
        amount: c.milestones()[0].amount(),
        invoice_digest: satbraid_protocol::encoding::content_digest(INVOICE.as_bytes()),
        payment_hash: Sha256::digest(INVOICE_PREIMAGE).into(),
        expires_at: 2000,
    };
    let sig: k256::schnorr::Signature = signing_key(2)
        .sign_prehash(&body.signing_digest().unwrap())
        .unwrap();
    SignedPaymentBinding::new(body, sig.to_bytes())
}

fn spark_binding(c: &Contract) -> SignedSparkPaymentBinding {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let body = SparkPaymentBinding {
        contract: *c.id(),
        contract_digest: SparkPaymentBinding::document_digest(c).unwrap(),
        milestone: MilestoneId::from_u32(0),
        seller: *c.seller(),
        amount: c.milestones()[0].amount(),
        destination_digest: satbraid_protocol::encoding::content_digest(DESTINATION.as_bytes()),
        payment_hash: Sha256::digest(SPARK_PREIMAGE).into(),
        expires_at: 2000,
    };
    let sig: k256::schnorr::Signature = signing_key(2)
        .sign_prehash(&body.signing_digest().unwrap())
        .unwrap();
    SignedSparkPaymentBinding::new(body, sig.to_bytes())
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

fn dual_rail_kernel() -> (
    Kernel,
    std::sync::Arc<CountingInvoiceRail>,
    std::sync::Arc<CountingSparkRail>,
) {
    // `with_invoice_and_spark_rails` takes ownership of the boxed trait objects, so the observable
    // call counters live behind `Arc` wrappers that also implement the traits by delegation.
    struct SharedInvoice(std::sync::Arc<CountingInvoiceRail>);
    impl InvoiceRail for SharedInvoice {
        fn validate_invoice(
            &self,
            i: &str,
            b: &AuthenticatedPaymentBinding,
            t: Timestamp,
        ) -> Result<Timestamp, PaymentError> {
            self.0.validate_invoice(i, b, t)
        }
        fn pay_invoice(
            &self,
            permit: PaymentPermit,
            invoice: &str,
        ) -> Result<InvoiceReceipt, PaymentError> {
            self.0.pay_invoice(permit, invoice)
        }
        fn lookup_payment(&self, h: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
            self.0.lookup_payment(h)
        }
    }
    struct SharedSpark(std::sync::Arc<CountingSparkRail>);
    impl SparkPaymentRail for SharedSpark {
        fn validate_destination(
            &self,
            d: &str,
            b: &AuthenticatedSparkPaymentBinding,
            t: Timestamp,
        ) -> Result<Timestamp, PaymentError> {
            self.0.validate_destination(d, b, t)
        }
        fn pay(
            &self,
            permit: PaymentPermit,
            destination: &str,
        ) -> Result<InvoiceReceipt, PaymentError> {
            self.0.pay(permit, destination)
        }
        fn lookup_payment(&self, h: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
            self.0.lookup_payment(h)
        }
    }

    let invoice_rail = std::sync::Arc::new(CountingInvoiceRail::default());
    let spark_rail = std::sync::Arc::new(CountingSparkRail::default());
    let kernel = Kernel::with_invoice_and_spark_rails(
        generous_limits(),
        Msat::from_u64(10),
        Box::new(SharedInvoice(std::sync::Arc::clone(&invoice_rail))),
        Msat::from_u64(10),
        Box::new(SharedSpark(std::sync::Arc::clone(&spark_rail))),
    );
    (kernel, invoice_rail, spark_rail)
}

#[test]
fn a_kernel_can_be_constructed_with_both_rails_at_once() {
    let (kernel, _invoice, _spark) = dual_rail_kernel();
    let contract = sample_contract(200, 500);
    // Constructing successfully and being able to run ordinary contract-log operations on it
    // (no rail touched yet) is the first half of this guarantee.
    accept(&kernel, &contract);
    assert!(kernel
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .is_none());
    assert!(kernel
        .spark_payment(*contract.id(), MilestoneId::from_u32(0))
        .is_none());
}

#[test]
fn a_payment_can_be_routed_to_the_invoice_rail_and_the_spark_rail_is_never_touched() {
    let (kernel, invoice_rail, spark_rail) = dual_rail_kernel();
    let contract = sample_contract(201, 500);
    let binding = invoice_binding(&contract);
    accept(&kernel, &contract);

    let receipt = kernel
        .pay_invoice(&binding, INVOICE, now(), expires_at())
        .unwrap();
    assert_eq!(receipt.amount_paid(), Msat::from_u64(500));
    assert_eq!(invoice_rail.calls.load(Ordering::SeqCst), 1);
    assert_eq!(spark_rail.calls.load(Ordering::SeqCst), 0);

    let record = kernel
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(record.status, crate::InvoicePaymentStatus::Succeeded);
    // The same milestone was never admitted through the Spark side of the shared attempt map.
    assert!(kernel
        .spark_payment(*contract.id(), MilestoneId::from_u32(0))
        .is_none());
}

#[test]
fn a_payment_can_be_routed_to_the_spark_rail_and_the_invoice_rail_is_never_touched() {
    let (kernel, invoice_rail, spark_rail) = dual_rail_kernel();
    let contract = sample_contract(202, 500);
    let binding = spark_binding(&contract);
    accept(&kernel, &contract);

    let receipt = kernel
        .pay_spark(&binding, DESTINATION, now(), expires_at())
        .unwrap();
    assert_eq!(receipt.amount_paid(), Msat::from_u64(500));
    assert_eq!(spark_rail.calls.load(Ordering::SeqCst), 1);
    assert_eq!(invoice_rail.calls.load(Ordering::SeqCst), 0);

    let record = kernel
        .spark_payment(*contract.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(record.status, crate::SparkPaymentStatus::Succeeded);
    assert!(kernel
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .is_none());
}

#[test]
fn once_a_milestone_is_admitted_through_one_rail_the_other_rail_can_never_pay_it() {
    // The load-bearing guarantee `crate::kernel::payment_state` exists for: a buyer (or confused
    // or compromised caller) must not be able to pay the same milestone through both rails, which
    // would double-pay the seller for one deliverable.
    let (kernel, invoice_rail, spark_rail) = dual_rail_kernel();
    let contract = sample_contract(203, 500);
    let invoice = invoice_binding(&contract);
    let spark = spark_binding(&contract);
    accept(&kernel, &contract);

    kernel
        .pay_invoice(&invoice, INVOICE, now(), expires_at())
        .unwrap();
    assert_eq!(invoice_rail.calls.load(Ordering::SeqCst), 1);

    // A same-milestone Spark attempt after invoice admission must be refused before the Spark
    // rail is ever dispatched to.
    assert_eq!(
        kernel.pay_spark(&spark, DESTINATION, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(spark_rail.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn once_a_milestone_is_admitted_through_spark_the_invoice_rail_can_never_pay_it() {
    // Symmetric to the previous test, exercising the other admission order.
    let (kernel, invoice_rail, spark_rail) = dual_rail_kernel();
    let contract = sample_contract(204, 500);
    let invoice = invoice_binding(&contract);
    let spark = spark_binding(&contract);
    accept(&kernel, &contract);

    kernel
        .pay_spark(&spark, DESTINATION, now(), expires_at())
        .unwrap();
    assert_eq!(spark_rail.calls.load(Ordering::SeqCst), 1);

    assert_eq!(
        kernel.pay_invoice(&invoice, INVOICE, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(invoice_rail.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn a_shared_payment_hash_cannot_be_reused_across_rails_either() {
    // Same guarantee as the previous two tests, but forcing the *hash* collision path rather than
    // the (contract, milestone) key path — two different milestones nominated with the same
    // payment hash must also be refused across rails, not just the same-milestone case.
    let (kernel, invoice_rail, spark_rail) = dual_rail_kernel();
    let first = sample_contract(205, 500);
    let second = sample_contract(206, 500);
    accept(&kernel, &first);
    accept(&kernel, &second);

    let invoice = invoice_binding(&first);
    kernel
        .pay_invoice(&invoice, INVOICE, now(), expires_at())
        .unwrap();
    assert_eq!(invoice_rail.calls.load(Ordering::SeqCst), 1);

    // Build a Spark nomination for the *second* contract's milestone that reuses the first
    // payment's hash.
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let reused_hash = invoice.binding().payment_hash;
    let body = SparkPaymentBinding {
        contract: *second.id(),
        contract_digest: SparkPaymentBinding::document_digest(&second).unwrap(),
        milestone: MilestoneId::from_u32(0),
        seller: *second.seller(),
        amount: second.milestones()[0].amount(),
        destination_digest: satbraid_protocol::encoding::content_digest(DESTINATION.as_bytes()),
        payment_hash: reused_hash,
        expires_at: 2000,
    };
    let sig: k256::schnorr::Signature = signing_key(2)
        .sign_prehash(&body.signing_digest().unwrap())
        .unwrap();
    let colliding = SignedSparkPaymentBinding::new(body, sig.to_bytes());

    assert_eq!(
        kernel.pay_spark(&colliding, DESTINATION, now(), expires_at()),
        Err(KernelError::PaymentHashAlreadyUsed)
    );
    assert_eq!(spark_rail.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn pay_spark_on_an_invoice_only_kernel_is_refused_without_touching_any_rail() {
    let observed = std::sync::Arc::new(CountingInvoiceRail::default());
    struct Shared(std::sync::Arc<CountingInvoiceRail>);
    impl InvoiceRail for Shared {
        fn validate_invoice(
            &self,
            i: &str,
            b: &AuthenticatedPaymentBinding,
            t: Timestamp,
        ) -> Result<Timestamp, PaymentError> {
            self.0.validate_invoice(i, b, t)
        }
        fn pay_invoice(
            &self,
            permit: PaymentPermit,
            invoice: &str,
        ) -> Result<InvoiceReceipt, PaymentError> {
            self.0.pay_invoice(permit, invoice)
        }
        fn lookup_payment(&self, h: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
            self.0.lookup_payment(h)
        }
    }
    let kernel = Kernel::with_invoice_rail(
        generous_limits(),
        Msat::from_u64(10),
        Box::new(Shared(std::sync::Arc::clone(&observed))),
    );
    let contract = sample_contract(207, 500);
    let spark = spark_binding(&contract);
    accept(&kernel, &contract);

    assert_eq!(
        kernel.pay_spark(&spark, DESTINATION, now(), expires_at()),
        Err(KernelError::SparkModeRequired)
    );
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
}

fn unique_journal() -> std::path::PathBuf {
    use std::sync::atomic::AtomicU64;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "satbraid-core-dual-rail-restart-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

struct FixedAnchor {
    checkpoint: std::sync::Mutex<Option<crate::JournalCheckpoint>>,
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
    values: std::sync::Mutex<std::collections::VecDeque<u64>>,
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
    value: std::sync::Mutex<Option<u64>>,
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

/// Closes task 3's dual-rail half: `HardenedKernel::open_dual_rail` did not exist before this
/// session. Proves it constructs a single journal- and trusted-time-backed kernel that can pay
/// through *either* rail, and that the shared single-attempt guarantee this whole module tests
/// still holds once both rails are journal- and clock-hardened, not just in-memory.
#[test]
fn hardened_kernel_open_dual_rail_pays_through_either_rail_once() {
    let path = unique_journal();
    let first = sample_contract(209, 500);
    let second = sample_contract(210, 500);
    let invoice = invoice_binding(&first);
    let spark = spark_binding(&second);
    let invoice_calls = std::sync::Arc::new(CountingInvoiceRail::default());
    let spark_calls = std::sync::Arc::new(CountingSparkRail::default());
    struct SharedInvoice(std::sync::Arc<CountingInvoiceRail>);
    impl InvoiceRail for SharedInvoice {
        fn validate_invoice(
            &self,
            i: &str,
            b: &AuthenticatedPaymentBinding,
            t: Timestamp,
        ) -> Result<Timestamp, PaymentError> {
            self.0.validate_invoice(i, b, t)
        }
        fn pay_invoice(
            &self,
            permit: PaymentPermit,
            invoice: &str,
        ) -> Result<InvoiceReceipt, PaymentError> {
            self.0.pay_invoice(permit, invoice)
        }
        fn lookup_payment(&self, h: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
            self.0.lookup_payment(h)
        }
    }
    struct SharedSpark(std::sync::Arc<CountingSparkRail>);
    impl SparkPaymentRail for SharedSpark {
        fn validate_destination(
            &self,
            d: &str,
            b: &AuthenticatedSparkPaymentBinding,
            t: Timestamp,
        ) -> Result<Timestamp, PaymentError> {
            self.0.validate_destination(d, b, t)
        }
        fn pay(
            &self,
            permit: PaymentPermit,
            destination: &str,
        ) -> Result<InvoiceReceipt, PaymentError> {
            self.0.pay(permit, destination)
        }
        fn lookup_payment(&self, h: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
            self.0.lookup_payment(h)
        }
    }

    let kernel = crate::HardenedKernel::open_dual_rail(
        &path,
        Box::new(FixedAnchor {
            checkpoint: std::sync::Mutex::new(None),
        }),
        Box::new(SequenceTime {
            values: std::sync::Mutex::new((1000..1020).collect()),
        }),
        Box::new(FixedTimeAnchor {
            value: std::sync::Mutex::new(None),
        }),
        crate::HardenedKernelConfig::new(100, generous_limits(), Msat::from_u64(10)),
        Box::new(SharedInvoice(std::sync::Arc::clone(&invoice_calls))),
        Box::new(SharedSpark(std::sync::Arc::clone(&spark_calls))),
    )
    .unwrap();

    for (contract, sequence_base) in [(&first, 1u64), (&second, 4u64)] {
        kernel
            .apply_event(&opened(contract, sequence_base))
            .unwrap();
        kernel
            .apply_event(&delivered(contract, sequence_base + 1))
            .unwrap();
        assert!(matches!(
            kernel.apply_event(&accepted(contract, sequence_base + 2)),
            Ok(KernelOutcome::MilestoneAccepted { .. })
        ));
    }

    kernel.pay_invoice(&invoice, INVOICE).unwrap();
    assert_eq!(invoice_calls.calls.load(Ordering::SeqCst), 1);
    kernel.pay_spark(&spark, DESTINATION).unwrap();
    assert_eq!(spark_calls.calls.load(Ordering::SeqCst), 1);

    // The shared single-attempt guarantee still holds on the hardened, journal-backed path.
    assert_eq!(
        kernel.pay_invoice(&invoice, INVOICE),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(
        kernel.pay_spark(&spark, DESTINATION),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn pay_invoice_on_a_spark_only_kernel_is_refused_without_touching_any_rail() {
    let observed = std::sync::Arc::new(CountingSparkRail::default());
    struct Shared(std::sync::Arc<CountingSparkRail>);
    impl SparkPaymentRail for Shared {
        fn validate_destination(
            &self,
            d: &str,
            b: &AuthenticatedSparkPaymentBinding,
            t: Timestamp,
        ) -> Result<Timestamp, PaymentError> {
            self.0.validate_destination(d, b, t)
        }
        fn pay(
            &self,
            permit: PaymentPermit,
            destination: &str,
        ) -> Result<InvoiceReceipt, PaymentError> {
            self.0.pay(permit, destination)
        }
        fn lookup_payment(&self, h: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
            self.0.lookup_payment(h)
        }
    }
    let kernel = Kernel::with_spark_rail(
        generous_limits(),
        Msat::from_u64(10),
        Box::new(Shared(std::sync::Arc::clone(&observed))),
    );
    let contract = sample_contract(208, 500);
    let invoice = invoice_binding(&contract);
    accept(&kernel, &contract);

    assert_eq!(
        kernel.pay_invoice(&invoice, INVOICE, now(), expires_at()),
        Err(KernelError::InvoiceModeRequired)
    );
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
}
