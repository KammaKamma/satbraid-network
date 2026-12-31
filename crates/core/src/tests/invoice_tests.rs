use super::*;
use satbraid_payments::{
    AuthenticatedPaymentBinding, InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentBinding,
    SignedPaymentBinding,
};
use satbraid_risk::{PaymentApproval, SignedPaymentApproval};
use satbraid_wallet_policy::{PaymentPermit, PaymentScope};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

const INVOICE: &str = "synthetic core rail invoice";
const PREIMAGE: [u8; 32] = [42; 32];
#[derive(Clone, Copy)]
enum Response {
    Good,
    Timeout,
    BadPreimage,
    BadAmount,
    BadDebit,
    UnderDebit,
    Unwind,
}
struct Observed {
    validations: AtomicUsize,
    validation_times: Mutex<Vec<Timestamp>>,
    calls: AtomicUsize,
    lookups: AtomicUsize,
    scopes: Mutex<Vec<(PaymentScope, Msat, Timestamp)>>,
}
struct TestRail {
    observed: Arc<Observed>,
    response: Response,
    lookup: InvoiceLookup,
}
impl InvoiceRail for TestRail {
    fn validate_invoice(
        &self,
        _: &str,
        _: &AuthenticatedPaymentBinding,
        now: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        self.observed.validations.fetch_add(1, Ordering::SeqCst);
        self.observed.validation_times.lock().unwrap().push(now);
        Ok(Timestamp::from_u64(1900))
    }
    fn pay_invoice(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        assert_eq!(invoice, INVOICE);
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
            Response::BadAmount => Ok(InvoiceReceipt::new(
                PREIMAGE,
                Msat::ZERO,
                permit.maximum_debit(),
            )),
            Response::BadDebit => Ok(InvoiceReceipt::new(
                PREIMAGE,
                scope.recipient_amount,
                Msat::from_u64(u64::MAX),
            )),
            Response::UnderDebit => Ok(InvoiceReceipt::new(
                PREIMAGE,
                scope.recipient_amount,
                Msat::ZERO,
            )),
            Response::Unwind => std::panic::resume_unwind(Box::new("synthetic executor unwind")),
        }
    }
    fn lookup_payment(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        self.observed.lookups.fetch_add(1, Ordering::SeqCst);
        Ok(self.lookup)
    }
}
fn kernel(limits: RiskLimits, fee: u64, response: Response) -> (Kernel, Arc<Observed>) {
    let observed = Arc::new(Observed {
        validations: AtomicUsize::new(0),
        validation_times: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        scopes: Mutex::new(Vec::new()),
    });
    (
        Kernel::with_invoice_rail(
            limits,
            Msat::from_u64(fee),
            Box::new(TestRail {
                observed: Arc::clone(&observed),
                response,
                lookup: InvoiceLookup::NotFound,
            }),
        ),
        observed,
    )
}
fn signed_binding(body: PaymentBinding) -> SignedPaymentBinding {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let sig: k256::schnorr::Signature = signing_key(2)
        .sign_prehash(&body.signing_digest().unwrap())
        .unwrap();
    SignedPaymentBinding::new(body, sig.to_bytes())
}
fn nomination(c: &Contract) -> SignedPaymentBinding {
    nomination_with(c, PREIMAGE, 2000)
}
fn nomination_with(c: &Contract, preimage: [u8; 32], expires_at: u64) -> SignedPaymentBinding {
    signed_binding(PaymentBinding {
        contract: *c.id(),
        contract_digest: PaymentBinding::document_digest(c).unwrap(),
        milestone: MilestoneId::from_u32(0),
        seller: *c.seller(),
        amount: c.milestones()[0].amount(),
        invoice_digest: satbraid_protocol::encoding::content_digest(INVOICE.as_bytes()),
        payment_hash: Sha256::digest(preimage).into(),
        expires_at,
    })
}
fn signed_approval(body: PaymentApproval, seed: u8) -> SignedPaymentApproval {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let signature: k256::schnorr::Signature = signing_key(seed)
        .sign_prehash(&body.signing_digest().unwrap())
        .unwrap();
    SignedPaymentApproval::new(body, signature.to_bytes())
}

fn approval_for(binding: PaymentBinding, maximum_debit: u64) -> PaymentApproval {
    PaymentApproval {
        contract: binding.contract,
        counterparty: binding.seller,
        milestone: binding.milestone,
        invoice_digest: binding.invoice_digest,
        payment_hash: binding.payment_hash,
        recipient_amount: binding.amount,
        maximum_debit: Msat::from_u64(maximum_debit),
        expires_at: 1_500,
        nonce: [71; 32],
    }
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
fn invoice_acceptance_then_scoped_fee_inclusive_payment() {
    let (k, o) = kernel(generous_limits(), 10, Response::Good);
    let c = sample_contract(40, 500);
    let b = nomination(&c);
    accept(&k, &c);
    assert_eq!(o.calls.load(Ordering::SeqCst), 0);
    let receipt = k.pay_invoice(&b, INVOICE, now(), expires_at()).unwrap();
    assert_eq!(receipt.total_debit(), Msat::from_u64(510));
    let scopes = o.scopes.lock().unwrap();
    assert_eq!(scopes[0].0.payment_hash, b.binding().payment_hash);
    assert_ne!(&scopes[0].0.payment_hash, c.id().as_bytes());
    assert_eq!(scopes[0].0.milestone, MilestoneId::from_u32(0));
    assert_eq!(scopes[0].0.recipient_amount, Msat::from_u64(500));
    assert_eq!(scopes[0].1, Msat::from_u64(510));
    assert_eq!(scopes[0].2, Timestamp::from_u64(1900));
    let record = k
        .invoice_payment(*c.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(record.status, crate::InvoicePaymentStatus::Succeeded);
    assert_eq!(record.reserved_amount, Msat::from_u64(510));
    assert_eq!(
        k.pay_invoice(&b, INVOICE, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
}

#[test]
fn above_threshold_payment_requires_the_exact_configured_human_approval() {
    let big = Msat::from_u64(1_000);
    let limits = RiskLimits::new(big, big, big, big, big, Msat::from_u64(100));
    let observed = Arc::new(Observed {
        validations: AtomicUsize::new(0),
        validation_times: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        scopes: Mutex::new(Vec::new()),
    });
    let kernel = Kernel::with_invoice_rail_and_approver(
        limits,
        Msat::from_u64(10),
        agent(7),
        Box::new(TestRail {
            observed: Arc::clone(&observed),
            response: Response::Good,
            lookup: InvoiceLookup::NotFound,
        }),
    );
    let contract = sample_contract(96, 500);
    let binding = nomination(&contract);
    accept(&kernel, &contract);

    assert!(matches!(
        kernel.pay_invoice(&binding, INVOICE, now(), expires_at()),
        Err(KernelError::Risk(RiskError::RequiresHumanApproval { .. }))
    ));
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);

    let original = approval_for(binding.binding(), 510);
    let original_signature = signed_approval(original, 7);
    for field in 0..9 {
        let mut changed = original;
        match field {
            0 => changed.contract = ContractId::from_bytes([99; 32]),
            1 => changed.counterparty = agent(8),
            2 => changed.milestone = MilestoneId::from_u32(9),
            3 => changed.invoice_digest = ContentDigest::from_bytes([99; 32]),
            4 => changed.payment_hash[0] ^= 1,
            5 => changed.recipient_amount = Msat::from_u64(501),
            6 => changed.maximum_debit = Msat::from_u64(511),
            7 => changed.expires_at = 1_501,
            _ => changed.nonce[0] ^= 1,
        }
        assert!(kernel
            .pay_invoice_with_approval(
                &binding,
                INVOICE,
                &SignedPaymentApproval::new(changed, *original_signature.signature()),
                now(),
                expires_at(),
            )
            .is_err());
    }
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);

    let wrong_key = signed_approval(original, 8);
    assert!(kernel
        .pay_invoice_with_approval(&binding, INVOICE, &wrong_key, now(), expires_at())
        .is_err());
    let mut expired = original;
    expired.expires_at = now().to_u64();
    let expired = signed_approval(expired, 7);
    assert!(kernel
        .pay_invoice_with_approval(&binding, INVOICE, &expired, now(), expires_at())
        .is_err());

    assert!(kernel
        .pay_invoice_with_approval(&binding, INVOICE, &original_signature, now(), expires_at(),)
        .is_ok());
    assert_eq!(observed.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        kernel.pay_invoice_with_approval(
            &binding,
            INVOICE,
            &original_signature,
            now(),
            expires_at(),
        ),
        Err(KernelError::PaymentAlreadyAttempted)
    );
}

#[test]
fn concurrent_replay_of_one_human_approval_dispatches_once() {
    use std::sync::Barrier;
    let big = Msat::from_u64(1_000);
    let observed = Arc::new(Observed {
        validations: AtomicUsize::new(0),
        validation_times: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        scopes: Mutex::new(Vec::new()),
    });
    let kernel = Kernel::with_invoice_rail_and_approver(
        RiskLimits::new(big, big, big, big, big, Msat::from_u64(100)),
        Msat::from_u64(10),
        agent(7),
        Box::new(TestRail {
            observed: Arc::clone(&observed),
            response: Response::Good,
            lookup: InvoiceLookup::NotFound,
        }),
    );
    let contract = sample_contract(98, 500);
    accept(&kernel, &contract);
    let binding = nomination(&contract);
    let approval = signed_approval(approval_for(binding.binding(), 510), 7);
    let kernel = Arc::new(kernel);
    let barrier = Arc::new(Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let kernel = Arc::clone(&kernel);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                kernel.pay_invoice_with_approval(&binding, INVOICE, &approval, now(), expires_at())
            })
        })
        .collect();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(observed.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn no_payment_before_acceptance_or_with_forged_or_substituted_invoice() {
    let (k, o) = kernel(generous_limits(), 10, Response::Good);
    let c = sample_contract(41, 500);
    let b = nomination(&c);
    assert_eq!(
        k.pay_invoice(&b, INVOICE, now(), expires_at()),
        Err(KernelError::MilestoneNotPayable)
    );
    k.apply_event(&opened(&c, 1), now(), expires_at()).unwrap();
    assert_eq!(
        k.pay_invoice(&b, INVOICE, now(), expires_at()),
        Err(KernelError::MilestoneNotPayable)
    );
    k.apply_event(&delivered(&c, 2), now(), expires_at())
        .unwrap();
    k.apply_event(&accepted(&c, 3), now(), expires_at())
        .unwrap();
    let forged = SignedPaymentBinding::new(b.binding(), [0; 64]);
    assert!(matches!(
        k.pay_invoice(&forged, INVOICE, now(), expires_at()),
        Err(KernelError::Binding(_))
    ));
    assert!(matches!(
        k.pay_invoice(&b, "different invoice", now(), expires_at()),
        Err(KernelError::Binding(_))
    ));
    assert_eq!(o.validations.load(Ordering::SeqCst), 0);
    assert_eq!(o.calls.load(Ordering::SeqCst), 0);
    assert!(k
        .invoice_payment(*c.id(), MilestoneId::from_u32(0))
        .is_none());
    assert!(k.pay_invoice(&b, INVOICE, now(), expires_at()).is_ok());
}

#[test]
fn every_risk_limit_includes_fees_and_overflow_is_refused() {
    for limit in 0..6 {
        let mut limits = generous_limits();
        let low = Msat::from_u64(500);
        match limit {
            0 => limits.max_single_payment = low,
            1 => limits.h_contract = low,
            2 => limits.h_counterparty = low,
            3 => limits.h_global = low,
            4 => limits.h_daily = low,
            _ => limits.human_approval_threshold = low,
        }
        let (k, o) = kernel(limits, 10, Response::Good);
        let c = sample_contract(42, 500);
        accept(&k, &c);
        assert!(matches!(
            k.pay_invoice(&nomination(&c), INVOICE, now(), expires_at()),
            Err(KernelError::Risk(_))
        ));
        assert_eq!(o.calls.load(Ordering::SeqCst), 0);
        assert!(k
            .invoice_payment(*c.id(), MilestoneId::from_u32(0))
            .is_none());
    }
    let (k, o) = kernel(generous_limits(), u64::MAX, Response::Good);
    let c = sample_contract(43, 500);
    accept(&k, &c);
    assert_eq!(
        k.pay_invoice(&nomination(&c), INVOICE, now(), expires_at()),
        Err(KernelError::PaymentAmountOverflow)
    );
    assert_eq!(o.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn uncertain_outcomes_keep_exposure_and_block_repeat_payment() {
    for response in [
        Response::Timeout,
        Response::BadPreimage,
        Response::BadAmount,
        Response::BadDebit,
        Response::UnderDebit,
    ] {
        let mut limits = generous_limits();
        limits.h_global = Msat::from_u64(510);
        let (k, o) = kernel(limits, 10, response);
        let c = sample_contract(44, 500);
        accept(&k, &c);
        let b = nomination(&c);
        assert!(matches!(
            k.pay_invoice(&b, INVOICE, now(), expires_at()),
            Err(KernelError::Rail(_))
        ));
        assert_eq!(
            k.invoice_payment(*c.id(), MilestoneId::from_u32(0))
                .unwrap()
                .status,
            crate::InvoicePaymentStatus::Uncertain
        );
        assert_eq!(
            k.pay_invoice(&b, INVOICE, now(), expires_at()),
            Err(KernelError::PaymentAlreadyAttempted)
        );
        let second = sample_contract(45, 1);
        accept(&k, &second);
        let mut other = nomination(&second).binding();
        other.payment_hash = [9; 32];
        assert!(matches!(
            k.pay_invoice(&signed_binding(other), INVOICE, now(), expires_at()),
            Err(KernelError::Risk(_))
        ));
        assert_eq!(o.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn callback_unwind_retains_admission_and_cannot_be_retried() {
    let (k, o) = kernel(generous_limits(), 10, Response::Unwind);
    let c = sample_contract(50, 500);
    accept(&k, &c);
    let b = nomination(&c);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        k.pay_invoice(&b, INVOICE, now(), expires_at())
    }));
    assert!(result.is_err());
    assert_eq!(
        k.invoice_payment(*c.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        crate::InvoicePaymentStatus::InFlight
    );
    assert_eq!(
        k.pay_invoice(&b, INVOICE, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(o.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn cancelled_contract_and_mock_mode_cannot_dispatch_invoice() {
    let (k, o) = kernel(generous_limits(), 10, Response::Good);
    let c = sample_contract(51, 500);
    accept(&k, &c);
    let b = nomination(&c);
    let cancelled = sign(
        ContractEvent::new(*c.id(), 4, BUYER(), EventKind::Cancelled),
        1,
    );
    k.apply_event(&cancelled, now(), expires_at()).unwrap();
    assert_eq!(
        k.pay_invoice(&b, INVOICE, now(), expires_at()),
        Err(KernelError::MilestoneNotPayable)
    );
    assert_eq!(o.calls.load(Ordering::SeqCst), 0);
    let mock = Kernel::new(generous_limits(), Box::new(MockPaymentRail::new()));
    assert_eq!(
        mock.pay_invoice(&b, INVOICE, now(), expires_at()),
        Err(KernelError::InvoiceModeRequired)
    );
}

#[test]
fn shared_hash_cannot_pay_another_contract() {
    let (k, o) = kernel(generous_limits(), 10, Response::Good);
    let first = sample_contract(46, 500);
    let second = sample_contract(47, 500);
    accept(&k, &first);
    accept(&k, &second);
    k.pay_invoice(&nomination(&first), INVOICE, now(), expires_at())
        .unwrap();
    assert_eq!(
        k.pay_invoice(&nomination(&second), INVOICE, now(), expires_at()),
        Err(KernelError::PaymentHashAlreadyUsed)
    );
    assert_eq!(o.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn concurrent_invoice_admission_calls_the_rail_once() {
    use std::sync::Barrier;
    let (k, o) = kernel(generous_limits(), 10, Response::Good);
    let c = sample_contract(48, 500);
    accept(&k, &c);
    let k = Arc::new(k);
    let b = nomination(&c);
    let barrier = Arc::new(Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let k = Arc::clone(&k);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                k.pay_invoice(&b, INVOICE, now(), expires_at())
            })
        })
        .collect();
    let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(o.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn expiry_refusal_allows_corrected_pre_admission_request() {
    let (k, o) = kernel(generous_limits(), 10, Response::Good);
    let c = sample_contract(49, 500);
    accept(&k, &c);
    let b = nomination(&c);
    assert!(matches!(
        k.pay_invoice(&b, INVOICE, now(), now()),
        Err(KernelError::WalletPolicy(_))
    ));
    assert!(k
        .invoice_payment(*c.id(), MilestoneId::from_u32(0))
        .is_none());
    assert!(k
        .pay_invoice(&b, INVOICE, now(), Timestamp::from_u64(1500))
        .is_ok());
    assert_eq!(o.scopes.lock().unwrap()[0].2, Timestamp::from_u64(1500));
}

fn unique_journal() -> std::path::PathBuf {
    use std::sync::atomic::AtomicU64;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "satbraid-core-restart-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn persistent_kernel(
    path: &std::path::Path,
    response: Response,
    lookup: InvoiceLookup,
) -> (Kernel, Arc<Observed>) {
    let observed = Arc::new(Observed {
        validations: AtomicUsize::new(0),
        validation_times: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        scopes: Mutex::new(Vec::new()),
    });
    let kernel = Kernel::with_persistent_invoice_rail(
        path,
        generous_limits(),
        Msat::from_u64(10),
        Box::new(TestRail {
            observed: Arc::clone(&observed),
            response,
            lookup,
        }),
    )
    .unwrap();
    (kernel, observed)
}

#[derive(Default)]
struct AnchorState {
    checkpoint: Option<crate::JournalCheckpoint>,
    fail_at_record: Option<u64>,
}

struct SharedAnchor {
    state: Arc<Mutex<AnchorState>>,
}

impl crate::RollbackAnchor for SharedAnchor {
    fn load(&mut self) -> Result<Option<crate::JournalCheckpoint>, crate::AnchorError> {
        Ok(self.state.lock().unwrap().checkpoint)
    }

    fn compare_and_advance(
        &mut self,
        expected: Option<crate::JournalCheckpoint>,
        next: crate::JournalCheckpoint,
    ) -> Result<(), crate::AnchorError> {
        let mut state = self.state.lock().unwrap();
        if state.fail_at_record == Some(next.record_count()) {
            return Err(crate::AnchorError::Unavailable);
        }
        if state.checkpoint != expected {
            return Err(crate::AnchorError::Conflict);
        }
        state.checkpoint = Some(next);
        Ok(())
    }
}

fn anchored_kernel(
    path: &std::path::Path,
    anchor: &Arc<Mutex<AnchorState>>,
    response: Response,
) -> (Kernel, Arc<Observed>) {
    let observed = Arc::new(Observed {
        validations: AtomicUsize::new(0),
        validation_times: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        scopes: Mutex::new(Vec::new()),
    });
    let kernel = Kernel::with_anchored_persistent_invoice_rail(
        path,
        Box::new(SharedAnchor {
            state: Arc::clone(anchor),
        }),
        generous_limits(),
        Msat::from_u64(10),
        Box::new(TestRail {
            observed: Arc::clone(&observed),
            response,
            lookup: InvoiceLookup::NotFound,
        }),
    )
    .unwrap();
    (kernel, observed)
}

fn approved_anchored_kernel(
    path: &std::path::Path,
    anchor: &Arc<Mutex<AnchorState>>,
) -> (Kernel, Arc<Observed>) {
    let observed = Arc::new(Observed {
        validations: AtomicUsize::new(0),
        validation_times: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        scopes: Mutex::new(Vec::new()),
    });
    let big = Msat::from_u64(1_000);
    let kernel = Kernel::with_anchored_persistent_invoice_rail_and_approver(
        path,
        Box::new(SharedAnchor {
            state: Arc::clone(anchor),
        }),
        RiskLimits::new(big, big, big, big, big, Msat::from_u64(100)),
        Msat::from_u64(10),
        agent(7),
        Box::new(TestRail {
            observed: Arc::clone(&observed),
            response: Response::Good,
            lookup: InvoiceLookup::NotFound,
        }),
    )
    .unwrap();
    (kernel, observed)
}

#[test]
fn approved_admission_replays_from_anchored_journal_without_redispatch() {
    let path = unique_journal();
    let anchor = Arc::new(Mutex::new(AnchorState::default()));
    let contract = sample_contract(97, 500);
    let binding = nomination(&contract);
    let approval = signed_approval(approval_for(binding.binding(), 510), 7);

    let (first, first_observed) = approved_anchored_kernel(&path, &anchor);
    accept(&first, &contract);
    assert!(first
        .pay_invoice_with_approval(&binding, INVOICE, &approval, now(), expires_at())
        .is_ok());
    assert_eq!(first_observed.calls.load(Ordering::SeqCst), 1);
    drop(first);

    let (recovered, recovered_observed) = approved_anchored_kernel(&path, &anchor);
    assert_eq!(
        recovered
            .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        crate::InvoicePaymentStatus::Succeeded
    );
    assert_eq!(recovered_observed.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        recovered.pay_invoice_with_approval(&binding, INVOICE, &approval, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    drop(recovered);
    std::fs::remove_file(path).unwrap();
}

struct SequenceTimeSource {
    values: Arc<Mutex<VecDeque<Result<u64, crate::TrustedTimeError>>>>,
}

impl crate::TrustedTimeSource for SequenceTimeSource {
    fn unix_seconds(&mut self) -> Result<u64, crate::TrustedTimeError> {
        self.values
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(crate::TrustedTimeError::SourceUnavailable))
    }
}

#[derive(Default)]
struct TimeAnchorState {
    value: Option<u64>,
}

struct SharedTimeAnchor {
    state: Arc<Mutex<TimeAnchorState>>,
}

impl crate::TrustedTimeAnchor for SharedTimeAnchor {
    fn load(&mut self) -> Result<Option<u64>, crate::TrustedTimeError> {
        Ok(self.state.lock().unwrap().value)
    }

    fn compare_and_advance(
        &mut self,
        expected: Option<u64>,
        next: u64,
    ) -> Result<(), crate::TrustedTimeError> {
        let mut state = self.state.lock().unwrap();
        if state.value != expected {
            return Err(crate::TrustedTimeError::AnchorConflict);
        }
        state.value = Some(next);
        Ok(())
    }
}

fn hardened_kernel(
    path: &std::path::Path,
    journal_anchor: &Arc<Mutex<AnchorState>>,
    time_anchor: &Arc<Mutex<TimeAnchorState>>,
    times: Vec<Result<u64, crate::TrustedTimeError>>,
    lifetime: u64,
) -> (crate::HardenedKernel, Arc<Observed>) {
    let observed = Arc::new(Observed {
        validations: AtomicUsize::new(0),
        validation_times: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        scopes: Mutex::new(Vec::new()),
    });
    let kernel = crate::HardenedKernel::open(
        path,
        Box::new(SharedAnchor {
            state: Arc::clone(journal_anchor),
        }),
        Box::new(SequenceTimeSource {
            values: Arc::new(Mutex::new(times.into())),
        }),
        Box::new(SharedTimeAnchor {
            state: Arc::clone(time_anchor),
        }),
        crate::HardenedKernelConfig::new(lifetime, generous_limits(), Msat::from_u64(10)),
        Box::new(TestRail {
            observed: Arc::clone(&observed),
            response: Response::Good,
            lookup: InvoiceLookup::NotFound,
        }),
    )
    .unwrap();
    (kernel, observed)
}

fn hardened_accept(kernel: &crate::HardenedKernel, contract: &Contract) {
    kernel.apply_event(&opened(contract, 1)).unwrap();
    kernel.apply_event(&delivered(contract, 2)).unwrap();
    assert!(matches!(
        kernel.apply_event(&accepted(contract, 3)),
        Ok(KernelOutcome::MilestoneAccepted { .. })
    ));
}

#[test]
fn hardened_kernel_uses_exact_trusted_times_and_never_exposes_legacy_time_api() {
    let path = unique_journal();
    let journal_anchor = Arc::new(Mutex::new(AnchorState::default()));
    let time_anchor = Arc::new(Mutex::new(TimeAnchorState::default()));
    let contract = sample_contract(73, 500);
    let binding = nomination(&contract);
    let (kernel, observed) = hardened_kernel(
        &path,
        &journal_anchor,
        &time_anchor,
        vec![Ok(1000), Ok(1001), Ok(1002), Ok(1003), Ok(1004), Ok(1005)],
        100,
    );
    hardened_accept(&kernel, &contract);
    assert!(kernel.pay_invoice(&binding, INVOICE).is_ok());
    assert_eq!(
        observed.validation_times.lock().unwrap().as_slice(),
        &[Timestamp::from_u64(1004)]
    );
    assert_eq!(
        observed.scopes.lock().unwrap()[0].2,
        Timestamp::from_u64(1104)
    );
    assert_eq!(time_anchor.lock().unwrap().value, Some(1005));
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn trusted_rewind_before_admission_has_no_payment_effect() {
    let path = unique_journal();
    let journal_anchor = Arc::new(Mutex::new(AnchorState::default()));
    let time_anchor = Arc::new(Mutex::new(TimeAnchorState::default()));
    let contract = sample_contract(74, 500);
    let binding = nomination(&contract);
    let (kernel, observed) = hardened_kernel(
        &path,
        &journal_anchor,
        &time_anchor,
        vec![Ok(1000), Ok(1001), Ok(1002), Ok(1003), Ok(999)],
        100,
    );
    hardened_accept(&kernel, &contract);
    assert!(matches!(
        kernel.pay_invoice(&binding, INVOICE),
        Err(KernelError::TrustedTime(crate::TrustedTimeError::Rewind))
    ));
    assert_eq!(observed.validations.load(Ordering::SeqCst), 0);
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    assert!(kernel
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .is_none());
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn trusted_source_unavailability_before_admission_has_no_payment_effect() {
    let path = unique_journal();
    let journal_anchor = Arc::new(Mutex::new(AnchorState::default()));
    let time_anchor = Arc::new(Mutex::new(TimeAnchorState::default()));
    let contract = sample_contract(77, 500);
    let binding = nomination(&contract);
    let (kernel, observed) = hardened_kernel(
        &path,
        &journal_anchor,
        &time_anchor,
        vec![
            Ok(1000),
            Ok(1001),
            Ok(1002),
            Ok(1003),
            Err(crate::TrustedTimeError::SourceUnavailable),
        ],
        100,
    );
    hardened_accept(&kernel, &contract);
    assert!(matches!(
        kernel.pay_invoice(&binding, INVOICE),
        Err(KernelError::TrustedTime(
            crate::TrustedTimeError::SourceUnavailable
        ))
    ));
    assert_eq!(observed.validations.load(Ordering::SeqCst), 0);
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    assert!(kernel
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .is_none());
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn trusted_time_failure_after_admission_is_uncertain_and_non_retryable() {
    let path = unique_journal();
    let journal_anchor = Arc::new(Mutex::new(AnchorState::default()));
    let time_anchor = Arc::new(Mutex::new(TimeAnchorState::default()));
    let contract = sample_contract(75, 500);
    let binding = nomination(&contract);
    let (kernel, observed) = hardened_kernel(
        &path,
        &journal_anchor,
        &time_anchor,
        vec![
            Ok(1000),
            Ok(1001),
            Ok(1002),
            Ok(1003),
            Ok(1004),
            Err(crate::TrustedTimeError::SourceUnavailable),
            Ok(1005),
        ],
        100,
    );
    hardened_accept(&kernel, &contract);
    assert!(matches!(
        kernel.pay_invoice(&binding, INVOICE),
        Err(KernelError::TrustedTime(
            crate::TrustedTimeError::SourceUnavailable
        ))
    ));
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        kernel
            .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        crate::InvoicePaymentStatus::Uncertain
    );
    assert_eq!(
        kernel.pay_invoice(&binding, INVOICE),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn trusted_rewind_after_admission_is_uncertain_and_non_retryable() {
    let path = unique_journal();
    let journal_anchor = Arc::new(Mutex::new(AnchorState::default()));
    let time_anchor = Arc::new(Mutex::new(TimeAnchorState::default()));
    let contract = sample_contract(81, 500);
    let binding = nomination(&contract);
    let (kernel, observed) = hardened_kernel(
        &path,
        &journal_anchor,
        &time_anchor,
        vec![
            Ok(1000),
            Ok(1001),
            Ok(1002),
            Ok(1003),
            Ok(1004),
            Ok(999),
            Ok(1005),
        ],
        100,
    );
    hardened_accept(&kernel, &contract);
    assert!(matches!(
        kernel.pay_invoice(&binding, INVOICE),
        Err(KernelError::TrustedTime(crate::TrustedTimeError::Rewind))
    ));
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        kernel
            .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        crate::InvoicePaymentStatus::Uncertain
    );
    assert_eq!(
        kernel.pay_invoice(&binding, INVOICE),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn exclusive_authorization_expiry_is_checked_at_final_trusted_time() {
    let path = unique_journal();
    let journal_anchor = Arc::new(Mutex::new(AnchorState::default()));
    let time_anchor = Arc::new(Mutex::new(TimeAnchorState::default()));
    let contract = sample_contract(76, 500);
    let binding = nomination(&contract);
    let (kernel, observed) = hardened_kernel(
        &path,
        &journal_anchor,
        &time_anchor,
        vec![Ok(1000), Ok(1001), Ok(1002), Ok(1003), Ok(1004), Ok(1005)],
        1,
    );
    hardened_accept(&kernel, &contract);
    assert!(matches!(
        kernel.pay_invoice(&binding, INVOICE),
        Err(KernelError::WalletPolicy(_))
    ));
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        kernel
            .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        crate::InvoicePaymentStatus::Uncertain
    );
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn trusted_time_overflow_refuses_before_recording_an_event() {
    let path = unique_journal();
    let journal_anchor = Arc::new(Mutex::new(AnchorState::default()));
    let time_anchor = Arc::new(Mutex::new(TimeAnchorState::default()));
    let contract = sample_contract(78, 500);
    let (kernel, observed) = hardened_kernel(
        &path,
        &journal_anchor,
        &time_anchor,
        vec![Ok(u64::MAX), Ok(u64::MAX)],
        1,
    );
    assert!(matches!(
        kernel.apply_event(&opened(&contract, 1)),
        Err(KernelError::TrustedTime(crate::TrustedTimeError::Overflow))
    ));
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        journal_anchor
            .lock()
            .unwrap()
            .checkpoint
            .unwrap()
            .record_count(),
        0
    );
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}

const ALTERNATE_PREIMAGE: [u8; 32] = [43; 32];

struct PreimageRail {
    calls: Arc<AtomicUsize>,
}

impl InvoiceRail for PreimageRail {
    fn validate_invoice(
        &self,
        _: &str,
        _: &AuthenticatedPaymentBinding,
        _: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        Ok(Timestamp::from_u64(u64::MAX))
    }

    fn pay_invoice(&self, permit: PaymentPermit, _: &str) -> Result<InvoiceReceipt, PaymentError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let scope = permit.scope();
        let first_hash: [u8; 32] = Sha256::digest(PREIMAGE).into();
        let alternate_hash: [u8; 32] = Sha256::digest(ALTERNATE_PREIMAGE).into();
        let preimage = if scope.payment_hash == first_hash {
            PREIMAGE
        } else if scope.payment_hash == alternate_hash {
            ALTERNATE_PREIMAGE
        } else {
            return Err(PaymentError::InvalidInvoice);
        };
        Ok(InvoiceReceipt::new(
            preimage,
            scope.recipient_amount,
            permit.maximum_debit(),
        ))
    }

    fn lookup_payment(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        Ok(InvoiceLookup::NotFound)
    }
}

#[test]
fn trusted_time_drives_the_completed_spend_rolling_window() {
    let path = unique_journal();
    let journal_anchor = Arc::new(Mutex::new(AnchorState::default()));
    let time_anchor = Arc::new(Mutex::new(TimeAnchorState::default()));
    let calls = Arc::new(AtomicUsize::new(0));
    let source = SequenceTimeSource {
        values: Arc::new(Mutex::new(
            vec![
                Ok(1000),
                Ok(1001),
                Ok(1002),
                Ok(1003),
                Ok(1004),
                Ok(1005),
                Ok(1006),
                Ok(1007),
                Ok(1008),
                Ok(1009),
                Ok(87_405),
                Ok(87_406),
            ]
            .into(),
        )),
    };
    let maximum = Msat::from_u64(510);
    let generous = Msat::from_u64(10_000);
    let limits = RiskLimits::new(maximum, generous, generous, generous, maximum, generous);
    let kernel = crate::HardenedKernel::open(
        &path,
        Box::new(SharedAnchor {
            state: Arc::clone(&journal_anchor),
        }),
        Box::new(source),
        Box::new(SharedTimeAnchor {
            state: Arc::clone(&time_anchor),
        }),
        crate::HardenedKernelConfig::new(100, limits, Msat::from_u64(10)),
        Box::new(PreimageRail {
            calls: Arc::clone(&calls),
        }),
    )
    .unwrap();
    let first = sample_contract(79, 500);
    hardened_accept(&kernel, &first);
    kernel
        .pay_invoice(&nomination_with(&first, PREIMAGE, 100_000), INVOICE)
        .unwrap();
    let second = sample_contract(80, 500);
    hardened_accept(&kernel, &second);
    let second_binding = nomination_with(&second, ALTERNATE_PREIMAGE, 100_000);
    assert!(matches!(
        kernel.pay_invoice(&second_binding, INVOICE),
        Err(KernelError::Risk(_))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    kernel.pay_invoice(&second_binding, INVOICE).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(time_anchor.lock().unwrap().value, Some(87_406));
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn anchored_kernel_advances_through_success_and_restarts_without_dispatch() {
    let path = unique_journal();
    let anchor = Arc::new(Mutex::new(AnchorState::default()));
    let contract = sample_contract(70, 500);
    let binding = nomination(&contract);
    let (kernel, first) = anchored_kernel(&path, &anchor, Response::Good);
    accept(&kernel, &contract);
    assert!(kernel
        .pay_invoice(&binding, INVOICE, now(), expires_at())
        .is_ok());
    assert_eq!(first.calls.load(Ordering::SeqCst), 1);
    assert_eq!(anchor.lock().unwrap().checkpoint.unwrap().record_count(), 5);
    drop(kernel);

    let (recovered, second) = anchored_kernel(&path, &anchor, Response::Good);
    assert_eq!(
        recovered
            .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        crate::InvoicePaymentStatus::Succeeded
    );
    assert_eq!(
        recovered
            .reconcile_invoice_payment(*contract.id(), MilestoneId::from_u32(0))
            .unwrap(),
        crate::InvoicePaymentStatus::Succeeded
    );
    assert_eq!(second.calls.load(Ordering::SeqCst), 0);
    assert_eq!(second.lookups.load(Ordering::SeqCst), 0);
    drop(recovered);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn anchor_failure_during_contract_event_poisons_journal_and_prevents_exposure_and_restart() {
    let path = unique_journal();
    let anchor = Arc::new(Mutex::new(AnchorState {
        checkpoint: None,
        fail_at_record: Some(1),
    }));
    let contract = sample_contract(85, 500);
    let (kernel, observed) = anchored_kernel(&path, &anchor, Response::Good);
    let event = opened(&contract, 1);
    assert!(matches!(
        kernel.apply_event(&event, now(), expires_at()),
        Err(KernelError::Persistence(
            crate::PersistenceError::AnchorUnavailable
        ))
    ));
    let next_event = delivered(&contract, 2);
    assert!(matches!(
        kernel.apply_event(&next_event, now(), expires_at()),
        Err(KernelError::Persistence(crate::PersistenceError::Poisoned))
    ));
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    drop(kernel);
    anchor.lock().unwrap().fail_at_record = None;
    let result = Kernel::with_anchored_persistent_invoice_rail(
        &path,
        Box::new(SharedAnchor {
            state: Arc::clone(&anchor),
        }),
        generous_limits(),
        Msat::from_u64(10),
        Box::new(TestRail {
            observed,
            response: Response::Good,
            lookup: InvoiceLookup::NotFound,
        }),
    );
    assert!(matches!(
        result,
        Err(KernelError::Persistence(
            crate::PersistenceError::AnchorMismatch
        ))
    ));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn anchor_failure_during_admission_never_dispatches_and_refuses_restart() {
    let path = unique_journal();
    let anchor = Arc::new(Mutex::new(AnchorState {
        checkpoint: None,
        fail_at_record: Some(4),
    }));
    let contract = sample_contract(71, 500);
    let binding = nomination(&contract);
    let (kernel, observed) = anchored_kernel(&path, &anchor, Response::Good);
    accept(&kernel, &contract);
    assert!(matches!(
        kernel.pay_invoice(&binding, INVOICE, now(), expires_at()),
        Err(KernelError::Persistence(
            crate::PersistenceError::AnchorUnavailable
        ))
    ));
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    assert!(kernel
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .is_none());
    assert!(matches!(
        kernel.pay_invoice(&binding, INVOICE, now(), expires_at()),
        Err(KernelError::Persistence(crate::PersistenceError::Poisoned))
    ));
    assert_eq!(observed.calls.load(Ordering::SeqCst), 0);
    drop(kernel);
    anchor.lock().unwrap().fail_at_record = None;
    let result = Kernel::with_anchored_persistent_invoice_rail(
        &path,
        Box::new(SharedAnchor {
            state: Arc::clone(&anchor),
        }),
        generous_limits(),
        Msat::from_u64(10),
        Box::new(TestRail {
            observed,
            response: Response::Good,
            lookup: InvoiceLookup::NotFound,
        }),
    );
    assert!(matches!(
        result,
        Err(KernelError::Persistence(
            crate::PersistenceError::AnchorMismatch
        ))
    ));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn anchor_failure_after_real_payment_keeps_attempt_non_retryable() {
    let path = unique_journal();
    let anchor = Arc::new(Mutex::new(AnchorState {
        checkpoint: None,
        fail_at_record: Some(5),
    }));
    let contract = sample_contract(72, 500);
    let binding = nomination(&contract);
    let (kernel, observed) = anchored_kernel(&path, &anchor, Response::Good);
    accept(&kernel, &contract);
    assert!(matches!(
        kernel.pay_invoice(&binding, INVOICE, now(), expires_at()),
        Err(KernelError::Persistence(
            crate::PersistenceError::AnchorUnavailable
        ))
    ));
    assert_eq!(observed.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        kernel
            .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        crate::InvoicePaymentStatus::Uncertain
    );
    assert_eq!(
        kernel.pay_invoice(&binding, INVOICE, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(observed.calls.load(Ordering::SeqCst), 1);
    drop(kernel);
    anchor.lock().unwrap().fail_at_record = None;
    let result = Kernel::with_anchored_persistent_invoice_rail(
        &path,
        Box::new(SharedAnchor {
            state: Arc::clone(&anchor),
        }),
        generous_limits(),
        Msat::from_u64(10),
        Box::new(TestRail {
            observed,
            response: Response::Good,
            lookup: InvoiceLookup::NotFound,
        }),
    );
    assert!(matches!(
        result,
        Err(KernelError::Persistence(
            crate::PersistenceError::AnchorMismatch
        ))
    ));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn persistent_restart_blocks_repayment_and_reconciles_success_without_dispatch() {
    let path = unique_journal();
    let c = sample_contract(60, 500);
    let b = nomination(&c);
    let (kernel, first) = persistent_kernel(&path, Response::Timeout, InvoiceLookup::NotFound);
    accept(&kernel, &c);
    assert_eq!(
        kernel.pay_invoice(&b, INVOICE, now(), expires_at()),
        Err(KernelError::Rail(PaymentError::Timeout))
    );
    assert_eq!(first.calls.load(Ordering::SeqCst), 1);
    drop(kernel);

    let successful_lookup = InvoiceLookup::Succeeded(InvoiceReceipt::new(
        PREIMAGE,
        Msat::from_u64(500),
        Msat::from_u64(505),
    ));
    let (recovered, second) = persistent_kernel(&path, Response::Good, successful_lookup);
    assert_eq!(
        recovered
            .invoice_payment(*c.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        crate::InvoicePaymentStatus::Uncertain
    );
    assert_eq!(
        recovered.pay_invoice(&b, INVOICE, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(second.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        recovered
            .reconcile_invoice_payment(*c.id(), MilestoneId::from_u32(0))
            .unwrap(),
        crate::InvoicePaymentStatus::Succeeded
    );
    assert_eq!(second.lookups.load(Ordering::SeqCst), 1);
    assert_eq!(second.calls.load(Ordering::SeqCst), 0);
    drop(recovered);

    let (again, third) = persistent_kernel(&path, Response::Good, InvoiceLookup::NotFound);
    assert_eq!(
        again
            .reconcile_invoice_payment(*c.id(), MilestoneId::from_u32(0))
            .unwrap(),
        crate::InvoicePaymentStatus::Succeeded
    );
    assert_eq!(third.lookups.load(Ordering::SeqCst), 0);
    drop(again);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn persistent_kernel_refuses_a_concurrent_owner() {
    let path = unique_journal();
    let (kernel, _) = persistent_kernel(&path, Response::Good, InvoiceLookup::NotFound);
    let result = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(10),
        Box::new(TestRail {
            observed: Arc::new(Observed {
                validations: AtomicUsize::new(0),
                validation_times: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
                lookups: AtomicUsize::new(0),
                scopes: Mutex::new(Vec::new()),
            }),
            response: Response::Good,
            lookup: InvoiceLookup::NotFound,
        }),
    );
    assert!(matches!(
        result,
        Err(KernelError::Persistence(crate::PersistenceError::Locked))
    ));
    drop(kernel);
    std::fs::remove_file(path).unwrap();
}
