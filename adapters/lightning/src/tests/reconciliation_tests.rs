use super::*;
use satbraid_payments::{InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentError};
use satbraid_protocol::{ContentDigest, ContractId, MilestoneId};
use satbraid_wallet_policy::{PaymentPermit, PaymentScope};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;

struct RecordingFakeExecutor {
    execute_calls: AtomicUsize,
    lookup_calls: AtomicUsize,
    now_calls: AtomicUsize,
    lookup_responses: Mutex<HashMap<[u8; 32], Result<InvoiceLookup, PaymentError>>>,
}

impl RecordingFakeExecutor {
    fn new() -> Self {
        Self {
            execute_calls: AtomicUsize::new(0),
            lookup_calls: AtomicUsize::new(0),
            now_calls: AtomicUsize::new(0),
            lookup_responses: Mutex::new(HashMap::new()),
        }
    }

    fn set_lookup_response(&self, hash: [u8; 32], response: Result<InvoiceReceipt, PaymentError>) {
        self.lookup_responses
            .lock()
            .unwrap()
            .insert(hash, response.map(InvoiceLookup::Succeeded));
    }
}

impl InvoiceExecutor for RecordingFakeExecutor {
    fn now(&self) -> Result<u64, PaymentError> {
        self.now_calls.fetch_add(1, Ordering::SeqCst);
        Ok(1030)
    }

    fn execute(
        &self,
        _permit: PaymentPermit,
        _invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        self.execute_calls.fetch_add(1, Ordering::SeqCst);
        Err(PaymentError::Uncertain)
    }

    fn lookup(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        self.lookup_calls.fetch_add(1, Ordering::SeqCst);
        self.lookup_responses
            .lock()
            .unwrap()
            .get(&payment_hash)
            .copied()
            .unwrap_or(Err(PaymentError::Uncertain))
    }
}

fn test_scope(payment_hash: [u8; 32], recipient_amount: Msat) -> PaymentScope {
    PaymentScope {
        contract: ContractId::from_bytes([7; 32]),
        milestone: MilestoneId::from_u32(0),
        invoice_digest: ContentDigest::from_bytes([8; 32]),
        payment_hash,
        recipient_amount,
    }
}

#[test]
fn successful_lookup_and_reconciliation_verifies_exact_receipt() {
    let executor = Arc::new(RecordingFakeExecutor::new());
    let hash = terms().payment_hash;
    let valid_receipt = InvoiceReceipt::new(PREIMAGE, terms().amount, Msat::from_u64(50_050));
    executor.set_lookup_response(hash, Ok(valid_receipt));

    let adapter = InvoiceAdapter::new(
        Network::Regtest,
        terms().description_hash,
        Arc::clone(&executor),
    );
    let scope = test_scope(hash, terms().amount);
    let max_debit = Msat::from_u64(50_100);

    // Direct rail lookup
    let looked_up = adapter.lookup_invoice(&hash).unwrap();
    assert_eq!(looked_up, valid_receipt);

    // Full reconciliation against exact scope and fee ceiling
    let reconciled = adapter.reconcile_payment(scope, max_debit).unwrap();
    assert_eq!(reconciled, valid_receipt);

    // Verify non-spending invariant
    assert_eq!(executor.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(executor.lookup_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn reconciliation_mismatches_and_failures_stay_uncertain() {
    let executor = Arc::new(RecordingFakeExecutor::new());
    let hash = terms().payment_hash;
    let scope = test_scope(hash, terms().amount);
    let max_debit = Msat::from_u64(50_100);
    let adapter = InvoiceAdapter::new(
        Network::Regtest,
        terms().description_hash,
        Arc::clone(&executor),
    );

    // 1. Unknown / Absent lookup
    assert_eq!(
        adapter.reconcile_payment(scope, max_debit),
        Err(PaymentError::Uncertain)
    );

    // 2. Node unreachable error
    executor.set_lookup_response(hash, Err(PaymentError::NodeUnreachable));
    assert_eq!(
        adapter.reconcile_payment(scope, max_debit),
        Err(PaymentError::Uncertain)
    );

    // 3. Timeout error
    executor.set_lookup_response(hash, Err(PaymentError::Timeout));
    assert_eq!(
        adapter.reconcile_payment(scope, max_debit),
        Err(PaymentError::Uncertain)
    );

    // 4. Malformed data / Wrong preimage
    let wrong_preimage_receipt = InvoiceReceipt::new([99; 32], terms().amount, terms().amount);
    executor.set_lookup_response(hash, Ok(wrong_preimage_receipt));
    assert_eq!(
        adapter.reconcile_payment(scope, max_debit),
        Err(PaymentError::Uncertain)
    );

    // 5. Wrong recipient amount
    let wrong_amount_receipt =
        InvoiceReceipt::new(PREIMAGE, Msat::from_u64(49_999), terms().amount);
    executor.set_lookup_response(hash, Ok(wrong_amount_receipt));
    assert_eq!(
        adapter.reconcile_payment(scope, max_debit),
        Err(PaymentError::Uncertain)
    );

    // 6. Excessive debit (above fee-inclusive ceiling)
    let excessive_debit_receipt =
        InvoiceReceipt::new(PREIMAGE, terms().amount, Msat::from_u64(50_200));
    executor.set_lookup_response(hash, Ok(excessive_debit_receipt));
    assert_eq!(
        adapter.reconcile_payment(scope, max_debit),
        Err(PaymentError::Uncertain)
    );

    // 7. Under-reported debit (less than recipient amount)
    let under_debit_receipt = InvoiceReceipt::new(PREIMAGE, terms().amount, Msat::from_u64(49_999));
    executor.set_lookup_response(hash, Ok(under_debit_receipt));
    assert_eq!(
        adapter.reconcile_payment(scope, max_debit),
        Err(PaymentError::Uncertain)
    );

    // Ensure ZERO payment dispatches ever occurred
    assert_eq!(executor.execute_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn repeated_lookups_are_idempotent_and_non_spending() {
    let executor = Arc::new(RecordingFakeExecutor::new());
    let hash = terms().payment_hash;
    let valid_receipt = InvoiceReceipt::new(PREIMAGE, terms().amount, Msat::from_u64(50_050));
    executor.set_lookup_response(hash, Ok(valid_receipt));

    let adapter = InvoiceAdapter::new(
        Network::Regtest,
        terms().description_hash,
        Arc::clone(&executor),
    );
    let scope = test_scope(hash, terms().amount);
    let max_debit = Msat::from_u64(50_100);

    for i in 1..=50 {
        let result = adapter.reconcile_payment(scope, max_debit).unwrap();
        assert_eq!(result, valid_receipt);
        assert_eq!(executor.lookup_calls.load(Ordering::SeqCst), i);
        assert_eq!(executor.execute_calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn concurrent_reconciliations_are_thread_safe_and_non_spending() {
    let executor = Arc::new(RecordingFakeExecutor::new());
    let valid_hash = terms().payment_hash;
    let valid_receipt = InvoiceReceipt::new(PREIMAGE, terms().amount, Msat::from_u64(50_050));
    executor.set_lookup_response(valid_hash, Ok(valid_receipt));

    let invalid_hash = [88; 32];
    let invalid_receipt = InvoiceReceipt::new([99; 32], terms().amount, terms().amount);
    executor.set_lookup_response(invalid_hash, Ok(invalid_receipt));

    let adapter = Arc::new(InvoiceAdapter::new(
        Network::Regtest,
        terms().description_hash,
        Arc::clone(&executor),
    ));

    let num_threads = 10;
    let iterations_per_thread = 20;
    let mut handles = Vec::new();

    for t in 0..num_threads {
        let adapter_clone = Arc::clone(&adapter);
        let handle = thread::spawn(move || {
            for i in 0..iterations_per_thread {
                if (t + i) % 2 == 0 {
                    let scope = test_scope(valid_hash, terms().amount);
                    let res = adapter_clone.reconcile_payment(scope, Msat::from_u64(50_100));
                    assert_eq!(res, Ok(valid_receipt));
                } else {
                    let scope = test_scope(invalid_hash, terms().amount);
                    let res = adapter_clone.reconcile_payment(scope, Msat::from_u64(50_100));
                    assert_eq!(res, Err(PaymentError::Uncertain));
                }
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(
        executor.lookup_calls.load(Ordering::SeqCst),
        num_threads * iterations_per_thread
    );
    assert_eq!(executor.execute_calls.load(Ordering::SeqCst), 0);
}
