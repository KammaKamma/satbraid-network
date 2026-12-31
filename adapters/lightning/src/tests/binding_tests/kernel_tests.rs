use super::*;
use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent};
use satbraid_core::{InvoicePaymentStatus, Kernel, KernelOutcome};
use satbraid_payments::{InvoiceLookup, InvoiceReceipt, PaymentError};
use satbraid_risk::{RiskLimits, Timestamp};
use satbraid_wallet_policy::PaymentPermit;
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Arc,
};

/// A stand-in delivered-artifact digest (ADR-0047): a delivery names what it delivered. Nothing
/// below inspects it — comparing it against the agreed deliverable is verification, not delivery.
fn delivered_digest() -> satbraid_protocol::DeliverableRef {
    satbraid_protocol::DeliverableRef::new(satbraid_protocol::ContentDigest::from_bytes([7; 32]))
}

struct State {
    clock: AtomicU64,
    step: u64,
    calls: AtomicUsize,
}
struct Executor(Arc<State>);
impl InvoiceExecutor for Executor {
    fn now(&self) -> Result<u64, PaymentError> {
        Ok(self.0.clock.fetch_add(self.0.step, Ordering::SeqCst))
    }
    fn execute(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        assert_eq!(
            invoice,
            include_str!("../../../tests/fixtures/regtest.bolt11").trim()
        );
        assert_eq!(permit.scope().payment_hash, terms().payment_hash);
        assert_eq!(permit.scope().recipient_amount, terms().amount);
        assert_eq!(permit.maximum_debit(), Msat::from_u64(50_100));
        assert_eq!(
            permit.authorization().expires_at(),
            Timestamp::from_u64(1050)
        );
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        Ok(InvoiceReceipt::new(
            PREIMAGE,
            terms().amount,
            Msat::from_u64(50_025),
        ))
    }
    fn lookup(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        Ok(InvoiceLookup::NotFound)
    }
}
fn event(contract: &Contract, sequence: u64, kind: EventKind, seed: u8) -> SignedContractEvent {
    let key = SigningKey::from_bytes(&[seed; 32]).unwrap();
    let author = AgentId::from_bytes(key.verifying_key().to_bytes().into());
    let event = ContractEvent::new(*contract.id(), sequence, author, kind);
    let bytes = satbraid_protocol::encoding::encode(
        &satbraid_contracts::encoding::event_body_to_value(&event),
    )
    .unwrap();
    let digest = satbraid_protocol::encoding::tagged_hash(b"satbraid/v0/sig/event", &bytes);
    let sig: k256::schnorr::Signature = key.sign_prehash(&digest).unwrap();
    SignedContractEvent::new(event, sig.to_bytes())
}
fn prepared(step: u64) -> (Kernel, Arc<State>, Contract, String, SignedPaymentBinding) {
    let state = Arc::new(State {
        clock: AtomicU64::new(1030),
        step,
        calls: AtomicUsize::new(0),
    });
    let adapter = InvoiceAdapter::new(
        Network::Regtest,
        terms().description_hash,
        Executor(Arc::clone(&state)),
    );
    let big = Msat::from_u64(100_000);
    let kernel = Kernel::with_invoice_rail(
        RiskLimits::new(big, big, big, big, big, big),
        Msat::from_u64(100),
        Box::new(adapter),
    );
    let c = trusted_contract();
    let invoice = invoice(Currency::Regtest, Some(50_000), false);
    let signed = nomination(&invoice, 1050);
    let time = Timestamp::from_u64(1030);
    let expiry = Timestamp::from_u64(1100);
    kernel
        .apply_event(&event(&c, 1, EventKind::Opened(c.clone()), 3), time, expiry)
        .unwrap();
    kernel
        .apply_event(
            &event(
                &c,
                2,
                EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered_digest()),
                2,
            ),
            time,
            expiry,
        )
        .unwrap();
    assert!(matches!(
        kernel.apply_event(
            &event(
                &c,
                3,
                EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
                3
            ),
            time,
            expiry
        ),
        Ok(KernelOutcome::MilestoneAccepted { .. })
    ));
    (kernel, state, c, invoice, signed)
}

#[test]
fn actual_signed_invoice_crosses_kernel_validator_and_scoped_executor() {
    let (kernel, state, c, invoice, signed) = prepared(0);
    let receipt = kernel
        .pay_invoice(
            &signed,
            &invoice,
            Timestamp::from_u64(1030),
            Timestamp::from_u64(1100),
        )
        .unwrap();
    assert_eq!(receipt.total_debit(), Msat::from_u64(50_025));
    assert_eq!(state.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        kernel
            .invoice_payment(*c.id(), MilestoneId::from_u32(0))
            .unwrap()
            .status,
        InvoicePaymentStatus::Succeeded
    );
}

#[test]
fn fresh_dispatch_time_blocks_a_permit_that_expires_during_validation() {
    let (kernel, state, c, invoice, signed) = prepared(20);
    assert!(kernel
        .pay_invoice(
            &signed,
            &invoice,
            Timestamp::from_u64(1030),
            Timestamp::from_u64(1100)
        )
        .is_err());
    assert_eq!(state.calls.load(Ordering::SeqCst), 0);
    let record = kernel
        .invoice_payment(*c.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(record.status, InvoicePaymentStatus::Uncertain);
    assert_eq!(record.reserved_amount, Msat::from_u64(50_100));
}
