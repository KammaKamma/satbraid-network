//! A refund on the real spending path of the kernel (ADR-0064).
//!
//! The payer is the original seller. The test shows that a refund is paid once, that it uses up
//! the payer's daily limit, and that the same refund cannot be opened a second time.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use k256::schnorr::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use satbraid_contracts::encoding::event_body_to_value;
use satbraid_contracts::formation::{form_contract, NegotiationTranscript};
use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent};
use satbraid_core::{Kernel, KernelError};
use satbraid_market::refund::{check_refund, refund_offer, RefundOf};
use satbraid_payments::{
    AuthenticatedPaymentBinding, InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentBinding,
    PaymentError, SignedPaymentBinding,
};
use satbraid_protocol::encoding::{content_digest, encode, tagged_hash};
use satbraid_protocol::{
    Accept, AgentId, ContentDigest, Contract, DeliverableRef, MilestoneId, Msat, NegotiationRef,
    Offer, OfferId,
};
use satbraid_risk::{RiskError, RiskLimits, Timestamp};
use satbraid_wallet_policy::PaymentPermit;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const ORIGINAL_BUYER: u8 = 1;
const ORIGINAL_SELLER: u8 = 2;
const NOW: Timestamp = Timestamp::from_u64(1_000);
const LATER: Timestamp = Timestamp::from_u64(2_000);
const FIRST: MilestoneId = MilestoneId::from_u32(0);

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32]).unwrap()
}

fn agent(seed: u8) -> AgentId {
    AgentId::from_bytes(key(seed).verifying_key().to_bytes().into())
}

/// A wallet that always pays. The preimage is the invoice text, hashed.
struct CountingRail(Arc<AtomicUsize>);

fn preimage(invoice: &str) -> [u8; 32] {
    Sha256::digest(invoice.as_bytes()).into()
}

impl InvoiceRail for CountingRail {
    fn validate_invoice(
        &self,
        _: &str,
        _: &AuthenticatedPaymentBinding,
        _: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        Ok(Timestamp::from_u64(1_900))
    }

    fn pay_invoice(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let amount = permit.scope().recipient_amount;
        Ok(InvoiceReceipt::new(preimage(invoice), amount, amount))
    }

    fn lookup_payment(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        Ok(InvoiceLookup::NotFound)
    }
}

fn agree(offer: Offer, accepting: u8) -> Contract {
    let accept = Accept::new(NegotiationRef::Offer(offer.id()), agent(accepting));
    form_contract(&NegotiationTranscript::new(offer), &accept).unwrap()
}

fn original() -> Contract {
    let draft = |id| {
        Offer::new(
            id,
            agent(ORIGINAL_SELLER),
            "work".to_owned(),
            Msat::from_u64(4_000),
        )
    };
    let id = draft(OfferId::from_bytes([0; 32])).compute_id().unwrap();
    agree(draft(id), ORIGINAL_BUYER)
}

fn refund(amount: u64) -> Contract {
    let original = original();
    let offer = refund_offer(&original, FIRST, Msat::from_u64(amount)).unwrap();
    let stated = RefundOf::parse(offer.description()).unwrap();
    let contract = agree(offer, ORIGINAL_SELLER);
    check_refund(&original, stated, &contract).unwrap();
    contract
}

fn submit(
    kernel: &Kernel,
    contract: &Contract,
    sequence: u64,
    author: u8,
    kind: EventKind,
) -> Result<(), KernelError> {
    let event = ContractEvent::new(*contract.id(), sequence, agent(author), kind);
    let body = encode(&event_body_to_value(&event)).unwrap();
    let signature: Signature = key(author)
        .sign_prehash(&tagged_hash(b"satbraid/v0/sig/event", &body))
        .unwrap();
    kernel
        .apply_event(
            &SignedContractEvent::new(event, signature.to_bytes()),
            NOW,
            LATER,
        )
        .map(drop)
}

fn open(kernel: &Kernel, contract: &Contract) -> Result<(), KernelError> {
    submit(
        kernel,
        contract,
        1,
        ORIGINAL_SELLER,
        EventKind::Opened(contract.clone()),
    )
}

fn deliver_and_accept(kernel: &Kernel, contract: &Contract) {
    let delivered = DeliverableRef::new(ContentDigest::from_bytes([7; 32]));
    submit(
        kernel,
        contract,
        2,
        ORIGINAL_BUYER,
        EventKind::MilestoneDelivered(FIRST, delivered),
    )
    .unwrap();
    submit(
        kernel,
        contract,
        3,
        ORIGINAL_SELLER,
        EventKind::MilestoneAccepted(FIRST),
    )
    .unwrap();
}

fn pay(kernel: &Kernel, contract: &Contract, invoice: &str) -> Result<InvoiceReceipt, KernelError> {
    let body = PaymentBinding {
        contract: *contract.id(),
        contract_digest: PaymentBinding::document_digest(contract).unwrap(),
        milestone: FIRST,
        seller: *contract.seller(),
        amount: contract.milestones()[0].amount(),
        invoice_digest: content_digest(invoice.as_bytes()),
        payment_hash: Sha256::digest(preimage(invoice)).into(),
        expires_at: 2_000,
    };
    let signature: Signature = key(ORIGINAL_BUYER)
        .sign_prehash(&body.signing_digest().unwrap())
        .unwrap();
    kernel.pay_invoice(
        &SignedPaymentBinding::new(body, signature.to_bytes()),
        invoice,
        NOW,
        LATER,
    )
}

fn payer(daily: u64) -> (Kernel, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let big = Msat::from_u64(1_000_000);
    let limits = RiskLimits::new(big, big, big, big, Msat::from_u64(daily), big);
    let rail = Box::new(CountingRail(Arc::clone(&calls)));
    (Kernel::with_invoice_rail(limits, Msat::ZERO, rail), calls)
}

#[test]
fn a_refund_is_paid_once_and_uses_the_payers_daily_limit() {
    let (kernel, calls) = payer(2_000);
    let first = refund(1_500);
    open(&kernel, &first).unwrap();
    // Nothing is paid before the payer's own side has accepted.
    assert!(pay(&kernel, &first, "one").is_err());
    deliver_and_accept(&kernel, &first);
    let receipt = pay(&kernel, &first, "one").unwrap();
    assert_eq!(receipt.total_debit(), Msat::from_u64(1_500));

    // The same refund again: another invoice does not help, and neither does opening it again.
    assert_eq!(
        pay(&kernel, &first, "two"),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(refund(1_500).id(), first.id());
    assert!(open(&kernel, &refund(1_500)).is_err());

    // A different amount is a different contract. The kernel does not add refunds up; the limit
    // is what stops this one.
    let second = refund(1_000);
    open(&kernel, &second).unwrap();
    deliver_and_accept(&kernel, &second);
    assert!(matches!(
        pay(&kernel, &second, "three"),
        Err(KernelError::Risk(RiskError::ExceedsDailyLimit { .. }))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
