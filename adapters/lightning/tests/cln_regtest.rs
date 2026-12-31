//! Live Core Lightning/Bitcoin regtest settlement. Run only with the documented environment.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use bitcoin::hashes::{sha256, Hash};
use k256::schnorr::signature::hazmat::PrehashSigner;
use k256::schnorr::SigningKey;
use lightning_invoice::Bolt11Invoice;
use satbraid_contracts::encoding::event_body_to_value;
use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent};
use satbraid_core::{InvoicePaymentStatus, Kernel, KernelOutcome};
use satbraid_lightning::{ClnRpcExecutor, InvoiceAdapter, Network};
use satbraid_payments::{PaymentBinding, SignedPaymentBinding};
use satbraid_protocol::encoding::{content_digest, encode, tagged_hash};
use satbraid_protocol::{
    AgentId, ContentDigest, Contract, Deadline, DeliverableRef, EvidenceRequirement, Milestone,
    MilestoneId, Msat,
};
use satbraid_risk::{RiskLimits, Timestamp};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A stand-in delivered-artifact digest (ADR-0047): a delivery names what it delivered. Nothing
/// below inspects it — comparing it against the agreed deliverable is verification, not delivery.
fn delivered_digest() -> satbraid_protocol::DeliverableRef {
    satbraid_protocol::DeliverableRef::new(satbraid_protocol::ContentDigest::from_bytes([7; 32]))
}

const DESCRIPTION: &str = "SatBraid live regtest settlement";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32]).unwrap()
}

fn agent(seed: u8) -> AgentId {
    AgentId::from_bytes(key(seed).verifying_key().to_bytes().into())
}

fn signed_event(
    contract: &Contract,
    sequence: u64,
    author: u8,
    kind: EventKind,
) -> SignedContractEvent {
    let event = ContractEvent::new(*contract.id(), sequence, agent(author), kind);
    let bytes = encode(&event_body_to_value(&event)).unwrap();
    let signature = key(author)
        .sign_prehash(&tagged_hash(b"satbraid/v0/sig/event", &bytes))
        .unwrap();
    SignedContractEvent::new(event, signature.to_bytes())
}

fn executor(socket: &Path) -> InvoiceAdapter<ClnRpcExecutor> {
    InvoiceAdapter::new(
        Network::Regtest,
        sha256::Hash::hash(DESCRIPTION.as_bytes()).to_byte_array(),
        ClnRpcExecutor::new(socket, Network::Regtest, Duration::from_secs(90), 30).unwrap(),
    )
}

#[test]
#[ignore = "requires funded Bitcoin/Core Lightning regtest nodes and SATBRAID_CLN_* variables"]
fn persistent_kernel_settles_real_cln_invoice_once_and_restores_success() {
    let socket = std::env::var("SATBRAID_CLN_PAYER_RPC").unwrap();
    let invoice_text = std::env::var("SATBRAID_CLN_BOLT11").unwrap();
    let invoice: Bolt11Invoice = invoice_text.parse().unwrap();
    let amount = Msat::from_u64(invoice.amount_milli_satoshis().unwrap());
    let payment_hash = invoice.payment_hash().to_byte_array();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let milestone_id = MilestoneId::from_u32(0);
    let buyer = agent(1);
    let seller = agent(2);
    let milestones = vec![Milestone::new(
        milestone_id,
        amount,
        DeliverableRef::new(ContentDigest::from_bytes([88; 32])),
        EvidenceRequirement::Deterministic,
        Deadline::Unspecified,
    )];
    let contract_id =
        satbraid_protocol::encoding::domain::derive_contract_id(&buyer, &seller, &milestones, None)
            .unwrap();
    let contract = Contract::new(contract_id, buyer, seller, milestones);
    let binding = PaymentBinding {
        contract: *contract.id(),
        contract_digest: PaymentBinding::document_digest(&contract).unwrap(),
        milestone: milestone_id,
        seller: *contract.seller(),
        amount,
        invoice_digest: content_digest(invoice_text.as_bytes()),
        payment_hash,
        expires_at: now.checked_add(600).unwrap(),
    };
    let signature = key(2)
        .sign_prehash(&binding.signing_digest().unwrap())
        .unwrap();
    let signed_binding = SignedPaymentBinding::new(binding, signature.to_bytes());
    let ceiling = amount.checked_add(Msat::from_u64(10_000)).unwrap();
    let limits = RiskLimits::new(ceiling, ceiling, ceiling, ceiling, ceiling, ceiling);
    let journal =
        std::env::temp_dir().join(format!("satbraid-live-cln-{}.journal", std::process::id()));

    let kernel = Kernel::with_persistent_invoice_rail(
        &journal,
        limits,
        Msat::from_u64(10_000),
        Box::new(executor(Path::new(&socket))),
    )
    .unwrap();
    let timestamp = Timestamp::from_u64(now);
    let authorization_expiry = Timestamp::from_u64(now.checked_add(300).unwrap());
    kernel
        .apply_event(
            &signed_event(&contract, 1, 1, EventKind::Opened(contract.clone())),
            timestamp,
            authorization_expiry,
        )
        .unwrap();
    kernel
        .apply_event(
            &signed_event(
                &contract,
                2,
                2,
                EventKind::MilestoneDelivered(milestone_id, delivered_digest()),
            ),
            timestamp,
            authorization_expiry,
        )
        .unwrap();
    assert!(matches!(
        kernel.apply_event(
            &signed_event(&contract, 3, 1, EventKind::MilestoneAccepted(milestone_id)),
            timestamp,
            authorization_expiry,
        ),
        Ok(KernelOutcome::MilestoneAccepted { .. })
    ));
    let receipt = kernel
        .pay_invoice(
            &signed_binding,
            &invoice_text,
            timestamp,
            authorization_expiry,
        )
        .unwrap();
    assert_eq!(receipt.amount_paid(), amount);
    assert!(receipt.total_debit() >= amount && receipt.total_debit() <= ceiling);
    drop(kernel);

    let recovered = Kernel::with_persistent_invoice_rail(
        &journal,
        limits,
        Msat::from_u64(10_000),
        Box::new(executor(Path::new(&socket))),
    )
    .unwrap();
    assert_eq!(
        recovered
            .invoice_payment(*contract.id(), milestone_id)
            .unwrap()
            .status,
        InvoicePaymentStatus::Succeeded
    );
    assert_eq!(
        recovered
            .reconcile_invoice_payment(*contract.id(), milestone_id)
            .unwrap(),
        InvoicePaymentStatus::Succeeded
    );
    drop(recovered);
    std::fs::remove_file(journal).unwrap();
}
