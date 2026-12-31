//! Live signed-approval settlement through the separate Linux host and the Breez SDK
//! (`breez-sdk-spark`), exercising `satbraid_breez::BreezExecutor`/`as_invoice_rail` as the real
//! dispatch path — the same shape `approved_cln_regtest.rs` already proves for `ClnRpcExecutor`,
//! not a separate design. This is the concrete answer to "wire `BreezExecutor` into anything that
//! dispatches real work" (`TASK.md`, ADR-0037 item 4): a running `HardenedKernel`, behind a real
//! `KernelHost` socket, paying through a real `InvoiceAdapter<Arc<BreezExecutor>>` rail.
//!
//! `#[ignore]`d, same reason `approved_cln_regtest.rs` is: needs a funded regtest wallet and,
//! specifically for Breez, a real Breez API key (`Config::api_key`) that this project neither
//! provides nor defaults (`adapters/breez/README.md`). Compiles and gates clean without those —
//! only actually *running* this test needs them.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::hashes::{sha256, Hash};
use breez_sdk_spark::Seed;
use k256::schnorr::signature::hazmat::PrehashSigner;
use k256::schnorr::SigningKey;
use lightning_invoice::Bolt11Invoice;
use satbraid_breez::{as_invoice_rail, BreezExecutor};
use satbraid_contracts::encoding::event_body_to_value;
use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent};
use satbraid_core::{
    AnchorError, HardenedKernel, HardenedKernelConfig, JournalCheckpoint, RollbackAnchor,
    TrustedTimeAnchor, TrustedTimeError, TrustedTimeSource,
};
use satbraid_kernel_host::{KernelClient, KernelHost, PaymentStatus, TransportCapability};
use satbraid_lightning::InvoiceAdapter;
use satbraid_payments::{
    AuthenticatedPaymentBinding, InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentBinding,
    PaymentError, SignedPaymentBinding,
};
use satbraid_protocol::encoding::{content_digest, encode, tagged_hash};
use satbraid_protocol::{
    AgentId, ContentDigest, Contract, Deadline, DeliverableRef, EvidenceRequirement, Milestone,
    MilestoneId, Msat,
};
use satbraid_risk::{PaymentApproval, RiskLimits, SignedPaymentApproval, Timestamp};
use satbraid_wallet_policy::PaymentPermit;

/// A stand-in delivered-artifact digest (ADR-0047): a delivery names what it delivered. Nothing
/// below inspects it — comparing it against the agreed deliverable is verification, not delivery.
fn delivered_digest() -> satbraid_protocol::DeliverableRef {
    satbraid_protocol::DeliverableRef::new(satbraid_protocol::ContentDigest::from_bytes([7; 32]))
}

const DESCRIPTION: &str = "SatBraid live approved host settlement";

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
    let body = encode(&event_body_to_value(&event)).unwrap();
    let signature = key(author)
        .sign_prehash(&tagged_hash(b"satbraid/v0/sig/event", &body))
        .unwrap();
    SignedContractEvent::new(event, signature.to_bytes())
}

#[derive(Default)]
struct JournalAnchorState(Option<JournalCheckpoint>);

struct MemoryJournalAnchor(Arc<Mutex<JournalAnchorState>>);

impl RollbackAnchor for MemoryJournalAnchor {
    fn load(&mut self) -> Result<Option<JournalCheckpoint>, AnchorError> {
        Ok(self.0.lock().unwrap().0)
    }

    fn compare_and_advance(
        &mut self,
        expected: Option<JournalCheckpoint>,
        next: JournalCheckpoint,
    ) -> Result<(), AnchorError> {
        let mut state = self.0.lock().unwrap();
        if state.0 != expected {
            return Err(AnchorError::Conflict);
        }
        state.0 = Some(next);
        Ok(())
    }
}

#[derive(Default)]
struct TimeAnchorState(Option<u64>);

struct MemoryTimeAnchor(Arc<Mutex<TimeAnchorState>>);

impl TrustedTimeAnchor for MemoryTimeAnchor {
    fn load(&mut self) -> Result<Option<u64>, TrustedTimeError> {
        Ok(self.0.lock().unwrap().0)
    }

    fn compare_and_advance(
        &mut self,
        expected: Option<u64>,
        next: u64,
    ) -> Result<(), TrustedTimeError> {
        let mut state = self.0.lock().unwrap();
        if state.0 != expected {
            return Err(TrustedTimeError::AnchorConflict);
        }
        state.0 = Some(next);
        Ok(())
    }
}

struct SystemTimeSource;

impl TrustedTimeSource for SystemTimeSource {
    fn unix_seconds(&mut self) -> Result<u64, TrustedTimeError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(|_| TrustedTimeError::SourceUnavailable)
    }
}

struct CountingRail {
    inner: InvoiceAdapter<Arc<BreezExecutor>>,
    dispatches: Arc<AtomicUsize>,
}

impl InvoiceRail for CountingRail {
    fn validate_invoice(
        &self,
        invoice: &str,
        binding: &AuthenticatedPaymentBinding,
        now: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        self.inner.validate_invoice(invoice, binding, now)
    }

    fn pay_invoice(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        self.dispatches.fetch_add(1, Ordering::SeqCst);
        self.inner.pay_invoice(permit, invoice)
    }

    fn lookup_payment(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        self.inner.lookup_payment(payment_hash)
    }
}

#[allow(clippy::too_many_arguments)]
fn make_kernel(
    journal: &Path,
    mnemonic: &str,
    api_key: &str,
    working_dir: &str,
    limits: RiskLimits,
    journal_anchor: Arc<Mutex<JournalAnchorState>>,
    time_anchor: Arc<Mutex<TimeAnchorState>>,
    dispatches: Arc<AtomicUsize>,
) -> Result<HardenedKernel, satbraid_core::KernelError> {
    let seed = Seed::Mnemonic {
        mnemonic: mnemonic.to_owned(),
        passphrase: None,
    };
    let executor = Arc::new(
        BreezExecutor::connect(seed, api_key.to_owned(), working_dir.to_owned())
            .expect("BreezExecutor::connect"),
    );
    let adapter = as_invoice_rail(
        sha256::Hash::hash(DESCRIPTION.as_bytes()).to_byte_array(),
        executor,
    );
    HardenedKernel::open(
        journal,
        Box::new(MemoryJournalAnchor(journal_anchor)),
        Box::new(SystemTimeSource),
        Box::new(MemoryTimeAnchor(time_anchor)),
        HardenedKernelConfig::new(300, limits, Msat::from_u64(10_000))
            .with_human_approver(agent(7)),
        Box::new(CountingRail {
            inner: adapter,
            dispatches,
        }),
    )
}

#[test]
#[ignore = "requires a funded Breez SDK regtest wallet, a Breez API key, and \
            SATBRAID_BREEZ_* variables (mnemonic, api key, working dir, a real BOLT11 invoice)"]
fn signed_approval_settles_once_through_separate_host_and_breez_sdk() {
    let mnemonic = std::env::var("SATBRAID_BREEZ_MNEMONIC").unwrap();
    let api_key = std::env::var("SATBRAID_BREEZ_API_KEY").unwrap();
    let invoice_text = std::env::var("SATBRAID_BREEZ_BOLT11").unwrap();
    let invoice: Bolt11Invoice = invoice_text.parse().unwrap();
    let amount = Msat::from_u64(invoice.amount_milli_satoshis().unwrap());
    let payment_hash = invoice.payment_hash().to_byte_array();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let milestone = MilestoneId::from_u32(0);
    let buyer = agent(1);
    let seller = agent(2);
    let milestones = vec![Milestone::new(
        milestone,
        amount,
        DeliverableRef::new(ContentDigest::from_bytes([89; 32])),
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
        milestone,
        seller: *contract.seller(),
        amount,
        invoice_digest: content_digest(invoice_text.as_bytes()),
        payment_hash,
        expires_at: now.checked_add(600).unwrap(),
    };
    let binding_signature = key(2)
        .sign_prehash(&binding.signing_digest().unwrap())
        .unwrap();
    let signed_binding = SignedPaymentBinding::new(binding, binding_signature.to_bytes());
    let maximum_debit = amount.checked_add(Msat::from_u64(10_000)).unwrap();
    let approval = PaymentApproval {
        contract: binding.contract,
        counterparty: binding.seller,
        milestone,
        invoice_digest: binding.invoice_digest,
        payment_hash,
        recipient_amount: amount,
        maximum_debit,
        expires_at: now.checked_add(300).unwrap(),
        nonce: [73; 32],
    };
    let approval_signature = key(7)
        .sign_prehash(&approval.signing_digest().unwrap())
        .unwrap();
    let signed_approval = SignedPaymentApproval::new(approval, approval_signature.to_bytes());
    let threshold = Msat::from_u64(amount.to_u64().saturating_sub(1));
    let limits = RiskLimits::new(
        maximum_debit,
        maximum_debit,
        maximum_debit,
        maximum_debit,
        maximum_debit,
        threshold,
    );

    let state_dir = std::env::temp_dir().join(format!(
        "satbraid-approved-breez-host-{}",
        std::process::id()
    ));
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let wallet_dir = state_dir.join("wallet");
    std::fs::create_dir(&wallet_dir).unwrap();
    std::fs::set_permissions(&wallet_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let wallet_dir_str = wallet_dir.to_str().unwrap().to_owned();
    let journal_anchor = Arc::new(Mutex::new(JournalAnchorState::default()));
    let time_anchor = Arc::new(Mutex::new(TimeAnchorState::default()));
    let dispatches = Arc::new(AtomicUsize::new(0));
    let capability = TransportCapability::from_bytes([74; 32]).unwrap();
    let uid = nix::unistd::Uid::effective().as_raw();
    let mut host = KernelHost::bind(&state_dir, capability, uid, None, |journal| {
        make_kernel(
            journal,
            &mnemonic,
            &api_key,
            &wallet_dir_str,
            limits,
            Arc::clone(&journal_anchor),
            Arc::clone(&time_anchor),
            Arc::clone(&dispatches),
        )
    })
    .unwrap();
    let socket = state_dir.join("kernel.sock");
    let server = std::thread::spawn(move || {
        for _ in 0..6 {
            host.serve_once().unwrap();
        }
    });
    let client = KernelClient::new(&socket, capability);
    client
        .apply_event(&signed_event(
            &contract,
            1,
            1,
            EventKind::Opened(contract.clone()),
        ))
        .unwrap();
    client
        .apply_event(&signed_event(
            &contract,
            2,
            2,
            EventKind::MilestoneDelivered(milestone, delivered_digest()),
        ))
        .unwrap();
    client
        .apply_event(&signed_event(
            &contract,
            3,
            1,
            EventKind::MilestoneAccepted(milestone),
        ))
        .unwrap();
    assert!(client.pay_invoice(&signed_binding, &invoice_text).is_err());
    assert_eq!(
        client
            .pay_invoice_with_approval(&signed_binding, &invoice_text, &signed_approval)
            .unwrap(),
        PaymentStatus::Succeeded
    );
    assert!(client
        .pay_invoice_with_approval(&signed_binding, &invoice_text, &signed_approval)
        .is_err());
    server.join().unwrap();
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);

    let mut recovered = KernelHost::bind(&state_dir, capability, uid, None, |journal| {
        make_kernel(
            journal,
            &mnemonic,
            &api_key,
            &wallet_dir_str,
            limits,
            Arc::clone(&journal_anchor),
            Arc::clone(&time_anchor),
            Arc::clone(&dispatches),
        )
    })
    .unwrap();
    let server = std::thread::spawn(move || recovered.serve_once().unwrap());
    let client = KernelClient::new(state_dir.join("kernel.sock"), capability);
    assert_eq!(
        client.payment_status(*contract.id(), milestone).unwrap(),
        PaymentStatus::Succeeded
    );
    server.join().unwrap();
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(state_dir).unwrap();
}
