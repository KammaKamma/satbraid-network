//! Live seller settlement through the separate Linux host and Core Lightning.
//!
//! The seller-side counterpart to `approved_cln_regtest`: work is admitted against a fixed
//! budget, the budget stays shut under silence, and only a real regtest settlement —
//! observed via node lookup, preimage-verified against the journaled binding — reopens it.
//! Restart preserves outstanding work. See ADR-0036.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::hashes::{sha256, Hash};
use k256::schnorr::signature::hazmat::PrehashSigner;
use k256::schnorr::SigningKey;
use lightning_invoice::Bolt11Invoice;
use satbraid_contracts::encoding::event_body_to_value;
use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent};
use satbraid_core::{
    AnchorError, HardenedKernel, HardenedKernelConfig, JournalCheckpoint, RollbackAnchor,
    TrustedTimeAnchor, TrustedTimeError, TrustedTimeSource,
};
use satbraid_kernel_host::{
    KernelClient, KernelHost, PaymentStatus, SellerLedger, SettlementBinding, TransportCapability,
};
use satbraid_lightning::{ClnRpcExecutor, InvoiceAdapter, Network};
use satbraid_payments::{
    AuthenticatedPaymentBinding, InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentBinding,
    PaymentError, SignedPaymentBinding,
};
use satbraid_protocol::encoding::{content_digest, encode, tagged_hash};
use satbraid_protocol::{
    AgentId, ContentDigest, Contract, Deadline, DeliverableRef, EvidenceRequirement, Milestone,
    MilestoneId, Msat,
};
use satbraid_risk::seller::{SellerLimits, WorkCost};
use satbraid_risk::{PaymentApproval, RiskLimits, SignedPaymentApproval, Timestamp};
use satbraid_wallet_policy::PaymentPermit;

/// A stand-in delivered-artifact digest (ADR-0047): a delivery names what it delivered. Nothing
/// below inspects it — comparing it against the agreed deliverable is verification, not delivery.
fn delivered_digest() -> satbraid_protocol::DeliverableRef {
    satbraid_protocol::DeliverableRef::new(satbraid_protocol::ContentDigest::from_bytes([7; 32]))
}

const DESCRIPTION: &str = "SatBraid live seller settlement";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32]).unwrap()
}

fn agent(seed: u8) -> AgentId {
    AgentId::from_bytes(key(seed).verifying_key().to_bytes().into())
}

fn cost(v: u64) -> WorkCost {
    WorkCost::from_msat(Msat::from_u64(v))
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
    inner: InvoiceAdapter<ClnRpcExecutor>,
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

fn make_kernel(
    journal: &Path,
    payer_rpc: &Path,
    limits: RiskLimits,
    journal_anchor: Arc<Mutex<JournalAnchorState>>,
    time_anchor: Arc<Mutex<TimeAnchorState>>,
    dispatches: Arc<AtomicUsize>,
) -> Result<HardenedKernel, satbraid_core::KernelError> {
    let adapter = InvoiceAdapter::new(
        Network::Regtest,
        sha256::Hash::hash(DESCRIPTION.as_bytes()).to_byte_array(),
        ClnRpcExecutor::new(payer_rpc, Network::Regtest, Duration::from_secs(90), 30).unwrap(),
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
#[ignore = "requires funded Bitcoin/Core Lightning regtest nodes and SATBRAID_CLN_* variables"]
fn seller_budget_holds_under_silence_and_opens_only_on_real_settlement() {
    let payer_rpc = std::env::var("SATBRAID_CLN_PAYER_RPC").unwrap();
    let invoice_text = std::env::var("SATBRAID_CLN_BOLT11").unwrap();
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
        DeliverableRef::new(ContentDigest::from_bytes([82; 32])),
        EvidenceRequirement::Deterministic,
        Deadline::Unspecified,
    )];
    let contract_id =
        satbraid_protocol::encoding::domain::derive_contract_id(&buyer, &seller, &milestones, None)
            .unwrap();
    let contract = Contract::new(contract_id, buyer, seller, milestones);

    // The seller's own cost estimate is independent of the invoice price by construction.
    let unit_cost = cost(700);
    let seller_limits = SellerLimits::new(unit_cost, unit_cost, unit_cost);
    let seller_dir =
        std::env::temp_dir().join(format!("satbraid-seller-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&seller_dir);
    std::fs::create_dir(&seller_dir).unwrap();
    let (seller, _) = SellerLedger::open(&seller_dir, seller_limits).unwrap();

    seller
        .begin_work(
            *contract.id(),
            agent(1),
            unit_cost,
            SettlementBinding {
                payment_hash,
                amount,
            },
        )
        .unwrap();
    // Budget exhausted and no settlement in sight: further work is refused.
    assert!(seller
        .begin_work(
            *contract.id(),
            agent(1),
            unit_cost,
            SettlementBinding {
                payment_hash: [5u8; 32],
                amount,
            },
        )
        .is_err());
    // A forged settlement note — right shape, wrong preimage — releases nothing.
    let forged = InvoiceReceipt::new([0xFFu8; 32], amount, amount);
    assert!(seller
        .note_settlement_observed(payment_hash, &forged)
        .is_err());

    // The real payment runs through the separate host, exactly like production.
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

    let state_dir =
        std::env::temp_dir().join(format!("satbraid-seller-pay-host-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let journal_anchor = Arc::new(Mutex::new(JournalAnchorState::default()));
    let time_anchor = Arc::new(Mutex::new(TimeAnchorState::default()));
    let dispatches = Arc::new(AtomicUsize::new(0));
    let capability = TransportCapability::from_bytes([74; 32]).unwrap();
    let uid = nix::unistd::Uid::effective().as_raw();
    let mut host = KernelHost::bind(&state_dir, capability, uid, None, |journal| {
        make_kernel(
            journal,
            Path::new(&payer_rpc),
            limits,
            Arc::clone(&journal_anchor),
            Arc::clone(&time_anchor),
            Arc::clone(&dispatches),
        )
    })
    .unwrap();
    let socket = state_dir.join("kernel.sock");
    let server = std::thread::spawn(move || {
        for _ in 0..5 {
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
    assert_eq!(
        client
            .pay_invoice_with_approval(&signed_binding, &invoice_text, &signed_approval)
            .unwrap(),
        PaymentStatus::Succeeded
    );
    assert_eq!(
        client.payment_status(*contract.id(), milestone).unwrap(),
        PaymentStatus::Succeeded
    );
    server.join().unwrap();
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);

    // Settlement evidence comes from the node's own lookup — the real preimage of the
    // real payment — and only that reopens the seller budget.
    let observer = InvoiceAdapter::new(
        Network::Regtest,
        sha256::Hash::hash(DESCRIPTION.as_bytes()).to_byte_array(),
        ClnRpcExecutor::new(
            Path::new(&payer_rpc),
            Network::Regtest,
            Duration::from_secs(90),
            30,
        )
        .unwrap(),
    );
    let lookup = observer.lookup_payment(payment_hash).unwrap();
    assert!(
        matches!(lookup, InvoiceLookup::Succeeded(_)),
        "the real payment must be observable"
    );
    let InvoiceLookup::Succeeded(receipt) = lookup else {
        return;
    };
    let released = seller
        .note_settlement_observed(payment_hash, &receipt)
        .unwrap();
    assert_eq!(released.to_msat().to_u64(), 700);
    seller
        .begin_work(
            *contract.id(),
            agent(1),
            unit_cost,
            SettlementBinding {
                payment_hash: [5u8; 32],
                amount,
            },
        )
        .unwrap();

    // Restart: the unsettled second unit is still outstanding and still binds the budget.
    drop(seller);
    let (reopened, report) = SellerLedger::open(&seller_dir, seller_limits).unwrap();
    assert_eq!(report.outstanding, 1);
    assert!(reopened
        .begin_work(
            *contract.id(),
            agent(1),
            unit_cost,
            SettlementBinding {
                payment_hash: [6u8; 32],
                amount,
            },
        )
        .is_err());
    // And the released first unit stays released — no double release after restart.
    assert!(reopened
        .note_settlement_observed(payment_hash, &receipt)
        .is_err());

    std::fs::remove_dir_all(&seller_dir).unwrap();
    std::fs::remove_dir_all(state_dir).unwrap();
}
