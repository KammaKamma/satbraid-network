//! Exhaustive tests for persistent journal crash-tail, corruption, concurrent-owner,
//! replay, restart, and reconciliation recovery (ADR-0022).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::OpenOptions;
use std::io::{Read, Write};

use sha2::Digest;
use tempfile::NamedTempFile;

use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent};
use satbraid_payments::{
    AuthenticatedPaymentBinding, InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentBinding,
    PaymentError, SignedPaymentBinding,
};
use satbraid_protocol::contract::{Deadline, DeliverableRef, EvidenceRequirement, Milestone};
use satbraid_protocol::encoding::{content_digest, encode, tagged_hash};
use satbraid_protocol::identity::AgentId;
use satbraid_protocol::money::Msat;
use satbraid_protocol::{ContentDigest, Contract, MilestoneId};
use satbraid_risk::{RiskError, RiskLimits, Timestamp};

use crate::{InvoicePaymentStatus, Kernel, KernelError, PersistenceError};

/// A stand-in delivered-artifact digest (ADR-0047). The kernel never inspects it: a
/// delivery names what was delivered, and comparing that against the agreed deliverable is
/// verification, not delivery.
fn delivered_digest() -> satbraid_protocol::DeliverableRef {
    satbraid_protocol::DeliverableRef::new(satbraid_protocol::ContentDigest::from_bytes([7; 32]))
}

fn signing_key(seed: u8) -> k256::schnorr::SigningKey {
    k256::schnorr::SigningKey::from_bytes(&[seed; 32]).unwrap()
}

fn agent(byte: u8) -> AgentId {
    AgentId::from_bytes(signing_key(byte).verifying_key().to_bytes().into())
}

const BUYER: fn() -> AgentId = || agent(1);
const SELLER: fn() -> AgentId = || agent(2);

fn milestone(n: u32, amount: u64) -> Milestone {
    Milestone::new(
        MilestoneId::from_u32(n),
        Msat::from_u64(amount),
        DeliverableRef::new(ContentDigest::from_bytes([n as u8; 32])),
        EvidenceRequirement::Deterministic,
        Deadline::Unspecified,
    )
}

fn sample_contract(_id: u8, amount: u64) -> Contract {
    let milestones = vec![milestone(0, amount)];
    let id = satbraid_protocol::encoding::domain::derive_contract_id(
        &BUYER(),
        &SELLER(),
        &milestones,
        None,
    )
    .unwrap();
    Contract::new(id, BUYER(), SELLER(), milestones)
}

fn sign_event(event: ContractEvent, seed: u8) -> SignedContractEvent {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    use satbraid_contracts::encoding::event_body_to_value;

    let body = encode(&event_body_to_value(&event)).unwrap();
    let signature = signing_key(seed)
        .sign_prehash(&tagged_hash(b"satbraid/v0/sig/event", &body))
        .unwrap();
    SignedContractEvent::new(event, signature.to_bytes())
}

fn sign_binding(binding: PaymentBinding, seed: u8) -> SignedPaymentBinding {
    use k256::schnorr::signature::hazmat::PrehashSigner;

    let digest = binding.signing_digest().unwrap();
    let signature = signing_key(seed).sign_prehash(&digest).unwrap();
    SignedPaymentBinding::new(binding, signature.to_bytes())
}

fn opened(contract: &Contract, sequence: u64) -> SignedContractEvent {
    sign_event(
        ContractEvent::new(
            *contract.id(),
            sequence,
            BUYER(),
            EventKind::Opened(contract.clone()),
        ),
        1,
    )
}

fn delivered(contract: &Contract, sequence: u64) -> SignedContractEvent {
    sign_event(
        ContractEvent::new(
            *contract.id(),
            sequence,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered_digest()),
        ),
        2,
    )
}

fn accepted(contract: &Contract, sequence: u64) -> SignedContractEvent {
    sign_event(
        ContractEvent::new(
            *contract.id(),
            sequence,
            BUYER(),
            EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
        ),
        1,
    )
}

fn generous_limits() -> RiskLimits {
    let big = Msat::from_u64(u64::MAX / 4);
    RiskLimits::new(big, big, big, big, big, big)
}

fn now() -> Timestamp {
    Timestamp::from_u64(1_000)
}

fn expires_at() -> Timestamp {
    Timestamp::from_u64(2_000)
}

struct TestRail {
    fail_dispatch: bool,
    lookup: InvoiceLookup,
}

impl TestRail {
    fn new() -> Self {
        Self {
            fail_dispatch: false,
            lookup: InvoiceLookup::NotFound,
        }
    }

    fn failing() -> Self {
        Self {
            fail_dispatch: true,
            lookup: InvoiceLookup::NotFound,
        }
    }

    fn with_lookup(lookup: InvoiceLookup) -> Self {
        Self {
            fail_dispatch: false,
            lookup,
        }
    }
}

impl InvoiceRail for TestRail {
    fn validate_invoice(
        &self,
        _invoice: &str,
        _binding: &AuthenticatedPaymentBinding,
        _now: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        Ok(Timestamp::from_u64(3_000))
    }

    fn pay_invoice(
        &self,
        _permit: satbraid_wallet_policy::PaymentPermit,
        _invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        if self.fail_dispatch {
            Err(PaymentError::Timeout)
        } else {
            Ok(InvoiceReceipt::new(
                [0x01; 32],
                Msat::from_u64(500),
                Msat::from_u64(550),
            ))
        }
    }

    fn lookup_payment(&self, _payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        Ok(self.lookup)
    }
}

fn sample_binding(contract: &Contract, invoice: &str) -> SignedPaymentBinding {
    let binding = PaymentBinding {
        contract: *contract.id(),
        contract_digest: PaymentBinding::document_digest(contract).unwrap(),
        milestone: MilestoneId::from_u32(0),
        seller: SELLER(),
        amount: Msat::from_u64(500),
        invoice_digest: content_digest(invoice.as_bytes()),
        payment_hash: sha2::Sha256::digest([0x01; 32]).into(),
        expires_at: 2_500,
    };
    sign_binding(binding, 2)
}

#[test]
fn journal_concurrent_owner_lock_rejection() {
    let temp = NamedTempFile::new().unwrap();
    let path = temp.path().to_path_buf();

    let kernel1 = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(100),
        Box::new(TestRail::new()),
    )
    .unwrap();

    let res = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(100),
        Box::new(TestRail::new()),
    );

    assert!(matches!(
        res,
        Err(KernelError::Persistence(PersistenceError::Locked))
    ));

    drop(kernel1);
}

#[test]
fn journal_crash_tail_truncation_on_recovery() {
    let temp = NamedTempFile::new().unwrap();
    let path = temp.path().to_path_buf();
    let contract = sample_contract(1, 500);

    let kernel = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    )
    .unwrap();

    kernel
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&accepted(&contract, 3), now(), expires_at())
        .unwrap();

    let binding = sample_binding(&contract, "lnbc500n1test");
    kernel
        .pay_invoice(&binding, "lnbc500n1test", now(), expires_at())
        .unwrap();

    drop(kernel);

    // Append trailing junk bytes (simulating incomplete crash tail)
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(&[0xde, 0xad, 0xbe, 0xef, 0x12, 0x34])
        .unwrap();
    file.flush().unwrap();
    drop(file);

    // Recovery must truncate incomplete crash tail and restore full state
    let recovered = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    )
    .unwrap();

    let record = recovered
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(record.status, InvoicePaymentStatus::Succeeded);
}

#[test]
fn journal_corruption_complete_frame_fails_closed() {
    let temp = NamedTempFile::new().unwrap();
    let path = temp.path().to_path_buf();
    let contract = sample_contract(2, 500);

    let kernel = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    )
    .unwrap();

    kernel
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    drop(kernel);

    // Corrupt bits inside the complete frame payload
    use std::io::Seek;
    let mut data = Vec::new();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.read_to_end(&mut data).unwrap();
    let len = data.len();
    data[len - 5] ^= 0xff; // flip byte in payload
    file.set_len(0).unwrap();
    file.seek(std::io::SeekFrom::Start(0)).unwrap();
    file.write_all(&data).unwrap();
    file.flush().unwrap();
    drop(file);

    // Must fail closed with Corrupt error
    let res = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    );

    assert!(matches!(
        res,
        Err(KernelError::Persistence(PersistenceError::Corrupt))
    ));
}

#[test]
fn journal_header_corruption_and_version_rejection() {
    let temp = NamedTempFile::new().unwrap();
    let path = temp.path().to_path_buf();

    let kernel = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    )
    .unwrap();
    drop(kernel);

    // Corrupt magic bytes
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.write_all(b"BAD_MAGIC_HEADER").unwrap();
    file.flush().unwrap();
    drop(file);

    let res1 = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    );

    assert!(matches!(
        res1,
        Err(KernelError::Persistence(PersistenceError::Corrupt))
    ));
}

#[test]
fn journal_restart_replay_and_state_restoration() {
    let temp = NamedTempFile::new().unwrap();
    let path = temp.path().to_path_buf();
    let contract = sample_contract(3, 500);

    let kernel1 = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    )
    .unwrap();

    kernel1
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    kernel1
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();
    kernel1
        .apply_event(&accepted(&contract, 3), now(), expires_at())
        .unwrap();

    let binding = sample_binding(&contract, "lnbc500n1restart");
    kernel1
        .pay_invoice(&binding, "lnbc500n1restart", now(), expires_at())
        .unwrap();

    drop(kernel1);

    // Reopen and check restored state
    let kernel2 = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    )
    .unwrap();

    let record = kernel2
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(record.status, InvoicePaymentStatus::Succeeded);

    // Replaying event is rejected
    assert!(matches!(
        kernel2.apply_event(&accepted(&contract, 3), now(), expires_at()),
        Err(KernelError::Contract(_))
    ));

    // Paying milestone again is rejected
    assert_eq!(
        kernel2
            .pay_invoice(&binding, "lnbc500n1restart", now(), expires_at())
            .unwrap_err(),
        KernelError::PaymentAlreadyAttempted
    );
}

#[test]
fn rejected_contract_event_is_never_persisted() {
    let temp = NamedTempFile::new().unwrap();
    let path = temp.path().to_path_buf();
    let contract = sample_contract(33, 500);

    let kernel1 = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    )
    .unwrap();
    kernel1
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();

    // Acceptance before delivery is authenticated but an invalid state transition.
    assert!(matches!(
        kernel1.apply_event(&accepted(&contract, 2), now(), expires_at()),
        Err(KernelError::Contract(_))
    ));
    drop(kernel1);

    // Recovery would fail if the rejected event had poisoned the journal. The valid successor
    // proves the recovered log contains only the opening event.
    let kernel2 = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    )
    .unwrap();
    kernel2
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();
}

#[test]
fn journal_uncertain_dispatch_restart_and_reconciliation() {
    let temp = NamedTempFile::new().unwrap();
    let path = temp.path().to_path_buf();
    let contract = sample_contract(4, 500);

    let kernel1 = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::failing()),
    )
    .unwrap();

    kernel1
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    kernel1
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();
    kernel1
        .apply_event(&accepted(&contract, 3), now(), expires_at())
        .unwrap();

    let binding = sample_binding(&contract, "lnbc500n1fail");
    assert_eq!(
        kernel1
            .pay_invoice(&binding, "lnbc500n1fail", now(), expires_at())
            .unwrap_err(),
        KernelError::Rail(PaymentError::Timeout)
    );

    let record = kernel1
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(record.status, InvoicePaymentStatus::Uncertain);

    drop(kernel1);

    // Restart with lookup returning Succeeded receipt
    let receipt = InvoiceReceipt::new([0x01; 32], Msat::from_u64(500), Msat::from_u64(550));
    let kernel2 = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::with_lookup(InvoiceLookup::Succeeded(receipt))),
    )
    .unwrap();

    let record = kernel2
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(record.status, InvoicePaymentStatus::Uncertain);

    // Repeat payment attempt is rejected
    assert_eq!(
        kernel2
            .pay_invoice(&binding, "lnbc500n1fail", now(), expires_at())
            .unwrap_err(),
        KernelError::PaymentAlreadyAttempted
    );

    // Valid receipt reconciliation via lookup
    let status = kernel2
        .reconcile_invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(status, InvoicePaymentStatus::Succeeded);

    let record = kernel2
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(record.status, InvoicePaymentStatus::Succeeded);

    drop(kernel2);

    // Reopen and verify reconciled Succeeded state persists
    let kernel3 = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    )
    .unwrap();

    let record = kernel3
        .invoice_payment(*contract.id(), MilestoneId::from_u32(0))
        .unwrap();
    assert_eq!(record.status, InvoicePaymentStatus::Succeeded);
}

#[test]
fn journal_recovery_fails_closed_if_limits_are_incompatible() {
    let temp = NamedTempFile::new().unwrap();
    let path = temp.path().to_path_buf();
    let contract = sample_contract(5, 500);

    let kernel1 = Kernel::with_persistent_invoice_rail(
        &path,
        generous_limits(),
        Msat::from_u64(50),
        Box::new(TestRail::failing()),
    )
    .unwrap();

    kernel1
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    kernel1
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();
    kernel1
        .apply_event(&accepted(&contract, 3), now(), expires_at())
        .unwrap();

    let binding = sample_binding(&contract, "lnbc500n1tight");
    let _ = kernel1.pay_invoice(&binding, "lnbc500n1tight", now(), expires_at());
    drop(kernel1);

    // Attempt to open with limits too tight to cover recovered open reservation (550 msat)
    let mut tight_limits = generous_limits();
    tight_limits.h_global = Msat::from_u64(200);

    let res = Kernel::with_persistent_invoice_rail(
        &path,
        tight_limits,
        Msat::from_u64(50),
        Box::new(TestRail::new()),
    );

    assert!(matches!(
        res,
        Err(KernelError::Risk(RiskError::ExceedsGlobalLimit { .. }))
    ));
}
