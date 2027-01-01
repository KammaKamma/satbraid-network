//! End-to-end tests for `Kernel`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod budget_tests;
mod dual_rail_tests;
mod invoice_tests;
mod journal_tests;
mod spark_tests;

use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent, TransitionError};
use satbraid_payments::{MockPaymentRail, PaymentError, RailOutcome};
use satbraid_protocol::Verdict;
use satbraid_protocol::{
    contract::{Deadline, DeliverableRef, EvidenceRequirement, Milestone},
    identity::AgentId,
    money::Msat,
    ContentDigest, Contract, ContractId, MilestoneId,
};
use satbraid_risk::{RiskError, RiskLimits, Timestamp};

use crate::{Kernel, KernelError, KernelOutcome};

/// A stand-in delivered-artifact digest (ADR-0047). The kernel never inspects it: a
/// delivery names what was delivered, and comparing that against the agreed deliverable is
/// verification, not delivery.
fn delivered_digest() -> satbraid_protocol::DeliverableRef {
    satbraid_protocol::DeliverableRef::new(satbraid_protocol::ContentDigest::from_bytes([7; 32]))
}

fn agent(byte: u8) -> AgentId {
    AgentId::from_bytes(signing_key(byte).verifying_key().to_bytes().into())
}

fn contract_id(byte: u8) -> ContractId {
    ContractId::from_bytes([byte; 32])
}

const BUYER: fn() -> AgentId = || agent(1);
const SELLER: fn() -> AgentId = || agent(2);
const VERIFIER: fn() -> AgentId = || agent(3);

/// `distinguisher` folds into the deliverable digest so callers passing different values (as the
/// old fixed, arbitrary contract id used to let them do) still get distinct, self-certifying
/// contracts rather than colliding on the same id.
fn milestone(distinguisher: u8, amount: u64) -> Milestone {
    Milestone::new(
        MilestoneId::from_u32(0),
        Msat::from_u64(amount),
        DeliverableRef::new(ContentDigest::from_bytes([distinguisher; 32])),
        EvidenceRequirement::Deterministic,
        Deadline::Unspecified,
    )
}

fn sample_contract(distinguisher: u8, amount: u64) -> Contract {
    let milestones = vec![milestone(distinguisher, amount)];
    let id = satbraid_protocol::encoding::domain::derive_contract_id(
        &BUYER(),
        &SELLER(),
        &milestones,
        None,
    )
    .unwrap();
    Contract::new(id, BUYER(), SELLER(), milestones)
}

fn sample_contract_with_verifier(distinguisher: u8, amount: u64) -> Contract {
    let milestones = vec![milestone(distinguisher, amount)];
    let verifier = VERIFIER();
    let id = satbraid_protocol::encoding::domain::derive_contract_id(
        &BUYER(),
        &SELLER(),
        &milestones,
        Some(&verifier),
    )
    .unwrap();
    Contract::with_verifier(id, BUYER(), SELLER(), milestones, verifier)
}

fn signing_key(seed: u8) -> k256::schnorr::SigningKey {
    k256::schnorr::SigningKey::from_bytes(&[seed; 32]).unwrap()
}

fn sign_with_tag(event: ContractEvent, seed: u8, tag: &[u8]) -> SignedContractEvent {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    use satbraid_contracts::encoding::event_body_to_value;
    use satbraid_protocol::encoding::{encode, tagged_hash};
    let body = encode(&event_body_to_value(&event)).unwrap();
    let signature = signing_key(seed)
        .sign_prehash(&tagged_hash(tag, &body))
        .unwrap();
    SignedContractEvent::new(event, signature.to_bytes())
}

fn sign(event: ContractEvent, seed: u8) -> SignedContractEvent {
    sign_with_tag(event, seed, b"satbraid/v0/sig/event")
}

fn opened(contract: &Contract, sequence: u64) -> SignedContractEvent {
    sign(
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
    sign(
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
    sign(
        ContractEvent::new(
            *contract.id(),
            sequence,
            BUYER(),
            EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
        ),
        1,
    )
}

fn verified(contract: &Contract, sequence: u64, verdict: Verdict) -> SignedContractEvent {
    sign(
        ContractEvent::new(
            *contract.id(),
            sequence,
            VERIFIER(),
            EventKind::MilestoneVerified(MilestoneId::from_u32(0), verdict),
        ),
        3,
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

#[test]
fn end_to_end_delivering_and_accepting_a_milestone_pays_it() {
    let contract = sample_contract(1, 500);
    let rail = MockPaymentRail::new();
    let kernel = Kernel::new(generous_limits(), Box::new(rail));

    kernel
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .expect("opening succeeds and updates the contract only");
    kernel
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .expect("delivery succeeds and updates the contract only");

    let outcome = kernel
        .apply_event(&accepted(&contract, 3), now(), expires_at())
        .expect("acceptance should reserve, authorize and pay");

    let KernelOutcome::MilestonePaid {
        authorization,
        receipt,
    } = outcome
    else {
        unreachable!("acceptance must trigger payment");
    };
    assert_eq!(authorization.amount(), Msat::from_u64(500));
    assert_eq!(authorization.recipient(), &SELLER());
    assert_eq!(receipt.amount_paid(), Msat::from_u64(500));
}

#[test]
fn a_rejected_contract_transition_never_reaches_risk_or_the_rail() {
    let contract = sample_contract(2, 500);
    let rail = MockPaymentRail::new();
    // Script exactly one failure. If the illegal attempt below reached the rail, it would
    // consume this — leaving the later, legitimate accept to succeed and proving the illegal
    // attempt never got this far.
    rail.queue_outcome(RailOutcome::Failure(PaymentError::RouteNotFound));
    let kernel = Kernel::new(generous_limits(), Box::new(rail));

    kernel
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();

    // Accepting before delivery is illegal.
    let result = kernel.apply_event(&accepted(&contract, 2), now(), expires_at());
    assert_eq!(
        result.unwrap_err(),
        KernelError::Contract(TransitionError::IllegalMilestoneState {
            milestone: MilestoneId::from_u32(0),
            actual: satbraid_contracts::MilestoneState::Pending,
        })
    );

    // The legitimate path now consumes the still-queued scripted failure, proving the illegal
    // attempt above never reached the rail.
    kernel
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();
    let outcome = kernel.apply_event(&accepted(&contract, 3), now(), expires_at());
    assert_eq!(
        outcome.unwrap_err(),
        KernelError::Rail(PaymentError::RouteNotFound)
    );
}

#[test]
fn a_risk_limit_rejection_never_reaches_wallet_policy_or_the_rail() {
    let contract = sample_contract(3, 500);
    let mut limits = generous_limits();
    limits.h_global = Msat::from_u64(499); // one msat short of the milestone amount
    let rail = MockPaymentRail::new();
    // If the risk rejection didn't stop the flow, this failure would be consumed and the error
    // variant returned would be `Rail`, not `Risk`.
    rail.queue_outcome(RailOutcome::Failure(PaymentError::RouteNotFound));
    let kernel = Kernel::new(limits, Box::new(rail));

    kernel
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();

    let result = kernel.apply_event(&accepted(&contract, 3), now(), expires_at());
    assert_eq!(
        result.unwrap_err(),
        KernelError::Risk(RiskError::ExceedsGlobalLimit {
            projected: Msat::from_u64(500),
            limit: Msat::from_u64(499),
        })
    );
}

#[test]
fn a_scripted_rail_failure_surfaces_as_a_typed_kernel_error() {
    let contract = sample_contract(4, 500);
    let rail = MockPaymentRail::new();
    rail.queue_outcome(RailOutcome::Failure(PaymentError::Timeout));
    let kernel = Kernel::new(generous_limits(), Box::new(rail));

    kernel
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();

    let result = kernel.apply_event(&accepted(&contract, 3), now(), expires_at());
    assert_eq!(
        result.unwrap_err(),
        KernelError::Rail(PaymentError::Timeout)
    );
}

#[test]
fn an_independent_verifiers_pass_verdict_also_triggers_payment() {
    // ADR-0011: MilestoneVerified(id, Verdict::Pass) reaches the same Accepted state
    // MilestoneAccepted does, so Kernel must trigger the same payment path for it.
    let contract = sample_contract_with_verifier(5, 500);
    let rail = MockPaymentRail::new();
    let kernel = Kernel::new(generous_limits(), Box::new(rail));

    kernel
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();

    let outcome = kernel
        .apply_event(&verified(&contract, 3, Verdict::Pass), now(), expires_at())
        .expect("a Pass verdict from the configured verifier should trigger payment");

    let KernelOutcome::MilestonePaid {
        authorization,
        receipt,
    } = outcome
    else {
        unreachable!("a Pass verdict must trigger payment, not just update the contract");
    };
    assert_eq!(authorization.amount(), Msat::from_u64(500));
    assert_eq!(receipt.amount_paid(), Msat::from_u64(500));
}

#[test]
fn a_complaint_and_a_second_delivery_pay_exactly_once_and_only_when_the_buyer_accepts() {
    let contract = sample_contract_with_verifier(7, 500);
    let kernel = Kernel::new(generous_limits(), Box::new(MockPaymentRail::new()));
    let disputed = sign(
        ContractEvent::new(
            *contract.id(),
            3,
            BUYER(),
            EventKind::MilestoneDisputed(MilestoneId::from_u32(0)),
        ),
        1,
    );
    for event in [
        opened(&contract, 1),
        delivered(&contract, 2),
        disputed,
        delivered(&contract, 4),
    ] {
        assert!(matches!(
            kernel.apply_event(&event, now(), expires_at()),
            Ok(KernelOutcome::ContractUpdated)
        ));
    }

    // The verifier cannot pay over the buyer's complaint.
    assert_eq!(
        kernel
            .apply_event(&verified(&contract, 5, Verdict::Pass), now(), expires_at())
            .unwrap_err(),
        KernelError::Contract(TransitionError::OnlyBuyerAcceptsAfterDispute(
            MilestoneId::from_u32(0)
        ))
    );
    assert!(matches!(
        kernel.apply_event(&accepted(&contract, 5), now(), expires_at()),
        Ok(KernelOutcome::MilestonePaid { .. })
    ));
    // Nothing pays it a second time.
    for event in [accepted(&contract, 6), delivered(&contract, 6)] {
        assert!(matches!(
            kernel.apply_event(&event, now(), expires_at()),
            Err(KernelError::Contract(
                TransitionError::IllegalMilestoneState { .. }
            ))
        ));
    }
}

#[test]
fn a_fail_or_unknown_verdict_never_reaches_the_rail() {
    // The contract-level rejection (VerdictDoesNotPermitAutomaticSettlement) happens inside
    // `apply`, before Kernel ever computes `accepted_milestone` — so no reservation, no
    // authorization, and no rail call should occur. Prove it the same way the contract-rejection
    // test does: a scripted rail failure survives untouched.
    for verdict in [Verdict::Fail, Verdict::Unknown] {
        let contract = sample_contract_with_verifier(6, 500);
        let rail = MockPaymentRail::new();
        rail.queue_outcome(RailOutcome::Failure(PaymentError::RouteNotFound));
        let kernel = Kernel::new(generous_limits(), Box::new(rail));

        kernel
            .apply_event(&opened(&contract, 1), now(), expires_at())
            .unwrap();
        kernel
            .apply_event(&delivered(&contract, 2), now(), expires_at())
            .unwrap();

        let result = kernel.apply_event(&verified(&contract, 3, verdict), now(), expires_at());
        assert!(
            matches!(result, Err(KernelError::Contract(_))),
            "verdict {verdict:?} must be rejected at the contract stage, got {result:?}"
        );

        // The scripted rail failure is still queued — proving the rail was never called — because
        // a subsequent legitimate accept now consumes it.
        let outcome = kernel.apply_event(&accepted(&contract, 4), now(), expires_at());
        assert_eq!(
            outcome.unwrap_err(),
            KernelError::Rail(PaymentError::RouteNotFound),
            "verdict {verdict:?}'s rejected attempt must not have consumed the rail's scripted outcome"
        );
    }
}

#[test]
fn every_event_kind_requires_authentication_before_transition_validation() {
    let contract = sample_contract_with_verifier(20, 500);
    let kernel = Kernel::new(generous_limits(), Box::new(MockPaymentRail::new()));
    let milestone = MilestoneId::from_u32(0);
    let kinds = [
        EventKind::Opened(contract.clone()),
        EventKind::MilestoneDelivered(milestone, delivered_digest()),
        EventKind::MilestoneAccepted(milestone),
        EventKind::MilestoneDisputed(milestone),
        EventKind::MilestoneVerified(milestone, Verdict::Pass),
        EventKind::MilestoneTimedOut(milestone),
        EventKind::Cancelled,
    ];
    for kind in kinds {
        // Genuine signature from the wrong key, not merely malformed bytes.
        let forged = sign(ContractEvent::new(*contract.id(), 1, BUYER(), kind), 2);
        assert_eq!(
            kernel
                .apply_event(&forged, now(), expires_at())
                .unwrap_err(),
            KernelError::Authentication(satbraid_contracts::AuthenticationError::InvalidSignature)
        );
    }
    // None of the rejected openings/cancellations consumed sequence or changed contract state.
    assert!(matches!(
        kernel.apply_event(&opened(&contract, 1), now(), expires_at()),
        Ok(KernelOutcome::ContractUpdated)
    ));
}

#[test]
fn malformed_and_forged_acceptance_leave_risk_and_rail_untouched() {
    let contract = sample_contract(21, 500);
    let rail = MockPaymentRail::new();
    rail.queue_outcome(RailOutcome::Failure(PaymentError::RouteNotFound));
    let limit = Msat::from_u64(500);
    let kernel = Kernel::new(
        RiskLimits::new(limit, limit, limit, limit, limit, limit),
        Box::new(rail),
    );
    kernel
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();
    let valid = accepted(&contract, 3);
    let malformed_signature = SignedContractEvent::new(valid.event().clone(), [0xff; 64]);
    let malformed_author = SignedContractEvent::new(
        ContractEvent::new(
            *contract.id(),
            3,
            AgentId::from_bytes([0xff; 32]),
            valid.event().kind().clone(),
        ),
        *valid.signature(),
    );
    let forged = sign(valid.event().clone(), 2);
    for bad in [malformed_signature, malformed_author, forged] {
        assert!(matches!(
            kernel.apply_event(&bad, now(), expires_at()),
            Err(KernelError::Authentication(_))
        ));
    }
    // Full capacity and the scripted rail error both survive all authentication failures.
    assert_eq!(
        kernel.apply_event(&valid, now(), expires_at()).unwrap_err(),
        KernelError::Rail(PaymentError::RouteNotFound)
    );
}

#[test]
fn signature_cannot_be_reused_after_changing_any_event_body_field() {
    let contract = sample_contract(22, 500);
    let kernel = Kernel::new(generous_limits(), Box::new(MockPaymentRail::new()));
    let valid = opened(&contract, 1);
    let e = valid.event();
    let mutated = [
        ContractEvent::new(contract_id(23), e.sequence(), *e.author(), e.kind().clone()),
        ContractEvent::new(e.contract(), 2, *e.author(), e.kind().clone()),
        ContractEvent::new(e.contract(), e.sequence(), SELLER(), e.kind().clone()),
        ContractEvent::new(
            e.contract(),
            e.sequence(),
            *e.author(),
            EventKind::Cancelled,
        ),
        ContractEvent::new(
            e.contract(),
            e.sequence(),
            *e.author(),
            EventKind::Opened(sample_contract(22, 501)),
        ),
    ];
    for changed in mutated {
        let signed = SignedContractEvent::new(changed, *valid.signature());
        assert!(matches!(
            kernel.apply_event(&signed, now(), expires_at()),
            Err(KernelError::Authentication(_))
        ));
    }
    assert!(matches!(
        kernel.apply_event(&valid, now(), expires_at()),
        Ok(KernelOutcome::ContractUpdated)
    ));
}

#[test]
fn contract_signature_domain_cannot_authorize_an_event() {
    let contract = sample_contract(24, 500);
    let kernel = Kernel::new(generous_limits(), Box::new(MockPaymentRail::new()));
    let valid = opened(&contract, 1);
    let wrong_domain = sign_with_tag(valid.event().clone(), 1, b"satbraid/v0/sig/contract");
    assert!(matches!(
        kernel.apply_event(&wrong_domain, now(), expires_at()),
        Err(KernelError::Authentication(_))
    ));
    kernel.apply_event(&valid, now(), expires_at()).unwrap();
}

#[test]
fn genuine_wrong_role_signature_does_not_bypass_contract_rules() {
    let contract = sample_contract(25, 500);
    let kernel = Kernel::new(generous_limits(), Box::new(MockPaymentRail::new()));
    kernel
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();
    let seller_accepts = sign(
        ContractEvent::new(
            *contract.id(),
            3,
            SELLER(),
            EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
        ),
        2,
    );
    assert!(matches!(
        kernel.apply_event(&seller_accepts, now(), expires_at()),
        Err(KernelError::Contract(_))
    ));
    assert!(matches!(
        kernel.apply_event(&accepted(&contract, 3), now(), expires_at()),
        Ok(KernelOutcome::MilestonePaid { .. })
    ));
}

#[test]
fn concurrent_replay_of_genuine_signature_pays_at_most_once() {
    use std::sync::{Arc, Barrier};
    let contract = sample_contract(26, 500);
    let kernel = Arc::new(Kernel::new(
        generous_limits(),
        Box::new(MockPaymentRail::new()),
    ));
    kernel
        .apply_event(&opened(&contract, 1), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&delivered(&contract, 2), now(), expires_at())
        .unwrap();
    let event = accepted(&contract, 3);
    let barrier = Arc::new(Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let kernel = Arc::clone(&kernel);
            let start = Arc::clone(&barrier);
            let event = event.clone();
            std::thread::spawn(move || {
                start.wait();
                kernel.apply_event(&event, now(), expires_at())
            })
        })
        .collect();
    let outcomes: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(
        outcomes
            .iter()
            .filter(|r| matches!(r, Ok(KernelOutcome::MilestonePaid { .. })))
            .count(),
        1
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|r| matches!(r, Err(KernelError::Contract(_))))
            .count(),
        7
    );
}

#[test]
fn refused_issuance_releases_capacity_without_calling_rail_or_enabling_replay() {
    for expired in [Timestamp::from_u64(999), now()] {
        let mut limits = generous_limits();
        limits.h_global = Msat::from_u64(500);
        limits.h_counterparty = Msat::from_u64(500);
        limits.h_daily = Msat::from_u64(500);
        let rail = MockPaymentRail::new();
        rail.queue_outcome(RailOutcome::Failure(PaymentError::NodeUnreachable));
        let kernel = Kernel::new(limits, Box::new(rail));
        let first = sample_contract(30, 500);
        kernel
            .apply_event(&opened(&first, 1), now(), expires_at())
            .unwrap();
        kernel
            .apply_event(&delivered(&first, 2), now(), expires_at())
            .unwrap();
        assert!(matches!(
            kernel.apply_event(&accepted(&first, 3), now(), expired),
            Err(KernelError::WalletPolicy(
                satbraid_wallet_policy::WalletPolicyError::ExpiresInThePast { .. }
            ))
        ));
        assert!(matches!(
            kernel.apply_event(&accepted(&first, 3), now(), expires_at()),
            Err(KernelError::Contract(_))
        ));
        let second = sample_contract(31, 500);
        kernel
            .apply_event(&opened(&second, 1), now(), expires_at())
            .unwrap();
        kernel
            .apply_event(&delivered(&second, 2), now(), expires_at())
            .unwrap();
        // Full capacity is available, and the original scripted rail error remains unconsumed.
        assert_eq!(
            kernel
                .apply_event(&accepted(&second, 3), now(), expires_at())
                .unwrap_err(),
            KernelError::Rail(PaymentError::NodeUnreachable)
        );
    }
}

#[test]
fn timeout_keeps_exposure_reserved_and_cannot_be_replayed() {
    let mut limits = generous_limits();
    limits.h_global = Msat::from_u64(500);
    let rail = MockPaymentRail::new();
    rail.queue_outcome(RailOutcome::Failure(PaymentError::Timeout));
    let kernel = Kernel::new(limits, Box::new(rail));
    let first = sample_contract(32, 500);
    kernel
        .apply_event(&opened(&first, 1), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&delivered(&first, 2), now(), expires_at())
        .unwrap();
    assert_eq!(
        kernel
            .apply_event(&accepted(&first, 3), now(), expires_at())
            .unwrap_err(),
        KernelError::Rail(PaymentError::Timeout)
    );
    assert!(matches!(
        kernel.apply_event(&accepted(&first, 3), now(), expires_at()),
        Err(KernelError::Contract(_))
    ));
    let second = sample_contract(33, 1);
    kernel
        .apply_event(&opened(&second, 1), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&delivered(&second, 2), now(), expires_at())
        .unwrap();
    assert!(matches!(
        kernel.apply_event(&accepted(&second, 3), now(), expires_at()),
        Err(KernelError::Risk(RiskError::ExceedsGlobalLimit { .. }))
    ));
}

#[test]
fn a_definite_rail_failure_releases_capacity_unlike_a_timeout() {
    // Contrast with `timeout_keeps_exposure_reserved_and_cannot_be_replayed` above: a definite
    // non-delivery (the rail affirmatively reports the payment never happened) must release the
    // reservation, or the milestone's already-irreversible `Accepted` state would permanently
    // lock this exposure with no retry path ever able to free it (I-19).
    for definite_failure in [
        PaymentError::RouteNotFound,
        PaymentError::InsufficientLiquidity,
        PaymentError::NodeUnreachable,
        PaymentError::InvalidReceipt,
    ] {
        let mut limits = generous_limits();
        limits.h_global = Msat::from_u64(500);
        let rail = MockPaymentRail::new();
        rail.queue_outcome(RailOutcome::Failure(definite_failure));
        let kernel = Kernel::new(limits, Box::new(rail));

        let first = sample_contract(40, 500);
        kernel
            .apply_event(&opened(&first, 1), now(), expires_at())
            .unwrap();
        kernel
            .apply_event(&delivered(&first, 2), now(), expires_at())
            .unwrap();
        assert_eq!(
            kernel
                .apply_event(&accepted(&first, 3), now(), expires_at())
                .unwrap_err(),
            KernelError::Rail(definite_failure)
        );

        // A second, independent contract for the same amount must now fit — proving the first
        // reservation was actually released, not left stuck against the global limit forever.
        let second = sample_contract(41, 500);
        kernel
            .apply_event(&opened(&second, 1), now(), expires_at())
            .unwrap();
        kernel
            .apply_event(&delivered(&second, 2), now(), expires_at())
            .unwrap();
        assert!(matches!(
            kernel.apply_event(&accepted(&second, 3), now(), expires_at()),
            Ok(KernelOutcome::MilestonePaid { .. })
        ));
    }
}
