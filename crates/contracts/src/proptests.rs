//! Property tests generalizing T-18, T-19, and T-20 state-machine invariants across a wide input space.
//!
//! `CLAUDE.md` § Development gate: property tests for state-machine invariants.
//! `crates/contracts/src/state.rs` has named tests for invariants T-18, T-19, and T-20;
//! this module generalizes those invariants using model-based property testing across randomly
//! generated contract shapes and event sequences.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use proptest::prelude::*;
use satbraid_protocol::{
    AgentId, ContentDigest, Contract, ContractId, Deadline, DeliverableRef, EvidenceRequirement,
    Milestone, MilestoneId, Msat, PartyRole, Verdict,
};

use crate::event::{ContractEvent, EventKind};
use crate::state::{ContractLog, MilestoneState, TransitionError};

fn agent(byte: u8) -> AgentId {
    AgentId::from_bytes([byte; 32])
}

fn contract_id(byte: u8) -> ContractId {
    ContractId::from_bytes([byte; 32])
}

fn milestone_strategy() -> impl Strategy<Value = Milestone> {
    (
        0u32..4,
        1u64..10_000,
        any::<u8>(),
        prop_oneof![
            Just(EvidenceRequirement::Deterministic),
            Just(EvidenceRequirement::Subjective),
        ],
    )
        .prop_map(|(id, amount, digest_byte, ev_req)| {
            Milestone::new(
                MilestoneId::from_u32(id),
                Msat::from_u64(amount),
                DeliverableRef::new(ContentDigest::from_bytes([digest_byte; 32])),
                ev_req,
                Deadline::Unspecified,
            )
        })
}

fn contract_strategy() -> impl Strategy<Value = Contract> {
    (
        0u8..4,
        0u8..4,
        1u8..4,
        prop::collection::vec(milestone_strategy(), 1..4),
        prop_oneof![Just(None), (0u8..4).prop_map(Some),],
    )
        .prop_map(
            |(_cid_byte, buyer_byte, seller_offset, milestones, verifier_byte)| {
                let buyer = agent(buyer_byte);
                let seller = agent((buyer_byte.wrapping_add(seller_offset)) % 4);

                let mut unique_milestones = Vec::new();
                let mut seen_ids = std::collections::HashSet::new();
                for m in milestones {
                    if seen_ids.insert(m.id()) {
                        unique_milestones.push(m);
                    }
                }

                let verifier = verifier_byte.map(agent);
                let computed_id = satbraid_protocol::encoding::domain::derive_contract_id(
                    &buyer,
                    &seller,
                    &unique_milestones,
                    verifier.as_ref(),
                )
                .unwrap();

                if let Some(v) = verifier {
                    Contract::with_verifier(computed_id, buyer, seller, unique_milestones, v)
                } else {
                    Contract::new(computed_id, buyer, seller, unique_milestones)
                }
            },
        )
}

#[derive(Debug, Clone)]
enum EventAuthorSpec {
    Buyer,
    Seller,
    Verifier,
    Stranger,
}

#[derive(Debug, Clone)]
enum EventContractSpec {
    Same,
    Wrong,
}

#[derive(Debug, Clone)]
enum EventSeqSpec {
    NextValid(u64),
    SameSeq,
    PastSeq,
}

#[derive(Debug, Clone)]
enum EventKindSpec {
    Opened,
    MilestoneDelivered(u32, u8),
    MilestoneAccepted(u32),
    MilestoneDisputed(u32),
    MilestoneVerified(u32, Verdict),
    MilestoneTimedOut(u32),
    Cancelled,
}

#[derive(Debug, Clone)]
struct EventSpec {
    contract_spec: EventContractSpec,
    seq_spec: EventSeqSpec,
    author_spec: EventAuthorSpec,
    kind_spec: EventKindSpec,
}

fn event_spec_strategy() -> impl Strategy<Value = EventSpec> {
    (
        prop_oneof![
            8 => Just(EventContractSpec::Same),
            2 => Just(EventContractSpec::Wrong),
        ],
        prop_oneof![
            7 => (1u64..10).prop_map(EventSeqSpec::NextValid),
            2 => Just(EventSeqSpec::SameSeq),
            1 => Just(EventSeqSpec::PastSeq),
        ],
        prop_oneof![
            3 => Just(EventAuthorSpec::Buyer),
            3 => Just(EventAuthorSpec::Seller),
            2 => Just(EventAuthorSpec::Verifier),
            1 => Just(EventAuthorSpec::Stranger),
        ],
        prop_oneof![
            1 => Just(EventKindSpec::Opened),
            3 => ((0u32..5), any::<u8>())
                .prop_map(|(id, fill)| EventKindSpec::MilestoneDelivered(id, fill)),
            3 => (0u32..5).prop_map(EventKindSpec::MilestoneAccepted),
            2 => (0u32..5).prop_map(EventKindSpec::MilestoneDisputed),
            2 => (0u32..5, prop_oneof![Just(Verdict::Pass), Just(Verdict::Fail), Just(Verdict::Unknown)])
                .prop_map(|(id, v)| EventKindSpec::MilestoneVerified(id, v)),
            2 => (0u32..5).prop_map(EventKindSpec::MilestoneTimedOut),
            1 => Just(EventKindSpec::Cancelled),
        ],
    )
        .prop_map(|(c, s, a, k)| EventSpec {
            contract_spec: c,
            seq_spec: s,
            author_spec: a,
            kind_spec: k,
        })
}

fn materialize_event(spec: &EventSpec, contract: &Contract, last_seq: u64) -> ContractEvent {
    let cid = match spec.contract_spec {
        EventContractSpec::Same => *contract.id(),
        EventContractSpec::Wrong => contract_id(99),
    };

    let seq = match spec.seq_spec {
        EventSeqSpec::NextValid(delta) => last_seq.saturating_add(delta),
        EventSeqSpec::SameSeq => last_seq,
        EventSeqSpec::PastSeq => last_seq.saturating_sub(1),
    };

    let author = match spec.author_spec {
        EventAuthorSpec::Buyer => *contract.buyer(),
        EventAuthorSpec::Seller => *contract.seller(),
        EventAuthorSpec::Verifier => contract.verifier().copied().unwrap_or_else(|| agent(98)),
        EventAuthorSpec::Stranger => agent(99),
    };

    let kind = match spec.kind_spec {
        EventKindSpec::Opened => EventKind::Opened(contract.clone()),
        EventKindSpec::MilestoneDelivered(id, fill) => EventKind::MilestoneDelivered(
            MilestoneId::from_u32(id),
            DeliverableRef::new(ContentDigest::from_bytes([fill; 32])),
        ),
        EventKindSpec::MilestoneAccepted(id) => {
            EventKind::MilestoneAccepted(MilestoneId::from_u32(id))
        }
        EventKindSpec::MilestoneDisputed(id) => {
            EventKind::MilestoneDisputed(MilestoneId::from_u32(id))
        }
        EventKindSpec::MilestoneVerified(id, verdict) => {
            EventKind::MilestoneVerified(MilestoneId::from_u32(id), verdict)
        }
        EventKindSpec::MilestoneTimedOut(id) => {
            EventKind::MilestoneTimedOut(MilestoneId::from_u32(id))
        }
        EventKindSpec::Cancelled => EventKind::Cancelled,
    };

    ContractEvent::new(cid, seq, author, kind)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ModelContractState {
    contract: Contract,
    last_sequence: u64,
    milestones: BTreeMap<MilestoneId, MilestoneState>,
    redeliveries: BTreeMap<MilestoneId, u8>,
    cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReferenceModel {
    state: Option<ModelContractState>,
    applied_count: usize,
}

impl ReferenceModel {
    fn new() -> Self {
        Self {
            state: None,
            applied_count: 0,
        }
    }

    fn apply(&mut self, event: &ContractEvent) -> Result<(), TransitionError> {
        match (&self.state, event.kind()) {
            (None, EventKind::Opened(contract)) => {
                if contract.id() != &event.contract() {
                    return Err(TransitionError::WrongContract {
                        expected: *contract.id(),
                        got: event.contract(),
                    });
                }
                match contract.compute_id() {
                    Ok(computed) if &computed == contract.id() => {}
                    _ => return Err(TransitionError::ContractIdNotSelfCertifying),
                }
                if contract.buyer() != event.author() && contract.seller() != event.author() {
                    return Err(TransitionError::NotAParty);
                }
                if let Some(verifier) = contract.verifier() {
                    if verifier == contract.buyer() || verifier == contract.seller() {
                        return Err(TransitionError::VerifierNotDistinctFromParties);
                    }
                }
                let mut milestones = BTreeMap::new();
                for m in contract.milestones() {
                    if milestones.insert(m.id(), MilestoneState::Pending).is_some() {
                        return Err(TransitionError::DuplicateMilestoneId(m.id()));
                    }
                }
                self.state = Some(ModelContractState {
                    contract: contract.clone(),
                    last_sequence: event.sequence(),
                    milestones,
                    redeliveries: BTreeMap::new(),
                    cancelled: false,
                });
                self.applied_count = self.applied_count.saturating_add(1);
                Ok(())
            }
            (None, _) => Err(TransitionError::NotYetOpened),
            (Some(_), EventKind::Opened(_)) => Err(TransitionError::AlreadyOpened),
            (Some(current), _) => {
                if current.contract.id() != &event.contract() {
                    return Err(TransitionError::WrongContract {
                        expected: *current.contract.id(),
                        got: event.contract(),
                    });
                }
                if event.sequence() <= current.last_sequence {
                    return Err(TransitionError::NotAfterLastSequence {
                        last_applied: current.last_sequence,
                        got: event.sequence(),
                    });
                }
                if current.cancelled {
                    return Err(TransitionError::ContractCancelled);
                }

                let mut next = current.clone();
                next.last_sequence = event.sequence();

                match event.kind() {
                    EventKind::Opened(_) => unreachable!(),
                    EventKind::Cancelled => {
                        if event.author() != current.contract.buyer()
                            && event.author() != current.contract.seller()
                        {
                            return Err(TransitionError::NotAParty);
                        }
                        next.cancelled = true;
                    }
                    EventKind::MilestoneDelivered(id, _) => {
                        if current.contract.seller() != event.author() {
                            if current.contract.buyer() == event.author() {
                                return Err(TransitionError::WrongRole {
                                    required: PartyRole::Seller,
                                });
                            }
                            return Err(TransitionError::NotAParty);
                        }
                        let m_state = current
                            .milestones
                            .get(id)
                            .copied()
                            .ok_or(TransitionError::UnknownMilestone(*id))?;
                        if m_state == MilestoneState::Delivered
                            || m_state == MilestoneState::Accepted
                        {
                            return Err(TransitionError::IllegalMilestoneState {
                                milestone: *id,
                                actual: m_state,
                            });
                        }
                        if m_state == MilestoneState::Disputed {
                            let count = next.redeliveries.entry(*id).or_insert(0);
                            if *count >= 3 {
                                return Err(TransitionError::NoRedeliveriesLeft(*id));
                            }
                            *count = count.saturating_add(1);
                        }
                        next.milestones.insert(*id, MilestoneState::Delivered);
                    }
                    EventKind::MilestoneAccepted(id) => {
                        if current.contract.buyer() != event.author() {
                            if current.contract.seller() == event.author() {
                                return Err(TransitionError::WrongRole {
                                    required: PartyRole::Buyer,
                                });
                            }
                            return Err(TransitionError::NotAParty);
                        }
                        let m_state = current
                            .milestones
                            .get(id)
                            .copied()
                            .ok_or(TransitionError::UnknownMilestone(*id))?;
                        if m_state != MilestoneState::Delivered
                            && m_state != MilestoneState::Disputed
                        {
                            return Err(TransitionError::IllegalMilestoneState {
                                milestone: *id,
                                actual: m_state,
                            });
                        }
                        next.milestones.insert(*id, MilestoneState::Accepted);
                    }
                    EventKind::MilestoneDisputed(id) => {
                        if current.contract.buyer() != event.author() {
                            if current.contract.seller() == event.author() {
                                return Err(TransitionError::WrongRole {
                                    required: PartyRole::Buyer,
                                });
                            }
                            return Err(TransitionError::NotAParty);
                        }
                        let m_state = current
                            .milestones
                            .get(id)
                            .copied()
                            .ok_or(TransitionError::UnknownMilestone(*id))?;
                        if m_state != MilestoneState::Delivered {
                            return Err(TransitionError::IllegalMilestoneState {
                                milestone: *id,
                                actual: m_state,
                            });
                        }
                        next.milestones.insert(*id, MilestoneState::Disputed);
                    }
                    EventKind::MilestoneVerified(id, verdict) => {
                        let verifier = current
                            .contract
                            .verifier()
                            .ok_or(TransitionError::NoVerifierConfigured)?;
                        if verifier != event.author() {
                            return Err(TransitionError::WrongRole {
                                required: PartyRole::Verifier,
                            });
                        }
                        let m_state = current
                            .milestones
                            .get(id)
                            .copied()
                            .ok_or(TransitionError::UnknownMilestone(*id))?;
                        if m_state != MilestoneState::Delivered {
                            return Err(TransitionError::IllegalMilestoneState {
                                milestone: *id,
                                actual: m_state,
                            });
                        }
                        if current.redeliveries.contains_key(id) {
                            return Err(TransitionError::OnlyBuyerAcceptsAfterDispute(*id));
                        }
                        let milestone = current
                            .contract
                            .milestones()
                            .iter()
                            .find(|m| m.id() == *id)
                            .ok_or(TransitionError::UnknownMilestone(*id))?;
                        if !milestone
                            .evidence_requirement()
                            .permits_automatic_settlement()
                        {
                            return Err(
                                TransitionError::EvidenceClassDoesNotPermitAutomaticSettlement {
                                    milestone: *id,
                                    evidence_requirement: milestone.evidence_requirement(),
                                },
                            );
                        }
                        if *verdict != Verdict::Pass {
                            return Err(TransitionError::VerdictDoesNotPermitAutomaticSettlement {
                                milestone: *id,
                                verdict: *verdict,
                            });
                        }
                        next.milestones.insert(*id, MilestoneState::Accepted);
                    }
                    EventKind::MilestoneTimedOut(id) => {
                        if current.contract.buyer() != event.author()
                            && current.contract.seller() != event.author()
                        {
                            return Err(TransitionError::NotAParty);
                        }
                        let m_state = current
                            .milestones
                            .get(id)
                            .copied()
                            .ok_or(TransitionError::UnknownMilestone(*id))?;
                        if m_state != MilestoneState::Pending
                            && m_state != MilestoneState::Delivered
                        {
                            return Err(TransitionError::IllegalMilestoneState {
                                milestone: *id,
                                actual: m_state,
                            });
                        }
                        next.milestones.insert(*id, MilestoneState::TimedOut);
                    }
                }

                self.state = Some(next);
                self.applied_count = self.applied_count.saturating_add(1);
                Ok(())
            }
        }
    }
}

mod event_encoding_round_trip {
    use super::*;
    use crate::encoding::{derive_event_id, event_body_to_value, event_from_value};
    use satbraid_protocol::encoding::{decode, encode};

    fn arb_event_kind() -> impl Strategy<Value = EventKind> {
        prop_oneof![
            contract_strategy().prop_map(EventKind::Opened),
            ((0u32..10), any::<u8>()).prop_map(|(id, fill)| EventKind::MilestoneDelivered(
                MilestoneId::from_u32(id),
                DeliverableRef::new(ContentDigest::from_bytes([fill; 32])),
            )),
            (0u32..10).prop_map(|id| EventKind::MilestoneAccepted(MilestoneId::from_u32(id))),
            (0u32..10).prop_map(|id| EventKind::MilestoneDisputed(MilestoneId::from_u32(id))),
            (
                0u32..10,
                prop_oneof![
                    Just(Verdict::Pass),
                    Just(Verdict::Fail),
                    Just(Verdict::Unknown)
                ]
            )
                .prop_map(|(id, v)| EventKind::MilestoneVerified(MilestoneId::from_u32(id), v)),
            (0u32..10).prop_map(|id| EventKind::MilestoneTimedOut(MilestoneId::from_u32(id))),
            Just(EventKind::Cancelled),
        ]
    }

    fn arb_contract_event() -> impl Strategy<Value = ContractEvent> {
        (
            any::<[u8; 32]>(),
            any::<u64>(),
            any::<[u8; 32]>(),
            arb_event_kind(),
        )
            .prop_map(|(cid, seq, author, kind)| {
                ContractEvent::new(
                    ContractId::from_bytes(cid),
                    seq,
                    AgentId::from_bytes(author),
                    kind,
                )
            })
    }

    proptest! {
        #[test]
        fn event_survives_encode_decode_parse(event in arb_contract_event()) {
            let bytes = encode(&event_body_to_value(&event)).unwrap();
            let value = decode(&bytes).unwrap();
            let parsed = event_from_value(&value).unwrap();
            prop_assert_eq!(&parsed, &event);
            let re_encoded = encode(&event_body_to_value(&parsed)).unwrap();
            prop_assert_eq!(re_encoded, bytes);
            prop_assert_eq!(
                derive_event_id(&parsed).unwrap(),
                derive_event_id(&event).unwrap()
            );
        }
    }
}

proptest! {
    /// Model-based property test comparing `ContractLog` against a simple reference model over a
    /// random sequence of well-formed and adversarially malformed events.
    /// Asserts that `ContractLog` never ends up in a state reachable by fewer transitions than
    /// were actually legally applied.
    #[test]
    fn model_based_sequence_matches_reference_model(
        contract in contract_strategy(),
        specs in prop::collection::vec(event_spec_strategy(), 1..40),
    ) {
        let mut log = ContractLog::new();
        let mut model = ReferenceModel::new();
        let mut last_seq = 0u64;

        for spec in specs {
            let event = materialize_event(&spec, &contract, last_seq);
            let log_res = log.apply(&event);
            let model_res = model.apply(&event);

            prop_assert_eq!(&log_res, &model_res, "log and reference model disagree on transition result");

            if log_res.is_ok() {
                last_seq = event.sequence();
            }
        }

        // Verify final state agreement
        match (&log.state(), &model.state) {
            (None, None) => {},
            (Some(real_state), Some(model_state)) => {
                prop_assert_eq!(real_state.contract(), &model_state.contract);
                prop_assert_eq!(real_state.last_sequence(), model_state.last_sequence);
                prop_assert_eq!(real_state.is_cancelled(), model_state.cancelled);
                for (mid, mstate) in &model_state.milestones {
                    prop_assert_eq!(real_state.milestone_state(*mid), Some(*mstate));
                }
            }
            _ => prop_assert!(false, "Log state and model state existence mismatch"),
        }
    }

    /// T-18 generalized: every rejected event in a random sequence leaves `ContractState`
    /// completely unchanged before and after the rejected call.
    #[test]
    fn t18_rejected_events_leave_state_completely_unchanged(
        contract in contract_strategy(),
        specs in prop::collection::vec(event_spec_strategy(), 1..40),
    ) {
        let mut log = ContractLog::new();
        let mut last_seq = 0u64;

        for spec in specs {
            let event = materialize_event(&spec, &contract, last_seq);
            let state_before = log.state().cloned();

            let res = log.apply(&event);
            if res.is_err() {
                prop_assert_eq!(
                    log.state().cloned(),
                    state_before,
                    "T-18: rejected event {:?} mutated state",
                    event.kind()
                );
            } else {
                last_seq = event.sequence();
            }
        }
    }

    /// T-19 generalized: a TimedOut milestone in a random sequence is non-terminal, and a later
    /// legal transition on it remains legal.
    #[test]
    fn t19_timed_out_milestone_remains_lively_for_subsequent_legal_transitions(
        contract in contract_strategy(),
        seq_delta1 in 1u64..10,
        seq_delta2 in 1u64..10,
        seq_delta3 in 1u64..10,
        seq_delta4 in 1u64..10,
        timeout_author_is_buyer in any::<bool>(),
        accept_or_dispute_is_accept in any::<bool>(),
    ) {
        // Only run if the contract has at least one milestone and buyer != seller
        if let Some(first_milestone) = contract.milestones().first().map(|m| m.id()) {
            if contract.buyer() != contract.seller() {
                let mut log = ContractLog::new();
                let mut seq = seq_delta1;

                // Step 1: Open contract
                let open_author = *contract.buyer();
                let open_event = ContractEvent::new(*contract.id(), seq, open_author, EventKind::Opened(contract.clone()));
                if log.apply(&open_event).is_ok() {
                    // Step 2: Timeout milestone
                    seq = seq.saturating_add(seq_delta2);
                    let timeout_author = if timeout_author_is_buyer { *contract.buyer() } else { *contract.seller() };
                    let timeout_event = ContractEvent::new(*contract.id(), seq, timeout_author, EventKind::MilestoneTimedOut(first_milestone));

                    if log.apply(&timeout_event).is_ok() {
                        prop_assert_eq!(
                            log.state().and_then(|s| s.milestone_state(first_milestone)),
                            Some(MilestoneState::TimedOut)
                        );

                        // Step 3: Deliver milestone after timeout (legal transition on TimedOut milestone)
                        seq = seq.saturating_add(seq_delta3);
                        let deliver_event = ContractEvent::new(*contract.id(), seq, *contract.seller(), EventKind::MilestoneDelivered(first_milestone, DeliverableRef::new(ContentDigest::from_bytes([3; 32]))));
                        let deliver_res = log.apply(&deliver_event);
                        prop_assert!(deliver_res.is_ok(), "Delivering a TimedOut milestone must be legal (T-19)");
                        prop_assert_eq!(
                            log.state().and_then(|s| s.milestone_state(first_milestone)),
                            Some(MilestoneState::Delivered)
                        );

                        // Step 4: Accept or Dispute milestone after delivery
                        seq = seq.saturating_add(seq_delta4);
                        let final_kind = if accept_or_dispute_is_accept {
                            EventKind::MilestoneAccepted(first_milestone)
                        } else {
                            EventKind::MilestoneDisputed(first_milestone)
                        };
                        let final_event = ContractEvent::new(*contract.id(), seq, *contract.buyer(), final_kind);
                        let final_res = log.apply(&final_event);
                        prop_assert!(final_res.is_ok(), "Accepting/disputing delivered milestone after timeout must be legal");

                        let expected_state = if accept_or_dispute_is_accept {
                            MilestoneState::Accepted
                        } else {
                            MilestoneState::Disputed
                        };
                        prop_assert_eq!(
                            log.state().and_then(|s| s.milestone_state(first_milestone)),
                            Some(expected_state)
                        );
                    }
                }
            }
        }
    }

    /// T-20 generalized: replaying the exact same event twice in a row, or reordering events to
    /// an earlier/equal sequence number, produces idempotent failure without altering state.
    #[test]
    fn t20_replaying_or_reordering_events_is_idempotently_rejected(
        contract in contract_strategy(),
        specs in prop::collection::vec(event_spec_strategy(), 1..30),
    ) {
        let mut log = ContractLog::new();
        let mut last_seq = 0u64;

        for spec in specs {
            let event = materialize_event(&spec, &contract, last_seq);
            let first_res = log.apply(&event);
            let state_after_first = log.state().cloned();

            // Replaying the event immediately produces idempotent rejection and leaves state unchanged
            let replay_res = log.apply(&event);
            prop_assert!(
                replay_res.is_err(),
                "T-20: Replaying an event must produce an error"
            );
            prop_assert_eq!(
                log.state().cloned(),
                state_after_first,
                "T-20: Replaying an event must leave state completely unchanged"
            );

            if first_res.is_ok() {
                last_seq = event.sequence();
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Contract formation (ADR-0044).
//
// `formation` is new code on a security-critical path, and its named tests are example-based.
// These generalize the four properties the ADR's reasoning actually rests on, across randomly
// generated transcripts:
//
//   1. **Totality.** `form_contract` never panics, whatever it is handed. It is reachable from an
//      adversary-supplied negotiation through `adapters/mcp`, so a panic would be a denial of
//      service on the agent surface (I-5).
//   2. **Determinism.** The same transcript and acceptance always derive the identical contract.
//      This is the whole mechanism by which two parties agree without negotiating *about* the
//      contract, so it is worth asserting over generated inputs rather than one example.
//   3. **Self-certification.** Every contract it produces recomputes its own id — the property
//      `ContractLog::apply` independently demands before opening anything.
//   4. **The conservative floor.** Every milestone it derives refuses automatic settlement. This is
//      the invariant most likely to be "optimised" away later by someone who has not read R-6.
mod formation_properties {
    use super::agent;
    use crate::formation::{form_contract, NegotiationMessage, NegotiationTranscript};
    use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_assume, proptest};
    use satbraid_protocol::{Accept, Msat, NegotiationRef, Offer, OfferId, ProposalId, Quote};

    /// A self-certifying offer, as a publisher must build one.
    fn offer(seller_byte: u8, description: &str, price: u64) -> Offer {
        let seller = agent(seller_byte);
        let draft = Offer::new(
            OfferId::from_bytes([0; 32]),
            seller,
            description.to_owned(),
            Msat::from_u64(price),
        );
        let id = draft.compute_id().unwrap();
        Offer::new(id, seller, description.to_owned(), Msat::from_u64(price))
    }

    fn quote(offer: &Offer, quoting_byte: u8, amount: u64) -> Quote {
        let quoting = agent(quoting_byte);
        let draft = Quote::new(
            ProposalId::from_bytes([0; 32]),
            offer.id(),
            quoting,
            Msat::from_u64(amount),
        );
        Quote::new(
            draft.compute_id().unwrap(),
            offer.id(),
            quoting,
            Msat::from_u64(amount),
        )
    }

    proptest! {
        /// Totality and the two structural guarantees, over arbitrary parties and amounts —
        /// including the degenerate cases (same identity everywhere, zero price).
        #[test]
        fn forming_is_total_and_whatever_it_forms_is_self_certifying_and_subjective(
            seller_byte in any::<u8>(),
            buyer_byte in any::<u8>(),
            price in any::<u64>(),
            quote_amount in any::<u64>(),
            with_quote in any::<bool>(),
            accept_the_quote in any::<bool>(),
        ) {
            let offer = offer(seller_byte, "work", price);
            let quote = quote(&offer, buyer_byte, quote_amount);
            let transcript = if with_quote {
                NegotiationTranscript::new(offer.clone())
                    .with_message(NegotiationMessage::Quote(quote.clone()))
            } else {
                NegotiationTranscript::new(offer.clone())
            };
            let accepted = if with_quote && accept_the_quote {
                NegotiationRef::Proposal(quote.id())
            } else {
                NegotiationRef::Offer(offer.id())
            };
            // The accepting party is whoever did not author the accepted terms, so that the
            // interesting path is exercised rather than short-circuited by SelfAcceptance.
            let accepting = if with_quote && accept_the_quote {
                agent(seller_byte)
            } else {
                agent(buyer_byte)
            };

            // 1. Totality: an Err is a fine outcome, a panic is not.
            let formed = form_contract(&transcript, &Accept::new(accepted, accepting));

            if let Ok(contract) = formed {
                // 3. Self-certification, which `ContractLog::apply` demands independently.
                let computed = contract.compute_id().ok();
                prop_assert_eq!(computed.as_ref(), Some(contract.id()));
                // 4. The conservative floor: never automatically settleable, at any amount.
                for milestone in contract.milestones() {
                    prop_assert!(
                        !milestone.evidence_requirement().permits_automatic_settlement(),
                        "formation produced an automatically settleable milestone"
                    );
                }
                // The seller is always the root offer's author (ADR-0044 § 2).
                prop_assert_eq!(contract.seller(), offer.offering_party());
                // And formation never names a verifier, because a negotiation cannot name one.
                prop_assert!(contract.verifier().is_none());
            }
        }

        /// Determinism: folding the same transcript twice cannot differ. This is what lets two
        /// parties derive the same `ContractId` without a round trip about it.
        #[test]
        fn folding_the_same_negotiation_twice_derives_the_identical_contract(
            seller_byte in any::<u8>(),
            buyer_byte in any::<u8>(),
            price in any::<u64>(),
            description in "[a-z ]{0,40}",
        ) {
            let offer = offer(seller_byte, &description, price);
            let accept = Accept::new(NegotiationRef::Offer(offer.id()), agent(buyer_byte));
            let first = form_contract(&NegotiationTranscript::new(offer.clone()), &accept);
            let second = form_contract(&NegotiationTranscript::new(offer), &accept);
            prop_assert_eq!(first, second);
        }

        /// A party can never accept terms it authored itself, whatever the amounts involved.
        #[test]
        fn accepting_ones_own_offer_is_always_refused(
            seller_byte in any::<u8>(),
            price in any::<u64>(),
        ) {
            let offer = offer(seller_byte, "work", price);
            let accept = Accept::new(NegotiationRef::Offer(offer.id()), agent(seller_byte));
            prop_assert!(form_contract(&NegotiationTranscript::new(offer), &accept).is_err());
        }

        /// A third identity can never form a contract out of two others' negotiation, whichever
        /// message it points at.
        #[test]
        fn a_bystander_can_never_form_a_contract(
            seller_byte in any::<u8>(),
            buyer_byte in any::<u8>(),
            bystander_byte in any::<u8>(),
            amount in any::<u64>(),
        ) {
            prop_assume!(bystander_byte != seller_byte && bystander_byte != buyer_byte);
            prop_assume!(seller_byte != buyer_byte);

            let offer = offer(seller_byte, "work", amount);
            let quote = quote(&offer, buyer_byte, amount);
            let transcript = NegotiationTranscript::new(offer)
                .with_message(NegotiationMessage::Quote(quote.clone()));
            let accept = Accept::new(
                NegotiationRef::Proposal(quote.id()),
                agent(bystander_byte),
            );
            prop_assert!(form_contract(&transcript, &accept).is_err());
        }
    }
}
