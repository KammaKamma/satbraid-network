//! Contract state: a fold over [`crate::event::ContractEvent`]s, never transmitted directly
//! (ADR-0004).
//!
//! [`ContractLog::apply`] is the entire state machine. It is total: for every `(state, event)`
//! pair it either produces a new state or a typed [`TransitionError`], and on the error path the
//! log's state is left exactly as it was (T-18 — an invalid transition has zero economic effect).
//!
//! This module does no exposure accounting, no payment tracking, and no authorization — that is
//! `satbraid-risk` and `satbraid-wallet-policy` (queue Tasks 5–6). It decides legality only.

use std::collections::BTreeMap;

use satbraid_protocol::{
    AgentId, Contract, ContractId, DeliverableRef, EvidenceRequirement, MilestoneId, PartyRole,
    Verdict,
};
use thiserror::Error;

use crate::event::{ContractEvent, EventKind};

/// How often a seller may deliver one milestone again after a complaint (ADR-0061).
///
/// A maximum, never an obligation: delivering again is always the seller's own decision. It is the
/// same for every contract until contracts can carry agreed terms.
pub const MAX_REDELIVERIES: u8 = 3;

/// The liveness state of one milestone.
///
/// No variant carries a fault, guilt, or punitive payload — see I-9 and
/// `docs/security/REJECTED_MECHANISMS.md` R-7. [`Self::TimedOut`] in particular is not terminal:
/// a later [`EventKind::MilestoneAccepted`] or [`EventKind::MilestoneDisputed`] on the same
/// milestone remains a legal transition (T-19), because a timeout alone establishes nothing about
/// what actually happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MilestoneState {
    /// Not yet delivered.
    Pending,
    /// The seller claims to have delivered it.
    Delivered,
    /// The buyer has accepted it.
    Accepted,
    /// The buyer has disputed it. Not a fraud finding — see the module docs. Not final either: the
    /// seller may deliver again up to [`MAX_REDELIVERIES`] times, and the buyer may still accept.
    Disputed,
    /// A party reported that its deadline passed. Not a fraud finding, and not final.
    TimedOut,
}

/// The state of one opened contract, derived by folding its events.
///
/// Holds the [`Contract`] as agreed at `Opened`, the sequence number of the last event applied,
/// each milestone's [`MilestoneState`], and whether the contract as a whole is cancelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractState {
    contract: Contract,
    last_sequence: u64,
    milestones: BTreeMap<MilestoneId, MilestoneState>,
    /// What each delivered milestone's most recent delivery claimed, by content digest
    /// (ADR-0047). Recorded so a buyer or verifier can read the claim without re-reading the
    /// event log; never compared against the milestone's own agreed `DeliverableRef` here, since
    /// that comparison is verification and has its own role gate.
    delivered: BTreeMap<MilestoneId, DeliverableRef>,
    /// How often each milestone was delivered again after a dispute. No entry means never.
    redeliveries: BTreeMap<MilestoneId, u8>,
    cancelled: bool,
}

impl ContractState {
    /// The contract as agreed when it was opened.
    #[must_use]
    pub const fn contract(&self) -> &Contract {
        &self.contract
    }

    /// The sequence number of the last event successfully applied.
    #[must_use]
    pub const fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    /// Whether the contract as a whole has been cancelled. Terminal: no further event is accepted
    /// once this is `true`.
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// The current state of one milestone, or `None` if `id` does not name a milestone of this
    /// contract.
    #[must_use]
    pub fn milestone_state(&self, id: MilestoneId) -> Option<MilestoneState> {
        self.milestones.get(&id).copied()
    }

    /// What the seller's most recent delivery of `id` claimed to have delivered, by content
    /// digest, or `None` if nothing has been delivered for it.
    ///
    /// A claim, never a verdict: the digest identifies bytes, and says nothing about whether they
    /// are correct or wanted (ADR-0047). A re-delivery after a timeout replaces the recorded
    /// claim, because it *is* the current claim — the superseded one stays in the event log,
    /// which is the record of what was said when.
    #[must_use]
    pub fn delivered_digest(&self, id: MilestoneId) -> Option<DeliverableRef> {
        self.delivered.get(&id).copied()
    }

    /// How often `id` was delivered again after the buyer disputed it, at most
    /// [`MAX_REDELIVERIES`]. Zero for a milestone this contract does not have.
    #[must_use]
    pub fn redeliveries(&self, id: MilestoneId) -> u8 {
        self.redeliveries.get(&id).copied().unwrap_or(0)
    }
}

/// Why an event was rejected.
///
/// Every variant is a refusal to change state, never a partially-applied change — see
/// [`ContractLog::apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TransitionError {
    /// An event other than [`EventKind::Opened`] arrived before any `Opened` event was applied.
    #[error("no contract has been opened yet")]
    NotYetOpened,
    /// An [`EventKind::Opened`] event arrived for a contract that is already open.
    #[error("contract is already open")]
    AlreadyOpened,
    /// The event's `contract` field does not match the log's contract (or, for `Opened`, does not
    /// match the embedded `Contract`'s own id).
    #[error("event names contract {got:?}, expected {expected:?}")]
    WrongContract {
        /// The contract id this log is for (or that the `Opened` event's own `Contract` carries).
        expected: ContractId,
        /// The contract id actually named on the event.
        got: ContractId,
    },
    /// The event's sequence number is not strictly greater than the last one applied — a replay
    /// or a reordering. See I-21 and `docs/PROTOCOL_ENCODING_V0.md` § 5.
    #[error("event sequence {got} is not after the last applied sequence {last_applied}")]
    NotAfterLastSequence {
        /// The last sequence number successfully applied.
        last_applied: u64,
        /// The sequence number on the rejected event.
        got: u64,
    },
    /// The event names a milestone that does not exist on this contract.
    #[error("contract has no milestone {0:?}")]
    UnknownMilestone(MilestoneId),
    /// The event's author holds a role on this contract, but not the one this transition requires.
    #[error("this transition requires the {required} role")]
    WrongRole {
        /// The role required to cause this transition.
        required: PartyRole,
    },
    /// The event's author is not a party (buyer or seller) to this contract at all.
    #[error("author is not a party to this contract")]
    NotAParty,
    /// The named milestone is not in a state from which this transition is legal.
    #[error("milestone {milestone:?} is {actual:?}, which does not permit this transition")]
    IllegalMilestoneState {
        /// The milestone this event named.
        milestone: MilestoneId,
        /// The milestone's actual current state.
        actual: MilestoneState,
    },
    /// The contract has already been cancelled; no further event is accepted.
    #[error("contract is cancelled")]
    ContractCancelled,
    /// An `Opened` event named a verifier equal to its own buyer or seller.
    ///
    /// Per `docs/ADR/0011-independent-verifier-role.md`, a verifier must be a distinct declared
    /// identity from both economic parties — this does not prove economic independence (I-10,
    /// I-11), only that it is not the literal same identity as either.
    #[error("contract's verifier must be distinct from its buyer and seller")]
    VerifierNotDistinctFromParties,
    /// A [`EventKind::MilestoneVerified`] event arrived for a contract with no configured
    /// verifier.
    #[error("this contract has no configured verifier")]
    NoVerifierConfigured,
    /// A [`EventKind::MilestoneVerified`] event named a milestone whose evidence requirement does
    /// not permit automatic settlement (`docs/security/VERIFICATION_LIMITS.md` V-1 vs. I-22's
    /// subjective-work guidance).
    #[error(
        "milestone {milestone:?}'s evidence requirement {evidence_requirement:?} does not permit automatic settlement"
    )]
    EvidenceClassDoesNotPermitAutomaticSettlement {
        /// The milestone named on the event.
        milestone: MilestoneId,
        /// Its actual evidence requirement.
        evidence_requirement: EvidenceRequirement,
    },
    /// A [`EventKind::MilestoneVerified`] event carried a verdict other than `Pass`.
    ///
    /// Rejected outright rather than transitioning to any state — per ADR-0011, this is what
    /// keeps I-9/L-14 satisfied: there is no punitive branch for `Fail` or `Unknown` to reach.
    #[error(
        "verdict {verdict:?} for milestone {milestone:?} does not permit automatic settlement"
    )]
    VerdictDoesNotPermitAutomaticSettlement {
        /// The milestone named on the event.
        milestone: MilestoneId,
        /// The verdict that was reported.
        verdict: Verdict,
    },
    /// An [`EventKind::Opened`] event's embedded [`Contract`] carries a stated id that does not
    /// equal the id recomputed from its own body (`Contract::compute_id`).
    ///
    /// Per `docs/PROTOCOL_ENCODING_V0.md` § 3.2: "A recipient MUST recompute the id and MUST
    /// reject a contract whose stated id does not match." A failure to recompute the id at all
    /// (an encoding error) is treated identically to a mismatch — fail closed, never open a
    /// contract whose self-certification could not be verified.
    #[error("contract's stated id is not the self-certifying hash of its own body")]
    ContractIdNotSelfCertifying,
    /// An [`EventKind::Opened`] event's embedded [`Contract`] lists two milestones sharing one
    /// [`MilestoneId`]. Left unrejected, they would silently collapse into a single liveness
    /// state in [`ContractState`]'s `BTreeMap`, discarding one milestone's distinct amount.
    #[error("contract has two milestones with the same id {0:?}")]
    DuplicateMilestoneId(MilestoneId),
    /// The seller already delivered this milestone again [`MAX_REDELIVERIES`] times.
    #[error("milestone {0:?} was already delivered again {MAX_REDELIVERIES} times")]
    NoRedeliveriesLeft(MilestoneId),
    /// A verifier reported on a milestone the buyer has disputed before. After a complaint only the
    /// buyer can accept (ADR-0061).
    #[error("the buyer disputed milestone {0:?}, so only the buyer can accept it")]
    OnlyBuyerAcceptsAfterDispute(MilestoneId),
}

/// A contract's event log: the fold, exposed as an incrementally-applied state machine.
///
/// Starts with no contract. [`Self::apply`] is total and, on rejection, leaves the log's state
/// completely unchanged — the caller can rely on comparing state before and after to see that a
/// rejected event had zero effect (T-18).
#[derive(Debug, Clone, Default)]
pub struct ContractLog {
    state: Option<ContractState>,
}

impl ContractLog {
    /// A log with no contract opened yet.
    #[must_use]
    pub const fn new() -> Self {
        Self { state: None }
    }

    /// The current state, or `None` if no `Opened` event has been applied yet.
    #[must_use]
    pub const fn state(&self) -> Option<&ContractState> {
        self.state.as_ref()
    }

    /// Applies one event.
    ///
    /// On success, the log's state advances. On failure, **the log is left exactly as it was** —
    /// the error is returned before any field is mutated, never partway through a change.
    #[allow(clippy::too_many_lines)]
    pub fn apply(&mut self, event: &ContractEvent) -> Result<(), TransitionError> {
        let next = match (&self.state, event.kind()) {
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
                if role_of(contract, event.author()).is_none() {
                    return Err(TransitionError::NotAParty);
                }
                if let Some(verifier) = contract.verifier() {
                    if verifier == contract.buyer() || verifier == contract.seller() {
                        return Err(TransitionError::VerifierNotDistinctFromParties);
                    }
                }
                let mut milestones = BTreeMap::new();
                for milestone in contract.milestones() {
                    if milestones
                        .insert(milestone.id(), MilestoneState::Pending)
                        .is_some()
                    {
                        return Err(TransitionError::DuplicateMilestoneId(milestone.id()));
                    }
                }
                ContractState {
                    contract: contract.clone(),
                    last_sequence: event.sequence(),
                    milestones,
                    delivered: BTreeMap::new(),
                    redeliveries: BTreeMap::new(),
                    cancelled: false,
                }
            }
            (None, _) => return Err(TransitionError::NotYetOpened),
            (Some(_), EventKind::Opened(_)) => return Err(TransitionError::AlreadyOpened),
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
                    EventKind::Opened(_) => unreachable!("handled above"),
                    EventKind::Cancelled => {
                        require_role_in(
                            &current.contract,
                            event.author(),
                            &[PartyRole::Buyer, PartyRole::Seller],
                        )?;
                        next.cancelled = true;
                    }
                    EventKind::MilestoneDelivered(id, delivered) => {
                        require_role(&current.contract, event.author(), PartyRole::Seller)?;
                        require_milestone_state(
                            current,
                            *id,
                            &[
                                MilestoneState::Pending,
                                MilestoneState::TimedOut,
                                MilestoneState::Disputed,
                            ],
                        )?;
                        if current.milestone_state(*id) == Some(MilestoneState::Disputed) {
                            let count = current
                                .redeliveries(*id)
                                .checked_add(1)
                                .filter(|count| *count <= MAX_REDELIVERIES)
                                .ok_or(TransitionError::NoRedeliveriesLeft(*id))?;
                            next.redeliveries.insert(*id, count);
                        }
                        next.milestones.insert(*id, MilestoneState::Delivered);
                        // Recorded, not judged. Comparing this against the milestone's agreed
                        // deliverable is verification (ADR-0011's gated transition), not delivery.
                        next.delivered.insert(*id, *delivered);
                    }
                    EventKind::MilestoneAccepted(id) => {
                        require_role(&current.contract, event.author(), PartyRole::Buyer)?;
                        require_milestone_state(
                            current,
                            *id,
                            &[MilestoneState::Delivered, MilestoneState::Disputed],
                        )?;
                        next.milestones.insert(*id, MilestoneState::Accepted);
                    }
                    EventKind::MilestoneDisputed(id) => {
                        require_role(&current.contract, event.author(), PartyRole::Buyer)?;
                        require_milestone_state(current, *id, &[MilestoneState::Delivered])?;
                        next.milestones.insert(*id, MilestoneState::Disputed);
                    }
                    EventKind::MilestoneVerified(id, verdict) => {
                        require_configured_verifier(&current.contract, event.author())?;
                        require_milestone_state(current, *id, &[MilestoneState::Delivered])?;
                        // A complaint stops automatic acceptance for good. Otherwise a seller and a
                        // verifier could deliver again and settle over the buyer's objection.
                        if current.redeliveries(*id) > 0 {
                            return Err(TransitionError::OnlyBuyerAcceptsAfterDispute(*id));
                        }
                        // `require_milestone_state` above already confirmed `id` names a real
                        // milestone, so this `find` cannot come back empty.
                        let milestone = current
                            .contract
                            .milestones()
                            .iter()
                            .find(|milestone| milestone.id() == *id)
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
                        require_role_in(
                            &current.contract,
                            event.author(),
                            &[PartyRole::Buyer, PartyRole::Seller],
                        )?;
                        require_milestone_state(
                            current,
                            *id,
                            &[MilestoneState::Pending, MilestoneState::Delivered],
                        )?;
                        next.milestones.insert(*id, MilestoneState::TimedOut);
                    }
                }

                next
            }
        };

        self.state = Some(next);
        Ok(())
    }
}

/// The role `author` holds on `contract`, if any.
fn role_of(contract: &Contract, author: &AgentId) -> Option<PartyRole> {
    if contract.buyer() == author {
        Some(PartyRole::Buyer)
    } else if contract.seller() == author {
        Some(PartyRole::Seller)
    } else {
        None
    }
}

/// Rejects unless `author` holds exactly `required` on `contract`.
fn require_role(
    contract: &Contract,
    author: &AgentId,
    required: PartyRole,
) -> Result<(), TransitionError> {
    match role_of(contract, author) {
        Some(role) if role == required => Ok(()),
        Some(_) => Err(TransitionError::WrongRole { required }),
        None => Err(TransitionError::NotAParty),
    }
}

/// Rejects unless `author` holds one of `allowed` on `contract`. `allowed` is expected to name
/// every role that may cause the transition, so a role mismatch here always means the author is
/// not a party at all — anyone who *is* a party holds one of the two roles this crate knows about.
fn require_role_in(
    contract: &Contract,
    author: &AgentId,
    allowed: &[PartyRole],
) -> Result<(), TransitionError> {
    match role_of(contract, author) {
        Some(role) if allowed.contains(&role) => Ok(()),
        _ => Err(TransitionError::NotAParty),
    }
}

/// Rejects unless `author` is the contract's configured verifier.
///
/// Per `docs/ADR/0011-independent-verifier-role.md`, this does not distinguish "no party at all"
/// from "a party holding a different role" the way [`require_role`] does — the only thing that
/// matters for [`EventKind::MilestoneVerified`] is whether `author` is *the* configured verifier,
/// so every other case (buyer, seller, or a stranger) collapses to one refusal.
fn require_configured_verifier(
    contract: &Contract,
    author: &AgentId,
) -> Result<(), TransitionError> {
    match contract.verifier() {
        None => Err(TransitionError::NoVerifierConfigured),
        Some(verifier) if verifier == author => Ok(()),
        Some(_) => Err(TransitionError::WrongRole {
            required: PartyRole::Verifier,
        }),
    }
}

/// Rejects unless milestone `id` exists and is currently one of `allowed`.
fn require_milestone_state(
    state: &ContractState,
    id: MilestoneId,
    allowed: &[MilestoneState],
) -> Result<(), TransitionError> {
    match state.milestone_state(id) {
        None => Err(TransitionError::UnknownMilestone(id)),
        Some(actual) if allowed.contains(&actual) => Ok(()),
        Some(actual) => Err(TransitionError::IllegalMilestoneState {
            milestone: id,
            actual,
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{ContractLog, MilestoneState, TransitionError, MAX_REDELIVERIES};
    use crate::event::{ContractEvent, EventKind};
    use satbraid_protocol::{
        AgentId, ContentDigest, Contract, ContractId, Deadline, DeliverableRef,
        EvidenceRequirement, Milestone, MilestoneId, Msat, PartyRole, Verdict,
    };

    /// A delivered-artifact digest for tests. What is under test here is the transition, not the
    /// digest: the state machine never inspects it.
    fn delivered(fill: u8) -> DeliverableRef {
        DeliverableRef::new(ContentDigest::from_bytes([fill; 32]))
    }

    fn agent(fill: u8) -> AgentId {
        AgentId::from_bytes([fill; 32])
    }

    fn contract_id(fill: u8) -> ContractId {
        ContractId::from_bytes([fill; 32])
    }

    /// Builds a [`Contract`] whose id is the self-certifying hash of its own body, per
    /// `docs/PROTOCOL_ENCODING_V0.md` § 3.2 — the id [`ContractLog::apply`]'s `Opened` handler now
    /// requires.
    fn self_certifying_contract(
        buyer: AgentId,
        seller: AgentId,
        milestones: Vec<Milestone>,
        verifier: Option<AgentId>,
    ) -> Contract {
        let id = satbraid_protocol::encoding::domain::derive_contract_id(
            &buyer,
            &seller,
            &milestones,
            verifier.as_ref(),
        )
        .unwrap();
        match verifier {
            Some(v) => Contract::with_verifier(id, buyer, seller, milestones, v),
            None => Contract::new(id, buyer, seller, milestones),
        }
    }

    fn milestone(n: u32, amount: u64) -> Milestone {
        Milestone::new(
            MilestoneId::from_u32(n),
            Msat::from_u64(amount),
            DeliverableRef::new(ContentDigest::from_bytes([n as u8; 32])),
            EvidenceRequirement::Deterministic,
            Deadline::Unspecified,
        )
    }

    /// Buyer 1, seller 2, one milestone (id 0, 1000 msat).
    fn sample_contract() -> Contract {
        self_certifying_contract(agent(1), agent(2), vec![milestone(0, 1_000)], None)
    }

    fn opened(contract: &Contract, sequence: u64, author: AgentId) -> ContractEvent {
        ContractEvent::new(
            *contract.id(),
            sequence,
            author,
            EventKind::Opened(contract.clone()),
        )
    }

    fn event(
        contract: &Contract,
        sequence: u64,
        author: AgentId,
        kind: EventKind,
    ) -> ContractEvent {
        ContractEvent::new(*contract.id(), sequence, author, kind)
    }

    const BUYER: fn() -> AgentId = || agent(1);
    const SELLER: fn() -> AgentId = || agent(2);
    const STRANGER: fn() -> AgentId = || agent(9);
    const VERIFIER: fn() -> AgentId = || agent(3);

    /// Buyer 1, seller 2, verifier 3, one milestone (id 0, 1000 msat, `Deterministic` evidence).
    fn sample_contract_with_verifier() -> Contract {
        self_certifying_contract(
            BUYER(),
            SELLER(),
            vec![milestone(0, 1_000)],
            Some(VERIFIER()),
        )
    }

    /// Same as [`sample_contract_with_verifier`] but the milestone demands `Subjective` evidence,
    /// which never permits automatic settlement regardless of who reports a verdict.
    fn sample_contract_with_verifier_and_subjective_milestone() -> Contract {
        self_certifying_contract(
            BUYER(),
            SELLER(),
            vec![Milestone::new(
                MilestoneId::from_u32(0),
                Msat::from_u64(1_000),
                DeliverableRef::new(ContentDigest::from_bytes([0; 32])),
                EvidenceRequirement::Subjective,
                Deadline::Unspecified,
            )],
            Some(VERIFIER()),
        )
    }

    #[test]
    fn opening_succeeds_and_initializes_milestones_pending() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        let state = log.state().unwrap();
        assert_eq!(state.contract(), &contract);
        assert_eq!(state.last_sequence(), 1);
        assert!(!state.is_cancelled());
        assert_eq!(
            state.milestone_state(MilestoneId::from_u32(0)),
            Some(MilestoneState::Pending)
        );
    }

    #[test]
    fn second_opened_event_is_rejected_and_state_is_unchanged() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        let before = log.state().cloned();

        let result = log.apply(&opened(&contract, 2, SELLER()));

        assert_eq!(result, Err(TransitionError::AlreadyOpened));
        assert_eq!(log.state().cloned(), before);
    }

    #[test]
    fn event_before_opened_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();

        let result = log.apply(&event(
            &contract,
            1,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ));

        assert_eq!(result, Err(TransitionError::NotYetOpened));
        assert!(log.state().is_none());
    }

    #[test]
    fn opened_event_with_mismatched_contract_id_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        let wrong_id = contract_id(99);

        let result = log.apply(&ContractEvent::new(
            wrong_id,
            1,
            BUYER(),
            EventKind::Opened(contract.clone()),
        ));

        assert_eq!(
            result,
            Err(TransitionError::WrongContract {
                expected: *contract.id(),
                got: wrong_id,
            })
        );
        assert!(log.state().is_none());
    }

    #[test]
    fn opened_event_with_a_self_inconsistent_contract_id_is_rejected() {
        // Unlike `opened_event_with_mismatched_contract_id_is_rejected` above (event.contract()
        // vs contract.id()), this tampers `contract.id()` itself against its own recomputed hash
        // while keeping event.contract() == contract.id() — the two fields the WrongContract
        // check compares agree, so only the § 3.2 self-certification check can catch this.
        let real = sample_contract();
        let tampered = Contract::new(
            contract_id(200), // not derive_contract_id(...) of the body below
            *real.buyer(),
            *real.seller(),
            real.milestones().to_vec(),
        );
        assert_ne!(*tampered.id(), tampered.compute_id().unwrap());

        let mut log = ContractLog::new();
        let result = log.apply(&opened(&tampered, 1, BUYER()));

        assert_eq!(result, Err(TransitionError::ContractIdNotSelfCertifying));
        assert!(log.state().is_none());
    }

    #[test]
    fn opened_event_with_two_milestones_sharing_an_id_is_rejected() {
        let buyer = BUYER();
        let seller = SELLER();
        let milestones = vec![milestone(0, 1_000), milestone(0, 2_000)];
        let id = satbraid_protocol::encoding::domain::derive_contract_id(
            &buyer,
            &seller,
            &milestones,
            None,
        )
        .unwrap();
        let contract = Contract::new(id, buyer, seller, milestones);

        let mut log = ContractLog::new();
        let result = log.apply(&opened(&contract, 1, buyer));

        assert_eq!(
            result,
            Err(TransitionError::DuplicateMilestoneId(
                MilestoneId::from_u32(0)
            ))
        );
        assert!(log.state().is_none());
    }

    #[test]
    fn opened_by_a_non_party_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();

        let result = log.apply(&opened(&contract, 1, STRANGER()));

        assert_eq!(result, Err(TransitionError::NotAParty));
        assert!(log.state().is_none());
    }

    #[test]
    fn delivered_by_buyer_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        let before = log.state().cloned();

        let result = log.apply(&event(
            &contract,
            2,
            BUYER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ));

        assert_eq!(
            result,
            Err(TransitionError::WrongRole {
                required: satbraid_protocol::PartyRole::Seller
            })
        );
        assert_eq!(log.state().cloned(), before);
    }

    #[test]
    fn delivered_by_a_non_party_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        let result = log.apply(&event(
            &contract,
            2,
            STRANGER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ));

        assert_eq!(result, Err(TransitionError::NotAParty));
    }

    #[test]
    fn delivering_an_unknown_milestone_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        let unknown = MilestoneId::from_u32(999);
        let result = log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(unknown, delivered(7)),
        ));

        assert_eq!(result, Err(TransitionError::UnknownMilestone(unknown)));
    }

    #[test]
    fn accepting_before_delivered_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        let result = log.apply(&event(
            &contract,
            2,
            BUYER(),
            EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
        ));

        assert_eq!(
            result,
            Err(TransitionError::IllegalMilestoneState {
                milestone: MilestoneId::from_u32(0),
                actual: MilestoneState::Pending,
            })
        );
    }

    #[test]
    fn accepting_by_seller_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ))
        .unwrap();

        let result = log.apply(&event(
            &contract,
            3,
            SELLER(),
            EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
        ));

        assert_eq!(
            result,
            Err(TransitionError::WrongRole {
                required: satbraid_protocol::PartyRole::Buyer
            })
        );
    }

    #[test]
    fn disputing_by_seller_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ))
        .unwrap();

        let result = log.apply(&event(
            &contract,
            3,
            SELLER(),
            EventKind::MilestoneDisputed(MilestoneId::from_u32(0)),
        ));

        assert_eq!(
            result,
            Err(TransitionError::WrongRole {
                required: satbraid_protocol::PartyRole::Buyer
            })
        );
    }

    fn disputed_log(contract: &Contract) -> ContractLog {
        let id = MilestoneId::from_u32(0);
        let mut log = ContractLog::new();
        log.apply(&opened(contract, 1, BUYER())).unwrap();
        log.apply(&event(
            contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(id, delivered(1)),
        ))
        .unwrap();
        log.apply(&event(
            contract,
            3,
            BUYER(),
            EventKind::MilestoneDisputed(id),
        ))
        .unwrap();
        log
    }

    #[test]
    fn a_disputed_milestone_can_be_delivered_again_up_to_the_maximum() {
        let contract = sample_contract();
        let id = MilestoneId::from_u32(0);
        let mut log = disputed_log(&contract);
        let mut sequence = 3;
        for round in 1..=MAX_REDELIVERIES {
            sequence += 1;
            log.apply(&event(
                &contract,
                sequence,
                SELLER(),
                EventKind::MilestoneDelivered(id, delivered(10 + round)),
            ))
            .unwrap();
            let state = log.state().unwrap();
            assert_eq!(state.redeliveries(id), round);
            assert_eq!(state.delivered_digest(id), Some(delivered(10 + round)));
            sequence += 1;
            log.apply(&event(
                &contract,
                sequence,
                BUYER(),
                EventKind::MilestoneDisputed(id),
            ))
            .unwrap();
        }

        let before = log.state().cloned();
        let result = log.apply(&event(
            &contract,
            sequence + 1,
            SELLER(),
            EventKind::MilestoneDelivered(id, delivered(99)),
        ));
        assert_eq!(result, Err(TransitionError::NoRedeliveriesLeft(id)));
        assert_eq!(log.state().cloned(), before);

        // The buyer can still take the work as it is.
        log.apply(&event(
            &contract,
            sequence + 1,
            BUYER(),
            EventKind::MilestoneAccepted(id),
        ))
        .unwrap();
    }

    #[test]
    fn only_the_buyer_can_accept_a_disputed_milestone() {
        let contract = sample_contract();
        let id = MilestoneId::from_u32(0);
        for (author, expected) in [
            (
                SELLER(),
                TransitionError::WrongRole {
                    required: PartyRole::Buyer,
                },
            ),
            (STRANGER(), TransitionError::NotAParty),
        ] {
            let mut log = disputed_log(&contract);
            let result = log.apply(&event(
                &contract,
                4,
                author,
                EventKind::MilestoneAccepted(id),
            ));
            assert_eq!(result, Err(expected));
            assert_eq!(
                log.state().unwrap().milestone_state(id),
                Some(MilestoneState::Disputed)
            );
        }
    }

    #[test]
    fn a_verifier_cannot_settle_over_a_complaint_even_after_a_timeout() {
        let contract = sample_contract_with_verifier();
        let id = MilestoneId::from_u32(0);
        let mut log = disputed_log(&contract);
        let pass = EventKind::MilestoneVerified(id, Verdict::Pass);
        assert!(log
            .apply(&event(&contract, 4, VERIFIER(), pass.clone()))
            .is_err());
        log.apply(&event(
            &contract,
            4,
            SELLER(),
            EventKind::MilestoneDelivered(id, delivered(2)),
        ))
        .unwrap();
        let refused = Err(TransitionError::OnlyBuyerAcceptsAfterDispute(id));
        assert_eq!(
            log.apply(&event(&contract, 5, VERIFIER(), pass.clone())),
            refused
        );
        // Going through a timeout must not wash the complaint off.
        log.apply(&event(
            &contract,
            5,
            SELLER(),
            EventKind::MilestoneTimedOut(id),
        ))
        .unwrap();
        log.apply(&event(
            &contract,
            6,
            SELLER(),
            EventKind::MilestoneDelivered(id, delivered(3)),
        ))
        .unwrap();
        assert_eq!(log.apply(&event(&contract, 7, VERIFIER(), pass)), refused);
        log.apply(&event(
            &contract,
            7,
            BUYER(),
            EventKind::MilestoneAccepted(id),
        ))
        .unwrap();
    }

    #[test]
    fn an_acceptance_signed_for_the_next_sequence_cannot_hit_a_later_delivery() {
        let contract = sample_contract();
        let id = MilestoneId::from_u32(0);
        let mut log = disputed_log(&contract);
        let accept = event(&contract, 4, BUYER(), EventKind::MilestoneAccepted(id));
        log.apply(&event(
            &contract,
            4,
            SELLER(),
            EventKind::MilestoneDelivered(id, delivered(2)),
        ))
        .unwrap();
        assert!(matches!(
            log.apply(&accept),
            Err(TransitionError::NotAfterLastSequence { .. })
        ));
    }

    #[test]
    fn disputing_before_delivered_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        let result = log.apply(&event(
            &contract,
            2,
            BUYER(),
            EventKind::MilestoneDisputed(MilestoneId::from_u32(0)),
        ));

        assert_eq!(
            result,
            Err(TransitionError::IllegalMilestoneState {
                milestone: MilestoneId::from_u32(0),
                actual: MilestoneState::Pending,
            })
        );
    }

    #[test]
    fn timeout_by_a_non_party_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        let result = log.apply(&event(
            &contract,
            2,
            STRANGER(),
            EventKind::MilestoneTimedOut(MilestoneId::from_u32(0)),
        ));

        assert_eq!(result, Err(TransitionError::NotAParty));
    }

    #[test]
    fn timeout_after_accepted_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ))
        .unwrap();
        log.apply(&event(
            &contract,
            3,
            BUYER(),
            EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
        ))
        .unwrap();

        let result = log.apply(&event(
            &contract,
            4,
            SELLER(),
            EventKind::MilestoneTimedOut(MilestoneId::from_u32(0)),
        ));

        assert_eq!(
            result,
            Err(TransitionError::IllegalMilestoneState {
                milestone: MilestoneId::from_u32(0),
                actual: MilestoneState::Accepted,
            })
        );
    }

    #[test]
    fn cancel_by_a_non_party_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        let result = log.apply(&event(&contract, 2, STRANGER(), EventKind::Cancelled));

        assert_eq!(result, Err(TransitionError::NotAParty));
    }

    #[test]
    fn event_after_cancelled_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(&contract, 2, BUYER(), EventKind::Cancelled))
            .unwrap();
        assert!(log.state().unwrap().is_cancelled());

        let result = log.apply(&event(
            &contract,
            3,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ));

        assert_eq!(result, Err(TransitionError::ContractCancelled));
    }

    #[test]
    fn wrong_contract_on_a_non_opening_event_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        let before = log.state().cloned();

        let wrong_id = contract_id(77);
        let result = log.apply(&ContractEvent::new(
            wrong_id,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ));

        assert_eq!(
            result,
            Err(TransitionError::WrongContract {
                expected: *contract.id(),
                got: wrong_id,
            })
        );
        assert_eq!(log.state().cloned(), before);
    }

    #[test]
    fn t18_a_rejected_event_leaves_state_unchanged() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        let before = log.state().cloned();

        // An illegal transition, chosen arbitrarily among many covered above.
        let result = log.apply(&event(
            &contract,
            2,
            BUYER(),
            EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
        ));

        assert!(result.is_err());
        assert_eq!(log.state().cloned(), before, "T-18: no economic effect");
    }

    #[test]
    fn t19_a_timed_out_milestone_can_still_be_delivered_and_accepted() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneTimedOut(MilestoneId::from_u32(0)),
        ))
        .unwrap();
        assert_eq!(
            log.state()
                .unwrap()
                .milestone_state(MilestoneId::from_u32(0)),
            Some(MilestoneState::TimedOut)
        );

        // A timeout alone must not foreclose a later, legitimate resolution (I-9).
        log.apply(&event(
            &contract,
            3,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ))
        .unwrap();
        log.apply(&event(
            &contract,
            4,
            BUYER(),
            EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
        ))
        .unwrap();

        assert_eq!(
            log.state()
                .unwrap()
                .milestone_state(MilestoneId::from_u32(0)),
            Some(MilestoneState::Accepted)
        );
    }

    #[test]
    fn t20_replaying_the_same_sequence_is_idempotent() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        let delivered = event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        log.apply(&delivered).unwrap();
        let after_first_apply = log.state().cloned();

        // Re-applying the identical event (same sequence) must be rejected and must not change
        // state: the log after the (rejected) replay equals the log after the original apply.
        let result = log.apply(&delivered);

        assert_eq!(
            result,
            Err(TransitionError::NotAfterLastSequence {
                last_applied: 2,
                got: 2,
            })
        );
        assert_eq!(log.state().cloned(), after_first_apply);
    }

    #[test]
    fn out_of_order_sequence_is_rejected() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 5, BUYER())).unwrap();

        // A lower sequence than the last applied one is rejected, the same as an exact replay.
        let result = log.apply(&event(
            &contract,
            3,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ));

        assert_eq!(
            result,
            Err(TransitionError::NotAfterLastSequence {
                last_applied: 5,
                got: 3,
            })
        );
    }

    #[test]
    fn gaps_in_sequence_are_permitted() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        // Sequence jumps from 1 to 100: a gap, not a replay or reorder, so it is accepted.
        let result = log.apply(&event(
            &contract,
            100,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ));

        assert!(result.is_ok());
        assert_eq!(log.state().unwrap().last_sequence(), 100);
    }

    #[test]
    fn full_happy_path_delivers_and_accepts_a_milestone() {
        let contract = sample_contract();
        let mut log = ContractLog::new();

        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ))
        .unwrap();
        log.apply(&event(
            &contract,
            3,
            BUYER(),
            EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
        ))
        .unwrap();

        let state = log.state().unwrap();
        assert_eq!(
            state.milestone_state(MilestoneId::from_u32(0)),
            Some(MilestoneState::Accepted)
        );
        assert_eq!(state.last_sequence(), 3);
        assert!(!state.is_cancelled());
    }

    // -----------------------------------------------------------------------------------------
    // ADR-0011: independent verifier role, `EventKind::MilestoneVerified`.
    // -----------------------------------------------------------------------------------------

    #[test]
    fn opening_with_verifier_equal_to_buyer_is_rejected() {
        let contract = self_certifying_contract(
            BUYER(),
            SELLER(),
            vec![milestone(0, 1_000)],
            Some(BUYER()), // same as buyer
        );
        let mut log = ContractLog::new();

        let result = log.apply(&opened(&contract, 1, BUYER()));

        assert_eq!(result, Err(TransitionError::VerifierNotDistinctFromParties));
        assert!(log.state().is_none());
    }

    #[test]
    fn opening_with_verifier_equal_to_seller_is_rejected() {
        let contract = self_certifying_contract(
            BUYER(),
            SELLER(),
            vec![milestone(0, 1_000)],
            Some(SELLER()), // same as seller
        );
        let mut log = ContractLog::new();

        let result = log.apply(&opened(&contract, 1, BUYER()));

        assert_eq!(result, Err(TransitionError::VerifierNotDistinctFromParties));
        assert!(log.state().is_none());
    }

    #[test]
    fn opening_with_a_distinct_verifier_succeeds() {
        let contract = sample_contract_with_verifier();
        let mut log = ContractLog::new();

        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        assert!(log.state().is_some());
    }

    #[test]
    fn milestone_verified_from_the_buyer_is_rejected() {
        let contract = sample_contract_with_verifier();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ))
        .unwrap();

        let result = log.apply(&event(
            &contract,
            3,
            BUYER(),
            EventKind::MilestoneVerified(MilestoneId::from_u32(0), Verdict::Pass),
        ));

        assert_eq!(
            result,
            Err(TransitionError::WrongRole {
                required: PartyRole::Verifier,
            })
        );
    }

    #[test]
    fn milestone_verified_from_the_seller_is_rejected() {
        let contract = sample_contract_with_verifier();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ))
        .unwrap();

        let result = log.apply(&event(
            &contract,
            3,
            SELLER(),
            EventKind::MilestoneVerified(MilestoneId::from_u32(0), Verdict::Pass),
        ));

        assert_eq!(
            result,
            Err(TransitionError::WrongRole {
                required: PartyRole::Verifier,
            })
        );
    }

    #[test]
    fn milestone_verified_on_a_contract_with_no_verifier_is_rejected() {
        let contract = sample_contract(); // built with `Contract::new`, no verifier
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ))
        .unwrap();

        let result = log.apply(&event(
            &contract,
            3,
            VERIFIER(), // no such role exists on this contract at all
            EventKind::MilestoneVerified(MilestoneId::from_u32(0), Verdict::Pass),
        ));

        assert_eq!(result, Err(TransitionError::NoVerifierConfigured));
    }

    #[test]
    fn a_pass_verdict_from_the_correct_verifier_settles_the_milestone() {
        let contract = sample_contract_with_verifier();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ))
        .unwrap();

        log.apply(&event(
            &contract,
            3,
            VERIFIER(),
            EventKind::MilestoneVerified(MilestoneId::from_u32(0), Verdict::Pass),
        ))
        .unwrap();

        assert_eq!(
            log.state()
                .unwrap()
                .milestone_state(MilestoneId::from_u32(0)),
            Some(MilestoneState::Accepted)
        );
    }

    #[test]
    fn fail_and_unknown_verdicts_are_rejected_and_leave_the_milestone_unchanged() {
        // I-9 / L-14: neither verdict may reach any state change, punitive or otherwise.
        for verdict in [Verdict::Fail, Verdict::Unknown] {
            let contract = sample_contract_with_verifier();
            let mut log = ContractLog::new();
            log.apply(&opened(&contract, 1, BUYER())).unwrap();
            log.apply(&event(
                &contract,
                2,
                SELLER(),
                EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
            ))
            .unwrap();
            let before = log.state().cloned();

            let result = log.apply(&event(
                &contract,
                3,
                VERIFIER(),
                EventKind::MilestoneVerified(MilestoneId::from_u32(0), verdict),
            ));

            assert_eq!(
                result,
                Err(TransitionError::VerdictDoesNotPermitAutomaticSettlement {
                    milestone: MilestoneId::from_u32(0),
                    verdict,
                })
            );
            assert_eq!(
                log.state().cloned(),
                before,
                "verdict {verdict:?} must leave state exactly as it was"
            );
        }
    }

    #[test]
    fn a_pass_verdict_on_a_subjective_milestone_is_rejected_even_from_the_correct_verifier() {
        let contract = sample_contract_with_verifier_and_subjective_milestone();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();
        log.apply(&event(
            &contract,
            2,
            SELLER(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        ))
        .unwrap();

        let result = log.apply(&event(
            &contract,
            3,
            VERIFIER(),
            EventKind::MilestoneVerified(MilestoneId::from_u32(0), Verdict::Pass),
        ));

        assert_eq!(
            result,
            Err(
                TransitionError::EvidenceClassDoesNotPermitAutomaticSettlement {
                    milestone: MilestoneId::from_u32(0),
                    evidence_requirement: EvidenceRequirement::Subjective,
                }
            )
        );
    }

    #[test]
    fn milestone_verified_before_delivered_is_rejected() {
        let contract = sample_contract_with_verifier();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        let result = log.apply(&event(
            &contract,
            2,
            VERIFIER(),
            EventKind::MilestoneVerified(MilestoneId::from_u32(0), Verdict::Pass),
        ));

        assert_eq!(
            result,
            Err(TransitionError::IllegalMilestoneState {
                milestone: MilestoneId::from_u32(0),
                actual: MilestoneState::Pending,
            })
        );
    }

    #[test]
    fn milestone_verified_for_an_unknown_milestone_is_rejected() {
        let contract = sample_contract_with_verifier();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 1, BUYER())).unwrap();

        let unknown = MilestoneId::from_u32(999);
        let result = log.apply(&event(
            &contract,
            2,
            VERIFIER(),
            EventKind::MilestoneVerified(unknown, Verdict::Pass),
        ));

        assert_eq!(result, Err(TransitionError::UnknownMilestone(unknown)));
    }

    /// T-21 — no state transition increases the amount authorized by a prior authorization.
    ///
    /// `docs/security/SECURITY_INVARIANTS.md` lists T-21, and until now it was the **only**
    /// testable invariant with no coverage anywhere in `crates/`. Task 4 recorded it as
    /// "not-yet-applicable (no amount concept in this crate)"; that stopped being true once
    /// `Milestone` gained `amount`, so the invariant is testable and this is it.
    ///
    /// Like T-15..T-17, the guarantee is structural — it holds because **no event kind after
    /// `Opened` carries an amount at all**, so there is nothing for a transition to raise. A
    /// guarantee shaped that way is invisible to ordinary tests: nothing would fail if someone
    /// added an amount-carrying event kind. This test is what would fail.
    #[test]
    fn t21_no_transition_after_opened_changes_any_milestone_amount() {
        let contract = sample_contract_with_verifier();
        let mut log = ContractLog::default();
        log.apply(&opened(&contract, 0, BUYER())).unwrap();

        let amounts_before: Vec<Msat> = log
            .state()
            .unwrap()
            .contract()
            .milestones()
            .iter()
            .map(satbraid_protocol::contract::Milestone::amount)
            .collect();
        assert!(
            !amounts_before.is_empty(),
            "the fixture must carry a milestone to be meaningful"
        );

        let id = MilestoneId::from_u32(0);
        // Every event kind the machine accepts after `Opened`, applied for real. Some of these are
        // mutually exclusive, so each is attempted and refusals are ignored on purpose: the point
        // is that neither a successful transition nor a rejected one may move an amount.
        let attempts = [
            EventKind::MilestoneDelivered(id, delivered(7)),
            EventKind::MilestoneAccepted(id),
            EventKind::MilestoneDisputed(id),
            EventKind::MilestoneVerified(id, Verdict::Pass),
            EventKind::MilestoneTimedOut(id),
            EventKind::Cancelled,
        ];
        // Counted, not assumed: if every attempt below were refused, this test would still pass
        // while exercising nothing but the rejection path. The assertion after the loop is what
        // makes it non-vacuous.
        let mut accepted = 0usize;
        for (offset, kind) in attempts.into_iter().enumerate() {
            let sequence = (offset as u64) + 1;
            for author in [BUYER(), SELLER(), VERIFIER(), STRANGER()] {
                if log
                    .apply(&event(&contract, sequence, author, kind.clone()))
                    .is_ok()
                {
                    accepted = accepted.saturating_add(1);
                }

                let amounts_now: Vec<Msat> = log
                    .state()
                    .unwrap()
                    .contract()
                    .milestones()
                    .iter()
                    .map(satbraid_protocol::contract::Milestone::amount)
                    .collect();
                assert_eq!(
                    amounts_now, amounts_before,
                    "a transition changed a milestone amount: {kind:?} by {author:?}"
                );
            }
        }
        assert!(
            accepted > 0,
            "vacuous: every transition was refused, so no successful transition was ever checked"
        );
    }

    /// T-21, the one route by which amounts *could* be swapped: a second `Opened` carrying a
    /// different price. It must be refused, and must leave the original amounts untouched.
    #[test]
    fn t21_a_second_opened_cannot_reprice_an_open_contract() {
        let original = sample_contract();
        let mut log = ContractLog::default();
        log.apply(&opened(&original, 0, BUYER())).unwrap();

        // Same id, same parties, ten times the price.
        let repriced = Contract::new(
            contract_id(1),
            agent(1),
            agent(2),
            vec![milestone(0, 10_000)],
        );
        let result = log.apply(&opened(&repriced, 1, BUYER()));
        assert_eq!(result, Err(TransitionError::AlreadyOpened));

        let amount = log
            .state()
            .unwrap()
            .contract()
            .milestones()
            .first()
            .unwrap()
            .amount();
        assert_eq!(
            amount,
            Msat::from_u64(1_000),
            "a refused re-open must not reprice the contract"
        );
    }

    #[test]
    fn a_delivery_records_what_it_claimed_to_deliver() {
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 0, *contract.buyer())).unwrap();
        let milestone = MilestoneId::from_u32(0);
        assert_eq!(log.state().unwrap().delivered_digest(milestone), None);

        log.apply(&ContractEvent::new(
            *contract.id(),
            1,
            *contract.seller(),
            EventKind::MilestoneDelivered(milestone, delivered(42)),
        ))
        .unwrap();

        assert_eq!(
            log.state().unwrap().delivered_digest(milestone),
            Some(delivered(42))
        );
    }

    #[test]
    fn a_delivery_digest_unequal_to_the_agreed_deliverable_is_still_a_legal_delivery() {
        // ADR-0047: comparing the two is verification, which has its own role and evidence-class
        // gate. Delivery must not become a second, ungated settlement path.
        let contract = sample_contract();
        let agreed = *contract.milestones()[0].deliverable();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 0, *contract.buyer())).unwrap();

        let claimed = delivered(0xAB);
        assert_ne!(claimed, agreed);
        log.apply(&ContractEvent::new(
            *contract.id(),
            1,
            *contract.seller(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), claimed),
        ))
        .unwrap();

        assert_eq!(
            log.state()
                .unwrap()
                .milestone_state(MilestoneId::from_u32(0)),
            Some(MilestoneState::Delivered)
        );
        assert_eq!(
            log.state()
                .unwrap()
                .delivered_digest(MilestoneId::from_u32(0)),
            Some(claimed)
        );
    }

    #[test]
    fn a_rejected_delivery_records_no_digest() {
        // A refused transition has zero effect, the digest map included.
        let contract = sample_contract();
        let mut log = ContractLog::new();
        log.apply(&opened(&contract, 0, *contract.buyer())).unwrap();

        // The buyer cannot deliver.
        let refused = log.apply(&ContractEvent::new(
            *contract.id(),
            1,
            *contract.buyer(),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(5)),
        ));
        assert!(refused.is_err());
        assert_eq!(
            log.state()
                .unwrap()
                .delivered_digest(MilestoneId::from_u32(0)),
            None
        );
    }
}
