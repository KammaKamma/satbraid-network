//! Contract events: the only thing transmitted, per ADR-0004.
//!
//! State is derived by folding events. This module contains untrusted event descriptions only;
//! constructing one does not authenticate its claimed author. [`crate::SignedContractEvent`]
//! carries a signature outside the canonical body. ADR-0016 requires the economic kernel to
//! verify that signature before any mutation; [`crate::state::ContractLog::apply`] separately
//! checks roles, sequence and transitions and is not a payment-authorization boundary.
use satbraid_protocol::{AgentId, Contract, ContractId, DeliverableRef, MilestoneId, Verdict};

/// One event in a contract's history.
///
/// Carries `(contract, sequence, author)` per ADR-0004: the `(contract, sequence)` pair is the
/// replay key. Constructing an event asserts nothing about its legality — that is decided by
/// [`crate::state::ContractLog::apply`], not by this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractEvent {
    contract: ContractId,
    sequence: u64,
    author: AgentId,
    kind: EventKind,
}

impl ContractEvent {
    /// Describes an event. Performs no validation: nothing here checks that `sequence` is in
    /// order, that `author` holds a role that permits `kind`, or that `contract` matches anything.
    #[must_use]
    pub const fn new(
        contract: ContractId,
        sequence: u64,
        author: AgentId,
        kind: EventKind,
    ) -> Self {
        Self {
            contract,
            sequence,
            author,
            kind,
        }
    }

    /// The contract this event belongs to.
    #[must_use]
    pub const fn contract(&self) -> ContractId {
        self.contract
    }

    /// This event's position in its contract's sequence. Part of the replay key alongside
    /// [`Self::contract`] (`docs/PROTOCOL_ENCODING_V0.md` § 5).
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The identity claiming to have caused this event.
    ///
    /// Trusted as given — see the module docs. Naming an [`AgentId`] here proves nothing about
    /// that identity's capacity, honesty, or distinctness from any other identity (I-10, I-11).
    #[must_use]
    pub const fn author(&self) -> &AgentId {
        &self.author
    }

    /// What kind of event this is, and its payload.
    #[must_use]
    pub const fn kind(&self) -> &EventKind {
        &self.kind
    }
}

/// The kinds of event a contract's history may contain.
///
/// Deliberately not extensible from outside this crate in spirit (though not sealed at the type
/// level, since this is a plain enum rather than a trait-based class list like
/// `satbraid_protocol::evidence`): every legal transition in the state machine corresponds to
/// exactly one variant here, and adding a variant means deciding a new transition in
/// `crate::state`, not a decision to make lightly or by an external crate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventKind {
    /// Establishes the contract. Must be the first event applied to a given contract.
    Opened(Contract),
    /// The seller claims to have delivered a milestone's deliverable, naming **what** it claims
    /// to have delivered by content digest (ADR-0047).
    ///
    /// The digest pins the claim to specific bytes: a seller cannot later substitute different
    /// content for what it claimed, and a buyer or verifier fetching the artifact from untrusted
    /// storage can check that the bytes it received are the bytes that were claimed (I-15).
    ///
    /// It establishes **identity, never quality** — a digest says nothing about whether the
    /// artifact is correct or wanted. It is deliberately **not** compared against the milestone's
    /// own [`satbraid_protocol::Milestone::deliverable`] by [`crate::state::ContractLog::apply`]:
    /// that comparison is verification, which has a role and an evidence-class gate of its own
    /// ([`EventKind::MilestoneVerified`], ADR-0011). See ADR-0047 for the full reasoning.
    MilestoneDelivered(MilestoneId, DeliverableRef),
    /// The buyer accepts a delivered milestone.
    ///
    /// **Resolved by ADR-0047**, previously UNRESOLVED: no `Evidence<C, T>` attaches to this, and
    /// no evidence class — `SettlementGrade` included — makes it automatic. Acceptance is an act
    /// by the buyer, who may accept for any reason or none; evidence carried here would decorate
    /// a transition whose legality does not depend on it, and a later reader would be one step
    /// from treating the evidence as having *caused* the acceptance (I-1, I-6).
    ///
    /// Automatic settlement on objective evidence already exists in its correct shape, behind its
    /// own gate: [`EventKind::MilestoneVerified`]. Duplicating that gate here is how one of the
    /// two copies eventually gets weakened.
    ///
    /// Also legal after a dispute (ADR-0061). The event does not name the delivery it accepts, so
    /// sign it for exactly the next sequence number: if the seller delivers again first, the
    /// number is used up and this acceptance is refused.
    MilestoneAccepted(MilestoneId),
    /// The buyer disputes a delivered milestone.
    ///
    /// Records disagreement only. It is not a fraud finding and authorizes no punitive
    /// consequence — see I-1, I-9 and `docs/security/REJECTED_MECHANISMS.md` R-6, R-7. The
    /// seller may deliver again a limited number of times and the buyer may still accept; nothing
    /// else follows from it (ADR-0061).
    MilestoneDisputed(MilestoneId),
    /// The contract's independent verifier reports an objective verdict for a delivered
    /// milestone.
    ///
    /// Per `docs/ADR/0011-independent-verifier-role.md`: legal only from the party holding
    /// [`satbraid_protocol::PartyRole::Verifier`] on this contract, and only causes a transition
    /// (to `Accepted`) when the verdict is [`Verdict::Pass`] on a milestone whose evidence
    /// requirement permits automatic settlement. A [`Verdict::Fail`] or [`Verdict::Unknown`]
    /// verdict is rejected outright — this event never causes any other state change, which is
    /// what keeps I-9/L-14 satisfied: there is no punitive branch for either to reach.
    ///
    /// Carries a bare [`Verdict`], not a full evidence payload or `ObjectiveSettlementProof` —
    /// `crates/contracts` sits upstream of `crates/evidence`/`crates/verifier` in the frozen
    /// architecture and must not depend on either. The verifier's authorship is trusted as given,
    /// the same discipline this crate applies to every other event's `author` (see the module
    /// docs) — this is not cryptographic verification.
    MilestoneVerified(MilestoneId, Verdict),
    /// A party reports that a milestone's deadline has passed.
    ///
    /// This crate has no clock (`docs/ARCHITECTURE.md`) and cannot check that a deadline actually
    /// passed — it only checks that the milestone named is in a state where a timeout is
    /// structurally plausible. A timeout **MUST NOT** be treated as proof of misconduct (I-9,
    /// `docs/security/REJECTED_MECHANISMS.md` R-7): it changes liveness, nothing else.
    MilestoneTimedOut(MilestoneId),
    /// Either party cancels the whole contract. Terminal: no further event is accepted afterward.
    Cancelled,
}
