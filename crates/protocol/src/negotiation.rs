//! Negotiation message shapes.
//!
//! `docs/PROTOCOL.md` § Object agenda item 3: counter, accept, withdraw. (The fourth named
//! message, "proposal", is [`crate::offer::Quote`] — see that module's docs for why no separate
//! type was added.)
//!
//! **Structure only.** There is no state machine here: nothing in this module tracks which
//! messages were actually exchanged, in what order, or whether a given message is a legal move
//! given what came before. That is `satbraid-contracts` (queue Task 4). Constructing any type here
//! asserts nothing about the negotiation it claims to be part of.
//!
//! # The trap this module avoids
//!
//! A type named `Accept` is one field away from becoming a settlement decision. It is not one
//! here: an [`Accept`] value says "an agent sent this message," nothing more. It does not
//! establish that the other party saw it, that a contract now exists, or that anything is owed.
//! None of the four types in this module (`Quote`/"proposal", [`Counter`], [`Accept`],
//! [`Withdraw`]) carries a status, outcome, or "is this negotiation done" field or method — adding
//! one would reintroduce exactly the evidence-laundering invariant I-1, I-6 and I-7 exist to
//! forbid, just one layer up from evidence.
//!
//! # Replay — left `UNRESOLVED`
//!
//! `docs/PROTOCOL.md` requires that "every message that can be replayed MUST specify its replay
//! behavior" (I-21). Whether sending the same [`Withdraw`] twice means anything different the
//! second time, or whether two [`Accept`] messages for the same [`crate::offer::ProposalId`] from
//! the same party are one event or two, is genuinely unclear at the structure-only layer: it
//! depends on how `satbraid-contracts` folds a sequence of these into state (ADR-0004). Left
//! `UNRESOLVED` here rather than deciding it by accident.

use satbraid_primitives::identity::AgentId;
use satbraid_primitives::money::Msat;

use crate::offer::{OfferId, ProposalId};

/// What a message in this module refers to: either the original [`OfferId`] (for a message
/// responding to an offer directly) or a [`ProposalId`] (for a message responding to a `Quote` or
/// a prior [`Counter`]).
///
/// A message reference, not a claim that the referenced thing exists, is unexpired, or is still
/// open. This crate does not track any of that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NegotiationRef {
    /// Refers back to the original offer.
    Offer(OfferId),
    /// Refers back to a `Quote` or a prior [`Counter`].
    Proposal(ProposalId),
}

/// A counter-proposal, responding to a `Quote` or an earlier [`Counter`] with different terms.
///
/// Carries its own [`ProposalId`] so a later message can respond to *this* counter in turn, the
/// same way a `Quote` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counter {
    id: ProposalId,
    responds_to: ProposalId,
    countering_party: AgentId,
    amount: Msat,
}

impl Counter {
    /// Describes a counter-proposal. Performs no validation: nothing here checks that
    /// `responds_to` names a message that exists, or that `countering_party` was a participant in
    /// the negotiation so far.
    #[must_use]
    pub const fn new(
        id: ProposalId,
        responds_to: ProposalId,
        countering_party: AgentId,
        amount: Msat,
    ) -> Self {
        Self {
            id,
            responds_to,
            countering_party,
            amount,
        }
    }

    /// This counter's own identifier, for later reference.
    #[must_use]
    pub const fn id(&self) -> ProposalId {
        self.id
    }

    /// The `Quote` or prior [`Counter`] this one responds to.
    #[must_use]
    pub const fn responds_to(&self) -> ProposalId {
        self.responds_to
    }

    /// The agent making this counter-proposal.
    ///
    /// Not necessarily distinct from any other party in the negotiation, and this type does not
    /// check that it is (I-10, I-11).
    #[must_use]
    pub const fn countering_party(&self) -> &AgentId {
        &self.countering_party
    }

    /// The amount named in the counter-proposal.
    #[must_use]
    pub const fn amount(&self) -> Msat {
        self.amount
    }
}

/// A party accepting specific terms.
///
/// Records only that the message was sent and what it refers to — see the module docs' "trap"
/// section. It does not establish that a contract now exists; that determination belongs to
/// `satbraid-contracts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Accept {
    accepted: NegotiationRef,
    accepting_party: AgentId,
}

impl Accept {
    /// Describes an acceptance. Performs no validation: nothing here checks that `accepted` names
    /// a message that exists, is unwithdrawn, or was addressed to `accepting_party`.
    #[must_use]
    pub const fn new(accepted: NegotiationRef, accepting_party: AgentId) -> Self {
        Self {
            accepted,
            accepting_party,
        }
    }

    /// What is being accepted.
    #[must_use]
    pub const fn accepted(&self) -> NegotiationRef {
        self.accepted
    }

    /// The agent accepting.
    ///
    /// Not necessarily the party the accepted message was addressed to, and this type does not
    /// check that it is (I-10, I-11).
    #[must_use]
    pub const fn accepting_party(&self) -> &AgentId {
        &self.accepting_party
    }
}

/// A party withdrawing a prior offer or proposal.
///
/// Records only that the message was sent and what it refers to. It does not establish that the
/// withdrawn thing still existed at the time, that the other party saw the withdrawal, or that
/// silence after a withdrawal means anything (I-9): absence is never proof of misconduct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Withdraw {
    withdrawn: NegotiationRef,
    withdrawing_party: AgentId,
}

impl Withdraw {
    /// Describes a withdrawal. Performs no validation: nothing here checks that `withdrawn` names
    /// a message that exists or that it belonged to `withdrawing_party`.
    #[must_use]
    pub const fn new(withdrawn: NegotiationRef, withdrawing_party: AgentId) -> Self {
        Self {
            withdrawn,
            withdrawing_party,
        }
    }

    /// What is being withdrawn.
    #[must_use]
    pub const fn withdrawn(&self) -> NegotiationRef {
        self.withdrawn
    }

    /// The agent withdrawing.
    ///
    /// Not necessarily the party that made the withdrawn offer or proposal, and this type does not
    /// check that it is (I-10, I-11) — a mismatch here is a later layer's problem to reject.
    #[must_use]
    pub const fn withdrawing_party(&self) -> &AgentId {
        &self.withdrawing_party
    }
}

#[cfg(test)]
mod tests {
    use super::{Accept, Counter, NegotiationRef, Withdraw};
    use crate::offer::{OfferId, ProposalId, OFFER_ID_LEN, PROPOSAL_ID_LEN};
    use satbraid_primitives::identity::{AgentId, AGENT_ID_LEN};
    use satbraid_primitives::money::Msat;

    fn agent(fill: u8) -> AgentId {
        AgentId::from_bytes([fill; AGENT_ID_LEN])
    }

    fn offer_id(fill: u8) -> OfferId {
        OfferId::from_bytes([fill; OFFER_ID_LEN])
    }

    fn proposal_id(fill: u8) -> ProposalId {
        ProposalId::from_bytes([fill; PROPOSAL_ID_LEN])
    }

    #[test]
    fn counter_is_constructible_at_zero_and_maximum_amount() {
        let zero = Counter::new(proposal_id(2), proposal_id(1), agent(1), Msat::ZERO);
        assert_eq!(zero.id(), proposal_id(2));
        assert_eq!(zero.responds_to(), proposal_id(1));
        assert_eq!(zero.countering_party(), &agent(1));
        assert_eq!(zero.amount(), Msat::ZERO);

        let max = Counter::new(proposal_id(2), proposal_id(1), agent(1), Msat::MAX);
        assert_eq!(max.amount(), Msat::MAX);
    }

    #[test]
    fn counters_with_different_targets_compare_unequal() {
        let one = Counter::new(proposal_id(2), proposal_id(1), agent(1), Msat::from_u64(5));
        let two = Counter::new(proposal_id(2), proposal_id(9), agent(1), Msat::from_u64(5));
        assert_ne!(one, two);
    }

    #[test]
    fn negotiation_ref_distinguishes_offer_from_proposal() {
        // An OfferId and a ProposalId with the same underlying bytes must not be confusable —
        // they are different variants, and this type does not treat them as interchangeable.
        let via_offer = NegotiationRef::Offer(offer_id(1));
        let via_proposal = NegotiationRef::Proposal(proposal_id(1));
        assert_ne!(via_offer, via_proposal);
    }

    #[test]
    fn accept_can_reference_either_an_offer_or_a_proposal() {
        let accept_offer = Accept::new(NegotiationRef::Offer(offer_id(1)), agent(1));
        assert_eq!(accept_offer.accepted(), NegotiationRef::Offer(offer_id(1)));
        assert_eq!(accept_offer.accepting_party(), &agent(1));

        let accept_proposal = Accept::new(NegotiationRef::Proposal(proposal_id(1)), agent(2));
        assert_eq!(
            accept_proposal.accepted(),
            NegotiationRef::Proposal(proposal_id(1))
        );
    }

    #[test]
    fn accepting_party_need_not_match_any_prior_party() {
        // Not checked by this type (I-10, I-11).
        let accept = Accept::new(NegotiationRef::Offer(offer_id(1)), agent(9));
        assert_eq!(accept.accepting_party(), &agent(9));
    }

    #[test]
    fn withdraw_can_reference_either_an_offer_or_a_proposal() {
        let withdraw_offer = Withdraw::new(NegotiationRef::Offer(offer_id(1)), agent(1));
        assert_eq!(
            withdraw_offer.withdrawn(),
            NegotiationRef::Offer(offer_id(1))
        );
        assert_eq!(withdraw_offer.withdrawing_party(), &agent(1));

        let withdraw_proposal = Withdraw::new(NegotiationRef::Proposal(proposal_id(1)), agent(2));
        assert_eq!(
            withdraw_proposal.withdrawn(),
            NegotiationRef::Proposal(proposal_id(1))
        );
    }

    #[test]
    fn withdraws_with_different_parties_compare_unequal() {
        let one = Withdraw::new(NegotiationRef::Offer(offer_id(1)), agent(1));
        let two = Withdraw::new(NegotiationRef::Offer(offer_id(1)), agent(2));
        assert_ne!(one, two);
    }
}
