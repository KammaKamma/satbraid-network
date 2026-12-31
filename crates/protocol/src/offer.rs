//! Offer and quote skeleton types.
//!
//! Structure only, per `docs/PROTOCOL.md` § Object agenda items 2–3. There is no negotiation state
//! machine here (no accept/counter/withdraw — those message *shapes* are in
//! [`crate::negotiation`], but not the logic that interprets them), no validation, and no notion
//! of an offer being live, matched or funded — that is a later task's problem.
//!
//! Constructing any type in this module asserts nothing. An [`Offer`] is a claim somebody made
//! about what they can do, not a verified capability, and a [`Quote`] is a claim somebody made
//! about what they would charge, not an accepted price. Both may have arrived from an adversary.
//! Neither carries a status field: describing a proposal is not the same as recording a decision
//! about it (I-1, I-6, I-7), and a decision belongs in `satbraid-contracts`, not here.
//!
//! # `Quote` is the object agenda's "proposal"
//!
//! `docs/PROTOCOL.md` § Object agenda item 3 names "proposal" as a negotiation message distinct
//! from item 2's offer/quote. Implementing negotiation (queue Task 1c) found no daylight between
//! "a priced, scoped response to a specific offer" (this module's `Quote`, Task 1b) and "a party
//! proposing terms against a specific offer" (the object agenda's "proposal"): both name the first
//! priced counter-move an agent makes against an [`Offer`]. Rather than add a second type for the
//! same concept, `Quote` fills that role, and [`crate::negotiation::Counter`] responds to a
//! [`ProposalId`] (a `Quote`'s id) rather than to a separately-typed proposal.

use satbraid_primitives::identity::AgentId;
use satbraid_primitives::money::Msat;

/// Length of an [`OfferId`] in bytes.
///
/// Deliberately not shared with `satbraid_primitives::digest::DIGEST_LEN` or
/// `crate::contract::CONTRACT_ID_LEN`, for the same reason `CONTRACT_ID_LEN` is its own constant:
/// the coincidence in length must not become an implicit type relationship. See the UNRESOLVED
/// note on [`OfferId`].
pub const OFFER_ID_LEN: usize = 32;

/// Identifies an offer.
///
/// Derived as `tagged_hash("satbraid/v0/offer-id", canonical_bytes(offer_body))` per
/// `docs/PROTOCOL_ENCODING_V0.md` § 3.4 — see [`Offer::compute_id`] and
/// [`crate::encoding::derive_offer_id`] (Task 2, part 4), the same self-certification discipline
/// [`crate::contract::ContractId`] uses. `OfferId::from_bytes` still validates nothing on its
/// own. Two offers with identical bodies derive identical ids by construction, the same open
/// nonce question `docs/PROTOCOL_ENCODING_V0.md` § 7 already raises for `ContractId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OfferId([u8; OFFER_ID_LEN]);

impl OfferId {
    /// Wraps raw offer id bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; OFFER_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; OFFER_ID_LEN] {
        &self.0
    }
}

/// What an agent claims it can do, at what price.
///
/// A claim, not a listing: nothing here says the offer was published anywhere, that anyone has
/// seen it, or that the offering agent can or will honor it. Ranking, indexing and discovery of
/// offers belong to `satbraid-market`, which structurally cannot gain settlement authority over
/// what it indexes (`docs/ARCHITECTURE.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    id: OfferId,
    offering_party: AgentId,
    description: String,
    price: Msat,
}

impl Offer {
    /// Describes an offer. Performs no validation: an empty description or a zero price are both
    /// constructible here and are a later layer's problem.
    #[must_use]
    pub const fn new(
        id: OfferId,
        offering_party: AgentId,
        description: String,
        price: Msat,
    ) -> Self {
        Self {
            id,
            offering_party,
            description,
            price,
        }
    }

    /// Offer identifier.
    #[must_use]
    pub const fn id(&self) -> OfferId {
        self.id
    }

    /// The agent claiming to offer this capability.
    ///
    /// Naming an [`AgentId`] here proves nothing about that identity's capacity to deliver, honesty
    /// or distinctness from any other identity (I-10, I-11).
    #[must_use]
    pub const fn offering_party(&self) -> &AgentId {
        &self.offering_party
    }

    /// Free-text description of the capability offered.
    ///
    /// Deliberately untyped: imposing a capability taxonomy here would be a marketplace/discovery
    /// decision, out of scope for this crate (`docs/ARCHITECTURE.md`'s `market` boundary).
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    /// The price named in the offer.
    #[must_use]
    pub const fn price(&self) -> Msat {
        self.price
    }
}

/// Length of a [`ProposalId`] in bytes.
///
/// Deliberately its own constant, for the same reason as [`OFFER_ID_LEN`] and
/// `crate::contract::CONTRACT_ID_LEN`: the coincidence in length must not become an implicit type
/// relationship.
pub const PROPOSAL_ID_LEN: usize = 32;

/// Identifies a [`Quote`] (or, equivalently in this protocol, a "proposal" — see the module docs)
/// so that a later message — a [`crate::negotiation::Counter`], [`crate::negotiation::Accept`] or
/// [`crate::negotiation::Withdraw`] — can refer back to it.
///
/// Derived as `tagged_hash("satbraid/v0/proposal-id", canonical_bytes(quote_body))` per
/// `docs/PROTOCOL_ENCODING_V0.md` § 3.5 — see [`Quote::compute_id`] and
/// [`crate::encoding::derive_proposal_id`] (Task 2, part 4). Same shape as [`OfferId`] and
/// `crate::contract::ContractId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProposalId([u8; PROPOSAL_ID_LEN]);

impl ProposalId {
    /// Wraps raw proposal id bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; PROPOSAL_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PROPOSAL_ID_LEN] {
        &self.0
    }
}

/// A priced, scoped response to a specific offer.
///
/// A claim, not an agreement: nothing here says the offer's party has seen this quote, agreed to
/// it, or that any contract will follow. It carries no expiry or deadline field — `Deadline`
/// (`crate::contract::Deadline`) is `UNRESOLVED` project-wide, and a second, competing
/// time-representation here would only multiply the same open question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    id: ProposalId,
    offer: OfferId,
    quoting_party: AgentId,
    amount: Msat,
}

impl Quote {
    /// Describes a quote against a specific offer. Performs no validation: nothing here checks
    /// that the referenced offer exists, or that `quoting_party` is the same identity that made
    /// the offer.
    #[must_use]
    pub const fn new(id: ProposalId, offer: OfferId, quoting_party: AgentId, amount: Msat) -> Self {
        Self {
            id,
            offer,
            quoting_party,
            amount,
        }
    }

    /// This quote's own identifier, for later reference by a counter, acceptance or withdrawal.
    #[must_use]
    pub const fn id(&self) -> ProposalId {
        self.id
    }

    /// The offer this quote responds to.
    #[must_use]
    pub const fn offer(&self) -> OfferId {
        self.offer
    }

    /// The agent issuing this quote.
    ///
    /// Not necessarily the same identity that made the original offer, and this type does not
    /// check that it is (I-10, I-11).
    #[must_use]
    pub const fn quoting_party(&self) -> &AgentId {
        &self.quoting_party
    }

    /// The amount named in the quote.
    #[must_use]
    pub const fn amount(&self) -> Msat {
        self.amount
    }
}

#[cfg(test)]
mod tests {
    use super::{Offer, OfferId, ProposalId, Quote, OFFER_ID_LEN, PROPOSAL_ID_LEN};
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
    fn offer_is_constructible_at_zero_and_maximum_price() {
        let zero = Offer::new(
            offer_id(1),
            agent(1),
            "audits a Rust crate".to_owned(),
            Msat::ZERO,
        );
        assert_eq!(zero.price(), Msat::ZERO);
        assert_eq!(zero.id(), offer_id(1));
        assert_eq!(zero.offering_party(), &agent(1));
        assert_eq!(zero.description(), "audits a Rust crate");

        let max = Offer::new(offer_id(2), agent(2), String::new(), Msat::MAX);
        assert_eq!(max.price(), Msat::MAX);
        assert_eq!(max.description(), "");
    }

    #[test]
    fn offers_with_different_fields_compare_unequal() {
        let one = Offer::new(offer_id(1), agent(1), "a".to_owned(), Msat::from_u64(1));
        let two = Offer::new(offer_id(2), agent(1), "a".to_owned(), Msat::from_u64(1));
        assert_ne!(one, two);
    }

    #[test]
    fn quote_is_constructible_at_zero_and_maximum_amount() {
        let zero = Quote::new(proposal_id(1), offer_id(1), agent(1), Msat::ZERO);
        assert_eq!(zero.amount(), Msat::ZERO);
        assert_eq!(zero.id(), proposal_id(1));
        assert_eq!(zero.offer(), offer_id(1));
        assert_eq!(zero.quoting_party(), &agent(1));

        let max = Quote::new(proposal_id(2), offer_id(1), agent(1), Msat::MAX);
        assert_eq!(max.amount(), Msat::MAX);
    }

    #[test]
    fn quoting_party_need_not_be_the_offering_party() {
        // Not checked by this type (I-10, I-11): a quote from a different identity is
        // constructible without comment.
        let quote = Quote::new(proposal_id(1), offer_id(1), agent(9), Msat::from_u64(500));
        assert_eq!(quote.quoting_party(), &agent(9));
    }

    #[test]
    fn quotes_with_different_offers_compare_unequal() {
        let one = Quote::new(proposal_id(1), offer_id(1), agent(1), Msat::from_u64(10));
        let two = Quote::new(proposal_id(1), offer_id(2), agent(1), Msat::from_u64(10));
        assert_ne!(one, two);
    }

    #[test]
    fn quotes_with_different_ids_compare_unequal() {
        // The id was added so later negotiation messages can reference a specific quote; two
        // quotes with otherwise identical terms but different ids must not collapse to equal.
        let one = Quote::new(proposal_id(1), offer_id(1), agent(1), Msat::from_u64(10));
        let two = Quote::new(proposal_id(2), offer_id(1), agent(1), Msat::from_u64(10));
        assert_ne!(one, two);
    }
}
