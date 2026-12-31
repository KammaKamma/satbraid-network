//! Contract skeleton types.
//!
//! Structure only. There is no state machine here, no validation, and no notion of a contract
//! being live, funded or settled — that is `satbraid-contracts` (queue task T5).
//!
//! Constructing any type in this module asserts nothing. A [`Contract`] value is a description
//! somebody supplied, not an agreement anyone entered into, and it may well have arrived from an
//! adversary. Do not let a type name imply that a value was checked.

use satbraid_primitives::digest::ContentDigest;
use satbraid_primitives::identity::AgentId;
use satbraid_primitives::money::Msat;

use core::fmt;

/// Length of a [`ContractId`] in bytes.
///
/// Deliberately not shared with `satbraid_primitives::digest::DIGEST_LEN` even though both are
/// currently 32: a `ContractId` is not a content digest, and the two happen to coincide only
/// because every hash candidate under consideration produces 32 bytes. See the UNRESOLVED note on
/// [`ContractId`].
pub const CONTRACT_ID_LEN: usize = 32;

/// A reference to the thing being delivered, by content address.
///
/// Content addressing is what lets storage stay untrusted (I-15): the digest is checked against
/// the bytes, so it does not matter who served them. This type holds the reference only — it does
/// not say the content exists, is retrievable, or has ever been seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeliverableRef {
    digest: ContentDigest,
}

impl DeliverableRef {
    /// References content by digest.
    #[must_use]
    pub const fn new(digest: ContentDigest) -> Self {
        Self { digest }
    }

    /// The content digest.
    #[must_use]
    pub const fn digest(&self) -> &ContentDigest {
        &self.digest
    }
}

/// The role a party plays in a contract.
///
/// Named separately from the contract fields because later layers need to talk about who may
/// cause a state transition without holding the contract itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PartyRole {
    /// The party that pays for the work.
    Buyer,
    /// The party that performs the work.
    Seller,
    /// An identity distinct from the buyer and seller, named on the contract as the one party
    /// whose report of an objective verdict may trigger automatic settlement.
    ///
    /// Per `docs/ADR/0011-independent-verifier-role.md`: naming a verifier here proves it is a
    /// distinct *declared identity*, checked the same shallow way buyer/seller distinctness is —
    /// it proves nothing about economic independence (I-10, I-11, `K_sim`). Validation that a
    /// contract's verifier is actually distinct from its buyer and seller is
    /// `satbraid-contracts`'s job, not this crate's — see [`Contract::with_verifier`].
    Verifier,
}

impl fmt::Display for PartyRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Buyer => "buyer",
            Self::Seller => "seller",
            Self::Verifier => "verifier",
        };
        f.write_str(name)
    }
}

/// The class of evidence a milestone requires before it may be settled.
///
/// A *requirement*, not evidence: this is a runtime tag describing what to demand, whereas
/// evidence itself carries its class in the type (see [`crate::evidence`]). Mixing the two up
/// would reintroduce exactly the runtime-flag laundering that module exists to prevent.
///
/// [`Self::Probabilistic`] and [`Self::Subjective`] are representable because real work is often
/// subjective. What they mean is that settlement of that milestone cannot be automatic on the
/// evidence alone — the response is bounded exposure and small milestones (I-22), decided in
/// `satbraid-contracts` and `satbraid-risk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EvidenceRequirement {
    /// Settleable on cryptographic proof.
    Cryptographic,
    /// Settleable on an independently reproducible result.
    Deterministic,
    /// Not automatically settleable; belief-shifting evidence only.
    Probabilistic,
    /// Not automatically settleable; a matter of opinion.
    Subjective,
}

impl EvidenceRequirement {
    /// Whether evidence of this class can, in principle, justify automatic settlement (I-1).
    ///
    /// A precondition, never a sufficient condition: `true` means the class is not disqualifying,
    /// not that any particular evidence is good.
    #[must_use]
    pub const fn permits_automatic_settlement(self) -> bool {
        match self {
            Self::Cryptographic | Self::Deterministic => true,
            Self::Probabilistic | Self::Subjective => false,
        }
    }
}

/// When a milestone is due.
///
/// UNRESOLVED, and the reason this is a placeholder rather than a timestamp: ordering and timing
/// observed through infrastructure an adversary may control are not trustworthy inputs to an
/// economic decision (I-17). Putting a wall-clock field here now would bake in the assumption that
/// the two sides agree on a clock. Deadline representation is to be settled alongside the
/// protocol encoding (`docs/PROTOCOL.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Deadline {
    /// No deadline is expressed. The only variant that exists so far.
    #[default]
    Unspecified,
}

/// Identifies a milestone within its contract.
///
/// Scoped to the contract, so it is not unique on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MilestoneId(u32);

impl MilestoneId {
    /// Wraps a raw milestone number.
    #[must_use]
    pub const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    /// Unwraps to the raw milestone number.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        self.0
    }
}

/// Identifies a contract.
///
/// Derived as `tagged_hash("satbraid/v0/contract-id", canonical_bytes(contract_body))` per
/// `docs/PROTOCOL_ENCODING_V0.md` § 3.2 — see [`Contract::compute_id`] and
/// [`crate::encoding::derive_contract_id`] (Task 2, part 2). This makes a `Contract`
/// self-certifying: a recipient recomputes the id from the body and rejects a mismatch.
/// `ContractId::from_bytes` still wraps an opaque value and validates nothing on its own — a
/// value constructed that way is only as trustworthy as its source, exactly like every other
/// primitive wrapper in this crate.
///
/// Two contracts with identical bodies (buyer, seller, milestones, verifier) derive identical
/// ids by construction. Whether that collision is acceptable or a distinguishing nonce is
/// mandatory remains `OPEN` (`docs/PROTOCOL_ENCODING_V0.md` § 7) — this task does not decide it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContractId([u8; CONTRACT_ID_LEN]);

impl ContractId {
    /// Wraps raw contract id bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; CONTRACT_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CONTRACT_ID_LEN] {
        &self.0
    }
}

/// One unit of work, with the amount it releases and the evidence it demands.
///
/// Milestones are the granularity at which exposure is bounded (I-22): several small milestones
/// put less at risk in one step than one large one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Milestone {
    id: MilestoneId,
    amount: Msat,
    deliverable: DeliverableRef,
    evidence_requirement: EvidenceRequirement,
    deadline: Deadline,
}

impl Milestone {
    /// Describes a milestone.
    ///
    /// Performs no validation: a zero amount, a duplicate id or an unreachable deliverable are all
    /// constructible here and are the contract layer's problem.
    #[must_use]
    pub const fn new(
        id: MilestoneId,
        amount: Msat,
        deliverable: DeliverableRef,
        evidence_requirement: EvidenceRequirement,
        deadline: Deadline,
    ) -> Self {
        Self {
            id,
            amount,
            deliverable,
            evidence_requirement,
            deadline,
        }
    }

    /// Identifier within the contract.
    #[must_use]
    pub const fn id(&self) -> MilestoneId {
        self.id
    }

    /// Amount released on settlement of this milestone.
    #[must_use]
    pub const fn amount(&self) -> Msat {
        self.amount
    }

    /// What is to be delivered.
    #[must_use]
    pub const fn deliverable(&self) -> &DeliverableRef {
        &self.deliverable
    }

    /// Evidence class demanded before settlement.
    #[must_use]
    pub const fn evidence_requirement(&self) -> EvidenceRequirement {
        self.evidence_requirement
    }

    /// When the milestone is due.
    #[must_use]
    pub const fn deadline(&self) -> Deadline {
        self.deadline
    }
}

/// A described economic agreement between two agents.
///
/// "Described", not "agreed": this type holds no signatures and no state. Whether the parties
/// consented, whether the contract is live, and whether anything is owed are questions for
/// `satbraid-contracts`.
///
/// The two parties are distinct fields rather than a list of roles, so a contract cannot be built
/// with two buyers or no seller. It can be built with the *same* [`AgentId`] on both sides, and
/// deliberately so — that is not obviously an error, and even if the ids differ they may be one
/// actor (I-10, I-11). Self-dealing is detected by exposure accounting, not by comparing ids here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contract {
    id: ContractId,
    buyer: AgentId,
    seller: AgentId,
    milestones: Vec<Milestone>,
    verifier: Option<AgentId>,
}

impl Contract {
    /// Describes a contract with no verifier.
    ///
    /// Accepts an empty milestone list and any pair of ids. Nothing is checked. A contract built
    /// this way can never use `satbraid-contracts`'s automatic-settlement transition
    /// (`docs/ADR/0011-independent-verifier-role.md`) — see [`Contract::with_verifier`] for that.
    #[must_use]
    pub const fn new(
        id: ContractId,
        buyer: AgentId,
        seller: AgentId,
        milestones: Vec<Milestone>,
    ) -> Self {
        Self {
            id,
            buyer,
            seller,
            milestones,
            verifier: None,
        }
    }

    /// Describes a contract naming an independent verifier.
    ///
    /// Per ADR-0011, this crate performs **no validation** — a `verifier` equal to `buyer` or
    /// `seller` is representable here, the same way `buyer == seller` already is. Rejecting a
    /// verifier that is not actually distinct from the parties is `satbraid-contracts`'s job,
    /// checked when the contract is opened.
    #[must_use]
    pub const fn with_verifier(
        id: ContractId,
        buyer: AgentId,
        seller: AgentId,
        milestones: Vec<Milestone>,
        verifier: AgentId,
    ) -> Self {
        Self {
            id,
            buyer,
            seller,
            milestones,
            verifier: Some(verifier),
        }
    }

    /// Contract identifier.
    #[must_use]
    pub const fn id(&self) -> &ContractId {
        &self.id
    }

    /// The paying party.
    #[must_use]
    pub const fn buyer(&self) -> &AgentId {
        &self.buyer
    }

    /// The performing party.
    #[must_use]
    pub const fn seller(&self) -> &AgentId {
        &self.seller
    }

    /// The independent verifier, if this contract names one.
    ///
    /// `None` for a contract built with [`Contract::new`]. See [`PartyRole::Verifier`]'s docs for
    /// what naming a verifier does and does not establish.
    #[must_use]
    pub const fn verifier(&self) -> Option<&AgentId> {
        self.verifier.as_ref()
    }

    /// The milestones, in the order supplied.
    #[must_use]
    pub fn milestones(&self) -> &[Milestone] {
        &self.milestones
    }

    /// The identity holding a given role, if the contract has one for it.
    ///
    /// Always `Some` for [`PartyRole::Buyer`] and [`PartyRole::Seller`] — every contract has both.
    /// [`PartyRole::Verifier`] is `Some` only if [`Contract::with_verifier`] was used to build
    /// this contract; a contract built with [`Contract::new`] has no verifier and returns `None`.
    #[must_use]
    pub const fn party(&self, role: PartyRole) -> Option<&AgentId> {
        match role {
            PartyRole::Buyer => Some(&self.buyer),
            PartyRole::Seller => Some(&self.seller),
            PartyRole::Verifier => self.verifier.as_ref(),
        }
    }

    /// Total of every milestone amount, refusing to overflow.
    ///
    /// Not "the contract value" and not an exposure figure: exposure accounting is
    /// `satbraid-risk`, which has to consider counterparty and portfolio limits this type knows
    /// nothing about (I-18).
    pub fn total_amount(&self) -> Result<Msat, crate::money::MoneyError> {
        self.milestones
            .iter()
            .try_fold(Msat::ZERO, |sum, milestone| {
                sum.checked_add(milestone.amount())
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Contract, ContractId, Deadline, DeliverableRef, EvidenceRequirement, Milestone,
        MilestoneId, PartyRole, CONTRACT_ID_LEN,
    };
    use satbraid_primitives::digest::ContentDigest;
    use satbraid_primitives::identity::{AgentId, AGENT_ID_LEN};
    use satbraid_primitives::money::{MoneyError, Msat};

    fn digest(fill: u8) -> ContentDigest {
        ContentDigest::from_bytes([fill; CONTRACT_ID_LEN])
    }

    fn milestone(id: u32, amount: u64) -> Milestone {
        Milestone::new(
            MilestoneId::from_u32(id),
            Msat::from_u64(amount),
            DeliverableRef::new(digest(id as u8)),
            EvidenceRequirement::Deterministic,
            Deadline::Unspecified,
        )
    }

    #[test]
    fn only_objective_requirements_permit_automatic_settlement() {
        assert!(EvidenceRequirement::Cryptographic.permits_automatic_settlement());
        assert!(EvidenceRequirement::Deterministic.permits_automatic_settlement());
        assert!(!EvidenceRequirement::Probabilistic.permits_automatic_settlement());
        assert!(!EvidenceRequirement::Subjective.permits_automatic_settlement());
    }

    #[test]
    fn milestone_boundary_values_are_constructible() {
        // Zero and the representable maximum are both describable. Whether either is sensible is
        // the contract layer's judgment, not this type's.
        let zero = milestone(0, 0);
        assert_eq!(zero.amount(), Msat::ZERO);
        assert_eq!(zero.id(), MilestoneId::from_u32(0));

        let max = milestone(u32::MAX, u64::MAX);
        assert_eq!(max.amount(), Msat::MAX);
        assert_eq!(max.id().to_u32(), u32::MAX);
        assert_eq!(max.deadline(), Deadline::Unspecified);
    }

    #[test]
    fn contract_with_no_milestones_is_constructible_and_totals_zero() {
        let empty = Contract::new(
            ContractId::from_bytes([0; CONTRACT_ID_LEN]),
            AgentId::from_bytes([1; AGENT_ID_LEN]),
            AgentId::from_bytes([2; AGENT_ID_LEN]),
            Vec::new(),
        );
        assert_eq!(empty.milestones(), &[]);
        assert_eq!(empty.total_amount(), Ok(Msat::ZERO));
    }

    #[test]
    fn total_amount_refuses_to_overflow() {
        let contract = Contract::new(
            ContractId::from_bytes([0; CONTRACT_ID_LEN]),
            AgentId::from_bytes([1; AGENT_ID_LEN]),
            AgentId::from_bytes([2; AGENT_ID_LEN]),
            vec![milestone(0, u64::MAX), milestone(1, 1)],
        );
        assert_eq!(contract.total_amount(), Err(MoneyError::Overflow));
    }

    #[test]
    fn total_amount_sums_ordinary_milestones() {
        let contract = Contract::new(
            ContractId::from_bytes([9; CONTRACT_ID_LEN]),
            AgentId::from_bytes([1; AGENT_ID_LEN]),
            AgentId::from_bytes([2; AGENT_ID_LEN]),
            vec![milestone(0, 1_000), milestone(1, 2_500)],
        );
        assert_eq!(contract.total_amount(), Ok(Msat::from_u64(3_500)));
    }

    #[test]
    fn roles_resolve_to_the_right_parties() {
        let buyer = AgentId::from_bytes([1; AGENT_ID_LEN]);
        let seller = AgentId::from_bytes([2; AGENT_ID_LEN]);
        let contract = Contract::new(
            ContractId::from_bytes([0; CONTRACT_ID_LEN]),
            buyer,
            seller,
            Vec::new(),
        );

        assert_eq!(contract.party(PartyRole::Buyer), Some(&buyer));
        assert_eq!(contract.party(PartyRole::Seller), Some(&seller));
        assert_eq!(contract.party(PartyRole::Verifier), None);
    }

    #[test]
    fn with_verifier_names_a_third_party_and_new_does_not() {
        let buyer = AgentId::from_bytes([1; AGENT_ID_LEN]);
        let seller = AgentId::from_bytes([2; AGENT_ID_LEN]);
        let verifier = AgentId::from_bytes([3; AGENT_ID_LEN]);

        let without = Contract::new(
            ContractId::from_bytes([0; CONTRACT_ID_LEN]),
            buyer,
            seller,
            Vec::new(),
        );
        assert_eq!(without.verifier(), None);

        let with = Contract::with_verifier(
            ContractId::from_bytes([0; CONTRACT_ID_LEN]),
            buyer,
            seller,
            Vec::new(),
            verifier,
        );
        assert_eq!(with.verifier(), Some(&verifier));
        assert_eq!(with.party(PartyRole::Verifier), Some(&verifier));
    }

    #[test]
    fn both_sides_may_carry_the_same_identity() {
        // Not rejected here. Distinct ids would not prove distinct actors anyway (I-10), so
        // detecting self-dealing is exposure accounting's job, not this type's.
        let same = AgentId::from_bytes([5; AGENT_ID_LEN]);
        let contract = Contract::new(
            ContractId::from_bytes([0; CONTRACT_ID_LEN]),
            same,
            same,
            Vec::new(),
        );
        assert_eq!(contract.buyer(), contract.seller());
    }
}
