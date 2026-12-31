//! SatBraid protocol and domain types.
//!
//! The shared vocabulary the rest of the workspace is written against: amounts, identities,
//! evidence classes and the shape of a contract. See `docs/ARCHITECTURE.md` for this crate's role
//! and boundaries.
//!
//! # What this crate is not
//!
//! It holds no policy and takes no decisions. There is no I/O, no clock, no randomness and no key
//! handling here. Constructing any type in this crate asserts nothing about the value being
//! valid, agreed, funded or true — validation is `satbraid-contracts`, limits are `satbraid-risk`,
//! and authorization is `satbraid-wallet-policy`. [`encoding`] is the one exception to "no wire
//! encoding" — deterministic serialization is this crate's job per `docs/ARCHITECTURE.md`'s crate
//! table, and ADR-0003 already decided the format; see that module's own docs for what is and is
//! not implemented yet.
//!
//! That is deliberate. A type name must never imply that something was checked, because every
//! value in this crate may have arrived from an adversary.
//!
//! # Load-bearing choices
//!
//! - Money, identity and content-digest types now live in `satbraid-primitives` and are
//!   re-exported here for convenience. [`Sat`](money::Sat) and [`Msat`](money::Msat) are distinct
//!   types with checked arithmetic; overflow is a typed refusal, never a wrap or a panic (I-20).
//!   [`AgentId`](identity::AgentId) names an identity, not an economic actor — one adversary may
//!   hold unlimited ids (I-10, I-11).
//! - [`evidence`] — the four evidence classes are separated by type parameter, with no conversion
//!   between them and settlement grade restricted to the objective two (I-1, I-6, I-7).
//! - [`contract`] — structure only, no state machine. [`ContractId`] stays here rather than in
//!   `satbraid-primitives` because it is derived from a canonical encoding of a protocol object,
//!   not a primitive in its own right.
//! - [`offer`] — [`Offer`] and [`Quote`] are claims, not agreements. Neither carries a status
//!   field: a proposal that could be flipped by whoever holds the value would reintroduce the
//!   settlement-decision laundering [`evidence`] exists to prevent (I-1, I-6, I-7).
//! - [`negotiation`] — [`Counter`], [`Accept`] and [`Withdraw`] are message shapes, not a state
//!   machine. None of them establishes that a contract exists or that anything is owed; that
//!   determination is `satbraid-contracts`.
//! - [`verdict`] — [`Verdict`] is bare three-outcome vocabulary (`Pass`/`Fail`/`Unknown`, L-14).
//!   No variant implies fault or triggers a consequence by itself; see ADR-0010.
//! - [`encoding`] — the canonical CBOR value codec (`docs/PROTOCOL_ENCODING_V0.md` § 1) and
//!   domain-separated tagged hashing (§ 2), verified against BIP-340/RFC 8949/FIPS 180-4 before
//!   implementation (`docs/EXTERNAL_TECH_STATUS.md`). [`Contract`]/[`Milestone`] map onto it and
//!   [`ContractId`] derives from it (§ 3.2); [`EventId`] (§ 3.3) derives the same way but from
//!   `satbraid-contracts`, since it needs `EventKind` — see the module's own docs for the exact
//!   boundary.
//!
//! # Not yet decided
//!
//! No type derives `Serialize`/`Deserialize` — the signature envelope policy and versioning are
//! follow-up work. See `docs/TASK_QUEUE.md`'s Task 2 entry and the open points in
//! `docs/PROTOCOL_ENCODING_V0.md` § 7.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod contract;
pub mod encoding;
pub mod event_id;
pub mod evidence;
pub mod negotiation;
pub mod offer;
pub mod verdict;

/// Identity types, re-exported from `satbraid-primitives`.
pub use satbraid_primitives::identity;
/// Monetary types, re-exported from `satbraid-primitives`.
pub use satbraid_primitives::money;

pub use contract::{
    Contract, ContractId, Deadline, DeliverableRef, EvidenceRequirement, Milestone, MilestoneId,
    PartyRole,
};
pub use event_id::EventId;
pub use evidence::{
    Cryptographic, CryptographicProof, Deterministic, DeterministicFact, Evidence, EvidenceClass,
    Probabilistic, ProbabilisticEvidence, SettlementGrade, Subjective, SubjectiveJudgment,
};
pub use negotiation::{Accept, Counter, NegotiationRef, Withdraw};
pub use offer::{Offer, OfferId, ProposalId, Quote};
pub use satbraid_primitives::digest::{ContentDigest, DigestError};
pub use satbraid_primitives::identity::{AgentId, IdentityError};
pub use satbraid_primitives::money::{MoneyError, Msat, Sat};
pub use verdict::Verdict;
