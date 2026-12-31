//! The decode direction for [`super::domain`]'s canonical [`Value`] mappings: turning a
//! [`Value`] that arrived from somewhere else back into a domain type.
//!
//! [`super::domain`] is encode-only by design — a caller there already holds the domain value and
//! wants its canonical bytes or derived id. That is enough to *produce* protocol objects and to
//! *check* an id or a signature, but not to *receive* one: an adapter handed bytes over MCP,
//! Nostr or any other transport has a [`Value`] (via [`decode`](crate::encoding::cbor::decode)) and
//! needs the typed object back. This module closes that direction, one function per encoder in
//! [`super::domain`], and nothing more.
//!
//! # This module decides nothing
//!
//! Same discipline as the rest of this crate: a successful decode asserts only that the bytes had
//! the right *shape*. It does not check that a `Contract`'s stated [`ContractId`] matches its own
//! body (use [`Contract::compute_id`] and compare — the caller decides what to do about a
//! mismatch), that any signature is present or valid, that a party is authorized, or that a
//! deliverable exists. Every value produced here may have come from an adversary.
//!
//! # Strictness
//!
//! Externally supplied data is adversarial, so decoding is exact rather than lenient: a map must
//! carry precisely the field keys the module docs of [`super::domain`] fix for that type — no
//! missing key, no unknown extra key, no key of the wrong CBOR type — with values of exactly the
//! expected type and length, and every variant code must be one this version defines. Nothing is
//! defaulted, inferred or ignored. Two reasons, both load-bearing:
//!
//! - Accepting an unknown extra field would silently discard content that a signature over the
//!   same bytes did cover, so two parties could hold different views of the "same" signed object.
//! - Defaulting a missing field would let a sender omit it and have the receiver invent a value
//!   the sender never committed to.
//!
//! Field keys are compared as an ordered sequence, which is equivalent to comparing them as a set
//! for these types: every field key defined by [`super::domain`] is a small unsigned integer
//! (`0..=4`), whose canonical CBOR encoding is a single byte ordering identically to its numeric
//! value, and [`decode`](crate::encoding::cbor::decode) already rejects any map whose keys are not in
//! canonical ascending order (E-3) or that repeats a key (E-4). A `Value` built by hand rather
//! than decoded may still be out of order; such a value is rejected here rather than silently
//! accepted, since it is not what the canonical encoder would ever produce.

use thiserror::Error;

use satbraid_primitives::digest::{ContentDigest, DIGEST_LEN};
use satbraid_primitives::identity::{AgentId, AGENT_ID_LEN};
use satbraid_primitives::money::Msat;

use crate::contract::{
    Contract, Deadline, DeliverableRef, EvidenceRequirement, Milestone, MilestoneId,
};
use crate::encoding::cbor::Value;
use crate::evidence::{Evidence, EvidenceClass};
use crate::negotiation::{Accept, Counter, NegotiationRef, Withdraw};
use crate::offer::{Offer, OfferId, ProposalId, Quote};
use crate::ContractId;

/// Why a [`Value`] could not be read back as the domain type it was claimed to be.
///
/// Deliberately does not carry the offending value: an error type that echoes adversarial input
/// back invites it into logs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DomainDecodeError {
    /// The value was not a CBOR map where the type's encoding requires one.
    #[error("expected a map")]
    NotAMap,
    /// A map key was not an unsigned integer. Every field key this profile defines is one.
    #[error("map key is not an unsigned integer")]
    NonIntegerKey,
    /// The map's field keys were not exactly the expected set, in canonical order — a missing
    /// field, an unknown extra field, or a known field out of order. See the module docs on why
    /// none of the three is tolerated.
    #[error("map fields are not exactly the expected set in canonical order")]
    UnexpectedFields,
    /// A field held a value of the wrong CBOR type.
    #[error("field {field} has the wrong type")]
    WrongType {
        /// The field key, per [`super::domain`]'s field numbering.
        field: u64,
    },
    /// A byte string field had the wrong length — an [`AgentId`], [`ContentDigest`] and every
    /// identifier in this protocol are all fixed-width.
    #[error("field {field} is {actual} bytes, expected {expected}")]
    WrongLength {
        /// The field key, per [`super::domain`]'s field numbering.
        field: u64,
        /// The length this field must have.
        expected: usize,
        /// The length it actually had.
        actual: usize,
    },
    /// A field carried an integer outside the range its domain type accepts (e.g. a
    /// [`MilestoneId`], which is a `u32`).
    #[error("field {field} is out of range for its type")]
    OutOfRange {
        /// The field key, per [`super::domain`]'s field numbering.
        field: u64,
    },
    /// A variant-code field carried a code this protocol version does not define. Never treated
    /// as a forward-compatible unknown to be skipped: an unrecognized evidence requirement or
    /// negotiation reference cannot be handled safely by guessing.
    #[error("field {field} carries unknown variant code {code}")]
    UnknownVariant {
        /// The field key, per [`super::domain`]'s field numbering.
        field: u64,
        /// The undefined code that was present.
        code: u64,
    },
    /// The fixed message-type code that separates otherwise identically shaped negotiation
    /// messages named a different message than the one being decoded.
    #[error("message-type code is {actual}, expected {expected}")]
    WrongMessageType {
        /// The code the decoder being called requires.
        expected: u64,
        /// The code actually present.
        actual: u64,
    },
}

/// Returns the field values of `value`, in the order `expected` lists their keys, requiring the
/// map to carry exactly those keys and no others. See the module docs on why the comparison is
/// exact and ordered.
fn fields<'a>(value: &'a Value, expected: &[u64]) -> Result<Vec<&'a Value>, DomainDecodeError> {
    let Value::Map(entries) = value else {
        return Err(DomainDecodeError::NotAMap);
    };
    if entries.len() != expected.len() {
        return Err(DomainDecodeError::UnexpectedFields);
    }
    let mut out = Vec::with_capacity(expected.len());
    for (entry, want) in entries.iter().zip(expected.iter()) {
        let (key, field_value) = entry;
        let Value::Uint(key) = key else {
            return Err(DomainDecodeError::NonIntegerKey);
        };
        if key != want {
            return Err(DomainDecodeError::UnexpectedFields);
        }
        out.push(field_value);
    }
    Ok(out)
}

/// Reads `value` as the `field`th field's unsigned integer.
fn uint(value: &Value, field: u64) -> Result<u64, DomainDecodeError> {
    match value {
        Value::Uint(n) => Ok(*n),
        _ => Err(DomainDecodeError::WrongType { field }),
    }
}

/// Reads `value` as the `field`th field's text string.
fn text(value: &Value, field: u64) -> Result<String, DomainDecodeError> {
    match value {
        Value::Text(s) => Ok(s.clone()),
        _ => Err(DomainDecodeError::WrongType { field }),
    }
}

/// Reads `value` as the `field`th field's fixed-width byte string.
fn bytes32(value: &Value, field: u64) -> Result<[u8; 32], DomainDecodeError> {
    let Value::Bytes(raw) = value else {
        return Err(DomainDecodeError::WrongType { field });
    };
    <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| DomainDecodeError::WrongLength {
        field,
        expected: 32,
        actual: raw.len(),
    })
}

/// Reads `value` as the `field`th field's [`AgentId`].
fn agent_id(value: &Value, field: u64) -> Result<AgentId, DomainDecodeError> {
    // `AGENT_ID_LEN` is 32; the assertion lives here so a future change to either constant
    // surfaces as a compile error rather than a silently wrong length check.
    #[allow(clippy::assertions_on_constants)]
    const _: () = assert!(AGENT_ID_LEN == 32);
    Ok(AgentId::from_bytes(bytes32(value, field)?))
}

fn evidence_requirement(code: u64, field: u64) -> Result<EvidenceRequirement, DomainDecodeError> {
    match code {
        0 => Ok(EvidenceRequirement::Cryptographic),
        1 => Ok(EvidenceRequirement::Deterministic),
        2 => Ok(EvidenceRequirement::Probabilistic),
        3 => Ok(EvidenceRequirement::Subjective),
        _ => Err(DomainDecodeError::UnknownVariant { field, code }),
    }
}

fn deadline(code: u64, field: u64) -> Result<Deadline, DomainDecodeError> {
    match code {
        0 => Ok(Deadline::Unspecified),
        _ => Err(DomainDecodeError::UnknownVariant { field, code }),
    }
}

/// Reads a [`Milestone`] back from [`super::domain::milestone_to_value`]'s output.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn milestone_from_value(value: &Value) -> Result<Milestone, DomainDecodeError> {
    #[allow(clippy::assertions_on_constants)]
    const _: () = assert!(DIGEST_LEN == 32);
    let f = fields(value, &[0, 1, 2, 3, 4])?;
    let raw_id = uint(f[0], 0)?;
    let id = u32::try_from(raw_id).map_err(|_| DomainDecodeError::OutOfRange { field: 0 })?;
    let amount = Msat::from_u64(uint(f[1], 1)?);
    let digest = ContentDigest::from_bytes(bytes32(f[2], 2)?);
    let requirement = evidence_requirement(uint(f[3], 3)?, 3)?;
    let deadline = deadline(uint(f[4], 4)?, 4)?;
    Ok(Milestone::new(
        MilestoneId::from_u32(id),
        amount,
        DeliverableRef::new(digest),
        requirement,
        deadline,
    ))
}

/// A contract's body — every field [`super::domain::contract_body_to_value`] encodes, which is a
/// [`Contract`] minus its own [`ContractId`].
///
/// A body alone is not a [`Contract`], and this module will not invent the missing id by deriving
/// it: doing so would make every body decode into a contract that is self-certifying *by
/// construction*, which is exactly the check § 3.2 expects a recipient to perform rather than
/// assume. A caller holding a body derives the id explicitly with
/// [`derive_contract_id`](super::domain::derive_contract_id) if that is what they want.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractBody {
    /// The buying party.
    pub buyer: AgentId,
    /// The selling party.
    pub seller: AgentId,
    /// The milestones, in encoded order.
    pub milestones: Vec<Milestone>,
    /// The independent verifier, if the contract named one.
    pub verifier: Option<AgentId>,
}

/// Reads a [`ContractBody`] back from [`super::domain::contract_body_to_value`]'s output.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn contract_body_from_value(value: &Value) -> Result<ContractBody, DomainDecodeError> {
    let f = fields(value, &[0, 1, 2, 3])?;
    let buyer = agent_id(f[0], 0)?;
    let seller = agent_id(f[1], 1)?;
    let Value::Array(items) = f[2] else {
        return Err(DomainDecodeError::WrongType { field: 2 });
    };
    let mut milestones = Vec::with_capacity(items.len());
    for item in items {
        milestones.push(milestone_from_value(item)?);
    }
    let verifier = match f[3] {
        Value::Null => None,
        other => Some(agent_id(other, 3)?),
    };
    Ok(ContractBody {
        buyer,
        seller,
        milestones,
        verifier,
    })
}

/// Reads a whole [`Contract`] — id included — back from
/// [`super::domain::contract_to_value`]'s output.
///
/// The stated id is taken as given, not checked against the body. See the module docs.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn contract_from_value(value: &Value) -> Result<Contract, DomainDecodeError> {
    let f = fields(value, &[0, 1])?;
    let id = ContractId::from_bytes(bytes32(f[0], 0)?);
    let body = contract_body_from_value(f[1])?;
    Ok(match body.verifier {
        Some(verifier) => {
            Contract::with_verifier(id, body.buyer, body.seller, body.milestones, verifier)
        }
        None => Contract::new(id, body.buyer, body.seller, body.milestones),
    })
}

/// An offer's body — every field [`super::domain::offer_body_to_value`] encodes, which is an
/// [`Offer`] minus its own [`OfferId`]. Same reasoning as [`ContractBody`] for why the id is not
/// derived here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferBody {
    /// The party making the offer.
    pub offering_party: AgentId,
    /// The offer's free-text description. Carries no guarantee of accuracy (I-10).
    pub description: String,
    /// The asking price.
    pub price: Msat,
}

/// Reads an [`OfferBody`] back from [`super::domain::offer_body_to_value`]'s output.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn offer_body_from_value(value: &Value) -> Result<OfferBody, DomainDecodeError> {
    let f = fields(value, &[0, 1, 2])?;
    Ok(OfferBody {
        offering_party: agent_id(f[0], 0)?,
        description: text(f[1], 1)?,
        price: Msat::from_u64(uint(f[2], 2)?),
    })
}

impl OfferBody {
    /// Turns this body into an [`Offer`] under a stated [`OfferId`].
    ///
    /// The id is supplied by the caller rather than derived, for the reason [`ContractBody`]
    /// gives: whether the stated id matches the body is the recipient's check to make (via
    /// [`Offer::compute_id`]), not something a decoder should make true by construction.
    #[must_use]
    pub fn into_offer(self, id: OfferId) -> Offer {
        Offer::new(id, self.offering_party, self.description, self.price)
    }
}

/// A quote's body — every field [`super::domain::quote_body_to_value`] encodes, which is a
/// [`Quote`] minus its own [`ProposalId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteBody {
    /// The offer this quote responds to.
    pub offer: OfferId,
    /// The party quoting.
    pub quoting_party: AgentId,
    /// The quoted amount.
    pub amount: Msat,
}

/// Reads a [`QuoteBody`] back from [`super::domain::quote_body_to_value`]'s output.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn quote_body_from_value(value: &Value) -> Result<QuoteBody, DomainDecodeError> {
    let f = fields(value, &[0, 1, 2])?;
    Ok(QuoteBody {
        offer: OfferId::from_bytes(bytes32(f[0], 0)?),
        quoting_party: agent_id(f[1], 1)?,
        amount: Msat::from_u64(uint(f[2], 2)?),
    })
}

impl QuoteBody {
    /// Turns this body into a [`Quote`] under a stated [`ProposalId`]. See
    /// [`OfferBody::into_offer`] for why the id is not derived here.
    #[must_use]
    pub fn into_quote(self, id: ProposalId) -> Quote {
        Quote::new(id, self.offer, self.quoting_party, self.amount)
    }
}

/// A counter's body — every field [`super::domain::counter_body_to_value`] encodes, which is a
/// [`Counter`] minus its own [`ProposalId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterBody {
    /// The proposal this counter responds to.
    pub responds_to: ProposalId,
    /// The party countering.
    pub countering_party: AgentId,
    /// The countered amount.
    pub amount: Msat,
}

/// Reads a [`CounterBody`] back from [`super::domain::counter_body_to_value`]'s output.
///
/// Note that a [`QuoteBody`] and a `CounterBody` have the same encoded shape — three fields, the
/// first a 32-byte identifier. They are told apart by *which* decoder the caller invokes, exactly
/// as they are told apart on the encode side by which derivation tag applies (§ 2.2 gives
/// `quote` and `counter` distinct tags for precisely this reason). A transport that can deliver
/// either must carry the message type outside this value; nothing in the body itself supplies it.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn counter_body_from_value(value: &Value) -> Result<CounterBody, DomainDecodeError> {
    let f = fields(value, &[0, 1, 2])?;
    Ok(CounterBody {
        responds_to: ProposalId::from_bytes(bytes32(f[0], 0)?),
        countering_party: agent_id(f[1], 1)?,
        amount: Msat::from_u64(uint(f[2], 2)?),
    })
}

impl CounterBody {
    /// Turns this body into a [`Counter`] under a stated [`ProposalId`]. See
    /// [`OfferBody::into_offer`] for why the id is not derived here.
    #[must_use]
    pub fn into_counter(self, id: ProposalId) -> Counter {
        Counter::new(id, self.responds_to, self.countering_party, self.amount)
    }
}

/// Reads a [`NegotiationRef`] back from [`super::domain::negotiation_ref_to_value`]'s output.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn negotiation_ref_from_value(value: &Value) -> Result<NegotiationRef, DomainDecodeError> {
    let f = fields(value, &[0, 1])?;
    let variant = uint(f[0], 0)?;
    let id = bytes32(f[1], 1)?;
    match variant {
        0 => Ok(NegotiationRef::Offer(OfferId::from_bytes(id))),
        1 => Ok(NegotiationRef::Proposal(ProposalId::from_bytes(id))),
        code => Err(DomainDecodeError::UnknownVariant { field: 0, code }),
    }
}

/// Reads the leading fixed message-type code, rejecting the other message's code.
fn message_type(value: &Value, expected: u64) -> Result<(), DomainDecodeError> {
    let actual = uint(value, 0)?;
    if actual == expected {
        Ok(())
    } else {
        Err(DomainDecodeError::WrongMessageType { expected, actual })
    }
}

/// Reads an [`Accept`] back from [`super::domain::accept_to_value`]'s output.
///
/// A [`Withdraw`]'s encoding is rejected here rather than silently accepted — the fixed
/// message-type code exists precisely so the two cannot be confused (see [`super::domain`]'s
/// module docs), and a decoder that ignored it would give that code away again.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn accept_from_value(value: &Value) -> Result<Accept, DomainDecodeError> {
    let f = fields(value, &[0, 1, 2])?;
    message_type(f[0], super::domain::NEGOTIATION_MESSAGE_ACCEPT)?;
    Ok(Accept::new(
        negotiation_ref_from_value(f[1])?,
        agent_id(f[2], 2)?,
    ))
}

/// Reads a [`Withdraw`] back from [`super::domain::withdraw_to_value`]'s output. Same
/// message-type strictness as [`accept_from_value`].
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn withdraw_from_value(value: &Value) -> Result<Withdraw, DomainDecodeError> {
    let f = fields(value, &[0, 1, 2])?;
    message_type(f[0], super::domain::NEGOTIATION_MESSAGE_WITHDRAW)?;
    Ok(Withdraw::new(
        negotiation_ref_from_value(f[1])?,
        agent_id(f[2], 2)?,
    ))
}

/// Reads the leading full-object type code, rejecting another object type's code.
fn object_type(value: &Value, expected: u64) -> Result<(), DomainDecodeError> {
    let actual = uint(value, 0)?;
    if actual == expected {
        Ok(())
    } else {
        Err(DomainDecodeError::WrongMessageType { expected, actual })
    }
}

/// Reads a whole [`Offer`] back from [`super::domain::offer_to_value`]'s output.
///
/// The stated id is taken as given, not checked against the body — see the module docs.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn offer_from_value(value: &Value) -> Result<Offer, DomainDecodeError> {
    let f = fields(value, &[0, 1, 2])?;
    object_type(f[0], super::domain::object_code::OFFER)?;
    let id = OfferId::from_bytes(bytes32(f[1], 1)?);
    Ok(offer_body_from_value(f[2])?.into_offer(id))
}

/// Reads a whole [`Quote`] back from [`super::domain::quote_to_value`]'s output.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn quote_from_value(value: &Value) -> Result<Quote, DomainDecodeError> {
    let f = fields(value, &[0, 1, 2])?;
    object_type(f[0], super::domain::object_code::QUOTE)?;
    let id = ProposalId::from_bytes(bytes32(f[1], 1)?);
    Ok(quote_body_from_value(f[2])?.into_quote(id))
}

/// Reads a whole [`Counter`] back from [`super::domain::counter_to_value`]'s output.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn counter_from_value(value: &Value) -> Result<Counter, DomainDecodeError> {
    let f = fields(value, &[0, 1, 2])?;
    object_type(f[0], super::domain::object_code::COUNTER)?;
    let id = ProposalId::from_bytes(bytes32(f[1], 1)?);
    Ok(counter_body_from_value(f[2])?.into_counter(id))
}

/// Reads an [`Evidence<C, T>`] payload wrapper back from [`super::domain::evidence_to_value`]'s
/// output.
///
/// `payload_from_value` parses the inner payload `T` from the field `1` [`Value`].
///
/// # Errors
///
/// Returns [`DomainDecodeError::UnknownVariant`] if field 0 (the class code) does not match `C`'s
/// expected class code, or see [`DomainDecodeError`] for map format errors.
pub fn evidence_from_value<C: EvidenceClass, T>(
    value: &Value,
    payload_from_value: impl FnOnce(&Value) -> Result<T, DomainDecodeError>,
) -> Result<Evidence<C, T>, DomainDecodeError> {
    let f = fields(value, &[0, 1])?;
    let code = uint(f[0], 0)?;
    let expected_code = Evidence::<C, T>::class_code();
    if code != expected_code {
        return Err(DomainDecodeError::UnknownVariant { field: 0, code });
    }
    let payload = payload_from_value(f[1])?;
    Ok(Evidence::new(payload))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::encoding::domain::{
        accept_to_value, contract_body_to_value, contract_to_value, counter_body_to_value,
        counter_to_value, milestone_to_value, negotiation_ref_to_value, offer_body_to_value,
        offer_to_value, quote_body_to_value, quote_to_value, withdraw_to_value,
    };

    /// `Value` has a manual `Drop`, so a map's entries cannot be moved out of it by pattern —
    /// these tests take a copy to mutate instead.
    fn entries_of(value: &Value) -> Vec<(Value, Value)> {
        match value {
            Value::Map(entries) => entries.clone(),
            _ => panic!("expected a map"),
        }
    }

    fn agent(byte: u8) -> AgentId {
        AgentId::from_bytes([byte; AGENT_ID_LEN])
    }

    fn milestone() -> Milestone {
        Milestone::new(
            MilestoneId::from_u32(7),
            Msat::from_u64(5_000),
            DeliverableRef::new(ContentDigest::from_bytes([9u8; DIGEST_LEN])),
            EvidenceRequirement::Deterministic,
            Deadline::Unspecified,
        )
    }

    fn contract() -> Contract {
        Contract::with_verifier(
            ContractId::from_bytes([1u8; 32]),
            agent(2),
            agent(3),
            vec![milestone()],
            agent(4),
        )
    }

    #[test]
    fn milestone_round_trips() {
        let original = milestone();
        let decoded = milestone_from_value(&milestone_to_value(&original)).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn every_evidence_requirement_round_trips() {
        for requirement in [
            EvidenceRequirement::Cryptographic,
            EvidenceRequirement::Deterministic,
            EvidenceRequirement::Probabilistic,
            EvidenceRequirement::Subjective,
        ] {
            let original = Milestone::new(
                MilestoneId::from_u32(1),
                Msat::from_u64(1),
                DeliverableRef::new(ContentDigest::from_bytes([0u8; DIGEST_LEN])),
                requirement,
                Deadline::Unspecified,
            );
            let decoded = milestone_from_value(&milestone_to_value(&original)).unwrap();
            assert_eq!(decoded.evidence_requirement(), requirement);
        }
    }

    #[test]
    fn contract_with_verifier_round_trips() {
        let original = contract();
        let decoded = contract_from_value(&contract_to_value(&original)).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn contract_without_verifier_round_trips() {
        let original = Contract::new(
            ContractId::from_bytes([1u8; 32]),
            agent(2),
            agent(3),
            vec![milestone(), milestone()],
        );
        let decoded = contract_from_value(&contract_to_value(&original)).unwrap();
        assert_eq!(decoded, original);
        assert!(decoded.verifier().is_none());
    }

    #[test]
    fn contract_body_round_trips_and_preserves_milestone_order() {
        let first = milestone();
        let second = Milestone::new(
            MilestoneId::from_u32(8),
            Msat::from_u64(1),
            DeliverableRef::new(ContentDigest::from_bytes([0u8; DIGEST_LEN])),
            EvidenceRequirement::Subjective,
            Deadline::Unspecified,
        );
        let milestones = vec![first, second];
        let value = contract_body_to_value(&agent(2), &agent(3), &milestones, None);
        let decoded = contract_body_from_value(&value).unwrap();
        assert_eq!(decoded.milestones, milestones);
        assert_eq!(decoded.buyer, agent(2));
        assert_eq!(decoded.seller, agent(3));
        assert_eq!(decoded.verifier, None);
    }

    #[test]
    fn offer_body_round_trips() {
        let value = offer_body_to_value(&agent(5), "transcribe one hour of audio", 1_234);
        let decoded = offer_body_from_value(&value).unwrap();
        assert_eq!(decoded.offering_party, agent(5));
        assert_eq!(decoded.description, "transcribe one hour of audio");
        assert_eq!(decoded.price, Msat::from_u64(1_234));
        let offer = decoded.into_offer(OfferId::from_bytes([6u8; 32]));
        assert_eq!(offer.id(), OfferId::from_bytes([6u8; 32]));
    }

    #[test]
    fn quote_body_round_trips() {
        let value = quote_body_to_value(OfferId::from_bytes([6u8; 32]), &agent(5), 99);
        let decoded = quote_body_from_value(&value).unwrap();
        assert_eq!(decoded.offer, OfferId::from_bytes([6u8; 32]));
        assert_eq!(decoded.quoting_party, agent(5));
        assert_eq!(decoded.amount, Msat::from_u64(99));
    }

    #[test]
    fn counter_body_round_trips() {
        let value = counter_body_to_value(ProposalId::from_bytes([7u8; 32]), &agent(5), 42);
        let decoded = counter_body_from_value(&value).unwrap();
        assert_eq!(decoded.responds_to, ProposalId::from_bytes([7u8; 32]));
        assert_eq!(decoded.countering_party, agent(5));
        assert_eq!(decoded.amount, Msat::from_u64(42));
    }

    #[test]
    fn both_negotiation_ref_variants_round_trip() {
        let offer_ref = NegotiationRef::Offer(OfferId::from_bytes([1u8; 32]));
        let proposal_ref = NegotiationRef::Proposal(ProposalId::from_bytes([1u8; 32]));
        assert_eq!(
            negotiation_ref_from_value(&negotiation_ref_to_value(offer_ref)).unwrap(),
            offer_ref
        );
        assert_eq!(
            negotiation_ref_from_value(&negotiation_ref_to_value(proposal_ref)).unwrap(),
            proposal_ref
        );
    }

    #[test]
    fn accept_and_withdraw_round_trip() {
        let reference = NegotiationRef::Offer(OfferId::from_bytes([1u8; 32]));
        let accept = Accept::new(reference, agent(2));
        let withdraw = Withdraw::new(reference, agent(2));
        assert_eq!(
            accept_from_value(&accept_to_value(&accept)).unwrap(),
            accept
        );
        assert_eq!(
            withdraw_from_value(&withdraw_to_value(&withdraw)).unwrap(),
            withdraw
        );
    }

    #[test]
    fn a_withdraw_does_not_decode_as_an_accept() {
        // The whole reason the fixed message-type code exists: the two have identical field
        // shapes otherwise, so a decoder that ignored the code would accept either as either.
        let reference = NegotiationRef::Offer(OfferId::from_bytes([1u8; 32]));
        let withdraw_value = withdraw_to_value(&Withdraw::new(reference, agent(2)));
        assert_eq!(
            accept_from_value(&withdraw_value),
            Err(DomainDecodeError::WrongMessageType {
                expected: 0,
                actual: 1,
            })
        );
        let accept_value = accept_to_value(&Accept::new(reference, agent(2)));
        assert_eq!(
            withdraw_from_value(&accept_value),
            Err(DomainDecodeError::WrongMessageType {
                expected: 1,
                actual: 0,
            })
        );
    }

    #[test]
    fn a_non_map_is_rejected() {
        assert_eq!(
            milestone_from_value(&Value::Uint(0)),
            Err(DomainDecodeError::NotAMap)
        );
    }

    #[test]
    fn an_extra_field_is_rejected() {
        let mut entries = entries_of(&milestone_to_value(&milestone()));
        entries.push((Value::Uint(5), Value::Uint(0)));
        assert_eq!(
            milestone_from_value(&Value::Map(entries)),
            Err(DomainDecodeError::UnexpectedFields)
        );
    }

    #[test]
    fn a_missing_field_is_rejected() {
        let mut entries = entries_of(&milestone_to_value(&milestone()));
        entries.pop();
        assert_eq!(
            milestone_from_value(&Value::Map(entries)),
            Err(DomainDecodeError::UnexpectedFields)
        );
    }

    #[test]
    fn out_of_order_fields_are_rejected() {
        let value = Value::Map(vec![
            (Value::Uint(1), Value::Bytes(vec![0u8; 32])),
            (Value::Uint(0), Value::Uint(0)),
        ]);
        assert_eq!(
            negotiation_ref_from_value(&value),
            Err(DomainDecodeError::UnexpectedFields)
        );
    }

    #[test]
    fn a_non_integer_key_is_rejected() {
        let value = Value::Map(vec![
            (Value::Text("0".to_owned()), Value::Uint(0)),
            (Value::Uint(1), Value::Bytes(vec![0u8; 32])),
        ]);
        assert_eq!(
            negotiation_ref_from_value(&value),
            Err(DomainDecodeError::NonIntegerKey)
        );
    }

    #[test]
    fn a_wrongly_typed_field_is_rejected() {
        let value = Value::Map(vec![
            (Value::Uint(0), Value::Uint(0)),
            (Value::Uint(1), Value::Uint(7)),
        ]);
        assert_eq!(
            negotiation_ref_from_value(&value),
            Err(DomainDecodeError::WrongType { field: 1 })
        );
    }

    #[test]
    fn a_wrong_length_identifier_is_rejected() {
        let value = Value::Map(vec![
            (Value::Uint(0), Value::Uint(0)),
            (Value::Uint(1), Value::Bytes(vec![0u8; 31])),
        ]);
        assert_eq!(
            negotiation_ref_from_value(&value),
            Err(DomainDecodeError::WrongLength {
                field: 1,
                expected: 32,
                actual: 31,
            })
        );
    }

    #[test]
    fn an_unknown_variant_code_is_rejected() {
        let value = Value::Map(vec![
            (Value::Uint(0), Value::Uint(2)),
            (Value::Uint(1), Value::Bytes(vec![0u8; 32])),
        ]);
        assert_eq!(
            negotiation_ref_from_value(&value),
            Err(DomainDecodeError::UnknownVariant { field: 0, code: 2 })
        );
        let mut entries = entries_of(&milestone_to_value(&milestone()));
        entries[3] = (Value::Uint(3), Value::Uint(4));
        assert_eq!(
            milestone_from_value(&Value::Map(entries)),
            Err(DomainDecodeError::UnknownVariant { field: 3, code: 4 })
        );
    }

    #[test]
    fn a_milestone_id_beyond_u32_is_rejected() {
        let mut entries = entries_of(&milestone_to_value(&milestone()));
        entries[0] = (Value::Uint(0), Value::Uint(u64::from(u32::MAX) + 1));
        assert_eq!(
            milestone_from_value(&Value::Map(entries)),
            Err(DomainDecodeError::OutOfRange { field: 0 })
        );
    }

    #[test]
    fn decoding_does_not_check_a_contracts_stated_id() {
        // A contract whose stated id does not match its own body decodes successfully — checking
        // that is the recipient's job, via `compute_id`, not the decoder's. The test asserts both
        // halves so the boundary cannot drift silently.
        let original = contract();
        let decoded = contract_from_value(&contract_to_value(&original)).unwrap();
        assert_eq!(decoded.id(), &ContractId::from_bytes([1u8; 32]));
        assert_ne!(decoded.compute_id().unwrap(), *decoded.id());
    }

    #[test]
    fn whole_offer_quote_and_counter_round_trip() {
        let offer = Offer::new(
            OfferId::from_bytes([1u8; 32]),
            agent(5),
            "transcribe audio".to_owned(),
            Msat::from_u64(1_234),
        );
        let quote = Quote::new(
            ProposalId::from_bytes([2u8; 32]),
            OfferId::from_bytes([1u8; 32]),
            agent(6),
            Msat::from_u64(99),
        );
        let counter = Counter::new(
            ProposalId::from_bytes([3u8; 32]),
            ProposalId::from_bytes([2u8; 32]),
            agent(7),
            Msat::from_u64(80),
        );
        assert_eq!(offer_from_value(&offer_to_value(&offer)).unwrap(), offer);
        assert_eq!(quote_from_value(&quote_to_value(&quote)).unwrap(), quote);
        assert_eq!(
            counter_from_value(&counter_to_value(&counter)).unwrap(),
            counter
        );
    }

    #[test]
    fn a_quote_and_a_counter_with_identical_fields_do_not_collide_or_cross_decode() {
        // The bodies alone DO encode identically — proven here so the reason the type code
        // exists is a checked fact, not a claim in a doc comment. A signature over one body
        // would verify over the other; only the whole-object forms are safe to sign.
        let id = ProposalId::from_bytes([9u8; 32]);
        let quote_body = quote_body_to_value(OfferId::from_bytes([4u8; 32]), &agent(8), 500);
        let counter_body = counter_body_to_value(ProposalId::from_bytes([4u8; 32]), &agent(8), 500);
        assert_eq!(
            crate::encoding::encode(&quote_body).unwrap(),
            crate::encoding::encode(&counter_body).unwrap(),
            "bodies are expected to collide; that is why the whole-object forms carry a type code"
        );

        let quote = Quote::new(
            id,
            OfferId::from_bytes([4u8; 32]),
            agent(8),
            Msat::from_u64(500),
        );
        let counter = Counter::new(
            id,
            ProposalId::from_bytes([4u8; 32]),
            agent(8),
            Msat::from_u64(500),
        );
        let quote_value = quote_to_value(&quote);
        let counter_value = counter_to_value(&counter);
        assert_ne!(
            crate::encoding::encode(&quote_value).unwrap(),
            crate::encoding::encode(&counter_value).unwrap(),
            "whole-object forms must never collide"
        );
        assert!(counter_from_value(&quote_value).is_err());
        assert!(quote_from_value(&counter_value).is_err());
        assert!(offer_from_value(&quote_value).is_err());
    }

    #[test]
    fn a_contract_and_a_whole_offer_can_never_share_an_encoding() {
        // contract_to_value carries no type code (it predates the convention and is frozen).
        // Safety rests on the entry count instead: 2 vs 3. Asserted, not assumed.
        let contract_entries = entries_of(&contract_to_value(&contract()));
        let offer = Offer::new(
            OfferId::from_bytes([1u8; 32]),
            agent(5),
            "x".to_owned(),
            Msat::from_u64(1),
        );
        let offer_entries = entries_of(&offer_to_value(&offer));
        assert_eq!(contract_entries.len(), 2);
        assert_eq!(offer_entries.len(), 3);
    }

    #[test]
    fn all_evidence_classes_round_trip() {
        use crate::encoding::domain::evidence_to_value;
        use crate::evidence::{Cryptographic, Deterministic, Probabilistic, Subjective};

        let crypto = Evidence::<Cryptographic, _>::new("sig_ok".to_owned());
        let val_crypto = evidence_to_value(&crypto, |p| Value::Text(p.clone()));
        let dec_crypto = evidence_from_value::<Cryptographic, String>(&val_crypto, |v| match v {
            Value::Text(s) => Ok(s.clone()),
            _ => Err(DomainDecodeError::WrongType { field: 1 }),
        })
        .unwrap();
        assert_eq!(dec_crypto.payload(), crypto.payload());

        let deter = Evidence::<Deterministic, _>::new("hash_match".to_owned());
        let val_deter = evidence_to_value(&deter, |p| Value::Text(p.clone()));
        let dec_deter = evidence_from_value::<Deterministic, String>(&val_deter, |v| match v {
            Value::Text(s) => Ok(s.clone()),
            _ => Err(DomainDecodeError::WrongType { field: 1 }),
        })
        .unwrap();
        assert_eq!(dec_deter.payload(), deter.payload());

        let prob = Evidence::<Probabilistic, _>::new(87u64);
        let val_prob = evidence_to_value(&prob, |p| Value::Uint(*p));
        let dec_prob = evidence_from_value::<Probabilistic, u64>(&val_prob, |v| match v {
            Value::Uint(n) => Ok(*n),
            _ => Err(DomainDecodeError::WrongType { field: 1 }),
        })
        .unwrap();
        assert_eq!(dec_prob.payload(), prob.payload());

        let subj = Evidence::<Subjective, _>::new("looks fine".to_owned());
        let val_subj = evidence_to_value(&subj, |p| Value::Text(p.clone()));
        let dec_subj = evidence_from_value::<Subjective, String>(&val_subj, |v| match v {
            Value::Text(s) => Ok(s.clone()),
            _ => Err(DomainDecodeError::WrongType { field: 1 }),
        })
        .unwrap();
        assert_eq!(dec_subj.payload(), subj.payload());
    }

    #[test]
    fn evidence_class_mismatch_is_rejected() {
        use crate::encoding::domain::evidence_to_value;
        use crate::evidence::{Cryptographic, Subjective};

        let subj = Evidence::<Subjective, _>::new("opinion".to_owned());
        let val_subj = evidence_to_value(&subj, |p| Value::Text(p.clone()));

        // Trying to decode Subjective evidence (code 3) as Cryptographic (expects code 0).
        let err = evidence_from_value::<Cryptographic, String>(&val_subj, |v| match v {
            Value::Text(s) => Ok(s.clone()),
            _ => Err(DomainDecodeError::WrongType { field: 1 }),
        });
        assert_eq!(
            err,
            Err(DomainDecodeError::UnknownVariant { field: 0, code: 3 })
        );
    }

    #[test]
    fn contract_from_value_rejects_extra_or_missing_or_out_of_order_fields() {
        let original = contract();
        let valid_val = contract_to_value(&original);

        // Extra field in root map
        let mut entries = entries_of(&valid_val);
        entries.push((Value::Uint(2), Value::Uint(0)));
        assert_eq!(
            contract_from_value(&Value::Map(entries)),
            Err(DomainDecodeError::UnexpectedFields)
        );

        // Missing field in root map
        let mut entries = entries_of(&valid_val);
        entries.pop();
        assert_eq!(
            contract_from_value(&Value::Map(entries)),
            Err(DomainDecodeError::UnexpectedFields)
        );

        // Wrong type for contract ID (field 0)
        let mut entries = entries_of(&valid_val);
        entries[0] = (Value::Uint(0), Value::Uint(123));
        assert_eq!(
            contract_from_value(&Value::Map(entries)),
            Err(DomainDecodeError::WrongType { field: 0 })
        );
    }

    #[test]
    fn whole_object_decoders_reject_wrong_message_type_or_malformed_input() {
        let offer = Offer::new(
            OfferId::from_bytes([1u8; 32]),
            agent(5),
            "transcribe audio".to_owned(),
            Msat::from_u64(1_234),
        );
        let offer_val = offer_to_value(&offer);

        // Try decoding offer as quote -> WrongMessageType
        assert_eq!(
            quote_from_value(&offer_val),
            Err(DomainDecodeError::WrongMessageType {
                expected: super::super::domain::object_code::QUOTE,
                actual: super::super::domain::object_code::OFFER,
            })
        );

        // Try decoding offer as counter -> WrongMessageType
        assert_eq!(
            counter_from_value(&offer_val),
            Err(DomainDecodeError::WrongMessageType {
                expected: super::super::domain::object_code::COUNTER,
                actual: super::super::domain::object_code::OFFER,
            })
        );

        // Extra field in offer -> UnexpectedFields
        let mut entries = entries_of(&offer_val);
        entries.push((Value::Uint(3), Value::Uint(0)));
        assert_eq!(
            offer_from_value(&Value::Map(entries)),
            Err(DomainDecodeError::UnexpectedFields)
        );

        // Missing field in offer -> UnexpectedFields
        let mut entries = entries_of(&offer_val);
        entries.pop();
        assert_eq!(
            offer_from_value(&Value::Map(entries)),
            Err(DomainDecodeError::UnexpectedFields)
        );
    }

    #[test]
    fn evidence_non_map_or_wrong_fields_rejected() {
        use crate::evidence::Cryptographic;

        let not_map = Value::Uint(0);
        assert_eq!(
            evidence_from_value::<Cryptographic, u64>(&not_map, |_| Ok(0)),
            Err(DomainDecodeError::NotAMap)
        );

        let extra_fields = Value::Map(vec![
            (Value::Uint(0), Value::Uint(0)),
            (Value::Uint(1), Value::Uint(0)),
            (Value::Uint(2), Value::Uint(0)),
        ]);
        assert_eq!(
            evidence_from_value::<Cryptographic, u64>(&extra_fields, |_| Ok(0)),
            Err(DomainDecodeError::UnexpectedFields)
        );

        let missing_field = Value::Map(vec![(Value::Uint(0), Value::Uint(0))]);
        assert_eq!(
            evidence_from_value::<Cryptographic, u64>(&missing_field, |_| Ok(0)),
            Err(DomainDecodeError::UnexpectedFields)
        );
    }
}
