//! Canonical `Value` mappings for protocol domain types, and the identifier derivations built on
//! top of them.
//!
//! Per `docs/PROTOCOL_ENCODING_V0.md` § 3.2: `ContractId = tagged_hash("satbraid/v0/contract-id",
//! canonical_bytes(contract_body))`, where `contract_body` excludes the id itself. This module is
//! encoding-direction only — it maps a domain value to canonical bytes for hashing (and, later,
//! signing). It does not implement decoding wire bytes back into a `Contract`; a caller here
//! already holds the domain value and wants its canonical bytes or derived id.
//!
//! # Field numbering
//!
//! `docs/PROTOCOL_ENCODING_V0.md` § 6 already establishes small-integer map keys for the
//! signature envelope (`{0: payload, 1: sig}`). Nothing in the spec fixes per-object field
//! numbering beyond that, so this module adopts the same convention and states the numbering
//! explicitly here, once, rather than scattering magic numbers:
//!
//! - [`Milestone`]: `0` id, `1` amount, `2` deliverable digest, `3` evidence requirement (coded
//!   `0`=Cryptographic, `1`=Deterministic, `2`=Probabilistic, `3`=Subjective — matching
//!   declaration order in [`EvidenceRequirement`]), `4` deadline (coded `0`=Unspecified — the
//!   only variant that exists).
//! - Contract body (excludes `ContractId`, per § 3.2): `0` buyer, `1` seller, `2` milestones
//!   (array, in [`Contract::milestones`] order — arrays preserve supplied order; only *maps* get
//!   key-sorted by canonical encoding, so milestone order is never reshuffled), `3` verifier
//!   (`Value::Null` if absent, `Value::Bytes` if present — always present as its own key, so "no
//!   verifier" and "verifier omitted" are never conflated).
//! - [`NegotiationRef`]: `0` variant (coded `0`=`Offer`, `1`=`Proposal`, matching declaration
//!   order), `1` the referenced id's bytes (an [`OfferId`] or [`ProposalId`] depending on variant —
//!   the variant code is what disambiguates which, since both are 32 raw bytes and otherwise
//!   indistinguishable on the wire).
//! - Counter body (excludes the counter's own [`ProposalId`], per § 3.6): `0` `responds_to`, `1`
//!   `countering_party`, `2` `amount`.
//! - [`Accept`] (no id of its own — one canonical form, not split into body/full): `0` a fixed
//!   message-type code `0` (see below), `1` `accepted` (a [`NegotiationRef`] value), `2`
//!   `accepting_party`.
//! - [`Withdraw`] (same reasoning as `Accept`): `0` a fixed message-type code `1`, `1` `withdrawn`
//!   (a [`NegotiationRef`] value), `2` `withdrawing_party`.
//!
//! `Accept` and `Withdraw` have identical field shapes otherwise (a [`NegotiationRef`] plus an
//! [`AgentId`]), so without the leading message-type code an `Accept` and a `Withdraw` naming the
//! same reference and party would encode to the same bytes — which would let a signature over one
//! verify as a signature over the other the moment either gets a signing tag, exactly what § 2.2's
//! "every signed object type MUST have its own tag" rule (I-21) exists to prevent. The code is
//! carried in the `Value` itself, not left to an implicit "well, tags differ once signing exists"
//! promise, since a `Value` can be hashed or embedded elsewhere before any signature tag applies.

use thiserror::Error;

use satbraid_primitives::identity::AgentId;

use crate::contract::{Contract, Deadline, EvidenceRequirement, Milestone};
use crate::encoding::cbor::{encode, EncodeError, Value};
use crate::encoding::hash::tagged_hash;
use crate::encoding::signature::{verify_schnorr, SignatureError};
use crate::evidence::{Evidence, EvidenceClass};
use crate::negotiation::{Accept, Counter, NegotiationRef, Withdraw};
use crate::offer::{Offer, OfferId, ProposalId, Quote};
use crate::ContractId;

/// The domain tag `docs/PROTOCOL_ENCODING_V0.md` § 3.2 assigns to [`derive_contract_id`].
const CONTRACT_ID_TAG: &[u8] = b"satbraid/v0/contract-id";
/// The domain tag `docs/PROTOCOL_ENCODING_V0.md` § 3.4 assigns to [`derive_offer_id`].
const OFFER_ID_TAG: &[u8] = b"satbraid/v0/offer-id";
/// The domain tag `docs/PROTOCOL_ENCODING_V0.md` § 3.5 assigns to [`derive_proposal_id`].
const PROPOSAL_ID_TAG: &[u8] = b"satbraid/v0/proposal-id";
/// The domain tag `docs/PROTOCOL_ENCODING_V0.md` § 3.6 assigns to [`derive_counter_id`].
const COUNTER_ID_TAG: &[u8] = b"satbraid/v0/counter-id";
/// The domain tag `docs/PROTOCOL_ENCODING_V0.md` § 2.2 reserves for "signature over a contract".
const CONTRACT_SIG_TAG: &[u8] = b"satbraid/v0/sig/contract";
/// The domain tag `docs/PROTOCOL_ENCODING_V0.md` § 2.2 reserves for "signature over an accept"
/// (added by ADR-0044, which needs an authenticated `Accept` before a contract may be formed from
/// one).
const ACCEPT_SIG_TAG: &[u8] = b"satbraid/v0/sig/accept";
/// The domain tag `docs/PROTOCOL_ENCODING_V0.md` § 2.2 reserves for "signature over a withdraw".
/// Distinct from [`ACCEPT_SIG_TAG`] per § 2.2's "every signed object type MUST have its own tag"
/// rule — the message-type code inside the encoding already separates the two bodies, and the tag
/// separates them a second time, independently.
const WITHDRAW_SIG_TAG: &[u8] = b"satbraid/v0/sig/withdraw";

/// Why [`verify_contract_signature`] could not produce a verdict.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum VerificationError {
    /// The contract's own canonical encoding failed. See [`EncodeError`].
    #[error("could not canonically encode the contract: {0}")]
    Encode(#[from] EncodeError),
    /// The claimed public key or signature bytes were malformed. See [`SignatureError`].
    #[error("signature check failed: {0}")]
    Signature(#[from] SignatureError),
}

fn evidence_requirement_code(req: EvidenceRequirement) -> u64 {
    match req {
        EvidenceRequirement::Cryptographic => 0,
        EvidenceRequirement::Deterministic => 1,
        EvidenceRequirement::Probabilistic => 2,
        EvidenceRequirement::Subjective => 3,
    }
}

fn deadline_code(deadline: Deadline) -> u64 {
    match deadline {
        Deadline::Unspecified => 0,
    }
}

/// Maps one [`Milestone`] onto a canonical [`Value`], per the field numbering in the module docs.
#[must_use]
pub fn milestone_to_value(milestone: &Milestone) -> Value {
    Value::Map(vec![
        (
            Value::Uint(0),
            Value::Uint(u64::from(milestone.id().to_u32())),
        ),
        (Value::Uint(1), Value::Uint(milestone.amount().to_u64())),
        (
            Value::Uint(2),
            Value::Bytes(milestone.deliverable().digest().as_bytes().to_vec()),
        ),
        (
            Value::Uint(3),
            Value::Uint(evidence_requirement_code(milestone.evidence_requirement())),
        ),
        (
            Value::Uint(4),
            Value::Uint(deadline_code(milestone.deadline())),
        ),
    ])
}

/// Maps an [`Evidence<C, T>`] payload wrapper onto a canonical [`Value`]:
/// `{0: class_code, 1: payload_value}`.
///
/// `payload_to_value` converts the inner payload `T` into its canonical [`Value`].
#[must_use]
pub fn evidence_to_value<C: EvidenceClass, T>(
    evidence: &Evidence<C, T>,
    payload_to_value: impl FnOnce(&T) -> Value,
) -> Value {
    Value::Map(vec![
        (Value::Uint(0), Value::Uint(Evidence::<C, T>::class_code())),
        (Value::Uint(1), payload_to_value(evidence.payload())),
    ])
}

/// Maps a full [`Contract`] — including its own [`ContractId`] — onto a canonical [`Value`]:
/// `{0: id, 1: body}`, where `body` is exactly [`contract_body_to_value`]'s output.
///
/// Distinct from [`contract_body_to_value`], which deliberately excludes the id (that is what
/// makes [`derive_contract_id`] self-certifying, per § 3.2). This function is for encoding a
/// *whole* contract as it travels on the wire embedded in another object — e.g. an
/// `EventKind::Opened` event body, which carries the full agreed `Contract`, id included.
#[must_use]
pub fn contract_to_value(contract: &Contract) -> Value {
    Value::Map(vec![
        (
            Value::Uint(0),
            Value::Bytes(contract.id().as_bytes().to_vec()),
        ),
        (
            Value::Uint(1),
            contract_body_to_value(
                contract.buyer(),
                contract.seller(),
                contract.milestones(),
                contract.verifier(),
            ),
        ),
    ])
}

/// Maps a contract's *body* — everything except its own [`ContractId`] — onto a canonical
/// [`Value`], per § 3.2 and the field numbering in the module docs.
#[must_use]
pub fn contract_body_to_value(
    buyer: &AgentId,
    seller: &AgentId,
    milestones: &[Milestone],
    verifier: Option<&AgentId>,
) -> Value {
    let verifier_value = match verifier {
        Some(agent) => Value::Bytes(agent.as_bytes().to_vec()),
        None => Value::Null,
    };
    Value::Map(vec![
        (Value::Uint(0), Value::Bytes(buyer.as_bytes().to_vec())),
        (Value::Uint(1), Value::Bytes(seller.as_bytes().to_vec())),
        (
            Value::Uint(2),
            Value::Array(milestones.iter().map(milestone_to_value).collect()),
        ),
        (Value::Uint(3), verifier_value),
    ])
}

/// Derives the [`ContractId`] for a contract body, per § 3.2:
/// `tagged_hash("satbraid/v0/contract-id", canonical_bytes(contract_body))`.
///
/// # Errors
///
/// Returns [`EncodeError`] only if `milestones` somehow encodes to a map with a duplicate key —
/// unreachable in practice, since [`milestone_to_value`] always produces the five fixed,
/// necessarily-distinct keys `0..=4`, but propagated rather than asserted away because
/// [`encode`]'s signature is fallible.
pub fn derive_contract_id(
    buyer: &AgentId,
    seller: &AgentId,
    milestones: &[Milestone],
    verifier: Option<&AgentId>,
) -> Result<ContractId, EncodeError> {
    let body = contract_body_to_value(buyer, seller, milestones, verifier);
    let bytes = encode(&body)?;
    Ok(ContractId::from_bytes(tagged_hash(CONTRACT_ID_TAG, &bytes)))
}

/// Checks whether `signature` is a valid BIP-340 signature by `signer` over `contract`'s full
/// canonical encoding (id included — [`contract_to_value`], not [`contract_body_to_value`]),
/// per the composition `docs/PROTOCOL_ENCODING_V0.md` § 6 specifies:
/// `tagged_hash("satbraid/v0/sig/contract", canonical_bytes(payload))`.
///
/// A [`Contract`] has no single "author" the way a `ContractEvent` does — it names a buyer, a
/// seller, and optionally a verifier. This function is generic over *which* identity's signature
/// is being checked, the same way [`verify_schnorr`] itself is generic over its `agent`
/// parameter: the caller states who they expect to have signed (buyer, seller, verifier, or
/// anyone else), this function checks exactly that claim. **It decides nothing about how many or
/// which signatures make a contract "agreed"** — that policy question belongs to whatever crate
/// consumes this (most likely `crates/contracts`, in a future task), not here. No caller in this
/// workspace uses this function as part of an actual authorization decision yet, the same
/// disclaimer `crates/contracts::encoding::verify_event_signature` carries.
///
/// # Errors
///
/// See [`VerificationError`].
pub fn verify_contract_signature(
    contract: &Contract,
    signer: &AgentId,
    signature: &[u8; 64],
) -> Result<bool, VerificationError> {
    let bytes = encode(&contract_to_value(contract))?;
    let message = tagged_hash(CONTRACT_SIG_TAG, &bytes);
    Ok(verify_schnorr(signer, &message, signature)?)
}

impl Contract {
    /// Recomputes this contract's [`ContractId`] from its own body fields.
    ///
    /// Per § 3.2, a contract is self-certifying: a recipient recomputes this and rejects the
    /// contract if it does not equal [`Contract::id`]. This crate does not enforce that check
    /// itself (it holds no policy) — `compute_id` gives a caller the value to check with.
    ///
    /// # Errors
    ///
    /// See [`derive_contract_id`].
    pub fn compute_id(&self) -> Result<ContractId, EncodeError> {
        derive_contract_id(
            self.buyer(),
            self.seller(),
            self.milestones(),
            self.verifier(),
        )
    }
}

/// Maps an offer's *body* — everything except its own [`OfferId`] — onto a canonical [`Value`]:
/// `{0: offering_party, 1: description, 2: price}`, per § 3.4.
#[must_use]
pub fn offer_body_to_value(offering_party: &AgentId, description: &str, price: u64) -> Value {
    Value::Map(vec![
        (
            Value::Uint(0),
            Value::Bytes(offering_party.as_bytes().to_vec()),
        ),
        (Value::Uint(1), Value::Text(description.to_owned())),
        (Value::Uint(2), Value::Uint(price)),
    ])
}

/// Derives the [`OfferId`] for an offer body, per § 3.4.
///
/// # Errors
///
/// See [`derive_contract_id`] — the same unreachable-in-practice case.
pub fn derive_offer_id(
    offering_party: &AgentId,
    description: &str,
    price: u64,
) -> Result<OfferId, EncodeError> {
    let body = offer_body_to_value(offering_party, description, price);
    let bytes = encode(&body)?;
    Ok(OfferId::from_bytes(tagged_hash(OFFER_ID_TAG, &bytes)))
}

impl Offer {
    /// Recomputes this offer's [`OfferId`] from its own body fields. See [`Contract::compute_id`]
    /// for the same discipline applied to contracts.
    ///
    /// # Errors
    ///
    /// See [`derive_offer_id`].
    pub fn compute_id(&self) -> Result<OfferId, EncodeError> {
        derive_offer_id(
            self.offering_party(),
            self.description(),
            self.price().to_u64(),
        )
    }
}

/// Maps a quote's *body* — everything except its own [`ProposalId`] — onto a canonical [`Value`]:
/// `{0: offer, 1: quoting_party, 2: amount}`, per § 3.5.
#[must_use]
pub fn quote_body_to_value(offer: OfferId, quoting_party: &AgentId, amount: u64) -> Value {
    Value::Map(vec![
        (Value::Uint(0), Value::Bytes(offer.as_bytes().to_vec())),
        (
            Value::Uint(1),
            Value::Bytes(quoting_party.as_bytes().to_vec()),
        ),
        (Value::Uint(2), Value::Uint(amount)),
    ])
}

/// Derives the [`ProposalId`] for a quote body, per § 3.5.
///
/// # Errors
///
/// See [`derive_contract_id`] — the same unreachable-in-practice case.
pub fn derive_proposal_id(
    offer: OfferId,
    quoting_party: &AgentId,
    amount: u64,
) -> Result<ProposalId, EncodeError> {
    let body = quote_body_to_value(offer, quoting_party, amount);
    let bytes = encode(&body)?;
    Ok(ProposalId::from_bytes(tagged_hash(PROPOSAL_ID_TAG, &bytes)))
}

impl Quote {
    /// Recomputes this quote's [`ProposalId`] from its own body fields. See
    /// [`Contract::compute_id`] for the same discipline applied to contracts.
    ///
    /// # Errors
    ///
    /// See [`derive_proposal_id`].
    pub fn compute_id(&self) -> Result<ProposalId, EncodeError> {
        derive_proposal_id(self.offer(), self.quoting_party(), self.amount().to_u64())
    }
}

/// Maps a [`NegotiationRef`] onto a canonical [`Value`], per the field numbering in the module
/// docs. Both variants carry 32 raw id bytes; only the variant code distinguishes an [`OfferId`]
/// from a [`ProposalId`], since neither carries a self-describing tag of its own on the wire.
#[must_use]
pub fn negotiation_ref_to_value(reference: NegotiationRef) -> Value {
    let (variant, bytes) = match reference {
        NegotiationRef::Offer(id) => (0u64, id.as_bytes().to_vec()),
        NegotiationRef::Proposal(id) => (1u64, id.as_bytes().to_vec()),
    };
    Value::Map(vec![
        (Value::Uint(0), Value::Uint(variant)),
        (Value::Uint(1), Value::Bytes(bytes)),
    ])
}

/// Maps a [`Counter`]'s *body* — everything except its own [`ProposalId`] — onto a canonical
/// [`Value`]: `{0: responds_to, 1: countering_party, 2: amount}`, per § 3.6.
#[must_use]
pub fn counter_body_to_value(
    responds_to: ProposalId,
    countering_party: &AgentId,
    amount: u64,
) -> Value {
    Value::Map(vec![
        (
            Value::Uint(0),
            Value::Bytes(responds_to.as_bytes().to_vec()),
        ),
        (
            Value::Uint(1),
            Value::Bytes(countering_party.as_bytes().to_vec()),
        ),
        (Value::Uint(2), Value::Uint(amount)),
    ])
}

/// Derives the [`ProposalId`] a [`Counter`] carries as its own id, per § 3.6:
/// `tagged_hash("satbraid/v0/counter-id", canonical_bytes(counter_body))`.
///
/// A distinct tag from [`derive_proposal_id`] (§ 3.5) even though both produce a [`ProposalId`]:
/// a `Counter` and a `Quote` have different bodies (a `Counter` responds to a prior proposal, a
/// `Quote` responds to an [`OfferId`]), and per § 2.2's "a new object type MUST NOT reuse an
/// existing tag" rule, conflating the two tags would let a `Quote`'s id collide in principle with
/// a `Counter`'s over unrelated content — distinct tags rule that out structurally.
///
/// # Errors
///
/// See [`derive_contract_id`] — the same unreachable-in-practice case.
pub fn derive_counter_id(
    responds_to: ProposalId,
    countering_party: &AgentId,
    amount: u64,
) -> Result<ProposalId, EncodeError> {
    let body = counter_body_to_value(responds_to, countering_party, amount);
    let bytes = encode(&body)?;
    Ok(ProposalId::from_bytes(tagged_hash(COUNTER_ID_TAG, &bytes)))
}

impl Counter {
    /// Recomputes this counter's [`ProposalId`] from its own body fields. See
    /// [`Contract::compute_id`] for the same discipline applied to contracts.
    ///
    /// # Errors
    ///
    /// See [`derive_counter_id`].
    pub fn compute_id(&self) -> Result<ProposalId, EncodeError> {
        derive_counter_id(
            self.responds_to(),
            self.countering_party(),
            self.amount().to_u64(),
        )
    }
}

/// The message-type code [`accept_to_value`] fixes as field `0` — see the module docs on why this
/// exists at all.
pub(crate) const NEGOTIATION_MESSAGE_ACCEPT: u64 = 0;
/// The message-type code [`withdraw_to_value`] fixes as field `0`.
pub(crate) const NEGOTIATION_MESSAGE_WITHDRAW: u64 = 1;

/// Maps an [`Accept`] onto a canonical [`Value`]: `{0: 0, 1: accepted, 2: accepting_party}`, where
/// the leading `0` is a fixed message-type code distinguishing this from [`withdraw_to_value`]'s
/// otherwise-identical field shape (see the module docs).
///
/// `Accept` carries no id of its own (see the module docs' field numbering), so — unlike
/// `Contract`/`Offer`/`Quote`/`Counter` — there is exactly one canonical form, not a body/full
/// split.
#[must_use]
pub fn accept_to_value(accept: &Accept) -> Value {
    Value::Map(vec![
        (Value::Uint(0), Value::Uint(NEGOTIATION_MESSAGE_ACCEPT)),
        (Value::Uint(1), negotiation_ref_to_value(accept.accepted())),
        (
            Value::Uint(2),
            Value::Bytes(accept.accepting_party().as_bytes().to_vec()),
        ),
    ])
}

/// Maps a [`Withdraw`] onto a canonical [`Value`]: `{0: 1, 1: withdrawn, 2: withdrawing_party}`.
/// Same reasoning as [`accept_to_value`]: no id of its own, so no body/full split, and the same
/// leading message-type code (here `1`) keeps this from colliding with `Accept`'s encoding.
#[must_use]
pub fn withdraw_to_value(withdraw: &Withdraw) -> Value {
    Value::Map(vec![
        (Value::Uint(0), Value::Uint(NEGOTIATION_MESSAGE_WITHDRAW)),
        (
            Value::Uint(1),
            negotiation_ref_to_value(withdraw.withdrawn()),
        ),
        (
            Value::Uint(2),
            Value::Bytes(withdraw.withdrawing_party().as_bytes().to_vec()),
        ),
    ])
}

/// Checks whether `signature` is a valid BIP-340 signature by `signer` over `accept`'s canonical
/// encoding, under the `satbraid/v0/sig/accept` tag.
///
/// Success establishes **only** that the holder of `signer`'s key produced this exact acceptance
/// message. It does not establish that the accepted terms exist, that they were still open, that
/// `signer` was entitled to accept them, or that a contract follows. Turning an authenticated
/// accept into a contract is `satbraid-contracts::formation`'s job (ADR-0044), and it re-checks
/// every one of those things.
///
/// # Errors
///
/// See [`VerificationError`].
pub fn verify_accept_signature(
    accept: &Accept,
    signer: &AgentId,
    signature: &[u8; 64],
) -> Result<bool, VerificationError> {
    let bytes = encode(&accept_to_value(accept))?;
    let message = tagged_hash(ACCEPT_SIG_TAG, &bytes);
    Ok(verify_schnorr(signer, &message, signature)?)
}

/// Checks whether `signature` is a valid BIP-340 signature by `signer` over `withdraw`'s canonical
/// encoding, under the `satbraid/v0/sig/withdraw` tag.
///
/// Success establishes only that the holder of `signer`'s key produced this exact withdrawal
/// message — never that the withdrawn thing existed, that `signer` authored it, or that the other
/// party saw the withdrawal (I-9: absence is not proof).
///
/// # Errors
///
/// See [`VerificationError`].
pub fn verify_withdraw_signature(
    withdraw: &Withdraw,
    signer: &AgentId,
    signature: &[u8; 64],
) -> Result<bool, VerificationError> {
    let bytes = encode(&withdraw_to_value(withdraw))?;
    let message = tagged_hash(WITHDRAW_SIG_TAG, &bytes);
    Ok(verify_schnorr(signer, &message, signature)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        accept_to_value, derive_contract_id, derive_counter_id, derive_offer_id,
        derive_proposal_id, encode, negotiation_ref_to_value, verify_accept_signature,
        verify_contract_signature, verify_withdraw_signature, withdraw_to_value,
    };
    use crate::contract::{
        Contract, Deadline, DeliverableRef, EvidenceRequirement, Milestone, MilestoneId,
    };
    use crate::negotiation::{Accept, Counter, NegotiationRef, Withdraw};
    use crate::offer::{Offer, OfferId, ProposalId, Quote};
    use satbraid_primitives::digest::ContentDigest;
    use satbraid_primitives::identity::AgentId;
    use satbraid_primitives::money::Msat;

    /// Test-only signing: builds a deterministic BIP-340 keypair from a fixed seed and signs a
    /// contract's own canonical encoding under the `satbraid/v0/sig/contract` tag — the exact
    /// composition `verify_contract_signature` checks. Signing appears only here, in test code;
    /// see `crates/contracts::encoding`'s equivalent helper and this crate's own `Cargo.toml` for
    /// why that is not a contradiction of "no signing in this crate."
    fn signing_key_from_seed(seed: u8) -> k256::schnorr::SigningKey {
        k256::schnorr::SigningKey::from_bytes(&[seed; 32]).unwrap()
    }

    fn agent_id_for(signing_key: &k256::schnorr::SigningKey) -> AgentId {
        AgentId::from_bytes(signing_key.verifying_key().to_bytes().into())
    }

    fn sign_contract(signing_key: &k256::schnorr::SigningKey, contract: &Contract) -> [u8; 64] {
        use k256::schnorr::signature::hazmat::PrehashSigner;
        let bytes = super::encode(&super::contract_to_value(contract)).unwrap();
        let message = super::tagged_hash(b"satbraid/v0/sig/contract", &bytes);
        let signature = signing_key.sign_prehash(&message).unwrap();
        signature.to_bytes()
    }

    /// Test-only signing over any canonical payload under an explicit tag — the composition
    /// `verify_accept_signature`/`verify_withdraw_signature` check.
    fn sign_under_tag(
        signing_key: &k256::schnorr::SigningKey,
        tag: &[u8],
        value: &super::Value,
    ) -> [u8; 64] {
        use k256::schnorr::signature::hazmat::PrehashSigner;
        let bytes = super::encode(value).unwrap();
        let message = super::tagged_hash(tag, &bytes);
        signing_key.sign_prehash(&message).unwrap().to_bytes()
    }

    #[test]
    fn an_accept_signature_verifies_under_its_own_tag() {
        let key = signing_key_from_seed(7);
        let signer = agent_id_for(&key);
        let accept = Accept::new(NegotiationRef::Offer(OfferId::from_bytes([3; 32])), signer);
        let signature = sign_under_tag(&key, b"satbraid/v0/sig/accept", &accept_to_value(&accept));

        assert_eq!(
            verify_accept_signature(&accept, &signer, &signature),
            Ok(true)
        );
    }

    #[test]
    fn an_accept_signature_does_not_verify_for_a_different_accepting_party() {
        let key = signing_key_from_seed(7);
        let signer = agent_id_for(&key);
        let accept = Accept::new(NegotiationRef::Offer(OfferId::from_bytes([3; 32])), signer);
        let signature = sign_under_tag(&key, b"satbraid/v0/sig/accept", &accept_to_value(&accept));

        // Same key, different message body: the accepting party is inside the signed bytes.
        let other = Accept::new(
            NegotiationRef::Offer(OfferId::from_bytes([3; 32])),
            agent(9),
        );
        assert_eq!(
            verify_accept_signature(&other, &signer, &signature),
            Ok(false)
        );
    }

    #[test]
    fn an_accept_signature_cannot_be_replayed_as_a_withdraw() {
        // The point of giving `Accept` and `Withdraw` separate tags (§ 2.2). This is the property
        // that was previously true only by accident — neither message could be signed at all.
        let key = signing_key_from_seed(11);
        let signer = agent_id_for(&key);
        let reference = NegotiationRef::Proposal(ProposalId::from_bytes([4; 32]));
        let accept = Accept::new(reference, signer);
        let withdraw = Withdraw::new(reference, signer);

        let accept_signature =
            sign_under_tag(&key, b"satbraid/v0/sig/accept", &accept_to_value(&accept));

        assert_eq!(
            verify_accept_signature(&accept, &signer, &accept_signature),
            Ok(true)
        );
        assert_eq!(
            verify_withdraw_signature(&withdraw, &signer, &accept_signature),
            Ok(false)
        );
    }

    #[test]
    fn a_withdraw_signature_verifies_under_its_own_tag_and_not_as_an_accept() {
        let key = signing_key_from_seed(13);
        let signer = agent_id_for(&key);
        let reference = NegotiationRef::Proposal(ProposalId::from_bytes([5; 32]));
        let withdraw = Withdraw::new(reference, signer);
        let accept = Accept::new(reference, signer);

        let signature = sign_under_tag(
            &key,
            b"satbraid/v0/sig/withdraw",
            &withdraw_to_value(&withdraw),
        );

        assert_eq!(
            verify_withdraw_signature(&withdraw, &signer, &signature),
            Ok(true)
        );
        assert_eq!(
            verify_accept_signature(&accept, &signer, &signature),
            Ok(false)
        );
    }

    #[test]
    fn a_contract_signature_does_not_verify_as_an_accept_signature() {
        // Third tag-separation direction: the pre-existing contract tag against the new ones.
        let key = signing_key_from_seed(17);
        let signer = agent_id_for(&key);
        let contract = Contract::new(
            crate::ContractId::from_bytes([0; 32]),
            signer,
            agent(2),
            Vec::new(),
        );
        let signature = sign_contract(&key, &contract);
        let accept = Accept::new(NegotiationRef::Offer(OfferId::from_bytes([1; 32])), signer);

        assert_eq!(
            verify_contract_signature(&contract, &signer, &signature),
            Ok(true)
        );
        assert_eq!(
            verify_accept_signature(&accept, &signer, &signature),
            Ok(false)
        );
    }

    fn agent(fill: u8) -> AgentId {
        AgentId::from_bytes([fill; 32])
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

    #[test]
    fn derivation_is_deterministic() {
        let buyer = agent(1);
        let seller = agent(2);
        let milestones = vec![milestone(0, 1_000)];
        let a = derive_contract_id(&buyer, &seller, &milestones, None).unwrap();
        let b = derive_contract_id(&buyer, &seller, &milestones, None).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn identical_bodies_produce_identical_ids() {
        // Per § 3.2: two contracts with identical bodies collide by construction — that is
        // documented behavior, not a bug this task fixes (nonce policy is OPEN, § 7).
        let buyer = agent(1);
        let seller = agent(2);
        let milestones = vec![milestone(0, 1_000)];
        let a = derive_contract_id(&buyer, &seller, &milestones, None).unwrap();
        let b = derive_contract_id(&buyer, &seller, &milestones.clone(), None).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn changing_the_buyer_changes_the_id() {
        let seller = agent(2);
        let milestones = vec![milestone(0, 1_000)];
        let a = derive_contract_id(&agent(1), &seller, &milestones, None).unwrap();
        let b = derive_contract_id(&agent(9), &seller, &milestones, None).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn changing_the_seller_changes_the_id() {
        let buyer = agent(1);
        let milestones = vec![milestone(0, 1_000)];
        let a = derive_contract_id(&buyer, &agent(2), &milestones, None).unwrap();
        let b = derive_contract_id(&buyer, &agent(9), &milestones, None).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn changing_a_milestone_amount_changes_the_id() {
        let buyer = agent(1);
        let seller = agent(2);
        let a = derive_contract_id(&buyer, &seller, &[milestone(0, 1_000)], None).unwrap();
        let b = derive_contract_id(&buyer, &seller, &[milestone(0, 2_000)], None).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn presence_of_a_verifier_changes_the_id() {
        let buyer = agent(1);
        let seller = agent(2);
        let milestones = vec![milestone(0, 1_000)];
        let without = derive_contract_id(&buyer, &seller, &milestones, None).unwrap();
        let with = derive_contract_id(&buyer, &seller, &milestones, Some(&agent(3))).unwrap();
        assert_ne!(without, with);
    }

    #[test]
    fn a_different_verifier_changes_the_id() {
        let buyer = agent(1);
        let seller = agent(2);
        let milestones = vec![milestone(0, 1_000)];
        let a = derive_contract_id(&buyer, &seller, &milestones, Some(&agent(3))).unwrap();
        let b = derive_contract_id(&buyer, &seller, &milestones, Some(&agent(4))).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn contract_compute_id_matches_derive_contract_id_called_directly() {
        let buyer = agent(1);
        let seller = agent(2);
        let milestones = vec![milestone(0, 1_000)];
        let contract = Contract::with_verifier(
            crate::ContractId::from_bytes([0; 32]),
            buyer,
            seller,
            milestones.clone(),
            agent(3),
        );
        let expected = derive_contract_id(&buyer, &seller, &milestones, Some(&agent(3))).unwrap();
        assert_eq!(contract.compute_id().unwrap(), expected);
    }

    #[test]
    fn contract_compute_id_is_independent_of_the_stored_id_field() {
        // The whole point of self-certification: two Contracts with the same body but different
        // *stated* id fields must compute the same real id.
        let buyer = agent(1);
        let seller = agent(2);
        let milestones = vec![milestone(0, 1_000)];
        let stated_correctly = Contract::new(
            crate::ContractId::from_bytes([0; 32]),
            buyer,
            seller,
            milestones.clone(),
        );
        let stated_wrongly = Contract::new(
            crate::ContractId::from_bytes([0xff; 32]),
            buyer,
            seller,
            milestones,
        );
        assert_eq!(
            stated_correctly.compute_id().unwrap(),
            stated_wrongly.compute_id().unwrap()
        );
    }

    // ---- OfferId ----

    fn offer_id(fill: u8) -> OfferId {
        OfferId::from_bytes([fill; 32])
    }

    #[test]
    fn offer_id_derivation_is_deterministic() {
        let party = agent(1);
        let a = derive_offer_id(&party, "translate a document", 100).unwrap();
        let b = derive_offer_id(&party, "translate a document", 100).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn changing_the_offering_party_changes_the_offer_id() {
        let a = derive_offer_id(&agent(1), "translate a document", 100).unwrap();
        let b = derive_offer_id(&agent(2), "translate a document", 100).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn changing_the_description_changes_the_offer_id() {
        let party = agent(1);
        let a = derive_offer_id(&party, "translate a document", 100).unwrap();
        let b = derive_offer_id(&party, "audit some code", 100).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn changing_the_price_changes_the_offer_id() {
        let party = agent(1);
        let a = derive_offer_id(&party, "translate a document", 100).unwrap();
        let b = derive_offer_id(&party, "translate a document", 200).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn offer_compute_id_matches_derive_offer_id_and_ignores_the_stated_id_field() {
        let party = agent(1);
        let expected = derive_offer_id(&party, "translate a document", 100).unwrap();

        let stated_correctly = Offer::new(
            offer_id(0),
            party,
            "translate a document".to_owned(),
            Msat::from_u64(100),
        );
        let stated_wrongly = Offer::new(
            offer_id(0xff),
            party,
            "translate a document".to_owned(),
            Msat::from_u64(100),
        );
        assert_eq!(stated_correctly.compute_id().unwrap(), expected);
        assert_eq!(
            stated_correctly.compute_id().unwrap(),
            stated_wrongly.compute_id().unwrap()
        );
    }

    // ---- ProposalId ----

    #[test]
    fn proposal_id_derivation_is_deterministic() {
        let offer = offer_id(1);
        let party = agent(2);
        let a = derive_proposal_id(offer, &party, 500).unwrap();
        let b = derive_proposal_id(offer, &party, 500).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn changing_the_referenced_offer_changes_the_proposal_id() {
        let party = agent(2);
        let a = derive_proposal_id(offer_id(1), &party, 500).unwrap();
        let b = derive_proposal_id(offer_id(2), &party, 500).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn changing_the_quoting_party_changes_the_proposal_id() {
        let offer = offer_id(1);
        let a = derive_proposal_id(offer, &agent(2), 500).unwrap();
        let b = derive_proposal_id(offer, &agent(3), 500).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn changing_the_amount_changes_the_proposal_id() {
        let offer = offer_id(1);
        let party = agent(2);
        let a = derive_proposal_id(offer, &party, 500).unwrap();
        let b = derive_proposal_id(offer, &party, 600).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn quote_compute_id_matches_derive_proposal_id_and_ignores_the_stated_id_field() {
        let offer = offer_id(1);
        let party = agent(2);
        let expected = derive_proposal_id(offer, &party, 500).unwrap();

        let stated_correctly = Quote::new(
            ProposalId::from_bytes([0; 32]),
            offer,
            party,
            Msat::from_u64(500),
        );
        let stated_wrongly = Quote::new(
            ProposalId::from_bytes([0xff; 32]),
            offer,
            party,
            Msat::from_u64(500),
        );
        assert_eq!(stated_correctly.compute_id().unwrap(), expected);
        assert_eq!(
            stated_correctly.compute_id().unwrap(),
            stated_wrongly.compute_id().unwrap()
        );
    }

    // ---- negotiation.rs canonical encoding ----

    fn proposal_id(fill: u8) -> ProposalId {
        ProposalId::from_bytes([fill; 32])
    }

    #[test]
    fn negotiation_ref_distinguishes_offer_from_proposal_even_with_identical_bytes() {
        // Same underlying 32 bytes, different variant — must encode to different Values, since
        // the variant code is the only thing that disambiguates an OfferId from a ProposalId.
        let via_offer = negotiation_ref_to_value(NegotiationRef::Offer(offer_id(7)));
        let via_proposal = negotiation_ref_to_value(NegotiationRef::Proposal(proposal_id(7)));
        assert_ne!(via_offer, via_proposal);
    }

    #[test]
    fn counter_id_derivation_is_deterministic() {
        let target = proposal_id(1);
        let party = agent(2);
        let a = derive_counter_id(target, &party, 500).unwrap();
        let b = derive_counter_id(target, &party, 500).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn changing_the_countered_proposal_changes_the_counter_id() {
        let party = agent(2);
        let a = derive_counter_id(proposal_id(1), &party, 500).unwrap();
        let b = derive_counter_id(proposal_id(2), &party, 500).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn changing_the_countering_party_changes_the_counter_id() {
        let target = proposal_id(1);
        let a = derive_counter_id(target, &agent(2), 500).unwrap();
        let b = derive_counter_id(target, &agent(3), 500).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn changing_the_counter_amount_changes_the_counter_id() {
        let target = proposal_id(1);
        let party = agent(2);
        let a = derive_counter_id(target, &party, 500).unwrap();
        let b = derive_counter_id(target, &party, 600).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn a_counter_id_never_collides_with_a_quote_proposal_id_over_the_same_fields() {
        // derive_proposal_id's first field is an OfferId; derive_counter_id's is a ProposalId, but
        // both are 32 raw bytes, so this checks the tags themselves keep the two apart rather than
        // relying on the (here, coincidentally type-compatible) field shapes to do it.
        let a = derive_proposal_id(offer_id(1), &agent(2), 500).unwrap();
        let b = derive_counter_id(proposal_id(1), &agent(2), 500).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn counter_compute_id_matches_derive_counter_id_and_ignores_the_stated_id_field() {
        let target = proposal_id(1);
        let party = agent(2);
        let expected = derive_counter_id(target, &party, 500).unwrap();

        let stated_correctly = Counter::new(proposal_id(0), target, party, Msat::from_u64(500));
        let stated_wrongly = Counter::new(proposal_id(0xff), target, party, Msat::from_u64(500));
        assert_eq!(stated_correctly.compute_id().unwrap(), expected);
        assert_eq!(
            stated_correctly.compute_id().unwrap(),
            stated_wrongly.compute_id().unwrap()
        );
    }

    #[test]
    fn accept_encoding_distinguishes_different_accepting_parties() {
        let accept_one = Accept::new(NegotiationRef::Offer(offer_id(1)), agent(1));
        let accept_two = Accept::new(NegotiationRef::Offer(offer_id(1)), agent(2));
        assert_ne!(
            encode(&accept_to_value(&accept_one)).unwrap(),
            encode(&accept_to_value(&accept_two)).unwrap()
        );
    }

    #[test]
    fn accept_encoding_distinguishes_different_referenced_messages() {
        let accept_offer = Accept::new(NegotiationRef::Offer(offer_id(1)), agent(1));
        let accept_proposal = Accept::new(NegotiationRef::Proposal(proposal_id(1)), agent(1));
        assert_ne!(
            encode(&accept_to_value(&accept_offer)).unwrap(),
            encode(&accept_to_value(&accept_proposal)).unwrap()
        );
    }

    #[test]
    fn withdraw_encoding_distinguishes_different_withdrawing_parties() {
        let withdraw_one = Withdraw::new(NegotiationRef::Proposal(proposal_id(1)), agent(1));
        let withdraw_two = Withdraw::new(NegotiationRef::Proposal(proposal_id(1)), agent(2));
        assert_ne!(
            encode(&withdraw_to_value(&withdraw_one)).unwrap(),
            encode(&withdraw_to_value(&withdraw_two)).unwrap()
        );
    }

    #[test]
    fn accept_and_withdraw_referencing_the_same_message_and_party_encode_differently() {
        // Accept and Withdraw share a field shape (a NegotiationRef plus an AgentId) apart from
        // the leading message-type code; this pins down that the code actually keeps their
        // encodings apart for otherwise-identical content, which matters the moment either type
        // gets its own signing tag (I-21).
        let reference = NegotiationRef::Proposal(proposal_id(1));
        let accept = Accept::new(reference, agent(1));
        let withdraw = Withdraw::new(reference, agent(1));
        assert_ne!(
            encode(&accept_to_value(&accept)).unwrap(),
            encode(&withdraw_to_value(&withdraw)).unwrap()
        );
    }

    // ---- verify_contract_signature (Task 2, part 8) ----

    fn sample_contract_for(buyer: AgentId, seller: AgentId, amount: u64) -> Contract {
        Contract::new(
            crate::ContractId::from_bytes([9; 32]),
            buyer,
            seller,
            vec![milestone(0, amount)],
        )
    }

    #[test]
    fn a_real_contract_signature_by_the_claimed_signer_verifies_true() {
        let signing_key = signing_key_from_seed(1);
        let buyer = agent_id_for(&signing_key);
        let contract = sample_contract_for(buyer, agent(2), 1_000);

        let signature = sign_contract(&signing_key, &contract);
        assert_eq!(
            verify_contract_signature(&contract, &buyer, &signature),
            Ok(true)
        );
    }

    #[test]
    fn a_contract_signature_over_a_changed_contract_verifies_false() {
        let signing_key = signing_key_from_seed(1);
        let buyer = agent_id_for(&signing_key);
        let signed_contract = sample_contract_for(buyer, agent(2), 1_000);
        let signature = sign_contract(&signing_key, &signed_contract);

        // Same buyer, same everything except the milestone amount.
        let different_contract = sample_contract_for(buyer, agent(2), 2_000);
        assert_eq!(
            verify_contract_signature(&different_contract, &buyer, &signature),
            Ok(false)
        );
    }

    #[test]
    fn a_contract_signature_by_a_different_key_verifies_false() {
        let signing_key = signing_key_from_seed(1);
        let other_signing_key = signing_key_from_seed(2);
        let buyer = agent_id_for(&signing_key);
        let contract = sample_contract_for(buyer, agent(2), 1_000);

        // Signed by a different key than the one named as `buyer`.
        let wrong_signature = sign_contract(&other_signing_key, &contract);
        assert_eq!(
            verify_contract_signature(&contract, &buyer, &wrong_signature),
            Ok(false)
        );
    }
}

/// Message-type codes for the *full-object* canonical forms below ([`offer_to_value`],
/// [`quote_to_value`], [`counter_to_value`]).
///
/// These exist for the reason the [`accept_to_value`]/[`withdraw_to_value`] codes exist, and the
/// need is not hypothetical here: a [`Quote`]'s body and a [`Counter`]'s body have the *same*
/// encoded shape — `{0: 32 bytes, 1: 32 bytes, 2: uint}` — and therefore encode to identical bytes
/// whenever their field values match. That is harmless today, because a body is only ever hashed
/// under its own derivation tag (`proposal-id` vs `counter-id`, § 2.2). It stops being harmless
/// the moment a *whole* object is encoded for transport or signing, which is what these functions
/// are for: without a discriminator, a signature over a `Quote` would verify over the
/// corresponding `Counter`, exactly what I-21 forbids.
///
/// Two things this numbering deliberately does not do:
///
/// - It does not extend to [`contract_to_value`], which predates the convention and is already
///   load-bearing (it encodes the `Contract` embedded in an `EventKind::Opened`, so changing it
///   would change `EventId` derivation — frozen). No discriminator is needed there anyway: a
///   contract's full form is a two-entry map, every form here is a three-entry map, so the two
///   can never produce the same bytes.
/// - It does not share a numbering space with [`NEGOTIATION_MESSAGE_ACCEPT`]/
///   [`NEGOTIATION_MESSAGE_WITHDRAW`], and does not need to: those carry a [`NegotiationRef`]
///   *map* at key `1`, while every form here carries raw id *bytes* there. Different CBOR major
///   types at the same key cannot collide.
pub(crate) mod object_code {
    /// [`super::offer_to_value`].
    pub const OFFER: u64 = 0;
    /// [`super::quote_to_value`].
    pub const QUOTE: u64 = 1;
    /// [`super::counter_to_value`].
    pub const COUNTER: u64 = 2;
}

/// Maps a whole [`Offer`] — id included — onto a canonical [`Value`]:
/// `{0: type code, 1: id, 2: body}`, where `body` is [`offer_body_to_value`]'s output.
///
/// The counterpart to [`contract_to_value`] for offers: for encoding an offer as it travels to
/// another party, as opposed to [`offer_body_to_value`], whose only job is to be hashed into an
/// [`OfferId`]. **No signing tag is assigned to this form** — § 2.2 requires every signed object
/// type to have its own tag, and adding one is a spec change, not something this module may do on
/// its own. Encoding an object is not the same as being allowed to sign it.
#[must_use]
pub fn offer_to_value(offer: &Offer) -> Value {
    Value::Map(vec![
        (Value::Uint(0), Value::Uint(object_code::OFFER)),
        (Value::Uint(1), Value::Bytes(offer.id().as_bytes().to_vec())),
        (
            Value::Uint(2),
            offer_body_to_value(
                offer.offering_party(),
                offer.description(),
                offer.price().to_u64(),
            ),
        ),
    ])
}

/// Maps a whole [`Quote`] — id included — onto a canonical [`Value`]:
/// `{0: type code, 1: id, 2: body}`. Same reasoning as [`offer_to_value`], and see
/// [`object_code`] for why the type code is not optional here.
#[must_use]
pub fn quote_to_value(quote: &Quote) -> Value {
    Value::Map(vec![
        (Value::Uint(0), Value::Uint(object_code::QUOTE)),
        (Value::Uint(1), Value::Bytes(quote.id().as_bytes().to_vec())),
        (
            Value::Uint(2),
            quote_body_to_value(
                quote.offer(),
                quote.quoting_party(),
                quote.amount().to_u64(),
            ),
        ),
    ])
}

/// Maps a whole [`Counter`] — id included — onto a canonical [`Value`]:
/// `{0: type code, 1: id, 2: body}`. Same reasoning as [`offer_to_value`].
#[must_use]
pub fn counter_to_value(counter: &Counter) -> Value {
    Value::Map(vec![
        (Value::Uint(0), Value::Uint(object_code::COUNTER)),
        (
            Value::Uint(1),
            Value::Bytes(counter.id().as_bytes().to_vec()),
        ),
        (
            Value::Uint(2),
            counter_body_to_value(
                counter.responds_to(),
                counter.countering_party(),
                counter.amount().to_u64(),
            ),
        ),
    ])
}
