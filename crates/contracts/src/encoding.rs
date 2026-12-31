//! `EventId` derivation, per `docs/PROTOCOL_ENCODING_V0.md` § 3.3.
//!
//! Lives in this crate, not `satbraid-protocol`, because it needs [`EventKind`] — `EventId` the
//! bare identifier type is in `satbraid_protocol::EventId`, kept alongside `ContractId` at that
//! layer, but *deriving* one needs to encode an event's kind and payload, which this crate alone
//! knows about.
//!
//! Both directions. [`event_body_to_value`] maps a [`ContractEvent`] already in hand onto
//! canonical bytes for hashing and signing; [`event_from_value`] reads one back, for an adapter
//! that received it over a transport. The decode side mirrors
//! `satbraid_protocol::encoding::parse` exactly, including its strictness, and — importantly —
//! its boundary: **decoding is not validation.** A decoded event asserts nothing about whether it
//! is legal, ordered, authorized or signed. [`crate::state::ContractLog::apply`] remains the sole
//! judge of that and is untouched by any of this.
//!
//! # Field numbering
//!
//! Continuing the convention `satbraid_protocol::encoding::domain` established (small-integer map
//! keys, documented once):
//!
//! - Event body: `0` `ContractId`, `1` `sequence`, `2` author, `3` kind.
//! - `EventKind`, tagged as `{0: variant code, 1: payload}`: `0` `Opened`, `1`
//!   `MilestoneDelivered` (payload `[milestone id, delivered digest]` since ADR-0047 — the same
//!   array shape code `4` already uses, rather than a third convention), `2` `MilestoneAccepted`,
//!   `3` `MilestoneDisputed`, `4`
//!   `MilestoneVerified`, `5` `MilestoneTimedOut`, `6` `Cancelled` (payload `Value::Null` — a unit
//!   variant has nothing else to carry).
//! - A `Verdict` payload (only `MilestoneVerified` has one) is coded `0`=Pass, `1`=Fail,
//!   `2`=Unknown, matching [`Verdict`]'s own declaration order — this coding is local to this
//!   module, not a method on `Verdict` itself (`docs/ADR/0010-...md` keeps `Verdict` bare
//!   vocabulary with no policy or serialization method attached).
//!
//! `event_body` includes the full `kind`, not just the three fields § 3.3 names as a MUST-include
//! minimum ("the `ContractId`... a monotonically increasing `sequence`... the author's identity")
//! — omitting `kind` would let two different events at the same `(ContractId, sequence, author)`
//! derive the same `EventId`, which is not what a self-certifying, signable event body should do.
//!
//! # `verify_event_signature` (Task 2, part 7)
//!
//! [`verify_event_signature`] checks whether a claimed 64-byte BIP-340 signature was actually
//! made by `event.author()` over this event's own canonical body, using
//! `satbraid_protocol::encoding::verify_schnorr` (Task 2 part 6) and the `satbraid/v0/sig/event`
//! domain tag `docs/PROTOCOL_ENCODING_V0.md` § 2.2 already reserves.
//!
//! [`crate::SignedContractEvent::authenticate`] uses this verifier. ADR-0016 requires the kernel
//! to authenticate all signed events before any mutation. The low-level ContractLog still accepts
//! raw events for state validation only; it cannot authorize a payment independently.

use satbraid_protocol::contract::MilestoneId;
use satbraid_protocol::encoding::{
    contract_from_value, contract_to_value, encode, tagged_hash, verify_schnorr, DomainDecodeError,
    EncodeError, SignatureError, Value,
};
use satbraid_protocol::identity::AgentId;
use satbraid_protocol::{ContentDigest, ContractId, DeliverableRef, EventId, Verdict};
use thiserror::Error;

use crate::event::{ContractEvent, EventKind};

/// The domain tag `docs/PROTOCOL_ENCODING_V0.md` § 3.3 assigns to [`derive_event_id`].
const EVENT_ID_TAG: &[u8] = b"satbraid/v0/event-id";
/// The domain tag `docs/PROTOCOL_ENCODING_V0.md` § 2.2 reserves for "signature over an event".
const EVENT_SIG_TAG: &[u8] = b"satbraid/v0/sig/event";

/// Why [`verify_event_signature`] could not produce a verdict.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum VerificationError {
    /// The event's own canonical encoding failed. See [`EncodeError`] — unreachable in practice
    /// for the same reason `derive_event_id`'s is, but propagated rather than asserted away.
    #[error("could not canonically encode the event: {0}")]
    Encode(#[from] EncodeError),
    /// The claimed public key or signature bytes were malformed. See [`SignatureError`].
    #[error("signature check failed: {0}")]
    Signature(#[from] SignatureError),
}

fn verdict_code(verdict: Verdict) -> u64 {
    match verdict {
        Verdict::Pass => 0,
        Verdict::Fail => 1,
        Verdict::Unknown => 2,
    }
}

fn milestone_id_value(id: satbraid_protocol::MilestoneId) -> Value {
    Value::Uint(u64::from(id.to_u32()))
}

/// Maps an [`EventKind`] onto a canonical [`Value`], per the field numbering in the module docs.
#[must_use]
pub fn event_kind_to_value(kind: &EventKind) -> Value {
    let (code, payload) = match kind {
        EventKind::Opened(contract) => (0, contract_to_value(contract)),
        EventKind::MilestoneDelivered(id, delivered) => (
            1,
            Value::Array(vec![
                milestone_id_value(*id),
                Value::Bytes(delivered.digest().as_bytes().to_vec()),
            ]),
        ),
        EventKind::MilestoneAccepted(id) => (2, milestone_id_value(*id)),
        EventKind::MilestoneDisputed(id) => (3, milestone_id_value(*id)),
        EventKind::MilestoneVerified(id, verdict) => (
            4,
            Value::Array(vec![
                milestone_id_value(*id),
                Value::Uint(verdict_code(*verdict)),
            ]),
        ),
        EventKind::MilestoneTimedOut(id) => (5, milestone_id_value(*id)),
        EventKind::Cancelled => (6, Value::Null),
    };
    Value::Map(vec![
        (Value::Uint(0), Value::Uint(code)),
        (Value::Uint(1), payload),
    ])
}

/// Maps a [`ContractEvent`]'s body onto a canonical [`Value`], per the field numbering in the
/// module docs.
#[must_use]
pub fn event_body_to_value(event: &ContractEvent) -> Value {
    Value::Map(vec![
        (
            Value::Uint(0),
            Value::Bytes(event.contract().as_bytes().to_vec()),
        ),
        (Value::Uint(1), Value::Uint(event.sequence())),
        (
            Value::Uint(2),
            Value::Bytes(event.author().as_bytes().to_vec()),
        ),
        (Value::Uint(3), event_kind_to_value(event.kind())),
    ])
}

/// Derives the [`EventId`] for `event`, per § 3.3:
/// `tagged_hash("satbraid/v0/event-id", canonical_bytes(event_body))`.
///
/// # Errors
///
/// Returns [`EncodeError`] only if the event's own kind somehow encodes to a map with a duplicate
/// key — unreachable given every [`event_kind_to_value`]/[`event_body_to_value`] output uses
/// fixed, necessarily-distinct keys, but propagated rather than asserted away because [`encode`]'s
/// signature is fallible (the same discipline `satbraid_protocol::encoding::derive_contract_id`
/// uses).
pub fn derive_event_id(event: &ContractEvent) -> Result<EventId, EncodeError> {
    let body = event_body_to_value(event);
    let bytes = encode(&body)?;
    Ok(EventId::from_bytes(tagged_hash(EVENT_ID_TAG, &bytes)))
}

/// Checks whether `signature` is a valid BIP-340 signature by `event.author()` over `event`'s own
/// canonical body, per the composition `docs/PROTOCOL_ENCODING_V0.md` § 6 specifies:
/// `tagged_hash("satbraid/v0/sig/event", canonical_bytes(event_body))`.
///
/// Used by SignedContractEvent and the mandatory kernel boundary (ADR-0016).
///
/// # Errors
///
/// See [`VerificationError`].
pub fn verify_event_signature(
    event: &ContractEvent,
    signature: &[u8; 64],
) -> Result<bool, VerificationError> {
    let body = event_body_to_value(event);
    let bytes = encode(&body)?;
    let message = tagged_hash(EVENT_SIG_TAG, &bytes);
    Ok(verify_schnorr(event.author(), &message, signature)?)
}

/// Reads an [`EventKind`] back from [`event_kind_to_value`]'s output.
///
/// The decode counterpart to this module's encoders, added for the same reason
/// `satbraid_protocol::encoding::parse` exists: encoding alone lets a party *produce* and *check*
/// an event, but an adapter receiving one over a transport holds a [`Value`] and needs the typed
/// event back.
///
/// Strict, matching that module exactly: precisely the expected field keys in canonical order,
/// exact value types, and only variant codes this version defines. An unknown variant code is
/// rejected rather than skipped — a future event kind this build does not understand must never be
/// silently discarded or guessed at, since an event's meaning is the whole of its economic effect.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn event_kind_from_value(value: &Value) -> Result<EventKind, DomainDecodeError> {
    let Value::Map(entries) = value else {
        return Err(DomainDecodeError::NotAMap);
    };
    if entries.len() != 2 {
        return Err(DomainDecodeError::UnexpectedFields);
    }
    let mut code = None;
    let mut payload = None;
    for (key, field) in entries {
        match key {
            Value::Uint(0) if code.is_none() => code = Some(field),
            Value::Uint(1) if payload.is_none() => payload = Some(field),
            Value::Uint(_) => return Err(DomainDecodeError::UnexpectedFields),
            _ => return Err(DomainDecodeError::NonIntegerKey),
        }
    }
    let (Some(code), Some(payload)) = (code, payload) else {
        return Err(DomainDecodeError::UnexpectedFields);
    };
    let Value::Uint(code) = code else {
        return Err(DomainDecodeError::WrongType { field: 0 });
    };
    match code {
        0 => Ok(EventKind::Opened(contract_from_value(payload)?)),
        1 => {
            let Value::Array(items) = payload else {
                return Err(DomainDecodeError::WrongType { field: 1 });
            };
            let [id, delivered] = items.as_slice() else {
                return Err(DomainDecodeError::UnexpectedFields);
            };
            let Value::Bytes(bytes) = delivered else {
                return Err(DomainDecodeError::WrongType { field: 1 });
            };
            let digest = <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| DomainDecodeError::WrongType { field: 1 })?;
            Ok(EventKind::MilestoneDelivered(
                milestone_id_from_value(id)?,
                DeliverableRef::new(ContentDigest::from_bytes(digest)),
            ))
        }
        2 => Ok(EventKind::MilestoneAccepted(milestone_id_from_value(
            payload,
        )?)),
        3 => Ok(EventKind::MilestoneDisputed(milestone_id_from_value(
            payload,
        )?)),
        4 => {
            let Value::Array(items) = payload else {
                return Err(DomainDecodeError::WrongType { field: 1 });
            };
            let [id, verdict] = items.as_slice() else {
                return Err(DomainDecodeError::UnexpectedFields);
            };
            let Value::Uint(verdict_raw) = verdict else {
                return Err(DomainDecodeError::WrongType { field: 1 });
            };
            let verdict = match verdict_raw {
                0 => Verdict::Pass,
                1 => Verdict::Fail,
                2 => Verdict::Unknown,
                other => {
                    return Err(DomainDecodeError::UnknownVariant {
                        field: 1,
                        code: *other,
                    })
                }
            };
            Ok(EventKind::MilestoneVerified(
                milestone_id_from_value(id)?,
                verdict,
            ))
        }
        5 => Ok(EventKind::MilestoneTimedOut(milestone_id_from_value(
            payload,
        )?)),
        6 => match payload {
            Value::Null => Ok(EventKind::Cancelled),
            _ => Err(DomainDecodeError::WrongType { field: 1 }),
        },
        other => Err(DomainDecodeError::UnknownVariant {
            field: 0,
            code: *other,
        }),
    }
}

/// Reads a [`MilestoneId`] back from [`milestone_id_value`]'s output.
fn milestone_id_from_value(value: &Value) -> Result<MilestoneId, DomainDecodeError> {
    let Value::Uint(raw) = value else {
        return Err(DomainDecodeError::WrongType { field: 1 });
    };
    let id = u32::try_from(*raw).map_err(|_| DomainDecodeError::OutOfRange { field: 1 })?;
    Ok(MilestoneId::from_u32(id))
}

/// Reads a [`ContractEvent`] back from [`event_body_to_value`]'s output.
///
/// **Decoding is not validation.** A successfully decoded event asserts nothing: not that its
/// author is entitled to emit it, not that its sequence follows, not that its signature is present
/// or valid, not that applying it to a log would succeed. [`crate::state::ContractLog::apply`]
/// remains the only thing that decides whether an event is legal, and this function deliberately
/// changes nothing about it.
///
/// # Errors
///
/// See [`DomainDecodeError`].
pub fn event_from_value(value: &Value) -> Result<ContractEvent, DomainDecodeError> {
    let Value::Map(entries) = value else {
        return Err(DomainDecodeError::NotAMap);
    };
    let expected = [0u64, 1, 2, 3];
    if entries.len() != expected.len() {
        return Err(DomainDecodeError::UnexpectedFields);
    }
    let mut fields = Vec::with_capacity(expected.len());
    for (entry, want) in entries.iter().zip(expected.iter()) {
        let (key, field) = entry;
        let Value::Uint(key) = key else {
            return Err(DomainDecodeError::NonIntegerKey);
        };
        if key != want {
            return Err(DomainDecodeError::UnexpectedFields);
        }
        fields.push(field);
    }
    let Value::Bytes(contract) = fields[0] else {
        return Err(DomainDecodeError::WrongType { field: 0 });
    };
    let contract =
        <[u8; 32]>::try_from(contract.as_slice()).map_err(|_| DomainDecodeError::WrongLength {
            field: 0,
            expected: 32,
            actual: contract.len(),
        })?;
    let Value::Uint(sequence) = fields[1] else {
        return Err(DomainDecodeError::WrongType { field: 1 });
    };
    let Value::Bytes(author) = fields[2] else {
        return Err(DomainDecodeError::WrongType { field: 2 });
    };
    let author =
        <[u8; 32]>::try_from(author.as_slice()).map_err(|_| DomainDecodeError::WrongLength {
            field: 2,
            expected: 32,
            actual: author.len(),
        })?;
    Ok(ContractEvent::new(
        ContractId::from_bytes(contract),
        *sequence,
        AgentId::from_bytes(author),
        event_kind_from_value(fields[3])?,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        derive_event_id, event_body_to_value, event_from_value, event_kind_from_value,
        event_kind_to_value, verify_event_signature, DomainDecodeError, Value, EVENT_SIG_TAG,
    };
    use crate::event::{ContractEvent, EventKind};
    use satbraid_protocol::encoding::{encode, tagged_hash};
    use satbraid_protocol::{
        AgentId, ContentDigest, Contract, ContractId, Deadline, DeliverableRef,
        EvidenceRequirement, Milestone, MilestoneId, Msat, Verdict,
    };

    /// A delivered-artifact digest for tests. Any fixed value works: what is under test here is
    /// the encoding, not the digest's meaning.
    fn delivered(fill: u8) -> DeliverableRef {
        DeliverableRef::new(ContentDigest::from_bytes([fill; 32]))
    }

    /// Test-only signing: builds a deterministic BIP-340 keypair from a fixed seed and signs an
    /// event's own canonical body under the `satbraid/v0/sig/event` tag — the exact composition
    /// `verify_event_signature` checks. Signing appears **only** here, in test code; see the
    /// module docs and `Cargo.toml`'s dev-dependency comment for why that is not a contradiction
    /// of "no signing in this crate."
    fn signing_key_from_seed(seed: u8) -> k256::schnorr::SigningKey {
        k256::schnorr::SigningKey::from_bytes(&[seed; 32]).unwrap()
    }

    fn agent_id_for(signing_key: &k256::schnorr::SigningKey) -> AgentId {
        AgentId::from_bytes(signing_key.verifying_key().to_bytes().into())
    }

    fn sign_event(signing_key: &k256::schnorr::SigningKey, event: &ContractEvent) -> [u8; 64] {
        use k256::schnorr::signature::hazmat::PrehashSigner;
        let bytes = encode(&event_body_to_value(event)).unwrap();
        let message = tagged_hash(EVENT_SIG_TAG, &bytes);
        let signature = signing_key.sign_prehash(&message).unwrap();
        signature.to_bytes()
    }

    fn agent(fill: u8) -> AgentId {
        AgentId::from_bytes([fill; 32])
    }

    fn contract_id(fill: u8) -> ContractId {
        ContractId::from_bytes([fill; 32])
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

    fn sample_contract() -> Contract {
        Contract::new(
            contract_id(1),
            agent(1),
            agent(2),
            vec![milestone(0, 1_000)],
        )
    }

    #[test]
    fn derivation_is_deterministic() {
        let contract = sample_contract();
        let event = ContractEvent::new(
            *contract.id(),
            2,
            agent(2),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        assert_eq!(
            derive_event_id(&event).unwrap(),
            derive_event_id(&event).unwrap()
        );
    }

    #[test]
    fn different_sequences_produce_different_ids() {
        let contract = sample_contract();
        let a = ContractEvent::new(
            *contract.id(),
            2,
            agent(2),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        let b = ContractEvent::new(
            *contract.id(),
            3,
            agent(2),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        assert_ne!(derive_event_id(&a).unwrap(), derive_event_id(&b).unwrap());
    }

    #[test]
    fn different_authors_produce_different_ids() {
        let contract = sample_contract();
        let a = ContractEvent::new(
            *contract.id(),
            2,
            agent(2),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        let b = ContractEvent::new(
            *contract.id(),
            2,
            agent(9),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        assert_ne!(derive_event_id(&a).unwrap(), derive_event_id(&b).unwrap());
    }

    #[test]
    fn different_contracts_produce_different_ids() {
        let a = ContractEvent::new(
            contract_id(1),
            2,
            agent(2),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        let b = ContractEvent::new(
            contract_id(9),
            2,
            agent(2),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        assert_ne!(derive_event_id(&a).unwrap(), derive_event_id(&b).unwrap());
    }

    #[test]
    fn different_event_kinds_at_the_same_contract_sequence_and_author_produce_different_ids() {
        // The reason event_body includes the full kind, not just the three MUST-include fields.
        let contract = sample_contract();
        let delivered = ContractEvent::new(
            *contract.id(),
            2,
            agent(2),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        let timed_out = ContractEvent::new(
            *contract.id(),
            2,
            agent(2),
            EventKind::MilestoneTimedOut(MilestoneId::from_u32(0)),
        );
        assert_ne!(
            derive_event_id(&delivered).unwrap(),
            derive_event_id(&timed_out).unwrap()
        );
    }

    #[test]
    fn different_verdicts_on_the_same_milestone_produce_different_ids() {
        let contract = sample_contract();
        let pass = ContractEvent::new(
            *contract.id(),
            3,
            agent(3),
            EventKind::MilestoneVerified(MilestoneId::from_u32(0), Verdict::Pass),
        );
        let fail = ContractEvent::new(
            *contract.id(),
            3,
            agent(3),
            EventKind::MilestoneVerified(MilestoneId::from_u32(0), Verdict::Fail),
        );
        assert_ne!(
            derive_event_id(&pass).unwrap(),
            derive_event_id(&fail).unwrap()
        );
    }

    #[test]
    fn an_opened_event_embeds_the_full_contract_including_its_id() {
        // Changing the embedded Contract's id (holding everything else equal) must change the
        // Opened event's id — proving `contract_to_value` (not `contract_body_to_value`) is what
        // backs the `Opened` payload.
        let buyer = agent(1);
        let seller = agent(2);
        let milestones = vec![milestone(0, 1_000)];
        let contract_a = Contract::new(contract_id(1), buyer, seller, milestones.clone());
        let contract_b = Contract::new(contract_id(2), buyer, seller, milestones);

        let event_a = ContractEvent::new(
            *contract_a.id(),
            1,
            buyer,
            EventKind::Opened(contract_a.clone()),
        );
        let event_b = ContractEvent::new(
            *contract_b.id(),
            1,
            buyer,
            EventKind::Opened(contract_b.clone()),
        );

        assert_ne!(
            derive_event_id(&event_a).unwrap(),
            derive_event_id(&event_b).unwrap()
        );
    }

    /// Byte-exact conformance vector, per `docs/PROTOCOL_ENCODING_V0.md` § 8 item 2: a fixed
    /// expected `EventId` for a minimal, fully-specified input, frozen once rather than compared
    /// only against another call of the same function. Complements the property/distinctness
    /// tests above the same way `crates/protocol::encoding::conformance` complements
    /// `encoding::domain`'s tests.
    #[test]
    fn minimal_cancelled_event_id_byte_exact() {
        let event = ContractEvent::new(contract_id(1), 5, agent(1), EventKind::Cancelled);
        let id = derive_event_id(&event).unwrap();
        let hex = id
            .as_bytes()
            .iter()
            .fold(String::with_capacity(64), |mut acc, b| {
                use std::fmt::Write;
                let _ = write!(acc, "{b:02x}");
                acc
            });
        assert_eq!(
            hex,
            "d5b914b7936e875b6aab81df7d558df1dec4ca39cd4db77f087fdf3d0a2cd6ff"
        );
    }

    /// The same discipline for the payload shape ADR-0047 introduced: frozen once, so a later
    /// change to the delivery encoding cannot pass unnoticed.
    #[test]
    fn minimal_delivered_event_id_byte_exact() {
        let event = ContractEvent::new(
            contract_id(1),
            5,
            agent(1),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        let id = derive_event_id(&event).unwrap();
        let hex = id
            .as_bytes()
            .iter()
            .fold(String::with_capacity(64), |mut acc, b| {
                use std::fmt::Write;
                let _ = write!(acc, "{b:02x}");
                acc
            });
        assert_eq!(
            hex,
            "1c28a09d78ae4e743641c67d4c3479777d15d891ccf24450375c23685c7847ba"
        );
    }

    #[test]
    fn two_deliveries_of_one_milestone_with_different_digests_have_different_ids() {
        // The digest is inside the signed body: claiming different bytes is a different event.
        let one = ContractEvent::new(
            contract_id(1),
            5,
            agent(1),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        let two = ContractEvent::new(
            contract_id(1),
            5,
            agent(1),
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(8)),
        );
        assert_ne!(
            derive_event_id(&one).unwrap(),
            derive_event_id(&two).unwrap()
        );
    }

    #[test]
    fn a_delivery_payload_with_a_wrong_length_digest_is_refused() {
        // Adversarial input: a 31-byte digest must be a typed refusal, not a panic or a pad.
        let payload = Value::Array(vec![Value::Uint(0), Value::Bytes(vec![0; 31])]);
        let value = Value::Map(vec![
            (Value::Uint(0), Value::Uint(1)),
            (Value::Uint(1), payload),
        ]);
        assert!(event_kind_from_value(&value).is_err());
    }

    #[test]
    fn a_delivery_payload_missing_its_digest_is_refused() {
        let value = Value::Map(vec![
            (Value::Uint(0), Value::Uint(1)),
            (Value::Uint(1), Value::Uint(0)),
        ]);
        assert!(event_kind_from_value(&value).is_err());
    }

    #[test]
    fn cancelled_events_at_different_sequences_still_differ() {
        let contract = sample_contract();
        let a = ContractEvent::new(*contract.id(), 5, agent(1), EventKind::Cancelled);
        let b = ContractEvent::new(*contract.id(), 6, agent(1), EventKind::Cancelled);
        assert_ne!(derive_event_id(&a).unwrap(), derive_event_id(&b).unwrap());
    }

    // -----------------------------------------------------------------------------------------
    // Task 2, part 7: verify_event_signature. Signed with a real key generated only in this test
    // module (see `sign_event`'s docs) — not a fabricated byte string standing in for a signature.
    // -----------------------------------------------------------------------------------------

    #[test]
    fn a_real_signature_by_the_claimed_author_verifies_true() {
        let signing_key = signing_key_from_seed(1);
        let author = agent_id_for(&signing_key);
        let contract = Contract::new(contract_id(1), author, agent(2), vec![milestone(0, 1_000)]);
        let event = ContractEvent::new(
            *contract.id(),
            2,
            author,
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );

        let signature = sign_event(&signing_key, &event);
        assert_eq!(verify_event_signature(&event, &signature), Ok(true));
    }

    #[test]
    fn a_signature_over_a_different_event_verifies_false() {
        let signing_key = signing_key_from_seed(1);
        let author = agent_id_for(&signing_key);
        let contract = Contract::new(contract_id(1), author, agent(2), vec![milestone(0, 1_000)]);
        let signed_event = ContractEvent::new(
            *contract.id(),
            2,
            author,
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        let signature = sign_event(&signing_key, &signed_event);

        // Same author, same everything except the sequence number.
        let different_event = ContractEvent::new(
            *contract.id(),
            3,
            author,
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );
        assert_eq!(
            verify_event_signature(&different_event, &signature),
            Ok(false)
        );
    }

    #[test]
    fn a_signature_by_a_different_key_verifies_false() {
        let signing_key = signing_key_from_seed(1);
        let other_signing_key = signing_key_from_seed(2);
        let author = agent_id_for(&signing_key);
        let contract = Contract::new(contract_id(1), author, agent(2), vec![milestone(0, 1_000)]);
        let event = ContractEvent::new(
            *contract.id(),
            2,
            author,
            EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered(7)),
        );

        // Signed by a different key than the one named in `event.author()`.
        let wrong_signature = sign_event(&other_signing_key, &event);
        assert_eq!(verify_event_signature(&event, &wrong_signature), Ok(false));
    }

    #[test]
    fn every_event_kind_round_trips() {
        let contract = Contract::with_verifier(
            ContractId::from_bytes([1u8; 32]),
            AgentId::from_bytes([2u8; 32]),
            AgentId::from_bytes([3u8; 32]),
            vec![],
            AgentId::from_bytes([4u8; 32]),
        );
        let id = MilestoneId::from_u32(9);
        let kinds = vec![
            EventKind::Opened(contract),
            EventKind::MilestoneDelivered(id, delivered(7)),
            EventKind::MilestoneAccepted(id),
            EventKind::MilestoneDisputed(id),
            EventKind::MilestoneVerified(id, Verdict::Pass),
            EventKind::MilestoneVerified(id, Verdict::Fail),
            EventKind::MilestoneVerified(id, Verdict::Unknown),
            EventKind::MilestoneTimedOut(id),
            EventKind::Cancelled,
        ];
        for kind in kinds {
            let decoded = event_kind_from_value(&event_kind_to_value(&kind)).unwrap();
            assert_eq!(decoded, kind);
        }
    }

    #[test]
    fn a_whole_event_survives_encode_decode_parse() {
        // The full receive path an adapter walks: canonical bytes in, typed event out.
        let event = ContractEvent::new(
            ContractId::from_bytes([5u8; 32]),
            42,
            AgentId::from_bytes([6u8; 32]),
            EventKind::MilestoneVerified(MilestoneId::from_u32(3), Verdict::Pass),
        );
        let bytes = encode(&event_body_to_value(&event)).unwrap();
        let value = satbraid_protocol::encoding::decode(&bytes).unwrap();
        let decoded = event_from_value(&value).unwrap();
        assert_eq!(decoded, event);
        // And the decoded event derives the identical EventId — the property that actually
        // matters, since a receiver checks the id it was told against the one it computes.
        assert_eq!(
            derive_event_id(&decoded).unwrap(),
            derive_event_id(&event).unwrap()
        );
    }

    #[test]
    fn an_unknown_event_kind_code_is_rejected_not_skipped() {
        // A future event kind this build does not understand must never be silently dropped:
        // an event's kind is the whole of its economic effect.
        let value = Value::Map(vec![
            (Value::Uint(0), Value::Uint(99)),
            (Value::Uint(1), Value::Null),
        ]);
        assert_eq!(
            event_kind_from_value(&value),
            Err(DomainDecodeError::UnknownVariant { field: 0, code: 99 })
        );
    }

    #[test]
    fn an_unknown_verdict_code_is_rejected() {
        let value = Value::Map(vec![
            (Value::Uint(0), Value::Uint(4)),
            (
                Value::Uint(1),
                Value::Array(vec![Value::Uint(1), Value::Uint(7)]),
            ),
        ]);
        assert_eq!(
            event_kind_from_value(&value),
            Err(DomainDecodeError::UnknownVariant { field: 1, code: 7 })
        );
    }

    #[test]
    fn a_malformed_event_body_is_rejected() {
        assert_eq!(
            event_from_value(&Value::Uint(0)),
            Err(DomainDecodeError::NotAMap)
        );
        // Right key count, wrong author length.
        let value = Value::Map(vec![
            (Value::Uint(0), Value::Bytes(vec![0u8; 32])),
            (Value::Uint(1), Value::Uint(1)),
            (Value::Uint(2), Value::Bytes(vec![0u8; 31])),
            (
                Value::Uint(3),
                Value::Map(vec![
                    (Value::Uint(0), Value::Uint(6)),
                    (Value::Uint(1), Value::Null),
                ]),
            ),
        ]);
        assert_eq!(
            event_from_value(&value),
            Err(DomainDecodeError::WrongLength {
                field: 2,
                expected: 32,
                actual: 31,
            })
        );
    }

    #[test]
    fn decoding_an_event_does_not_validate_it() {
        // An event nobody may legally emit still decodes: legality is ContractLog::apply's
        // decision, and this function deliberately takes none of it.
        let event = ContractEvent::new(
            ContractId::from_bytes([0u8; 32]),
            u64::MAX,
            AgentId::from_bytes([0xffu8; 32]),
            EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
        );
        let decoded = event_from_value(&event_body_to_value(&event)).unwrap();
        assert_eq!(decoded, event);
    }
}
