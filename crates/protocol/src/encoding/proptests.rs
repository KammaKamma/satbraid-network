//! Round-trip property tests for the canonical CBOR codec, per
//! `docs/PROTOCOL_ENCODING_V0.md` § 8 item 5: both `decode(encode(x)) == x` and, more
//! importantly, `encode(decode(b)) == b` for every `b` that decodes successfully — the second is
//! the canonicity property, and the one that actually catches a decoder accepting non-canonical
//! input.

#![allow(clippy::unwrap_used)]

use proptest::prelude::*;

use super::{decode, encode, Value};

/// A strategy generating arbitrary [`Value`]s, bounded in depth and size so the test suite stays
/// fast — canonicity does not depend on how deep or large a value is, so a small bound loses no
/// coverage of the property itself.
fn arb_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(Value::Uint),
        prop::collection::vec(any::<u8>(), 0..8).prop_map(Value::Bytes),
        ".{0,8}".prop_map(Value::Text),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
    ];

    leaf.prop_recursive(4, 32, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            // Keys must be distinct after encoding to keep this a well-formed map input; using
            // Uint keys built from the item's index guarantees that trivially.
            prop::collection::vec(inner, 0..4).prop_map(|values| {
                let entries = values
                    .into_iter()
                    .enumerate()
                    .map(|(i, v)| (Value::Uint(u64::try_from(i).unwrap()), v))
                    .collect();
                Value::Map(entries)
            }),
        ]
    })
}

proptest! {
    #[test]
    fn decode_of_encode_is_the_original_value(value in arb_value()) {
        let bytes = encode(&value).unwrap();
        let decoded = decode(&bytes).unwrap();
        prop_assert_eq!(decoded, value);
    }

    /// The canonicity property: every successfully-decoded value re-encodes to the exact same
    /// bytes it was decoded from. A decoder that accepted some non-canonical input would still
    /// pass the first property (it would decode to *some* value) but fail this one.
    #[test]
    fn encode_of_decode_reproduces_the_original_bytes(value in arb_value()) {
        let bytes = encode(&value).unwrap();
        let decoded = decode(&bytes).unwrap();
        let re_encoded = encode(&decoded).unwrap();
        prop_assert_eq!(re_encoded, bytes);
    }
}

/// Full-loop domain properties: a domain object survives
/// `bytes -> Value -> domain type` and back over arbitrary field values, not just the handful of
/// fixed examples the unit tests in [`super::parse`] use. This is the property that would catch a
/// field-number collision or a swapped pair of same-typed fields, which a single hand-written
/// example easily misses.
mod domain_round_trip {
    use proptest::prelude::*;

    use satbraid_primitives::digest::ContentDigest;
    use satbraid_primitives::identity::AgentId;
    use satbraid_primitives::money::Msat;

    use crate::contract::{
        Contract, Deadline, DeliverableRef, EvidenceRequirement, Milestone, MilestoneId,
    };
    use crate::encoding::domain::contract_to_value;
    use crate::encoding::parse::contract_from_value;
    use crate::encoding::{decode, encode};
    use crate::ContractId;

    fn arb_evidence_requirement() -> impl Strategy<Value = EvidenceRequirement> {
        prop_oneof![
            Just(EvidenceRequirement::Cryptographic),
            Just(EvidenceRequirement::Deterministic),
            Just(EvidenceRequirement::Probabilistic),
            Just(EvidenceRequirement::Subjective),
        ]
    }

    fn arb_milestone() -> impl Strategy<Value = Milestone> {
        (
            any::<u32>(),
            any::<u64>(),
            any::<[u8; 32]>(),
            arb_evidence_requirement(),
        )
            .prop_map(|(id, amount, digest, requirement)| {
                Milestone::new(
                    MilestoneId::from_u32(id),
                    Msat::from_u64(amount),
                    DeliverableRef::new(ContentDigest::from_bytes(digest)),
                    requirement,
                    Deadline::Unspecified,
                )
            })
    }

    fn arb_contract() -> impl Strategy<Value = Contract> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            prop::collection::vec(arb_milestone(), 0..4),
            prop::option::of(any::<[u8; 32]>()),
        )
            .prop_map(|(id, buyer, seller, milestones, verifier)| {
                let id = ContractId::from_bytes(id);
                let buyer = AgentId::from_bytes(buyer);
                let seller = AgentId::from_bytes(seller);
                match verifier {
                    Some(verifier) => Contract::with_verifier(
                        id,
                        buyer,
                        seller,
                        milestones,
                        AgentId::from_bytes(verifier),
                    ),
                    None => Contract::new(id, buyer, seller, milestones),
                }
            })
    }

    use crate::encoding::cbor::Value;
    use crate::encoding::domain::{
        accept_to_value, counter_to_value, evidence_to_value, offer_to_value, quote_to_value,
        withdraw_to_value,
    };
    use crate::encoding::parse::{
        accept_from_value, counter_from_value, evidence_from_value, offer_from_value,
        quote_from_value, withdraw_from_value, DomainDecodeError,
    };
    use crate::evidence::{Deterministic, Evidence};
    use crate::negotiation::{Accept, Counter, NegotiationRef, Withdraw};
    use crate::offer::{Offer, OfferId, ProposalId, Quote};

    fn arb_evidence_bytes() -> impl Strategy<Value = (Evidence<Deterministic, Vec<u8>>, Vec<u8>)> {
        prop::collection::vec(any::<u8>(), 0..64)
            .prop_map(|bytes| (Evidence::<Deterministic, _>::new(bytes.clone()), bytes))
    }

    fn arb_offer() -> impl Strategy<Value = Offer> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            ".{0,32}",
            any::<u64>(),
        )
            .prop_map(|(id, party, desc, price)| {
                Offer::new(
                    OfferId::from_bytes(id),
                    AgentId::from_bytes(party),
                    desc,
                    Msat::from_u64(price),
                )
            })
    }

    fn arb_quote() -> impl Strategy<Value = Quote> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<u64>(),
        )
            .prop_map(|(id, offer, party, amount)| {
                Quote::new(
                    ProposalId::from_bytes(id),
                    OfferId::from_bytes(offer),
                    AgentId::from_bytes(party),
                    Msat::from_u64(amount),
                )
            })
    }

    fn arb_counter() -> impl Strategy<Value = Counter> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<u64>(),
        )
            .prop_map(|(id, target, party, amount)| {
                Counter::new(
                    ProposalId::from_bytes(id),
                    ProposalId::from_bytes(target),
                    AgentId::from_bytes(party),
                    Msat::from_u64(amount),
                )
            })
    }

    fn arb_negotiation_ref() -> impl Strategy<Value = NegotiationRef> {
        prop_oneof![
            any::<[u8; 32]>().prop_map(|id| NegotiationRef::Offer(OfferId::from_bytes(id))),
            any::<[u8; 32]>().prop_map(|id| NegotiationRef::Proposal(ProposalId::from_bytes(id))),
        ]
    }

    fn arb_accept() -> impl Strategy<Value = Accept> {
        (arb_negotiation_ref(), any::<[u8; 32]>())
            .prop_map(|(reference, party)| Accept::new(reference, AgentId::from_bytes(party)))
    }

    fn arb_withdraw() -> impl Strategy<Value = Withdraw> {
        (arb_negotiation_ref(), any::<[u8; 32]>())
            .prop_map(|(reference, party)| Withdraw::new(reference, AgentId::from_bytes(party)))
    }

    proptest! {
        /// The full receive path an adapter actually walks: canonical bytes in, domain type out,
        /// equal to what was sent.
        #[test]
        fn a_contract_survives_encode_decode_parse(contract in arb_contract()) {
            let bytes = encode(&contract_to_value(&contract)).unwrap();
            let value = decode(&bytes).unwrap();
            let parsed = contract_from_value(&value).unwrap();
            prop_assert_eq!(parsed, contract);
        }

        #[test]
        fn evidence_survives_encode_decode_parse((evidence, expected_bytes) in arb_evidence_bytes()) {
            let val = evidence_to_value(&evidence, |p| Value::Bytes(p.clone()));
            let encoded_bytes = encode(&val).unwrap();
            let decoded_val = decode(&encoded_bytes).unwrap();
            let parsed_evidence = evidence_from_value::<Deterministic, Vec<u8>>(&decoded_val, |v| match v {
                Value::Bytes(b) => Ok(b.clone()),
                _ => Err(DomainDecodeError::WrongType { field: 1 }),
            }).unwrap();
            prop_assert_eq!(parsed_evidence.payload(), &expected_bytes);
            let re_encoded = encode(&evidence_to_value(&parsed_evidence, |p| Value::Bytes(p.clone()))).unwrap();
            prop_assert_eq!(re_encoded, encoded_bytes);
        }

        #[test]
        fn offer_survives_encode_decode_parse(offer in arb_offer()) {
            let bytes = encode(&offer_to_value(&offer)).unwrap();
            let value = decode(&bytes).unwrap();
            let parsed = offer_from_value(&value).unwrap();
            prop_assert_eq!(&parsed, &offer);
            let re_encoded = encode(&offer_to_value(&parsed)).unwrap();
            prop_assert_eq!(re_encoded, bytes);
        }

        #[test]
        fn quote_survives_encode_decode_parse(quote in arb_quote()) {
            let bytes = encode(&quote_to_value(&quote)).unwrap();
            let value = decode(&bytes).unwrap();
            let parsed = quote_from_value(&value).unwrap();
            prop_assert_eq!(&parsed, &quote);
            let re_encoded = encode(&quote_to_value(&parsed)).unwrap();
            prop_assert_eq!(re_encoded, bytes);
        }

        #[test]
        fn counter_survives_encode_decode_parse(counter in arb_counter()) {
            let bytes = encode(&counter_to_value(&counter)).unwrap();
            let value = decode(&bytes).unwrap();
            let parsed = counter_from_value(&value).unwrap();
            prop_assert_eq!(&parsed, &counter);
            let re_encoded = encode(&counter_to_value(&parsed)).unwrap();
            prop_assert_eq!(re_encoded, bytes);
        }

        #[test]
        fn accept_survives_encode_decode_parse(accept in arb_accept()) {
            let bytes = encode(&accept_to_value(&accept)).unwrap();
            let value = decode(&bytes).unwrap();
            let parsed = accept_from_value(&value).unwrap();
            prop_assert_eq!(&parsed, &accept);
            let re_encoded = encode(&accept_to_value(&parsed)).unwrap();
            prop_assert_eq!(re_encoded, bytes);
        }

        #[test]
        fn withdraw_survives_encode_decode_parse(withdraw in arb_withdraw()) {
            let bytes = encode(&withdraw_to_value(&withdraw)).unwrap();
            let value = decode(&bytes).unwrap();
            let parsed = withdraw_from_value(&value).unwrap();
            prop_assert_eq!(&parsed, &withdraw);
            let re_encoded = encode(&withdraw_to_value(&parsed)).unwrap();
            prop_assert_eq!(re_encoded, bytes);
        }
    }
}
