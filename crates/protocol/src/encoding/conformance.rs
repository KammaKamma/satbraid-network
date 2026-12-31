//! Byte-exact conformance vectors, per `docs/PROTOCOL_ENCODING_V0.md` § 8 items 2 and 3.
//!
//! Unlike the property/unit tests elsewhere in this module (which check *properties* — round
//! -trip, determinism, distinctness), these tests check *fixed expected byte sequences*, frozen
//! once and compared against on every future run. That is the actual conformance guarantee § 8
//! asks for: a future change to the codec, the hash construction, or a field-numbering choice
//! that silently altered output would be caught here even if every property still held (a codec
//! could satisfy every round-trip property while producing different bytes than a previous
//! version — canonicity is about *one* encoding per value, not about which one).
//!
//! Vectors were generated once by running the implementation and are hand-verified below (each
//! test's comment decodes the fixed hex byte-by-byte against the CBOR head format), not merely
//! asserted equal to another call of the same function.

#![allow(clippy::unwrap_used)]

use crate::contract::{Contract, ContractId};
use crate::contract::{Deadline, DeliverableRef, EvidenceRequirement, Milestone, MilestoneId};
use crate::encoding::cbor::encode;
use crate::encoding::cbor::Value;
use crate::encoding::{
    accept_to_value, content_digest, contract_body_to_value, contract_to_value, counter_to_value,
    derive_contract_id, derive_counter_id, derive_offer_id, derive_proposal_id, evidence_to_value,
    milestone_to_value, offer_to_value, quote_to_value, tagged_hash, withdraw_to_value,
};
use crate::evidence::{Cryptographic, Deterministic, Evidence, Probabilistic, Subjective};
use crate::negotiation::{Accept, Counter, NegotiationRef, Withdraw};
use crate::offer::{Offer, OfferId, ProposalId, Quote};
use satbraid_primitives::digest::ContentDigest;
use satbraid_primitives::identity::AgentId;
use satbraid_primitives::money::Msat;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut acc, b| {
            use std::fmt::Write;
            let _ = write!(acc, "{b:02x}");
            acc
        },
    )
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| {
            let end = i.checked_add(2).unwrap_or(i);
            u8::from_str_radix(&s[i..end], 16).unwrap_or(0)
        })
        .collect()
}

#[test]
fn content_digest_of_empty_input() {
    // tagged_hash("satbraid/v0/content", b"") — input has no content-dependent structure to
    // decode byte-by-byte (it is a single SHA-256 application per hash.rs), so this vector's
    // value is frozen from the implementation and cross-checked by
    // `hash::tests::tagged_hash_matches_the_bip_340_formula_computed_independently`, which
    // verifies the *construction* independently. This vector guards against the *output*
    // silently changing.
    let expected = "3d6667bfbe02ac45c32f2a2da0213329b247b2868da65a5919ed5aaab05d083f";
    assert_eq!(hex(content_digest(b"").as_bytes()), expected);
}

#[test]
fn content_digest_of_hello_world() {
    let expected = "2e705221a362ba082d2376749a579557b669b9a7932c56a4e3f803feb38f2627";
    assert_eq!(hex(content_digest(b"hello world").as_bytes()), expected);
}

#[test]
fn tagged_hash_of_the_content_tag_and_hello() {
    let expected = "9dd68fa5b74ab08d0592adb1a1129474e11aafefbe5d6b6c4fd95b687402d1cd";
    assert_eq!(
        hex(&tagged_hash(b"satbraid/v0/content", b"hello")),
        expected
    );
}

#[test]
fn minimal_milestone_byte_exact_encoding() {
    // id=0, amount=0, digest=[0;32], evidence=Deterministic, deadline=Unspecified.
    let milestone = Milestone::new(
        MilestoneId::from_u32(0),
        Msat::from_u64(0),
        DeliverableRef::new(ContentDigest::from_bytes([0; 32])),
        EvidenceRequirement::Deterministic,
        Deadline::Unspecified,
    );
    let bytes = encode(&milestone_to_value(&milestone)).unwrap();

    // a5                 map, 5 entries
    //   00 00            key 0 (id)      -> 0
    //   01 00            key 1 (amount)  -> 0
    //   02 5820 <32x00>  key 2 (digest)  -> 32-byte string of zeros
    //   03 01            key 3 (evidence)-> 1 (Deterministic)
    //   04 00            key 4 (deadline)-> 0 (Unspecified)
    let expected = format!("a500000100025820{}03010400", "00".repeat(32));
    assert_eq!(hex(&bytes), expected);
    assert_eq!(bytes, from_hex(&expected));
}

#[test]
fn minimal_contract_body_byte_exact_encoding() {
    // buyer=[1;32], seller=[2;32], milestones=[], verifier=None.
    let buyer = AgentId::from_bytes([1; 32]);
    let seller = AgentId::from_bytes([2; 32]);
    let body = contract_body_to_value(&buyer, &seller, &[], None);
    let bytes = encode(&body).unwrap();

    // a4                 map, 4 entries
    //   00 5820 <32x01>  key 0 (buyer)   -> 32-byte string of 0x01
    //   01 5820 <32x02>  key 1 (seller)  -> 32-byte string of 0x02
    //   02 80            key 2 (milestones) -> empty array
    //   03 f6            key 3 (verifier)   -> null
    let expected = format!(
        "a4005820{}015820{}028003f6",
        "01".repeat(32),
        "02".repeat(32)
    );
    assert_eq!(hex(&bytes), expected);
    assert_eq!(bytes, from_hex(&expected));

    let contract_id = derive_contract_id(&buyer, &seller, &[], None).unwrap();
    assert_eq!(
        hex(contract_id.as_bytes()),
        "30cdbb96091f20664b082207df49a68cd188fc27aef2931805e7d5e88d293d64"
    );
}

#[test]
fn minimal_offer_id_byte_exact() {
    let party = AgentId::from_bytes([1; 32]);
    let id = derive_offer_id(&party, "", 0).unwrap();
    assert_eq!(
        hex(id.as_bytes()),
        "0bfe50c977bea0d2f937483c8a184441b1414246e3cc78959d9b0afc757e458e"
    );
}

#[test]
fn minimal_proposal_id_byte_exact() {
    let offer = OfferId::from_bytes([1; 32]);
    let quoting_party = AgentId::from_bytes([2; 32]);
    let id = derive_proposal_id(offer, &quoting_party, 0).unwrap();
    assert_eq!(
        hex(id.as_bytes()),
        "312e0d3d5a0e91a738444bca93a474bc9d41ea7746ddb71a4314efa04b255c38"
    );
}

#[test]
fn minimal_contract_byte_exact_encoding() {
    // buyer=[1;32], seller=[2;32], milestones=[], verifier=None, id=[0;32].
    let buyer = AgentId::from_bytes([1; 32]);
    let seller = AgentId::from_bytes([2; 32]);
    let contract = Contract::new(ContractId::from_bytes([0; 32]), buyer, seller, Vec::new());
    let bytes = encode(&contract_to_value(&contract)).unwrap();

    // a2                 map, 2 entries
    //   00 5820 <32x00>  key 0 (id)      -> 32-byte string of 0x00
    //   01 a4            key 1 (body)    -> map, 4 entries
    //     00 5820 <32x01>  key 0 (buyer) -> 32-byte string of 0x01
    //     01 5820 <32x02>  key 1 (seller)-> 32-byte string of 0x02
    //     02 80            key 2 (milestones) -> empty array
    //     03 f6            key 3 (verifier)   -> null
    let expected = format!(
        "a2005820{}01a4005820{}015820{}028003f6",
        "00".repeat(32),
        "01".repeat(32),
        "02".repeat(32)
    );
    assert_eq!(hex(&bytes), expected);
    assert_eq!(bytes, from_hex(&expected));
}

#[test]
fn contract_with_verifier_and_milestone_byte_exact_encoding() {
    // buyer=[1;32], seller=[2;32], verifier=[3;32], id=[0;32], milestone(0, 100, [4;32], Cryptographic, Unspecified)
    let buyer = AgentId::from_bytes([1; 32]);
    let seller = AgentId::from_bytes([2; 32]);
    let verifier = AgentId::from_bytes([3; 32]);
    let milestone = Milestone::new(
        MilestoneId::from_u32(0),
        Msat::from_u64(100),
        DeliverableRef::new(ContentDigest::from_bytes([4; 32])),
        EvidenceRequirement::Cryptographic,
        Deadline::Unspecified,
    );
    let contract = Contract::with_verifier(
        ContractId::from_bytes([0; 32]),
        buyer,
        seller,
        vec![milestone],
        verifier,
    );
    let bytes = encode(&contract_to_value(&contract)).unwrap();

    // a2                 map, 2 entries
    //   00 5820 <32x00>  key 0 (id)      -> 32-byte string of 0x00
    //   01 a4            key 1 (body)    -> map, 4 entries
    //     00 5820 <32x01>  key 0 (buyer) -> 32-byte string of 0x01
    //     01 5820 <32x02>  key 1 (seller)-> 32-byte string of 0x02
    //     02 81            key 2 (milestones) -> array of 1 milestone
    //       a50000011864025820<32x04>03000400
    //     03 5820 <32x03>  key 3 (verifier)   -> 32-byte string of 0x03
    let expected_milestone = format!("a50000011864025820{}03000400", "04".repeat(32));
    let expected = format!(
        "a2005820{}01a4005820{}015820{}0281{}035820{}",
        "00".repeat(32),
        "01".repeat(32),
        "02".repeat(32),
        expected_milestone,
        "03".repeat(32)
    );
    assert_eq!(hex(&bytes), expected);
    assert_eq!(bytes, from_hex(&expected));
}

#[test]
fn minimal_whole_offer_byte_exact_encoding() {
    let party = AgentId::from_bytes([1; 32]);
    let offer_id = derive_offer_id(&party, "test", 500).unwrap();
    let offer = Offer::new(offer_id, party, "test".to_string(), Msat::from_u64(500));
    let bytes = encode(&offer_to_value(&offer)).unwrap();

    // a3                 map, 3 entries
    //   00 00            key 0 (type)    -> 0 (OFFER)
    //   01 5820 <id>     key 1 (id)      -> 32-byte offer id
    //   02 a3            key 2 (body)    -> map, 3 entries
    //     00 5820 <32x01>  key 0 (party) -> 32-byte string of 0x01
    //     01 6474657374    key 1 (desc)  -> "test"
    //     02 1901f4        key 2 (price) -> 500 (0x01f4)
    let expected = format!(
        "a30000015820{}02a3005820{}016474657374021901f4",
        hex(offer_id.as_bytes()),
        "01".repeat(32)
    );
    assert_eq!(hex(&bytes), expected);
    assert_eq!(bytes, from_hex(&expected));
}

#[test]
fn minimal_whole_quote_byte_exact_encoding() {
    let offer_id = OfferId::from_bytes([1; 32]);
    let party = AgentId::from_bytes([2; 32]);
    let proposal_id = derive_proposal_id(offer_id, &party, 300).unwrap();
    let quote = Quote::new(proposal_id, offer_id, party, Msat::from_u64(300));
    let bytes = encode(&quote_to_value(&quote)).unwrap();

    // a3                 map, 3 entries
    //   00 01            key 0 (type)    -> 1 (QUOTE)
    //   01 5820 <id>     key 1 (id)      -> 32-byte proposal id
    //   02 a3            key 2 (body)    -> map, 3 entries
    //     00 5820 <32x01>  key 0 (offer) -> 32-byte string of 0x01
    //     01 5820 <32x02>  key 1 (party) -> 32-byte string of 0x02
    //     02 19012c        key 2 (amount)-> 300 (0x012c)
    let expected = format!(
        "a30001015820{}02a3005820{}015820{}0219012c",
        hex(proposal_id.as_bytes()),
        "01".repeat(32),
        "02".repeat(32)
    );
    assert_eq!(hex(&bytes), expected);
    assert_eq!(bytes, from_hex(&expected));
}

#[test]
fn minimal_whole_counter_byte_exact_encoding() {
    let target = ProposalId::from_bytes([1; 32]);
    let party = AgentId::from_bytes([2; 32]);
    let counter_id = derive_counter_id(target, &party, 250).unwrap();
    let counter = Counter::new(counter_id, target, party, Msat::from_u64(250));
    let bytes = encode(&counter_to_value(&counter)).unwrap();

    // a3                 map, 3 entries
    //   00 02            key 0 (type)    -> 2 (COUNTER)
    //   01 5820 <id>     key 1 (id)      -> 32-byte counter id
    //   02 a3            key 2 (body)    -> map, 3 entries
    //     00 5820 <32x01>  key 0 (target)-> 32-byte string of 0x01
    //     01 5820 <32x02>  key 1 (party) -> 32-byte string of 0x02
    //     02 18fa          key 2 (amount)-> 250 (0xfa)
    let expected = format!(
        "a30002015820{}02a3005820{}015820{}0218fa",
        hex(counter_id.as_bytes()),
        "01".repeat(32),
        "02".repeat(32)
    );
    assert_eq!(hex(&bytes), expected);
    assert_eq!(bytes, from_hex(&expected));
}

#[test]
fn minimal_accept_and_withdraw_byte_exact_encoding() {
    let ref_offer = NegotiationRef::Offer(OfferId::from_bytes([1; 32]));
    let party = AgentId::from_bytes([2; 32]);

    let accept = Accept::new(ref_offer, party);
    let accept_bytes = encode(&accept_to_value(&accept)).unwrap();

    // a3                 map, 3 entries
    //   00 00            key 0 (type)    -> 0 (ACCEPT)
    //   01 a2            key 1 (ref)     -> map, 2 entries
    //     00 00            key 0 (var)   -> 0 (Offer)
    //     01 5820 <32x01>  key 1 (bytes) -> 32-byte string of 0x01
    //   02 5820 <32x02>  key 2 (party)   -> 32-byte string of 0x02
    let expected_accept = format!(
        "a3000001a20000015820{}025820{}",
        "01".repeat(32),
        "02".repeat(32)
    );
    assert_eq!(hex(&accept_bytes), expected_accept);
    assert_eq!(accept_bytes, from_hex(&expected_accept));

    let withdraw = Withdraw::new(ref_offer, party);
    let withdraw_bytes = encode(&withdraw_to_value(&withdraw)).unwrap();

    // a3                 map, 3 entries
    //   00 01            key 0 (type)    -> 1 (WITHDRAW)
    //   01 a2            key 1 (ref)     -> map, 2 entries
    //     00 00            key 0 (var)   -> 0 (Offer)
    //     01 5820 <32x01>  key 1 (bytes) -> 32-byte string of 0x01
    //   02 5820 <32x02>  key 2 (party)   -> 32-byte string of 0x02
    let expected_withdraw = format!(
        "a3000101a20000015820{}025820{}",
        "01".repeat(32),
        "02".repeat(32)
    );
    assert_eq!(hex(&withdraw_bytes), expected_withdraw);
    assert_eq!(withdraw_bytes, from_hex(&expected_withdraw));
}

#[test]
fn minimal_evidence_byte_exact_encoding_all_classes() {
    let crypto = Evidence::<Cryptographic, _>::new(vec![]);
    let bytes_crypto = encode(&evidence_to_value(&crypto, |p| Value::Bytes(p.clone()))).unwrap();
    // a2 00 00 01 40 (map 2, key 0 -> uint 0, key 1 -> empty bytes 0x40)
    assert_eq!(hex(&bytes_crypto), "a200000140");

    let deter = Evidence::<Deterministic, _>::new(vec![]);
    let bytes_deter = encode(&evidence_to_value(&deter, |p| Value::Bytes(p.clone()))).unwrap();
    // a2 00 01 01 40 (map 2, key 0 -> uint 1, key 1 -> empty bytes 0x40)
    assert_eq!(hex(&bytes_deter), "a200010140");

    let prob = Evidence::<Probabilistic, _>::new(vec![]);
    let bytes_prob = encode(&evidence_to_value(&prob, |p| Value::Bytes(p.clone()))).unwrap();
    // a2 00 02 01 40 (map 2, key 0 -> uint 2, key 1 -> empty bytes 0x40)
    assert_eq!(hex(&bytes_prob), "a200020140");

    let subj = Evidence::<Subjective, _>::new(vec![]);
    let bytes_subj = encode(&evidence_to_value(&subj, |p| Value::Bytes(p.clone()))).unwrap();
    // a2 00 03 01 40 (map 2, key 0 -> uint 3, key 1 -> empty bytes 0x40)
    assert_eq!(hex(&bytes_subj), "a200030140");
}
