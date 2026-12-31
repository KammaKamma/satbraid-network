#![allow(clippy::unwrap_used)]

use super::*;
use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey};
use satbraid_protocol::{Deadline, DeliverableRef, EvidenceRequirement, Milestone};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32]).unwrap()
}
fn agent(seed: u8) -> AgentId {
    AgentId::from_bytes(key(seed).verifying_key().to_bytes().into())
}
fn contract() -> Contract {
    Contract::new(
        ContractId::from_bytes([21; 32]),
        agent(1),
        agent(2),
        vec![Milestone::new(
            MilestoneId::from_u32(3),
            Msat::from_u64(500),
            DeliverableRef::new(ContentDigest::from_bytes([12; 32])),
            EvidenceRequirement::Deterministic,
            Deadline::Unspecified,
        )],
    )
}
fn binding() -> SparkPaymentBinding {
    let c = contract();
    SparkPaymentBinding {
        contract: *c.id(),
        contract_digest: SparkPaymentBinding::document_digest(&c).unwrap(),
        milestone: MilestoneId::from_u32(3),
        seller: *c.seller(),
        amount: Msat::from_u64(500),
        destination_digest: content_digest(b"sp1synthetic-destination"),
        payment_hash: [13; 32],
        expires_at: 2000,
    }
}
fn signed(b: SparkPaymentBinding, seed: u8) -> SignedSparkPaymentBinding {
    let sig: k256::schnorr::Signature = key(seed)
        .sign_prehash(&b.signing_digest().unwrap())
        .unwrap();
    SignedSparkPaymentBinding::new(b, sig.to_bytes())
}

#[test]
fn authenticates_exact_document_and_destination_without_widening() {
    let raw = binding();
    let auth = signed(raw, 2).authenticate(&contract(), 1000).unwrap();
    assert_eq!(auth.binding(), raw);
    assert_eq!(
        auth.check_destination("sp1synthetic-destination", 1999),
        Ok(())
    );
    assert_eq!(
        auth.check_destination("sp1synthetic-destination ", 1999),
        Err(SparkBindingError::DestinationMismatch)
    );
    assert_eq!(
        auth.check_destination("sp1synthetic-destination", 2000),
        Err(SparkBindingError::Expired)
    );
    let mut copy = auth.binding();
    copy.expires_at = u64::MAX;
    assert_ne!(copy, auth.binding());
}

#[test]
fn every_signed_field_rejects_mutation() {
    let original = binding();
    let sig = signed(original, 2);
    for field in 0..8 {
        let mut changed = original;
        match field {
            0 => changed.contract = ContractId::from_bytes([99; 32]),
            1 => changed.contract_digest = ContentDigest::from_bytes([99; 32]),
            2 => changed.milestone = MilestoneId::from_u32(4),
            3 => changed.seller = agent(1),
            4 => changed.amount = Msat::from_u64(501),
            5 => changed.destination_digest = content_digest(b"replacement"),
            6 => changed.payment_hash[0] ^= 1,
            _ => changed.expires_at = 2001,
        }
        assert_eq!(
            SignedSparkPaymentBinding::new(changed, *sig.signature())
                .authenticate(&contract(), 1000),
            Err(SparkBindingError::InvalidSignature)
        );
    }
}

#[test]
fn signatures_do_not_cross_roles_domains_or_rails() {
    let b = binding();
    assert_eq!(
        signed(b, 1).authenticate(&contract(), 1000),
        Err(SparkBindingError::InvalidSignature)
    );
    assert_eq!(
        SignedSparkPaymentBinding::new(b, [0; 64]).authenticate(&contract(), 1000),
        Err(SparkBindingError::InvalidSignature)
    );
    let mut buyer_claim = b;
    buyer_claim.seller = agent(1);
    assert_eq!(
        signed(buyer_claim, 1).authenticate(&contract(), 1000),
        Err(SparkBindingError::SellerMismatch)
    );
    // A signature computed under this crate's *invoice* binding domain tag must not verify here,
    // even over field-for-field identical canonical bytes — this is the concrete property
    // `SPARK_PAYMENT_BINDING_TAG` being distinct from `PAYMENT_BINDING_TAG` exists to guarantee.
    let digest = tagged_hash(
        crate::binding::PAYMENT_BINDING_TAG,
        &b.canonical_bytes().unwrap(),
    );
    let signature: k256::schnorr::Signature = key(2).sign_prehash(&digest).unwrap();
    assert_eq!(
        SignedSparkPaymentBinding::new(b, signature.to_bytes()).authenticate(&contract(), 1000),
        Err(SparkBindingError::InvalidSignature)
    );
}

#[test]
fn valid_signature_cannot_hide_wrong_milestone_amount_or_expiry() {
    let b = binding();
    let mut wrong = b;
    wrong.milestone = MilestoneId::from_u32(4);
    assert_eq!(
        signed(wrong, 2).authenticate(&contract(), 1000),
        Err(SparkBindingError::UnknownMilestone)
    );
    for amount in [0, 499, 501, u64::MAX] {
        wrong = b;
        wrong.amount = Msat::from_u64(amount);
        assert_eq!(
            signed(wrong, 2).authenticate(&contract(), 1000),
            Err(SparkBindingError::AmountMismatch)
        );
    }
    assert_eq!(
        signed(b, 2).authenticate(&contract(), 2000),
        Err(SparkBindingError::Expired)
    );
    assert_eq!(
        signed(b, 2).authenticate(&contract(), u64::MAX),
        Err(SparkBindingError::Expired)
    );
}

#[test]
fn same_declared_id_does_not_allow_contract_document_substitution() {
    let original = contract();
    let changed = Contract::new(
        *original.id(),
        agent(9),
        *original.seller(),
        original.milestones().to_vec(),
    );
    assert_eq!(
        signed(binding(), 2).authenticate(&changed, 1000),
        Err(SparkBindingError::ContractMismatch)
    );
    let mut wrong = binding();
    wrong.contract = ContractId::from_bytes([10; 32]);
    assert_eq!(
        signed(wrong, 2).authenticate(&original, 1000),
        Err(SparkBindingError::ContractMismatch)
    );
}
