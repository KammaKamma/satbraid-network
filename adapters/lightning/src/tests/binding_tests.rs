use super::*;
use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey};
use satbraid_payments::{PaymentBinding, SignedPaymentBinding};
use satbraid_protocol::{
    encoding::content_digest, AgentId, ContentDigest, Deadline, DeliverableRef,
    EvidenceRequirement, Milestone, MilestoneId,
};

mod kernel_tests;

fn seller_key() -> SigningKey {
    SigningKey::from_bytes(&[2; 32]).unwrap()
}
fn trusted_contract() -> Contract {
    let buyer = AgentId::from_bytes(
        SigningKey::from_bytes(&[3; 32])
            .unwrap()
            .verifying_key()
            .to_bytes()
            .into(),
    );
    let seller = AgentId::from_bytes(seller_key().verifying_key().to_bytes().into());
    let milestones = vec![Milestone::new(
        MilestoneId::from_u32(0),
        terms().amount,
        DeliverableRef::new(ContentDigest::from_bytes([5; 32])),
        EvidenceRequirement::Deterministic,
        Deadline::Unspecified,
    )];
    let id =
        satbraid_protocol::encoding::domain::derive_contract_id(&buyer, &seller, &milestones, None)
            .unwrap();
    Contract::new(id, buyer, seller, milestones)
}
fn sign_binding(body: PaymentBinding) -> SignedPaymentBinding {
    let signature: k256::schnorr::Signature = seller_key()
        .sign_prehash(&body.signing_digest().unwrap())
        .unwrap();
    SignedPaymentBinding::new(body, signature.to_bytes())
}
fn nomination(encoded: &str, expires_at: u64) -> SignedPaymentBinding {
    let c = trusted_contract();
    sign_binding(PaymentBinding {
        contract: *c.id(),
        contract_digest: PaymentBinding::document_digest(&c).unwrap(),
        milestone: MilestoneId::from_u32(0),
        seller: *c.seller(),
        amount: terms().amount,
        invoice_digest: content_digest(encoded.as_bytes()),
        payment_hash: terms().payment_hash,
        expires_at,
    })
}
fn policy() -> InvoicePolicy {
    InvoicePolicy {
        network: Network::Regtest,
        max_fee: terms().max_fee,
        description_hash: terms().description_hash,
    }
}
fn bound_error(encoded: &str, signed: &SignedPaymentBinding, now: u64) -> InvoiceError {
    ValidatedInvoice::parse_bound(encoded, signed, &trusted_contract(), policy(), now)
        .err()
        .unwrap()
}

#[test]
fn seller_and_node_use_distinct_keys_and_context_is_retained() {
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    let signed = nomination(&encoded, 1_050);
    assert_ne!(signed.binding().seller.as_bytes(), &terms().payee[1..]);
    let checked =
        ValidatedInvoice::parse_bound(&encoded, &signed, &trusted_contract(), policy(), 1_030)
            .unwrap();
    assert_eq!(checked.binding().unwrap().binding(), signed.binding());
    assert_eq!(checked.terms(), terms());
    assert_eq!(checked.maximum_debit(), Msat::from_u64(50_100));
    assert!(ValidatedInvoice::parse(&encoded, terms(), 1_030)
        .unwrap()
        .binding()
        .is_none());
    assert_eq!(
        checked.check_result(&PREIMAGE, terms().amount, checked.maximum_debit()),
        Ok(())
    );
}

#[test]
fn binding_expiry_can_only_narrow_invoice_expiry() {
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    for (expiry, last_valid, first_invalid) in [(1_050, 1_049, 1_050), (1_070, 1_059, 1_060)] {
        let signed = nomination(&encoded, expiry);
        let checked =
            ValidatedInvoice::parse_bound(&encoded, &signed, &trusted_contract(), policy(), 1_030)
                .unwrap();
        assert_eq!(checked.check_time(last_valid), Ok(()));
        assert_eq!(
            checked.check_time(first_invalid),
            Err(InvoiceError::Expired)
        );
        assert!(ValidatedInvoice::parse_bound(
            &encoded,
            &signed,
            &trusted_contract(),
            policy(),
            first_invalid
        )
        .is_err());
    }
}

#[test]
fn valid_invoice_substitution_is_rejected_before_use() {
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    let signed = nomination(&encoded, 1_070);
    for replacement in [
        encoded.to_uppercase(),
        invoice(Currency::Regtest, Some(50_000), true),
        invoice(Currency::Regtest, Some(50_001), false),
    ] {
        assert_eq!(
            bound_error(&replacement, &signed, 1_030),
            InvoiceError::Binding(BindingError::InvoiceMismatch)
        );
    }
}

#[test]
fn binding_cannot_bypass_invoice_hash_network_or_fee_checks() {
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    let mut body = nomination(&encoded, 1_070).binding();
    body.payment_hash[0] ^= 1;
    assert_eq!(
        bound_error(&encoded, &sign_binding(body), 1_030),
        InvoiceError::HashMismatch
    );
    let mut host_policy = policy();
    host_policy.network = Network::Signet;
    assert_eq!(
        ValidatedInvoice::parse_bound(
            &encoded,
            &nomination(&encoded, 1_070),
            &trusted_contract(),
            host_policy,
            1_030
        )
        .err(),
        Some(InvoiceError::NetworkMismatch)
    );
    host_policy = policy();
    host_policy.max_fee = Msat::from_u64(u64::MAX);
    assert_eq!(
        ValidatedInvoice::parse_bound(
            &encoded,
            &nomination(&encoded, 1_070),
            &trusted_contract(),
            host_policy,
            1_030
        )
        .err(),
        Some(InvoiceError::DebitOverflow)
    );
}

#[test]
fn forged_nomination_and_same_id_document_substitution_are_rejected() {
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    let signed = nomination(&encoded, 1_070);
    assert_eq!(
        bound_error(
            &encoded,
            &SignedPaymentBinding::new(signed.binding(), [0; 64]),
            1_030
        ),
        InvoiceError::Binding(BindingError::InvalidSignature)
    );
    let original = trusted_contract();
    let substituted = Contract::new(
        *original.id(),
        AgentId::from_bytes([6; 32]),
        *original.seller(),
        original.milestones().to_vec(),
    );
    assert_eq!(
        ValidatedInvoice::parse_bound(&encoded, &signed, &substituted, policy(), 1_030).err(),
        Some(InvoiceError::Binding(BindingError::ContractMismatch))
    );
}
