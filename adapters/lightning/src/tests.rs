#![allow(clippy::unwrap_used)]

use super::*;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use lightning_invoice::{InvoiceBuilder, PaymentSecret};
use std::time::Duration;

const DESCRIPTION: &str = "SatBraid synthetic milestone fixture";
const PREIMAGE: [u8; 32] = [42; 32];

mod binding_tests;
mod reconciliation_tests;

fn terms() -> InvoiceTerms {
    let secp = Secp256k1::new();
    let synthetic_key = SecretKey::from_slice(&[1; 32]).unwrap();
    InvoiceTerms {
        network: Network::Regtest,
        payee: PublicKey::from_secret_key(&secp, &synthetic_key).serialize(),
        payment_hash: sha256::Hash::hash(&PREIMAGE).to_byte_array(),
        amount: Msat::from_u64(50_000),
        max_fee: Msat::from_u64(100),
        description_hash: sha256::Hash::hash(DESCRIPTION.as_bytes()).to_byte_array(),
    }
}

fn invoice(currency: Currency, amount: Option<u64>, hashed: bool) -> String {
    let builder = InvoiceBuilder::new(currency)
        .payment_hash(sha256::Hash::hash(&PREIMAGE))
        .payment_secret(PaymentSecret([7; 32]))
        .duration_since_epoch(Duration::from_secs(1_000))
        .expiry_time(Duration::from_secs(60))
        .min_final_cltv_expiry_delta(18);
    let builder = if hashed {
        builder.description_hash(sha256::Hash::hash(DESCRIPTION.as_bytes()))
    } else {
        builder.description(DESCRIPTION.to_owned())
    };
    let builder = match amount {
        Some(amount) => builder.amount_milli_satoshis(amount),
        None => builder,
    };
    builder
        .build_signed(|message| {
            Secp256k1::new()
                .sign_ecdsa_recoverable(message, &SecretKey::from_slice(&[1; 32]).unwrap())
        })
        .unwrap()
        .to_string()
}

fn parse_error(encoded: &str, expected: InvoiceTerms, now: u64) -> InvoiceError {
    ValidatedInvoice::parse(encoded, expected, now)
        .err()
        .unwrap()
}

#[test]
fn signed_invoice_and_hashed_description_validate() {
    for hashed in [false, true] {
        let encoded = invoice(Currency::Regtest, Some(50_000), hashed);
        let checked = ValidatedInvoice::parse(&encoded, terms(), 1_030).unwrap();
        assert_eq!(checked.encoded(), encoded);
        assert_eq!(checked.terms(), terms());
        assert_eq!(checked.maximum_debit(), Msat::from_u64(50_100));
        assert_eq!(
            checked.check_result(&PREIMAGE, terms().amount, terms().amount),
            Ok(())
        );
        assert_eq!(
            checked.check_result(&PREIMAGE, terms().amount, checked.maximum_debit()),
            Ok(())
        );
    }
}

#[test]
fn every_pinned_term_is_enforced() {
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    let original = terms();
    let mut wrong = original;
    wrong.network = Network::Signet;
    assert_eq!(
        parse_error(&encoded, wrong, 1_030),
        InvoiceError::NetworkMismatch
    );
    wrong = original;
    wrong.payee[1] ^= 1;
    assert_eq!(
        parse_error(&encoded, wrong, 1_030),
        InvoiceError::PayeeMismatch
    );
    wrong = original;
    wrong.payment_hash[0] ^= 1;
    assert_eq!(
        parse_error(&encoded, wrong, 1_030),
        InvoiceError::HashMismatch
    );
    wrong = original;
    wrong.amount = Msat::from_u64(49_999);
    assert_eq!(
        parse_error(&encoded, wrong, 1_030),
        InvoiceError::AmountMismatch
    );
    wrong = original;
    wrong.description_hash[0] ^= 1;
    for hashed in [false, true] {
        let encoded = invoice(Currency::Regtest, Some(50_000), hashed);
        assert_eq!(
            parse_error(&encoded, wrong, 1_030),
            InvoiceError::DescriptionMismatch
        );
    }
}

#[test]
fn networks_are_explicit_and_mainnet_is_rejected() {
    for (currency, network) in [
        (Currency::Regtest, Network::Regtest),
        (Currency::Signet, Network::Signet),
        (Currency::BitcoinTestnet, Network::Testnet),
    ] {
        let mut expected = terms();
        expected.network = network;
        let encoded = invoice(currency, Some(50_000), false);
        assert!(ValidatedInvoice::parse(&encoded, expected, 1_030).is_ok());
        let mainnet = invoice(Currency::Bitcoin, Some(50_000), false);
        assert_eq!(
            parse_error(&mainnet, expected, 1_030),
            InvoiceError::NetworkMismatch
        );
    }
}

#[test]
fn exact_expiry_future_time_and_dispatch_recheck() {
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    assert_eq!(
        parse_error(&encoded, terms(), 999),
        InvoiceError::FutureTimestamp
    );
    let checked = ValidatedInvoice::parse(&encoded, terms(), 1_000).unwrap();
    assert_eq!(checked.check_time(1_059), Ok(()));
    for now in [1_060, u64::MAX] {
        assert_eq!(parse_error(&encoded, terms(), now), InvoiceError::Expired);
        assert_eq!(checked.check_time(now), Err(InvoiceError::Expired));
    }
    assert_eq!(checked.check_time(999), Err(InvoiceError::FutureTimestamp));
    // A valid result for an already-dispatched payment is still checkable after expiry.
    assert_eq!(
        checked.check_result(&PREIMAGE, terms().amount, terms().amount),
        Ok(())
    );
}

#[test]
fn malformed_tampered_and_oversized_input_is_rejected() {
    assert_eq!(parse_error("", terms(), 1_030), InvoiceError::Invalid);
    assert_eq!(
        parse_error("not an invoice", terms(), 1_030),
        InvoiceError::Invalid
    );
    assert_eq!(
        parse_error(&"x".repeat(MAX_INVOICE_BYTES + 1), terms(), 1_030),
        InvoiceError::TooLong
    );
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    assert!(ValidatedInvoice::parse(&encoded.to_uppercase(), terms(), 1_030).is_ok());
    let mut tampered = encoded.into_bytes();
    tampered[20] = if tampered[20] == b'q' { b'p' } else { b'q' };
    assert_eq!(
        parse_error(&String::from_utf8(tampered).unwrap(), terms(), 1_030),
        InvoiceError::Invalid
    );
}

#[test]
fn amountless_zero_and_debit_overflow_are_rejected() {
    for amount in [None, Some(0), Some(49_999), Some(50_001)] {
        let encoded = invoice(Currency::Regtest, amount, false);
        assert_eq!(
            parse_error(&encoded, terms(), 1_030),
            InvoiceError::AmountMismatch
        );
    }
    let encoded = invoice(Currency::Regtest, Some(0), false);
    let mut zero = terms();
    zero.amount = Msat::ZERO;
    assert_eq!(
        parse_error(&encoded, zero, 1_030),
        InvoiceError::AmountMismatch
    );
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    let mut huge_fee = terms();
    huge_fee.max_fee = Msat::from_u64(u64::MAX);
    assert_eq!(
        parse_error(&encoded, huge_fee, 1_030),
        InvoiceError::DebitOverflow
    );
}

#[test]
fn result_binds_preimage_amount_and_fee_ceiling() {
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    let checked = ValidatedInvoice::parse(&encoded, terms(), 1_030).unwrap();
    for index in 0..PREIMAGE.len() {
        let mut wrong = PREIMAGE;
        wrong[index] ^= 1;
        assert_eq!(
            checked.check_result(&wrong, terms().amount, terms().amount),
            Err(InvoiceError::PreimageMismatch)
        );
    }
    for amount in [0, 49_999, 50_001, u64::MAX] {
        assert_eq!(
            checked.check_result(&PREIMAGE, Msat::from_u64(amount), terms().amount),
            Err(InvoiceError::PaidAmountMismatch)
        );
    }
    for debit in [0, 49_999, 50_101, u64::MAX] {
        assert_eq!(
            checked.check_result(&PREIMAGE, terms().amount, Msat::from_u64(debit)),
            Err(InvoiceError::DebitOutOfBounds)
        );
    }
}

#[test]
fn committed_invoice_vector() {
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    let committed = include_str!("../tests/fixtures/regtest.bolt11").trim();
    assert_eq!(encoded, committed);
    let checked = ValidatedInvoice::parse(committed, terms(), 1_030).unwrap();
    assert_eq!(
        checked.check_result(&PREIMAGE, terms().amount, terms().amount),
        Ok(())
    );
}

#[test]
fn correctly_checksummed_semantic_and_signature_attacks_are_rejected() {
    use lightning_invoice::{RawTaggedField, TaggedField};
    let encoded = invoice(Currency::Regtest, Some(50_000), false);
    let valid: Bolt11Invoice = encoded.parse().unwrap();
    for attack in 0..3 {
        let mut raw = valid.clone().into_signed_raw().into_parts().0;
        match attack {
            0 => raw.data.tagged_fields.retain(|field| {
                !matches!(
                    field,
                    RawTaggedField::KnownSemantics(TaggedField::PaymentSecret(_))
                )
            }),
            1 => {
                for field in &mut raw.data.tagged_fields {
                    if let RawTaggedField::KnownSemantics(TaggedField::Features(features)) = field {
                        features.set_required_custom_bit(256).unwrap();
                    }
                }
            }
            _ => raw.data.tagged_fields.push(RawTaggedField::KnownSemantics(
                TaggedField::PayeePubKey(lightning_invoice::PayeePubKey(
                    PublicKey::from_slice(&terms().payee).unwrap(),
                )),
            )),
        }
        let signed = raw
            .sign::<_, ()>(|message| {
                let wrong_message = bitcoin::secp256k1::Message::from_digest([0; 32]);
                Ok(Secp256k1::new().sign_ecdsa_recoverable(
                    if attack == 2 { &wrong_message } else { message },
                    &SecretKey::from_slice(&[1; 32]).unwrap(),
                ))
            })
            .unwrap();
        assert_eq!(
            parse_error(&signed.to_string(), terms(), 1_030),
            InvoiceError::Invalid
        );
    }
}

#[test]
fn malformed_fixed_fields_cannot_hide_as_unknown_extensions() {
    use lightning_invoice::RawTaggedField;
    let valid: Bolt11Invoice = invoice(Currency::Regtest, Some(50_000), false)
        .parse()
        .unwrap();
    for tag in [1_u8, 23, 16, 19] {
        let mut raw = valid.clone().into_signed_raw().into_parts().0;
        raw.data
            .tagged_fields
            .push(RawTaggedField::UnknownSemantics(vec![
                tag.try_into().unwrap(),
                0_u8.try_into().unwrap(),
                0_u8.try_into().unwrap(),
            ]));
        let signed = raw
            .sign::<_, ()>(|message| {
                Ok(Secp256k1::new()
                    .sign_ecdsa_recoverable(message, &SecretKey::from_slice(&[1; 32]).unwrap()))
            })
            .unwrap()
            .to_string();
        // This library accepts the valid field and skips the extra malformed one.
        assert!(signed.parse::<Bolt11Invoice>().is_ok());
        // The adapter enforces BOLT11's mandatory malformed-fixed-field rejection.
        assert_eq!(parse_error(&signed, terms(), 1_030), InvoiceError::Invalid);
    }
}
