//! Fuzzes `satbraid_lightning` BOLT11 invoice parsing entry points with arbitrary bytes.
//!
//! Enforces security invariant I-5 (all input is adversarial) for Lightning invoice parsing.
//! Feeds raw adversarial byte slices (converted to Rust string inputs, handling invalid UTF-8 cleanly
//! via lossy conversion as well as valid UTF-8 when present) directly into `ValidatedInvoice::parse`
//! and `ValidatedInvoice::parse_bound`.
//!
//! Asserts that:
//! - Neither `ValidatedInvoice::parse` nor `ValidatedInvoice::parse_bound` ever panics or crashes
//!   on any input. Malformed, malicious, or nonsensical input must always return a typed `InvoiceError`,
//!   never panic.

#![no_main]

use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey};
use libfuzzer_sys::fuzz_target;
use satbraid_lightning::{InvoicePolicy, InvoiceTerms, Network, ValidatedInvoice};
use satbraid_payments::{PaymentBinding, SignedPaymentBinding};
use satbraid_primitives::money::Msat;
use satbraid_protocol::{
    encoding::content_digest, AgentId, ContentDigest, Contract, ContractId, Deadline,
    DeliverableRef, EvidenceRequirement, Milestone, MilestoneId,
};
use std::sync::OnceLock;

struct FixedFuzzContext {
    terms: InvoiceTerms,
    policy: InvoicePolicy,
    contract: Contract,
    signed_binding: SignedPaymentBinding,
}

static CTX: OnceLock<FixedFuzzContext> = OnceLock::new();

fn get_context() -> &'static FixedFuzzContext {
    CTX.get_or_init(|| {
        let seller_sk = SigningKey::from_bytes(&[2; 32]).expect("valid 32-byte key");
        let seller_agent = AgentId::from_bytes(seller_sk.verifying_key().to_bytes().into());
        let buyer_sk = SigningKey::from_bytes(&[3; 32]).expect("valid 32-byte key");
        let buyer_agent = AgentId::from_bytes(buyer_sk.verifying_key().to_bytes().into());

        let contract = Contract::new(
            ContractId::from_bytes([3; 32]),
            buyer_agent,
            seller_agent,
            vec![Milestone::new(
                MilestoneId::from_u32(0),
                Msat::from_u64(50_000),
                DeliverableRef::new(ContentDigest::from_bytes([5; 32])),
                EvidenceRequirement::Deterministic,
                Deadline::Unspecified,
            )],
        );

        let terms = InvoiceTerms {
            network: Network::Regtest,
            payee: [2; 33],
            payment_hash: [42; 32],
            amount: Msat::from_u64(50_000),
            max_fee: Msat::from_u64(100),
            description_hash: [7; 32],
        };

        let policy = InvoicePolicy {
            network: Network::Regtest,
            max_fee: Msat::from_u64(100),
            description_hash: [7; 32],
        };

        let body = PaymentBinding {
            contract: *contract.id(),
            contract_digest: PaymentBinding::document_digest(&contract)
                .expect("valid contract document digest"),
            milestone: MilestoneId::from_u32(0),
            seller: *contract.seller(),
            amount: terms.amount,
            invoice_digest: content_digest(b"placeholder"),
            payment_hash: terms.payment_hash,
            expires_at: 2_000,
        };

        let signature: k256::schnorr::Signature = seller_sk
            .sign_prehash(&body.signing_digest().expect("valid signing digest"))
            .expect("valid signature");
        let signed_binding = SignedPaymentBinding::new(body, signature.to_bytes());

        FixedFuzzContext {
            terms,
            policy,
            contract,
            signed_binding,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let ctx = get_context();
    let now = 1_000;

    // Direct UTF-8 conversion if valid.
    if let Ok(valid_str) = std::str::from_utf8(data) {
        let _ = ValidatedInvoice::parse(valid_str, ctx.terms, now);
        let _ = ValidatedInvoice::parse_bound(
            valid_str,
            &ctx.signed_binding,
            &ctx.contract,
            ctx.policy,
            now,
        );
    }

    // Lossy UTF-8 conversion (converts invalid UTF-8 bytes to replacement characters).
    let lossy_str = String::from_utf8_lossy(data);
    let _ = ValidatedInvoice::parse(&lossy_str, ctx.terms, now);
    let _ = ValidatedInvoice::parse_bound(
        &lossy_str,
        &ctx.signed_binding,
        &ctx.contract,
        ctx.policy,
        now,
    );
});
