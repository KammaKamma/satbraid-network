//! A verifier for V-1's third case: verifying a BIP-340 Schnorr signature.

use satbraid_evidence::ObjectiveSettlementProof;
use satbraid_protocol::encoding::signature::verify_schnorr;
use satbraid_protocol::evidence::{Cryptographic, Evidence};
use satbraid_protocol::{AgentId, Verdict};

/// Verifies a Schnorr signature against an expected [`AgentId`] and message.
///
/// This is `docs/security/VERIFICATION_LIMITS.md` V-1's third example: "a signature check" that
/// provides settlement-grade evidence. The verification itself produces [`Cryptographic`]
/// evidence — any party can verify the Schnorr signature using the public key — which is
/// a class [`ObjectiveSettlementProof::new`] accepts.
///
/// `actual` is `Option` because "no signature was supplied or available" is a real outcome this
/// crate must represent, not an error condition to be unwrapped away (L-14). Passing `None` for
/// `actual` — rather than, say, requiring the caller to invent a dummy signature — is what keeps
/// [`Verdict::Unknown`] reachable at all.
///
/// # What this type does **not** establish
///
/// As noted in `crates/protocol/src/encoding/signature.rs`, a signature check proves that the
/// holder of the private key corresponding to `agent` signed `message`. It does **not** by itself
/// establish identity binding, key rotation history, or that the message contents are true or
/// agreed upon.
///
/// # Why a malformed key or signature is `Unknown`, not `Fail`
///
/// [`Verdict::Fail`] is defined as "the check **ran to completion** and the observed outcome did
/// not match"; [`Verdict::Unknown`] as "the check could not be completed **at all**". A malformed
/// public key or signature encoding is the second case — [`verify_schnorr`] never got as far as
/// comparing anything, which is exactly the distinction that function's own docs preserve
/// ("a malformed input is a different situation from a well-formed-but-wrong signature").
///
/// This matters beyond tidiness. An [`AgentId`] is 32 adversary-supplied wire bytes (I-5), so if
/// a structurally impossible key produced [`Verdict::Fail`], anyone able to influence the claimed
/// signer bytes could manufacture a fraud-shaped verdict at zero cost — precisely the failure
/// [`Verdict::Unknown`]'s own documentation names under L-14.
///
/// | `actual` | Verdict |
/// | --- | --- |
/// | `Some(sig)` where [`verify_schnorr`] returns `Ok(true)` | [`Verdict::Pass`] |
/// | `Some(sig)` where [`verify_schnorr`] returns `Ok(false)` | [`Verdict::Fail`] — the check ran and the signature genuinely did not verify |
/// | `Some(sig)` where [`verify_schnorr`] returns `Err(_)` | [`Verdict::Unknown`] — malformed key or signature encoding, so nothing could be checked (L-14) |
/// | `None` | [`Verdict::Unknown`] — no signature supplied, never treated as [`Verdict::Fail`] (L-14) |
#[must_use]
pub fn verify_signature(
    agent: &AgentId,
    message: &[u8; 32],
    actual: Option<&[u8; 64]>,
) -> ObjectiveSettlementProof<[u8; 64]> {
    let (verdict, payload) = match actual {
        Some(sig) => match verify_schnorr(agent, message, sig) {
            Ok(true) => (Verdict::Pass, *sig),
            Ok(false) => (Verdict::Fail, *sig),
            // Not `Fail`: nothing was compared, so there is no outcome to have mismatched.
            Err(_) => (Verdict::Unknown, *sig),
        },
        None => (Verdict::Unknown, [0_u8; 64]),
    };
    let evidence = Evidence::<Cryptographic, _>::new(payload);
    ObjectiveSettlementProof::new(evidence, verdict)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::verify_signature;
    use satbraid_protocol::{AgentId, Verdict};

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| {
                let end = i.checked_add(2).unwrap_or(i);
                u8::from_str_radix(&s[i..end], 16).unwrap_or(0)
            })
            .collect()
    }

    fn array32(hex: &str) -> [u8; 32] {
        <[u8; 32]>::try_from(from_hex(hex).as_slice()).unwrap()
    }

    fn array64(hex: &str) -> [u8; 64] {
        <[u8; 64]>::try_from(from_hex(hex).as_slice()).unwrap()
    }

    #[test]
    fn a_malformed_public_key_is_unknown_not_a_manufactured_fail() {
        // An AgentId is 32 adversary-supplied wire bytes (I-5). All-zero is not a valid BIP-340
        // x-only point, so verify_schnorr cannot evaluate at all and returns Err.
        let malformed = AgentId::from_bytes([0_u8; 32]);
        let proof = verify_signature(&malformed, &[0_u8; 32], Some(&[0_u8; 64]));
        assert_eq!(
            proof.verdict(),
            Verdict::Unknown,
            "a check that could never run reported {:?}, manufacturing a fraud-shaped verdict              at zero cost (L-14)",
            proof.verdict()
        );
    }

    #[test]
    fn a_malformed_signature_encoding_is_also_unknown() {
        // A structurally valid key, but signature bytes that are not a valid BIP-340 encoding:
        // again nothing can be compared, so there is no outcome to have mismatched.
        let key = AgentId::from_bytes(array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        let proof = verify_signature(&key, &[0_u8; 32], Some(&[0xff_u8; 64]));
        assert_eq!(proof.verdict(), Verdict::Unknown);
    }

    #[test]
    fn a_wellformed_but_wrong_signature_is_still_fail() {
        // The distinction must cut only where it should: a check that genuinely ran and did not
        // match is still Fail, not softened to Unknown.
        let key = AgentId::from_bytes(array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        // A well-formed BIP-340 signature encoding that simply is not valid for this message.
        let mut wrong = [0_u8; 64];
        wrong[..32].copy_from_slice(&array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        wrong[32..].copy_from_slice(&array32(
            "0000000000000000000000000000000000000000000000000000000000000001",
        ));
        let proof = verify_signature(&key, &[0x01_u8; 32], Some(&wrong));
        assert_eq!(proof.verdict(), Verdict::Fail);
    }

    #[test]
    fn a_valid_signature_passes() {
        let pubkey = AgentId::from_bytes(array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        let message = array32("0000000000000000000000000000000000000000000000000000000000000000");
        let signature = array64(
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821\
             525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        );

        let proof = verify_signature(&pubkey, &message, Some(&signature));
        assert_eq!(proof.verdict(), Verdict::Pass);
        assert_eq!(proof.payload(), &signature);
        assert_eq!(proof.evidence_class_name(), "cryptographic");
    }

    #[test]
    fn an_invalid_signature_fails() {
        let pubkey = AgentId::from_bytes(array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        let message = array32("0000000000000000000000000000000000000000000000000000000000000000");
        let mut wrong_signature = array64(
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821\
             525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        );
        wrong_signature[0] ^= 0x01;

        let proof = verify_signature(&pubkey, &message, Some(&wrong_signature));
        assert_eq!(proof.verdict(), Verdict::Fail);
        assert_eq!(
            proof.payload(),
            &wrong_signature,
            "the payload records what was actually observed, not what was expected"
        );
    }

    #[test]
    fn a_missing_signature_is_unknown_not_failed() {
        let pubkey = AgentId::from_bytes(array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        let message = array32("0000000000000000000000000000000000000000000000000000000000000000");

        let proof = verify_signature(&pubkey, &message, None);
        assert_eq!(proof.verdict(), Verdict::Unknown);
        assert_ne!(
            proof.verdict(),
            Verdict::Fail,
            "a missing signature must never be reported as a failure (L-14)"
        );
    }

    #[test]
    fn a_malformed_public_key_or_signature_is_refused_without_panic() {
        // This test previously asserted `Verdict::Fail` here. That assertion encoded the bug the
        // surrounding docs now describe: a structurally impossible key means the check never ran,
        // so `Unknown` is the verdict `Verdict`'s own definitions call for. The property the test
        // was really guarding — adversarial bytes are a typed refusal, never a panic (I-5) — is
        // unchanged and still asserted by reaching the assertion at all.
        let bogus_key = AgentId::from_bytes([0xff; 32]);
        let message = [0_u8; 32];
        let bogus_signature = [0xff_u8; 64];

        let proof = verify_signature(&bogus_key, &message, Some(&bogus_signature));
        assert_eq!(proof.verdict(), Verdict::Unknown);
    }
}
