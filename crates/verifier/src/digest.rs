//! A verifier for V-1's simplest case: comparing an expected digest against an observed one.

use satbraid_evidence::ObjectiveSettlementProof;
use satbraid_protocol::evidence::{Deterministic, Evidence};
use satbraid_protocol::{ContentDigest, Verdict};

/// Compares an expected digest against what was actually observed, producing a verdict.
///
/// This is `docs/security/VERIFICATION_LIMITS.md` V-1's canonical example: "a build digest" that
/// "can be independently recomputed and compared deterministically." The comparison itself is
/// [`Deterministic`] evidence — any party can redo it and get the same answer — which is exactly
/// the class [`ObjectiveSettlementProof::new`] requires.
///
/// `actual` is `Option` because "could not be reproduced at all" is a real outcome this crate must
/// represent, not an error condition to be unwrapped away (L-13: environmental divergence is
/// expected, not exceptional). Passing `None` for `actual` — rather than, say, requiring the
/// caller to invent a placeholder digest — is what keeps [`Verdict::Unknown`] reachable at all.
///
/// | `actual` | Verdict |
/// | --- | --- |
/// | `Some(d)` where `d == expected` | [`Verdict::Pass`] |
/// | `Some(d)` where `d != expected` | [`Verdict::Fail`] — not, by itself, evidence of misconduct; see [`Verdict::Fail`]'s own docs |
/// | `None` | [`Verdict::Unknown`] — could not be reproduced, never treated as [`Verdict::Fail`] (L-14) |
#[must_use]
pub fn verify_digest(
    expected: ContentDigest,
    actual: Option<ContentDigest>,
) -> ObjectiveSettlementProof<ContentDigest> {
    let verdict = match actual {
        Some(observed) if observed == expected => Verdict::Pass,
        Some(_) => Verdict::Fail,
        None => Verdict::Unknown,
    };
    // The comparison result is the payload: whatever was actually observed if anything, or the
    // expected value as the only digest known to this call if nothing was observed. Either way,
    // the caller reads the verdict, not the payload, to learn the outcome.
    let observed_or_expected = actual.unwrap_or(expected);
    let evidence = Evidence::<Deterministic, _>::new(observed_or_expected);
    ObjectiveSettlementProof::new(evidence, verdict)
}

#[cfg(test)]
mod tests {
    use super::verify_digest;
    use satbraid_protocol::{ContentDigest, Verdict};

    fn digest(fill: u8) -> ContentDigest {
        ContentDigest::from_bytes([fill; 32])
    }

    #[test]
    fn a_matching_digest_passes() {
        let proof = verify_digest(digest(1), Some(digest(1)));
        assert_eq!(proof.verdict(), Verdict::Pass);
        assert_eq!(proof.payload(), &digest(1));
    }

    #[test]
    fn a_mismatched_digest_fails() {
        let proof = verify_digest(digest(1), Some(digest(2)));
        assert_eq!(proof.verdict(), Verdict::Fail);
        assert_eq!(
            proof.payload(),
            &digest(2),
            "the payload records what was actually observed, not what was expected"
        );
    }

    #[test]
    fn an_unreproducible_digest_is_unknown_not_failed() {
        let proof = verify_digest(digest(1), None);
        assert_eq!(proof.verdict(), Verdict::Unknown);
        assert_ne!(
            proof.verdict(),
            Verdict::Fail,
            "an unreproducible check must never be reported as a failure (L-14)"
        );
    }
}
