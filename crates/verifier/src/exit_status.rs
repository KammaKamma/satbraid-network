//! A verifier for V-1's second case: a test-suite (or any process) exit status.

use satbraid_evidence::ObjectiveSettlementProof;
use satbraid_protocol::evidence::{Deterministic, Evidence};
use satbraid_protocol::Verdict;

/// Compares an expected exit status against what was actually observed.
///
/// Mirrors [`crate::digest::verify_digest`]'s shape exactly: `actual` is `Option<i32>` because
/// "the process could not be run to completion at all, in this environment" is a real, expected
/// outcome (L-13), not an error to be unwrapped away.
///
/// # What this type does **not** establish
///
/// Per `docs/security/VERIFICATION_LIMITS.md` L-13, **no protocol-internal procedure can
/// establish that two parties ran the same environment.** This function compares two already
/// -obtained integers; it has no way to know whether `actual` came from the pinned environment a
/// caller intended, an unpinned one, or a completely different machine architecture. Presenting a
/// divergent-environment exit status here produces exactly the same `Pass`/`Fail` a genuinely
/// pinned one would. **Pinning the environment, and being honest about whether it was actually
/// pinned, is entirely the caller's responsibility** — this function only ever sees the integer
/// the caller hands it.
///
/// | `actual` | Verdict |
/// | --- | --- |
/// | `Some(code)` where `code == expected` | [`Verdict::Pass`] |
/// | `Some(code)` where `code != expected` | [`Verdict::Fail`] — not, by itself, evidence that the seller did anything wrong (I-9): a genuine defect and an environment mismatch produce the same observation |
/// | `None` | [`Verdict::Unknown`] — the process could not be run to completion at all |
#[must_use]
pub fn verify_exit_status(expected: i32, actual: Option<i32>) -> ObjectiveSettlementProof<i32> {
    let verdict = match actual {
        Some(code) if code == expected => Verdict::Pass,
        Some(_) => Verdict::Fail,
        None => Verdict::Unknown,
    };
    let observed_or_expected = actual.unwrap_or(expected);
    let evidence = Evidence::<Deterministic, _>::new(observed_or_expected);
    ObjectiveSettlementProof::new(evidence, verdict)
}

#[cfg(test)]
mod tests {
    use super::verify_exit_status;
    use satbraid_protocol::Verdict;

    #[test]
    fn a_matching_exit_status_passes() {
        let proof = verify_exit_status(0, Some(0));
        assert_eq!(proof.verdict(), Verdict::Pass);
        assert_eq!(proof.payload(), &0);
    }

    #[test]
    fn a_mismatched_exit_status_fails() {
        let proof = verify_exit_status(0, Some(1));
        assert_eq!(proof.verdict(), Verdict::Fail);
        assert_eq!(
            proof.payload(),
            &1,
            "the payload records what was actually observed, not what was expected"
        );
    }

    #[test]
    fn an_unreproducible_run_is_unknown_not_failed() {
        let proof = verify_exit_status(0, None);
        assert_eq!(proof.verdict(), Verdict::Unknown);
        assert_ne!(
            proof.verdict(),
            Verdict::Fail,
            "a process that could not be run at all must never be reported as a failure (L-14)"
        );
    }
}
