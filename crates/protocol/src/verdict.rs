//! `Verdict`: the three outcomes a verifier may report.
//!
//! Per `docs/security/VERIFICATION_LIMITS.md` L-14 and `docs/ADR/0010-evidence-vocabulary-and-
//! objective-settlement-proof.md`: a check that diverges, runs away, or fails to reproduce in a
//! foreign environment is a **third outcome**, not a `FAIL`. Collapsing "could not be checked"
//! into "failed" hands whoever controls the execution environment a free instrument against
//! honest counterparties (L-13, L-14) — a deterministic-per-machine divergence would otherwise be
//! replicable by third parties and look exactly like a fraud proof.

/// The outcome of an attempt to verify something.
///
/// Bare vocabulary — three named outcomes, no policy, no I/O. Naming a verdict here asserts
/// nothing about what should happen as a result: **no variant implies fault, and no variant by
/// itself triggers any economic consequence.** What consequence, if any, follows from `Fail` or
/// `Unknown` is a decision for whichever layer first consumes a `Verdict` economically — not yet
/// decided anywhere in this workspace (`docs/ADR/0010-...md`'s own Alternatives Considered
/// section declines to add a `permits_settlement()`-style method here, deliberately).
///
/// Exhaustively three variants, not `#[non_exhaustive]`: this is meant to be a closed vocabulary a
/// caller can match on exhaustively, the same way a coin has two sides — adding a fourth outcome
/// later would be a new concept (e.g. "partially verified"), not an extension of this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// The check succeeded: the observed outcome matched what was expected.
    Pass,
    /// The check ran to completion and the observed outcome did not match what was expected.
    ///
    /// Not, by itself, proof of misconduct (I-9, `docs/security/REJECTED_MECHANISMS.md` R-7). A
    /// legitimate objective mismatch (a build digest that genuinely differs, a signature that
    /// genuinely does not verify) and an environmentally-diverged non-reproduction are different
    /// situations — see [`Verdict::Unknown`] for the latter.
    Fail,
    /// The check could not be completed at all — it diverged, timed out, or could not be
    /// reproduced in the environment available to the verifier.
    ///
    /// This is **not** a weaker form of [`Verdict::Fail`]. Per L-14, a deterministic-per-machine
    /// divergence that gets treated as `Fail` is replicable by any third party running the same
    /// environment, which would let whoever controls that environment manufacture what looks like
    /// a fraud proof at zero cost. Whatever consumes a `Verdict` economically must keep this
    /// variant structurally incapable of reaching the same consequence `Fail` reaches.
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::Verdict;

    #[test]
    fn the_three_variants_are_distinct() {
        assert_ne!(Verdict::Pass, Verdict::Fail);
        assert_ne!(Verdict::Fail, Verdict::Unknown);
        assert_ne!(Verdict::Pass, Verdict::Unknown);
    }

    #[test]
    fn verdict_is_exhaustively_matchable() {
        // Documentation-as-test: this only compiles if `Verdict` stays a closed, three-variant
        // enum. Adding a variant without updating this match is a compile error, not a silent gap.
        fn describe(verdict: Verdict) -> &'static str {
            match verdict {
                Verdict::Pass => "pass",
                Verdict::Fail => "fail",
                Verdict::Unknown => "unknown",
            }
        }
        assert_eq!(describe(Verdict::Pass), "pass");
        assert_eq!(describe(Verdict::Fail), "fail");
        assert_eq!(describe(Verdict::Unknown), "unknown");
    }
}
