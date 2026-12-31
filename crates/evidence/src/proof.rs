//! `ObjectiveSettlementProof`: the output of a verifier, per ADR-0010.

use satbraid_protocol::evidence::{Evidence, SettlementGrade};
use satbraid_protocol::Verdict;

/// A verifier's conclusion about a specific piece of settlement-grade evidence.
///
/// Per `docs/ADR/0010-evidence-vocabulary-and-objective-settlement-proof.md`, this is a **fifth
/// concept**, distinct from the four [`satbraid_protocol::evidence::EvidenceClass`]es — it is not
/// a class of evidence, it is what a verifier concludes *about* evidence of a class strong enough
/// to support a conclusion at all.
///
/// # Why the constructor is structural, not conventional
///
/// [`ObjectiveSettlementProof::new`] takes an `Evidence<C, T>` bounded by
/// [`SettlementGrade`](satbraid_protocol::evidence::SettlementGrade). That bound is checked at
/// compile time, so this does not compile:
///
/// ```compile_fail
/// use satbraid_evidence::ObjectiveSettlementProof;
/// use satbraid_protocol::evidence::{Probabilistic, Evidence};
/// use satbraid_protocol::Verdict;
///
/// let weak = Evidence::<Probabilistic, _>::new(0.9_f64);
/// let proof = ObjectiveSettlementProof::new(weak, Verdict::Pass); // E0277: Probabilistic: SettlementGrade is not satisfied
/// ```
///
/// and neither does the `Subjective` equivalent, for the same reason. There is no runtime check to
/// bypass, because there is no runtime distinction being enforced — the class lives in the type,
/// same as everywhere else in `satbraid_protocol::evidence`.
///
/// # What this type does not assert
///
/// Constructing one still does not prove the verdict is *correct* — nothing here re-runs the
/// verification. It asserts only that whoever built this value had, at the point of construction,
/// a class of evidence capable in principle of supporting a settlement decision and a stated
/// verdict about it. As with [`Evidence::new`] itself, trusting *who* constructed a value is a
/// provenance discipline this type does not enforce — construct it at the point where the
/// verification actually happened, the same rule `Evidence::new`'s own docs state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectiveSettlementProof<T> {
    verdict: Verdict,
    evidence_class_name: &'static str,
    payload: T,
}

impl<T> ObjectiveSettlementProof<T> {
    /// Builds a proof from settlement-grade evidence and a verdict about it.
    pub fn new<C: SettlementGrade>(evidence: Evidence<C, T>, verdict: Verdict) -> Self {
        let evidence_class_name = Evidence::<C, T>::class_name();
        Self {
            verdict,
            evidence_class_name,
            payload: evidence.into_payload(),
        }
    }

    /// The verifier's conclusion.
    #[must_use]
    pub const fn verdict(&self) -> Verdict {
        self.verdict
    }

    /// The underlying evidence payload.
    #[must_use]
    pub const fn payload(&self) -> &T {
        &self.payload
    }

    /// The name of the evidence class this proof was built from, for diagnostics — the same
    /// convention `Evidence::class_name` uses.
    #[must_use]
    pub const fn evidence_class_name(&self) -> &'static str {
        self.evidence_class_name
    }
}

#[cfg(test)]
mod tests {
    use super::ObjectiveSettlementProof;
    use satbraid_protocol::evidence::{Deterministic, Evidence};
    use satbraid_protocol::Verdict;

    #[test]
    fn a_proof_reports_the_verdict_and_payload_it_was_built_from() {
        let evidence = Evidence::<Deterministic, _>::new("digest matched");
        let proof = ObjectiveSettlementProof::new(evidence, Verdict::Pass);

        assert_eq!(proof.verdict(), Verdict::Pass);
        assert_eq!(proof.payload(), &"digest matched");
        assert_eq!(proof.evidence_class_name(), "deterministic");
    }

    #[test]
    fn a_fail_verdict_is_carried_through_unchanged() {
        let evidence = Evidence::<Deterministic, _>::new(42_u8);
        let proof = ObjectiveSettlementProof::new(evidence, Verdict::Fail);
        assert_eq!(proof.verdict(), Verdict::Fail);
    }

    // Not expressible, by design — see the type docs' `compile_fail` example for the doctest form:
    //
    //   let weak = Evidence::<Probabilistic, _>::new(0.9_f64);
    //   ObjectiveSettlementProof::new(weak, Verdict::Pass); // E0277: SettlementGrade not satisfied
    //
    // Checked by hand on 2026-09-06, the same discipline `crates/protocol::evidence` uses for its
    // own class-separation guarantee: no `trybuild` dependency exists in this workspace yet.
}
