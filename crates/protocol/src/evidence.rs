//! Evidence classes, separated at the type level.
//!
//! Invariant I-1 says no automatic economic consequence may be triggered by evidence incapable of
//! supporting it. I-6 and I-7 say the four classes stay distinct and that a subjective judgment
//! must never be *representable* as an objective settlement proof.
//!
//! This module implements that as a type parameter rather than a runtime tag. [`Evidence<C, T>`]
//! carries its class `C` in the type, so `Evidence<Subjective, T>` and
//! `Evidence<Cryptographic, T>` are different types that no amount of runtime handling can
//! interchange.
//!
//! # The four classes
//!
//! | Class | What it can establish |
//! | --- | --- |
//! | [`Cryptographic`] | a fact that follows from cryptography — a signature, a preimage |
//! | [`Deterministic`] | a fact any party can independently reproduce and get the same answer |
//! | [`Probabilistic`] | evidence that shifts belief; it does not settle anything |
//! | [`Subjective`] | an opinion, including any LLM judgment (I-8) |
//!
//! # Why there are no conversions
//!
//! There is deliberately no `From`, `Into`, `as_`, `upgrade`, `promote` or trusted-judge escape
//! that turns a weaker class into a stronger one. Adding one would defeat the entire module: the
//! separation is only worth anything while it cannot be crossed. Re-classification, if it is ever
//! legitimate, means constructing new evidence from a new source — not relabelling the old value.
//!
//! Note the asymmetry: [`Evidence::into_payload`] gets the content back out of any class, which is
//! fine, because the payload alone carries no claim. What must never exist is a path that keeps
//! the claim and swaps the class.
//!
//! # Settlement grade
//!
//! [`SettlementGrade`] is implemented for [`Cryptographic`] and [`Deterministic`] only. A function
//! that may trigger an economic consequence bounds its class parameter on it:
//!
//! ```
//! use satbraid_protocol::evidence::{Deterministic, Evidence, SettlementGrade};
//!
//! fn settle<C: SettlementGrade>(proof: &Evidence<C, &str>) -> usize {
//!     proof.payload().len()
//! }
//!
//! let reproducible = Evidence::<Deterministic, _>::new("build output digest matches");
//! assert_eq!(settle(&reproducible), 27);
//! ```
//!
//! Passing an `Evidence<Subjective, _>` or `Evidence<Probabilistic, _>` to that function does not
//! compile, because neither marker implements the trait.
//!
//! # The negative guarantee is enforced, not just asserted
//!
//! This module's whole purpose is a guarantee about code that must **not** compile
//! (`CLAUDE.md`: "Subjective or probabilistic evidence must never widen into an objective
//! settlement proof — enforce this with distinct types, not comments"). A guarantee that rests on
//! the *absence* of an impl is invisible to an ordinary test: nothing fails if someone adds
//! `impl SettlementGrade for Subjective`.
//!
//! The `compile_fail` doctests below are that standing check. They need no new dependency —
//! `cargo test` runs them, and each fails the build if the corresponding hole is ever opened.
//! (The same idiom guards the unsigned-event API in `satbraid_core::Kernel::apply_event`.)
//!
//! Doctests compile as *downstream* crates, which is what makes the sealing cases meaningful:
//! they test what an external crate can do, not what this module can do to itself.
//!
//! A subjective judgment cannot reach a settlement-grade function:
//!
//! ```compile_fail
//! use satbraid_protocol::evidence::{Evidence, SettlementGrade, SubjectiveJudgment};
//!
//! fn settle<C: SettlementGrade>(proof: &Evidence<C, &str>) -> usize {
//!     proof.payload().len()
//! }
//!
//! let opinion: SubjectiveJudgment<&str> = SubjectiveJudgment::new("looks fine to me");
//! let _ = settle(&opinion);
//! ```
//!
//! Neither can probabilistic evidence:
//!
//! ```compile_fail
//! use satbraid_protocol::evidence::{Evidence, ProbabilisticEvidence, SettlementGrade};
//!
//! fn settle<C: SettlementGrade>(proof: &Evidence<C, &str>) -> usize {
//!     proof.payload().len()
//! }
//!
//! let score: ProbabilisticEvidence<&str> = ProbabilisticEvidence::new("classifier says 0.97");
//! let _ = settle(&score);
//! ```
//!
//! There is no cross-class conversion that would launder a weak class into a strong one:
//!
//! ```compile_fail
//! use satbraid_protocol::evidence::{CryptographicProof, SubjectiveJudgment};
//!
//! let opinion: SubjectiveJudgment<&str> = SubjectiveJudgment::new("looks fine to me");
//! let _laundered: CryptographicProof<&str> = opinion.into();
//! ```
//!
//! A downstream crate cannot declare its own class settlement-grade (the trait is sealed):
//!
//! ```compile_fail
//! use satbraid_protocol::evidence::{SettlementGrade, Subjective};
//!
//! impl SettlementGrade for Subjective {}
//! ```
//!
//! Nor invent a fifth class and call it settlement-grade:
//!
//! ```compile_fail
//! use satbraid_protocol::evidence::{EvidenceClass, SettlementGrade};
//!
//! struct MyOwnClass;
//! impl EvidenceClass for MyOwnClass {
//!     const NAME: &'static str = "mine";
//!     const CLASS_CODE: u64 = 99;
//! }
//! impl SettlementGrade for MyOwnClass {}
//! ```
//!
//! Historical note: this was previously marked UNRESOLVED, checked by hand on 2026-09-06, with
//! `trybuild` named as the fix. `trybuild` turned out to be unnecessary — `compile_fail` doctests
//! give the same standing check with no dependency added, which is why the note is gone rather
//! than still deferred.

use core::fmt;
use core::marker::PhantomData;

mod sealed {
    /// Prevents downstream crates from adding evidence classes or claiming settlement grade.
    pub trait Sealed {}
}

/// A class of evidence.
///
/// Sealed: the set of classes is fixed here. A downstream crate must not be able to invent a fifth
/// class, and above all must not be able to declare its own class settlement-grade.
pub trait EvidenceClass: sealed::Sealed {
    /// Human-readable class name, for diagnostics.
    const NAME: &'static str;
    /// Numeric class code, for canonical serialization.
    const CLASS_CODE: u64;
}

/// Evidence whose force comes from cryptography: a signature, a hash preimage, a proof.
///
/// Uninhabited: it exists only as a type-level marker and can never be constructed as a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cryptographic {}

/// A fact that any party can independently reproduce, deterministically, and get the same answer.
///
/// Uninhabited; a marker only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Deterministic {}

/// Evidence that shifts belief without establishing anything: sampling, heuristics, statistics.
///
/// Uninhabited; a marker only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Probabilistic {}

/// An opinion or interpretation. Every LLM judgment is at best this, and usually this (I-8).
///
/// Uninhabited; a marker only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Subjective {}

impl sealed::Sealed for Cryptographic {}
impl sealed::Sealed for Deterministic {}
impl sealed::Sealed for Probabilistic {}
impl sealed::Sealed for Subjective {}

impl EvidenceClass for Cryptographic {
    const NAME: &'static str = "cryptographic";
    const CLASS_CODE: u64 = 0;
}
impl EvidenceClass for Deterministic {
    const NAME: &'static str = "deterministic";
    const CLASS_CODE: u64 = 1;
}
impl EvidenceClass for Probabilistic {
    const NAME: &'static str = "probabilistic";
    const CLASS_CODE: u64 = 2;
}
impl EvidenceClass for Subjective {
    const NAME: &'static str = "subjective";
    const CLASS_CODE: u64 = 3;
}

/// Marks the classes strong enough to justify an automatic economic consequence.
///
/// Implemented for [`Cryptographic`] and [`Deterministic`] only, and sealed so that no other crate
/// can extend it. This trait is the type-level statement of invariant I-1.
///
/// Note what it does *not* say: that such evidence is true, that the party supplying it is honest,
/// or that a deterministic computation was run on the inputs it claims. It says only that this
/// class of evidence is, in principle, capable of supporting a consequence. Whether a specific
/// piece of evidence actually does is the verifier's problem, not the type system's.
pub trait SettlementGrade: EvidenceClass {}

impl SettlementGrade for Cryptographic {}
impl SettlementGrade for Deterministic {}

/// A payload together with the class of evidence it constitutes.
///
/// The class lives in the type parameter and has no runtime representation, so it costs nothing
/// and cannot be altered by any value-level operation.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Evidence<C: EvidenceClass, T> {
    payload: T,
    class: PhantomData<C>,
}

impl<C: EvidenceClass, T> Evidence<C, T> {
    /// Classifies a payload.
    ///
    /// The caller asserts the class; nothing here checks it. Construct evidence at the point where
    /// the source is known — the code that verified a signature builds the [`Cryptographic`]
    /// value, the code that received a model verdict builds the [`Subjective`] one. Once built,
    /// the class travels with the value and cannot drift.
    pub const fn new(payload: T) -> Self {
        Self {
            payload,
            class: PhantomData,
        }
    }

    /// Borrows the payload.
    pub const fn payload(&self) -> &T {
        &self.payload
    }

    /// Consumes the evidence and returns the payload.
    ///
    /// Safe to offer in every class: the payload on its own carries no claim about how it was
    /// established. What is deliberately absent is the reverse — a way to keep the claim while
    /// changing the class.
    pub fn into_payload(self) -> T {
        self.payload
    }

    /// The class name, for diagnostics and logs.
    #[must_use]
    pub const fn class_name() -> &'static str {
        C::NAME
    }

    /// The numeric class code, for canonical serialization.
    #[must_use]
    pub const fn class_code() -> u64 {
        C::CLASS_CODE
    }
}

impl<C: EvidenceClass, T: fmt::Debug> fmt::Debug for Evidence<C, T> {
    /// Always names the class, so evidence cannot be mistaken for a stronger kind in a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Evidence")
            .field("class", &C::NAME)
            .field("payload", &self.payload)
            .finish()
    }
}

/// Cryptographically established evidence.
pub type CryptographicProof<T> = Evidence<Cryptographic, T>;
/// Independently reproducible evidence.
pub type DeterministicFact<T> = Evidence<Deterministic, T>;
/// Belief-shifting evidence that settles nothing.
pub type ProbabilisticEvidence<T> = Evidence<Probabilistic, T>;
/// An opinion, including any model verdict.
pub type SubjectiveJudgment<T> = Evidence<Subjective, T>;

#[cfg(test)]
mod tests {
    use super::{
        Cryptographic, CryptographicProof, Deterministic, Evidence, EvidenceClass,
        ProbabilisticEvidence, SettlementGrade, Subjective, SubjectiveJudgment,
    };

    /// Stands in for real settlement logic: it accepts settlement-grade classes and nothing else.
    fn settle<C: SettlementGrade, T>(evidence: &Evidence<C, T>) -> &T {
        evidence.payload()
    }

    /// Accepts any class, because reading evidence is always allowed.
    fn observe<C: EvidenceClass, T>(evidence: &Evidence<C, T>) -> &'static str {
        let _ = evidence;
        C::NAME
    }

    #[test]
    fn settlement_grade_classes_reach_settlement() {
        let signature = CryptographicProof::new("valid signature over the contract");
        let rebuild = Evidence::<Deterministic, _>::new("digest reproduced from inputs");

        assert_eq!(settle(&signature), &"valid signature over the contract");
        assert_eq!(settle(&rebuild), &"digest reproduced from inputs");
    }

    #[test]
    fn weak_classes_can_still_be_observed() {
        // Weak evidence is not useless, it is simply not settlement input.
        let hunch = ProbabilisticEvidence::new(0.87_f64);
        let verdict = SubjectiveJudgment::new("the prose reads well");

        assert_eq!(observe(&hunch), "probabilistic");
        assert_eq!(observe(&verdict), "subjective");
    }

    #[test]
    fn class_travels_in_the_type_not_the_value() {
        assert_eq!(Evidence::<Cryptographic, u8>::class_name(), "cryptographic");
        assert_eq!(Evidence::<Subjective, u8>::class_name(), "subjective");

        // Same payload, same bytes, different types. Only the type distinguishes them, which is
        // the entire point: there is no runtime field an adversary could flip.
        let judged = SubjectiveJudgment::new(1_u8);
        let proven = CryptographicProof::new(1_u8);
        assert_eq!(judged.payload(), proven.payload());
    }

    #[test]
    fn debug_output_names_the_class() {
        // A log line must never let subjective evidence look like proof.
        let verdict = SubjectiveJudgment::new(42_u8);
        let rendered = format!("{verdict:?}");
        assert!(rendered.contains("subjective"), "got: {rendered}");
    }

    #[test]
    fn payload_extraction_drops_the_claim() {
        // Getting the payload out is fine; it carries no assertion about its own provenance.
        let verdict = SubjectiveJudgment::new(vec![1_u8, 2, 3]);
        assert_eq!(verdict.into_payload(), vec![1, 2, 3]);
    }

    // Not expressible, by design — each of these fails to compile:
    //
    //   settle(&SubjectiveJudgment::new("looks fine to me"));
    //   settle(&ProbabilisticEvidence::new(0.99_f64));
    //   let laundered: CryptographicProof<_> = SubjectiveJudgment::new(1_u8).into();
    //   impl SettlementGrade for Subjective {}   // sealed, and not ours to implement
    //
    // See the module docs: argued from the absence of impls, not demonstrated by a compile-fail
    // test.
}
