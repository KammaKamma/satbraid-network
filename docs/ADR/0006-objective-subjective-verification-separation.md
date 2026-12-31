# ADR 0006: Objective/subjective verification separation

- Status: Accepted
- Date: 2026-09-06

## Context

Invariant I-1 forbids an automatic economic consequence resting on evidence incapable of supporting
it. The failure mode is specific: a subjective judgment — an LLM verdict, a quality score — flows
through the system and arrives at settlement looking like proof.

The supporting mathematics is unambiguous. If two worlds are observationally equivalent, no
mechanism, deterministic or randomized, can punish one without exposing the other
(`docs/math/CORE_RESULTS.md` R-3), and deterrence and coercion move together in proportion to
distinguishability (R-2). Automatic slashing on subjective evidence is already recorded as rejected
(`docs/security/REJECTED_MECHANISMS.md` R-6).

A runtime flag saying "this evidence is subjective" is not sufficient: flags get lost, defaulted,
and deliberately flipped by adversarial input.

## Decision

Evidence classes are separated **at the type level**, making the bad state unrepresentable rather
than checked for.

1. Four classes carried as a **type parameter**: `Cryptographic`, `Deterministic`, `Probabilistic`,
   `Subjective`. Markers are uninhabited; the trait is sealed, so no downstream crate can add a
   class or claim settlement grade.
2. **`SettlementGrade` is implemented for the objective two only.** A function that may trigger an
   economic consequence bounds its class parameter on it. Passing subjective evidence does not
   compile.
3. **No conversion exists in any direction** — no `From`, `Into`, `as`, upgrade, promote, or
   trusted-judge escape. Re-classification, if ever legitimate, means constructing new evidence
   from a new source, never relabelling an existing value.
4. Extracting the payload is permitted in every class: the payload alone carries no claim about its
   provenance. What must not exist is a path that keeps the claim and swaps the class.
5. **An LLM judgment is at best probabilistic evidence** (I-8) and must never be describable as
   objectively correct.

Implemented in `crates/protocol/src/evidence.rs` (task T1).

## Alternatives considered

- **Runtime enum tag.** Simple and inspectable. Rejected: a tag can be set wrongly, defaulted, or
  chosen by adversarial input, and nothing prevents a settlement function from accepting a value
  with the wrong tag.
- **A trait with an `is_objective()` method.** Rejected for the same reason — it moves the check to
  runtime and to the caller's diligence.
- **A single `Evidence` type with a confidence score.** Rejected: it invites a threshold, and a
  threshold on subjective evidence is exactly the rejected mechanism R-6.

## Consequences

- Encodes I-1, I-6, I-7, I-8.
- **The guarantee rests on the absence of impls, so no test detects a regression.** Verified by
  hand on 2026-09-06: a settlement-grade call with subjective evidence fails with `E0277`, and
  `.into()` to a cryptographic proof fails on a missing `From` impl. A `trybuild` compile-fail case
  is the standing check and does not exist yet — testable invariants T-15 through T-17.
  **Re-verify by hand whenever that module changes.**
- **Unresolved vocabulary conflict.** The owner briefings name `ObjectiveVerification`,
  `ProbabilisticEvidence`, `SubjectiveEvaluation` and `ObjectiveSettlementProof`, which do not map
  one-to-one onto the four implemented classes. The likely reading is that
  `ObjectiveSettlementProof` is a distinct fifth concept — a verifier *output*, constructible only
  from settlement-grade evidence — but this is **not decided**. See `docs/math/OPEN_QUESTIONS.md`
  C-1. Do not add a translation layer between the vocabularies before it is resolved; such a layer
  is exactly where the forbidden upgrade path would appear.
- The classes say nothing about whether a specific piece of evidence is *true*. `SettlementGrade`
  means the class is capable in principle; whether the evidence is sound is the verifier's problem,
  bounded by `docs/security/VERIFICATION_LIMITS.md`.
