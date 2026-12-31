# ADR 0010: Evidence-class vocabulary and `ObjectiveSettlementProof`

- Status: Accepted
- Date: 2026-09-06

## Context

`docs/math/OPEN_QUESTIONS.md` C-1 records an unreconciled conflict, blocking the verification
layer (`crates/evidence`, `crates/verifier`):

- **Vocabulary A** (repository, `crates/protocol/src/evidence.rs`, commit `f45534a`): four classes
  — `Cryptographic`, `Deterministic`, `Probabilistic`, `Subjective` — type-separated with
  `SettlementGrade` implemented for the first two only.
- **Vocabulary B** (owner briefings, 2026-09-06): `ObjectiveVerification`, `ProbabilisticEvidence`,
  `SubjectiveEvaluation`, `ObjectiveSettlementProof`.

Both express invariant I-1 (no automatic economic consequence from evidence incapable of
supporting it), so neither is unsafe on its own. The conflict the open question actually names is
narrower: vocabulary B has no separate term for A's cryptographic/deterministic split, and
`ObjectiveSettlementProof` reads as a *conclusion* ("this may settle"), not a *class of evidence*
— a different kind of thing than the other three names in either list.

`docs/security/VERIFICATION_LIMITS.md` § 6 lists the same question as `OPEN` and independently
poses it the same way: "whether `ObjectiveSettlementProof` is a fifth concept — a verifier
*output* — rather than a class." Both documents point at the same resolution without committing to
it. This ADR commits to it, following `docs/math/OPEN_QUESTIONS.md` C-1's own recommendation rather
than introducing new judgment: the recommendation was already written down, just not yet adopted
as a decision a future session can rely on without re-litigating.

This ADR also closes `docs/security/VERIFICATION_LIMITS.md` L-14, which separately notes that no
`PASS`/`FAIL`/`UNKNOWN` verdict type exists anywhere in the repository yet — a gap independent of
the vocabulary conflict, but one the same implementation work needs solved to produce anything
worth calling a verifier's output.

## Decision

**1. Vocabulary A is canonical. Vocabulary B is retired as an implementation vocabulary.**
`Cryptographic`, `Deterministic`, `Probabilistic`, `Subjective` (`crates/protocol::evidence`) stay
exactly as implemented — sealed, type-separated, no conversions, `SettlementGrade` on the first
two only. `ObjectiveVerification`, `ProbabilisticEvidence` (vocabulary B's sense, not to be
confused with `crates/protocol::evidence::ProbabilisticEvidence`, the existing type alias for
`Evidence<Probabilistic, T>`) and `SubjectiveEvaluation` are retired as separate names: they
described the same three concepts vocabulary A already implements, under different words, and
`docs/security/SECURITY_INVARIANTS.md`, `ECONOMIC_SECURITY.md` and every ADR referencing evidence
classes already cite vocabulary A. Renaming working, tested code to match a briefing's wording
would be churn with no security benefit — the exact drift C-1 warned a *translation layer* between
the two vocabularies would invite, so this ADR forecloses that translation layer by declaring
there is only one vocabulary, not two that happen to agree.

**2. `ObjectiveSettlementProof<T>` is adopted as a fifth, distinct concept: the output of a
verifier, never a class of evidence.** It is not a marker type like `Cryptographic` or
`Deterministic` and does not join `EvidenceClass`'s sealed set. It is a struct, defined in
`crates/evidence` (not `crates/protocol`, since producing one is a verification-layer act, and
`crates/protocol` holds vocabulary but no policy), constructible only from:

- an `Evidence<C, T>` where `C: SettlementGrade` (so it is structurally impossible to build one
  from `Probabilistic` or `Subjective` evidence — the type system enforces I-1 here, the same
  discipline `SettlementGrade`-bounded functions already use), and
- a `Verdict` (Decision 3, below).

This directly satisfies `docs/math/OPEN_QUESTIONS.md` C-1's recommendation: "the *output of a
verifier*, constructible only from settlement-grade evidence."

**3. A `Verdict` type is added to `crates/protocol`**, closing L-14:

```rust
pub enum Verdict { Pass, Fail, Unknown }
```

Pure vocabulary — three named outcomes, no policy, no economic consequence attached to any
variant. It belongs in `crates/protocol` for the same reason `EvidenceClass`'s markers do: it is
domain vocabulary every layer above needs to agree on, and `crates/protocol` holds no I/O, no
clock and no policy, which a bare three-variant enum satisfies trivially.

**What this ADR does not decide, and states so explicitly:** L-14's actual requirement —
"`UNKNOWN` must be structurally incapable of reaching a punitive branch" — is a constraint on
whatever *consumes* a `Verdict` economically. Nothing in the kernel consumes one yet:
`crates/contracts`'s `MilestoneAccepted` still takes no evidence payload at all (its own
documented `UNRESOLVED`, unchanged by this ADR). Adding `Verdict` and `ObjectiveSettlementProof`
now, before anything branches on them, means the *first* consumer is built against a type that
already makes the distinction — rather than a punitive branch being retrofitted onto a
`bool`-shaped verdict later and having to rediscover why `UNKNOWN` needed its own arm.

## Alternatives considered

- **Implement vocabulary B's names as type aliases over vocabulary A.** Rejected: this *is* the
  translation layer C-1 warned against, just spelled as aliases instead of a function. An alias
  invites a future edit to one side to "sync" the other, exactly the drift risk C-1's Security
  impact section names.
- **Treat `ObjectiveSettlementProof` as a rename of `Cryptographic`/`Deterministic` combined.**
  Rejected: it collapses "this evidence is of a class capable of settlement" (a property of the
  evidence, known before any verification runs) with "a verifier examined this specific evidence
  and concluded X" (a property of an event that happened). The two are different in exactly the
  way `SettlementGrade` already distinguishes *capability* from *sufficiency* — see that trait's
  own docs. Merging them back together would lose that distinction for no benefit.
- **Give `Verdict` a `permits_settlement(self) -> bool` method now.** Rejected for this ADR: that
  would be a policy decision (which verdicts trigger which consequence) made before any real
  consumer exists to need it, and before `Fail` in particular has a settled meaning ("legitimately
  did not pass" versus environmental divergence dressed up as failure, `docs/security/
  VERIFICATION_LIMITS.md` L-13). Leave `Verdict` as bare vocabulary; a future task adds policy
  once a real consumer (most likely `crates/contracts`, once `MilestoneAccepted` takes evidence)
  can state what each variant should actually cause.
- **Put `Verdict` in `crates/evidence` instead of `crates/protocol`.** Considered, since that is
  where `ObjectiveSettlementProof` lives. Rejected: `Verdict` has no dependency on the evidence
  classes and is useful vocabulary even to a caller that never touches `Evidence<C, T>` — keeping
  it in `crates/protocol` alongside the other bare vocabulary (`PartyRole`, `EvidenceRequirement`)
  is the more conservative placement and matches `docs/security/VERIFICATION_LIMITS.md`'s own
  phrasing ("`crates/protocol` has no verdict type at all yet").

## Consequences

- `docs/math/OPEN_QUESTIONS.md` C-1 is marked `RESOLVED 2026-09-06`, pointing here — the same
  treatment C-3 already received in that file.
- `docs/security/VERIFICATION_LIMITS.md` § 6's C-1 bullet and L-14's `OPEN` marker are updated to
  point here.
- `docs/TASK_QUEUE.md` § Blocked on a decision drops C-1 from blocking the verification layer.
- The verification layer (`crates/evidence`, `crates/verifier`) can now be implemented against a
  settled vocabulary. This ADR does not itself implement V-1's objective verifier or populate
  `crates/verifier` — that is the next task, scoped separately.
- `crates/protocol`'s public surface grows by one enum (`Verdict`) and its re-export. This is an
  additive change; nothing existing is renamed or removed, so no other crate's code changes as a
  result of this ADR alone.
