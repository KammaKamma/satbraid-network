# Verification limits

What verification can and cannot establish, and the rules that follow for `crates/verifier` and
`crates/evidence`.

Derivations are in `../math/`; this file states the operational consequences. Provenance and status
vocabulary: `../math/CORE_RESULTS.md` header.

---

## 1. What a verifier is

A verifier is an **observation channel**, not a truth oracle. Its security parameter is the
composite, adversarially-robust distinguishability between the world families it is meant to
separate — not its accuracy on a benchmark, not its agreement rate, and not the number of agents
running it.

The quantity that matters:

```
δ_comp*  =  robust composite distinguishability
         =  inf over adversarial transformations, over mixtures of the world families
```

combining `δ_comp` (`../math/COMPOSITE_HYPOTHESES.md` R-16) with `δ_*`
(`../math/CORE_RESULTS.md` R-5). Everything below follows from that being the right number.

## 2. Hard limits

### L-1 · Indistinguishable worlds cannot be settled apart

If the observation distributions coincide, no settlement rule — deterministic or randomized — can
punish one world without equally exposing the other (R-3).

> Randomness trades errors. Randomness does not create missing information.

### L-2 · Deterrence and coercion move together

`X ≥ D - B·δ` (R-2). Any mechanism deterring Seller cheating by `D` exposes an honest Seller to at
least `D - Bδ` of extortion risk. **A verifier cannot be aimed at only the guilty.**

### L-3 · Capital does not substitute for evidence

`D_S + D_B ≤ (B_S + B_B)·δ` (R-1). Bonds scale the magnitude settlement can move; they do not
change `δ`. Raising bonds to compensate for weak verification taxes honest participants at `p_H·B`
and diverges as `(p_C - p_H) → 0` (R-4).

### L-4 · Pairwise distinguishability is not sufficient

The convex-hull trap (R-15): every pairwise TV distance can be positive while `δ_comp = 0`. **Any
verification claim quoting a pairwise `δ` is incomplete.**

### L-5 · The world families are open

"Worked", "not worked", "Seller fault", "Buyer fault" are families, and the enumerations are
incomplete (R-17, R-18). Notably the `(1,1)` both-parties-malicious world exists and two-world
models omit it.

### L-6 · More observers is not more evidence

`n_eff = n / (1 + (n-1)ρ)` saturates at `1/ρ` (R-6). This holds even for genuinely distinct actors,
because correlation comes from shared evidence and shared model families — and under Sybil control
`n_eff → 1` (I-10, I-12).

### L-7 · Contamination collapses distinguishability at a finite level

`δ_ε = max(0, (1-ε)δ - ε)`, zero at `ε ≥ δ/(1+δ)` (R-5). For weak evidence the tolerable
contamination is roughly `δ` itself.

### L-8 · Average detection is the wrong statistic

The adversary selects the state it attacks in (R-8). Security is governed by `inf_x`, not the mean.
A verifier with high average accuracy and one reachable low-detection state has the security of the
low state.

### L-9 · An LLM judgment is at best probabilistic evidence

I-8. It never determines objective truth, and it must never be describable as objectively correct.
Automatic slashing on it is rejected (`REJECTED_MECHANISMS.md` R-6).

### L-10 · Partial work defeats any finite sample count

`[redteam]`, `MODEL-CHECKED`. R-26. The adversary sets the *fraction* of work it performs, so with
`k` hidden checks it needs only `x_k = (1-δ*)^(1/k)` to hold separation at `δ*`, and
`x_k · c_w < c_w` for **every finite `k`**. Audit count is not a security dial: the optimum sits at
very few checks, and the crossing where checking costs more than the attack saves is at `k = 5` for
the reference parameters.

### L-11 · Amortizable signals carry no information

`[redteam]`, `MODEL-CHECKED`. R-27. A signal whose production amortizes across the contracts of a
task class carries asymptotically `δ_w = 0`. **Signals do not add** — a `δ = 0` source does not lift
a combination, because `TV` is not a sum. Every signal proposal must state what binds its production
**per contract**.

### L-12 · Verification recurses, and terminates only if verifying is cheaper than producing

`[redteam]`, `MODEL-CHECKED`. R-28. Each verification layer inherits the incentive problem below it;
the total bond is `B_total = c_w / (s·(1-r))` and **diverges at `r = 1`**. This yields a **task-class
admission predicate**, not a mechanism.

### L-13 · Determinism is a claim, not a predicate

`[redteam]`. A pinned container digest does **not** establish bit-determinism across heterogeneous
execution environments, and no protocol-internal procedure does. Floating-point associativity across
SIMD widths, unpinned patch levels and arch-dependent libraries are each sufficient to break it.

> **Whoever specifies the execution environment controls the outcome of every "deterministically
> recomputable" check.**

This is why the canonical encoding must be strict: the encoding is the **only** layer where this
project can *enforce* determinism rather than assume it.

### L-14 · A predicate needs three return values, and the third must trigger nothing

`[redteam]`. The sharpest finding of the latest iteration, and a genuine gap in the current design.

```
PASS  ·  FAIL  ·  UNKNOWN
```

A check that diverges, runs away, or fails to reproduce in a foreign environment is `UNKNOWN` —
**not** `FAIL`.

The attack: a divergence that is **deterministic per machine** gets **replicated** by third parties
and therefore *looks like* a fraud proof. A rule mapping "replicated divergence ⇒ fraud" hands the
party that specifies the environment a free instrument against honest counterparties.

> In this project's terms: this is the sharper form of I-9, and it concerns **non-agreement** rather
> than absence.

**Design consequence:** a type keeping `FAIL` and `UNKNOWN` distinguishable belongs at the same
level as the evidence classes — `UNKNOWN` must be **structurally incapable** of reaching a punitive
branch, not merely handled correctly by convention.

`RESOLVED 2026-09-06`, ADR-0010: a `Verdict { Pass, Fail, Unknown }` type is added to
`crates/protocol` as bare vocabulary. The ADR does not yet decide which economic consequence, if
any, follows from each variant — that is deferred to whichever future task first has a real
consumer (most likely `crates/contracts`, once `MilestoneAccepted` is extended to take evidence).

**Counter-caution from the same source:** `UNKNOWN` is not free either. In the trace-sampling model
a buyer controlling the step declaration reached `P(UNKNOWN) = 0.83` at **zero cost**, switching
compensation off without a single lie. `UNKNOWN` must therefore be cheap to *reach honestly* and
expensive to *manufacture* — and who declares the steps decides which it is (R-29).

## 3. What verification *can* do

The limits above are not a counsel of despair. Two constructive shapes are recorded:

### V-1 · Objectively reproducible outcomes

Where a result can be independently recomputed and compared deterministically — a build digest, a
test suite exit status on a pinned environment, a signature check — the evidence is
settlement-grade and `δ` is high by construction. **This is the case SatBraid should design for
first**, and `crates/verifier` is scoped to it.

Caveat: "deterministic" must survive the **environmental divergence** world (R-18) — two honest
parties whose environments differ genuinely get different answers. Pinning the environment is part
of the verification, not an implementation detail.

### V-2 · Random audit with an objectively sampleable footprint

`p_detect = k/N` for a single cheated unit; optimal audit count `k* = √(rGN/c_a)` (R-11).

Conditional on the footprint being objectively checkable once sampled. Random audit is a
**sampling** result; it presumes verification works on the sampled item. Without V-1, R-11 measures
the probability of *looking at* the cheat, not of *finding* it.

## 4. Rules for implementation

Binding on `crates/evidence`, `crates/verifier` and any settlement rule in `crates/contracts`.

1. **Evidence classes stay type-separated, with no conversion in any direction.** Implemented:
   `crates/protocol/src/evidence.rs`. The separation rests on the *absence* of impls, so no test
   catches a regression — re-verify by hand when that module changes.
2. **Only settlement-grade evidence may trigger an automatic economic consequence** (I-1).
   Probabilistic and subjective evidence may inform a human or a bounded mutual outcome.
3. **A verifier must declare the world families it separates.** A verifier that cannot name its
   families cannot state its `δ_comp`, and therefore cannot state its security (L-4, L-5).
4. **No count-based confidence.** Agreement among `n` observers is not `n` pieces of evidence
   (L-6). Do not build thresholds on observer count.
5. **No timeout-derived fraud conclusion.** A timeout may end a contract or stop exposure; it may
   not produce a fraud proof (I-9, `REJECTED_MECHANISMS.md` R-7).
6. **State the environment.** Any determinism claim names the pinned environment it holds in.
7. **Where `δ_comp` is unknown, bound exposure instead.** This is the project's answer to
   unverifiable work — not a better judge (I-22).

## 5. Consequence for subjective work

For genuinely subjective deliverables, the recorded position is:

- Do **not** attempt general adjudication.
- Use **bounded mutual exposure and small milestones** (I-22). Milestones are the granularity at
  which exposure is bounded, and several small ones risk less per step than one large one.
- Compensation for failed work requires `M·δ_w > c_w` (R-14) — and if `δ_w` is the composite
  distinguishability over families, it may be **zero**, making compensation unavailable on that
  channel rather than merely expensive. See `../math/OPEN_QUESTIONS.md` C-4.
- Neither **execution introspection** nor **trusted hardware** is assumed. Either would need its own
  ADR and threat analysis.

## 6. Open

- ~~The evidence-class vocabulary conflict (`../math/OPEN_QUESTIONS.md` C-1)~~ `RESOLVED
  2026-09-06`, ADR-0010: `ObjectiveSettlementProof` is a fifth concept — a verifier *output*,
  implemented in `crates/evidence` — not a class.
- Enumerating the families of R-17/R-18. Without them `δ_comp` is not computable.
- Whether any witness construction survives R-13's five findings. **None is recorded as accepted**;
  three are rejected.

---

## See also

- `../math/COMPOSITE_HYPOTHESES.md` — families, `δ_comp`, the convex-hull trap
- `../math/CORE_RESULTS.md` — R-1…R-14
- `REJECTED_MECHANISMS.md` — R-1, R-2, R-3, R-6, R-9, R-10 all concern verification
- `SECURITY_INVARIANTS.md` — I-1, I-6…I-9, I-12, I-22
