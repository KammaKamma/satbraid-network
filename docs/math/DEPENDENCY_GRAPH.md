# Dependency graph of results

Which results rest on which, and which supersede earlier simplified models. Read this to see why a
later result weakens an earlier one rather than contradicting it.

Result IDs are defined in `RESULT_INDEX.md`.

---

## Chain 1 — from observation to settlement limits

```
R-3  observational equivalence  (P_C = P_E ⇒ nothing selective is possible)
  │
  ├──> R-2  bilateral bound      D - X ≤ B·δ
  │      │
  │      └──> R-1  two-sided bound   D_S + D_B ≤ (B_S + B_B)·δ
  │             │
  │             └──> R-19  n-world support function
  │
  └──> R-5  robust / adversarial evidence   δ_*  and  δ_ε
```

Then the composite correction, which weakens every bound above when the hypotheses are families:

```
R-1, R-2, R-14  (all stated with a pairwise δ)
        │
        ▼
R-17  work / non-work are families
R-18  open world families, (S,B) ∈ {0,1}²
        │
        ▼
R-15  convex-hull trap   (pairwise TV > 0  while  δ_comp = 0)
        │
        ▼
R-16  composite distinguishability  δ_comp
        │
        ▼
A-1   settlement circuits  (P^T λ = 0, charged circuits)
A-3   settlement jets
A-4   semantic lag
```

**Reading:** the pairwise `δ` in R-1/R-2/R-14 must be replaced by `δ_comp` (R-16) wherever the
worlds are families. R-15 shows the replacement can be **zero** when every pairwise distance is
positive, which is why S-2 and S-3 in `RESULT_INDEX.md` mark the two-world model as superseded.

## Chain 2 — detection, capital and why bigger bonds do not help

```
R-4  D = (p_C - p_H)·B,  B ≥ G/(p_C - p_H)
  │      honest cost carries p_H·B + capital + liquidity + risk
  │
  ├──> R-8   adaptive selection: security is inf_x, not average
  │            │
  │            └──> R-22  heavy tail of R = G/(δ·u)
  │                   │
  │                   └──> R-23  joint tails; independence assumption fails
  │
  └──> R-11  random audit  (only with an objectively sampleable footprint)
```

**Reading:** R-4 says weak evidence taxes honest participants at the same rate it fails to deter.
R-8, R-22 and R-23 all say the binding case is the worst one the adversary selects, not the mean.
R-11 is the one constructive escape and it is conditional.

## Chain 3 — time, reputation and exposure

```
R-9   long con:  P_ever = 1 - (1-q)^N  →  1
  │
  └──> R-10  reputation is rent-to-lose, not type information
         │
         ├──> joint condition  Σ_{i∈S} g_i ≤ L(S)  for all S
         │      │
         │      └──> R-24  security curl: deterrence is path-dependent
         │             └──> R-25  first-hit hypergraph (shared assets burn once)
         │
         └──> REJECTED: reputation as security collateral
                (../security/REJECTED_MECHANISMS.md R-5)
```

**Reading:** past honesty carries no type information, so exposure limits must not grow with
history. Shared reputation does not add across relationships, so per-pair checks are insufficient.

## Chain 4 — fragmentation and finite capital

```
R-20  Pack–Cover:  Θ = (r - p) - (s_G - s_D)
  │      Θ < 0 ⇒ micro-exploit condensation
  │
  └──> R-21  finite-capital correction   M_G^eff ~ t^{-min(s_G, a)}
         (supersedes the unbounded-multiplicity reading of R-20)
```

**Reading:** per-item limits may be defeated by fragmentation; capital truncates how far. This is
why total open exposure, not per-payment limits, is the binding control.

## Chain 5 — witness and compensation economics

```
R-13  witness incentive:  payment ≠ incentive,  p_d·b > c_w + β
  │
  ├──> outcome-independent payment solves participation only
  │      └──> cost incidence cannot disappear (Seller / Buyer / shared / pool)
  │             └──> common pool ⇒ Sybil drain
  │                    └──> REJECTED: generic witness core dependency
  │                           (../security/REJECTED_MECHANISMS.md R-1…R-3)
  │
  └──> R-14  compensation:  M·δ_w > c_w
         │
         └──> weakened by R-16/R-17:  δ_w must be δ_comp, which may be 0
                ⇒ no bounded M satisfies the condition on that channel
```

## Chain 6 — production architecture

The only chain that currently constrains code.

```
bounded exposure  (I-18, I-19; R-1, R-4, R-8, R-21)
  │
  ▼
risk engine        H_contract, H_counterparty, H_global, H_daily
  │                atomic check-and-reserve (TOCTOU)
  ▼
wallet policy      PaymentAuthorization, single-use, replay protection
  │
  ▼
payment adapter / signer
```

and, in parallel:

```
evidence class separation  (I-6, I-7; R-3, R-15, R-16)
  │
  ▼
verification limits   δ_comp, not pairwise δ
  │
  ▼
contract settlement rules   only ObjectiveSettlementProof may settle automatically
```

## Chain 7 — hold-up

```
S-1  ORIGINAL: sunk cost = hold-up rent          [superseded]
  │
  ▼
R-12  ex-post quasi-rent  Q = max(0, C_S - O_S),  O = A - K_re
        R_cap / D = 1/p  under the narrow model
```

---

## Chain 8 — the red-team additions (2026-09-06)

Where R-26…R-30 attach. Each **bounds** an earlier result rather than replacing it.

```
R-11  random audit  (p_detect = k/N, k* = sqrt(rGN/c_a))
  │      condition 1: cheating leaves an objectively sampleable footprint
  │
  └──> R-26  partial work:  x_k = (1-δ*)^(1/k),  x_k·c_w < c_w  for every finite k
         condition 2, and the sharper one
         ⇒ optimum at very few checks; crossing at k = 5, not k = 16
```

```
R-14  compensation:  M·δ_w > c_w
  │
  ├──> R-27  amortizable signals carry δ_w → 0;  signals do not add (TV is not a sum)
  │      └──> every signal proposal must state what binds production PER CONTRACT
  │
  └──> R-28  verification recursion:  B_total = c_w/(s(1-r)),  diverges at r = 1
         └──> TWO independent admission conditions per task class:
                r < 1                  (cost)
                δ_w^rob > c_w / M      (information)
```

```
R-18  open world families
  └──> R-18a  seller fraud under adversarially partitioned replacement market
         the test returns the same bit as "predicate unsatisfiable"
         ⇒ it EXCULPATES the guilty; availability of the experiment is the attack surface
```

```
I-10 / I-11  identity count is not economic independence
  └──> R-30  K_sim ≥ max_t Σ_i L_i(t)
         only SIMULTANEOUS EXCLUSIVE binding counts — the same capital rotates
         ⇒ trade volume, counterparty count, graph complexity, on-chain provenance
           are worthless as independence signals
         ⇒ still NOT proof of independence
```

```
R-29  whoever sets the parameter decides the outcome
  │      (q, ρ, π_step — three construction attempts, same failure)
  ├──> I-33  unilateral security parameters; declared inputs check themselves
  └──> affects EvidenceRequirement, Deadline, milestone shaping, any audit rate
```

And one addition that is not a bound but a **missing return value**:

```
I-9   absence is not proof
  └──> I-34 / L-14   non-agreement is not proof either
         PASS · FAIL · UNKNOWN, and UNKNOWN must be structurally unable to punish
         │
         ├──> attack A: per-machine-deterministic divergence REPLICATES
         │              and therefore looks like a fraud proof
         └──> attack B: buyer controlling the step declaration reaches
                        P(UNKNOWN) = 0.83 at zero cost, switching compensation off
```

Both attacks point the same way as R-29: the party specifying the environment or the declaration
controls the verdict.

## How to use this graph

1. **Before proposing a mechanism**, find the chain it lives in and read the leaf results — those
   are the ones that weaken earlier, more optimistic statements.
2. **A superseded result is not deleted.** If a proposal reads like S-1…S-5 in `RESULT_INDEX.md`,
   it has already been corrected.
3. **Chain 6 is the only chain with code consequences today.** Chains 1–5 inform judgment;
   `ADVANCED_RESEARCH.md` (A-*) informs nothing operational and must not be treated as a
   requirement.
