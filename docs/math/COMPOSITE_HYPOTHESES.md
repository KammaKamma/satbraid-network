# Composite hypotheses and open world families

Why pairwise distinguishability is not sufficient, and what replaces it.

**Production relevance: High.** This file governs verification design. A verifier that looks
adequate against a two-world model may be worthless against the real hypothesis families.

Provenance and status vocabulary: see `CORE_RESULTS.md` header. All results `[briefing]`, 2026-09-06.

---

## R-15 · The convex-hull trap

**Status:** `PROVEN` (explicit counterexample) · **Production relevance: High**

The counterexample, in full, because it is the cheapest way to see the problem:

```
P_1 = (1, 0)
P_2 = (0, 1)
Q   = (1/2, 1/2)
```

Every **pairwise** total-variation distance is positive:

```
TV(P_1, P_2) = 1
TV(P_1, Q)   = 1/2
TV(P_2, Q)   = 1/2
```

But `Q` lies inside the convex hull of `{P_1, P_2}`:

```
Q  =  ½·P_1  +  ½·P_2
```

so if the hypothesis "honest" is the *family* `{P_1, P_2}` and the adversary may play `Q`, the
robust composite distinguishability is:

```
δ_comp  =  0
```

### Rule

> **This result must be referenced whenever future work proposes pairwise-only security analysis.**

An adversary that can *mix* strategies is not confined to the vertices. Checking distances between
representative distributions and concluding "the worlds are distinguishable" is exactly the error
this counterexample rules out.

---

## R-16 · Composite distinguishability

**Status:** `DERIVED` (definition + consequence) · **Production relevance: High**

Where `H` and `N` are families of worlds rather than single distributions:

```
δ_comp  =  inf_{ P ∈ conv(H),  Q ∈ conv(N) }  TV(P, Q)
```

This is the quantity that belongs in R-1, R-2 and R-14 in place of a naive pairwise `δ`. It is
never larger than the pairwise minimum and, by R-15, may be **zero** when every pairwise distance
is positive.

### Consequence for R-14 (compensation)

The condition `M · δ_w > c_w` must be read with `δ_w = δ_comp(H, N)`. If the "worked" and
"not worked" families overlap in convex hull — which R-17 makes plausible — then `δ_w = 0` and
**no bounded transfer `M` satisfies the condition.** Compensation for failed work is then not
merely expensive; it is unavailable on that evidence channel.

---

## R-17 · Work and non-work are families

**Status:** `ESTABLISHED` as a modeling constraint · **Production relevance: High**

"Worked" and "not worked" are **not** single worlds. Enumerated members, as supplied:

**Worked family (`H`)**

- genuinely worked but failed
- poor but real work
- outsourced work
- wrong model
- partial work

**Non-worked family (`N`)**

- no work
- garbage output
- generated plausible artifact
- reused old artifact

Note how close the pairs are: "poor but real work" against "generated plausible artifact", or
"partial work" against "reused old artifact". These are precisely the pairs whose observational
distributions are expected to overlap, which is what makes `δ_comp` collapse plausible rather than
pathological.

The lists are **not claimed complete** — see R-18.

---

## R-18 · Open world families

**Status:** `ESTABLISHED` as a modeling constraint · **Production relevance: High**

Seller-fraud, Buyer-fault, work and non-work states may form **open or continuous** families rather
than finite enumerations.

> **Do not model security as only `{C, E}`.** Existing research has already rejected that
> assumption. See `../security/REJECTED_MECHANISMS.md` R-9.

### The four semantic fault coordinates

```
(S, B) ∈ {0,1}²
```

| `(S,B)` | World |
| --- | --- |
| `(0,0)` | both honest |
| `(1,0)` | Seller fault |
| `(0,1)` | Buyer fault |
| `(1,1)` | **both parties malicious** |

The fourth cell is the one two-world models omit and the threat model explicitly permits — the
adversary may hold Buyer and Seller simultaneously.

### Additional worlds already identified

- **insider-solvable acceptance predicate** — the acceptance test is satisfiable by someone with
  information the honest Seller does not have, so passing proves insider knowledge rather than work
- **environmental divergence** — Buyer and Seller environments differ, so the same artifact
  genuinely passes for one and fails for the other with neither party dishonest. `[redteam]` sharpens
  this: it occurs at `(S,B) = (0,0)`, i.e. **exogenously, with both parties honest**
- **adversarial replacement-market partition** — the adversary manipulates the availability of
  replacement counterparties
- **both parties malicious** — as above

Each is a world an `{C, E}` model cannot express, and each has a different correct settlement.

### R-18a · Seller fraud under an adversarially partitioned replacement market

`[redteam]` 2026-09-06, `MODEL-CHECKED`. The most valuable of the added worlds, because it inverts
the usual failure direction.

The test returns **the same bit** as "predicate unsatisfiable", and therefore **exculpates the
guilty party**. What is manipulated is not the content of the test but the **availability of the
experiment** — the adversary partitions access to the replacement counterparties the test needs.

> **Any verification whose force depends on reaching third parties must carry this world.**

Consequence for design: reachability of a third party is an *input* to the verdict, and inputs the
adversary controls cannot be treated as neutral (I-17, and R-29 on who sets a parameter).

### Closure is part of the definition

`[redteam]` correction to R-16. The clean object is:

```
δ_comp  =  inf { TV(P, Q) : P ∈ conv(closure(𝒫_a)),  Q ∈ conv(closure(𝒫_b)) }
```

The **closure** matters because boundary cases are approximable: an adversary need not play a limit
strategy exactly, only arbitrarily close to it. Omitting the closure can report a strictly positive
`δ_comp` where the true robust value is zero.

---

## R-19 · n-world settlement support function

**Status:** `DERIVED` · **Production relevance: Medium**

Generalization of R-1 to `n` worlds. For a zero-sum contrast vector `λ` (i.e. `Σ λ_i = 0`) and
settlement response vector `r`:

```
λ · r   ≤   (B_S + B_B)/2  ·  || Σ_i λ_i P_i ||_var
```

### Interpretation — what does and does not grow

> **The capital factor does not multiply by the number of worlds.**
> What grows is the **space of contrast constraints**.

Adding worlds to the model does not give settlement more room; it adds more inequalities that the
single settlement rule must satisfy simultaneously. More realism therefore *tightens* what
settlement can do — which is the correct direction, and the reason two-world models flatter
themselves.

**Assumptions:** bounded two-sided stake, as in R-1. Full derivation not supplied; `MODEL-DEPENDENT`.

---

## Design rules that follow

These are the operational consequences. They belong in verification design (queue task T-verify)
and in any future adjudication proposal.

1. **Never quote a pairwise `δ` as a security parameter.** State `δ_comp` over the families, or
   state explicitly that the families were not enumerated (which makes the number an upper bound on
   security, not a measure of it).
2. **Enumerate the family before claiming distinguishability.** R-17 and R-18 give starting lists;
   both are open.
3. **A verifier is a channel, not a truth oracle.** Its security parameter is `δ_comp` of the
   families *as the adversary may mix them*, after adversarial transformation (`δ_*`, R-5).
4. **`(1,1)` must be representable.** Any settlement model whose state space cannot express "both
   parties malicious" is incomplete by R-18.

---

## See also

- Two-world bounds this generalizes: `CORE_RESULTS.md` R-1, R-2, R-3
- Compensation consequence: `CORE_RESULTS.md` R-14
- Settlement representability and obstruction (research): `ADVANCED_RESEARCH.md`
- Verification design limits: `../security/VERIFICATION_LIMITS.md`
- Rejected two-world mechanisms: `../security/REJECTED_MECHANISMS.md`
