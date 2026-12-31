# Scaling security

How security behaves as attacks fragment, as capital is finite, and in the tails.

**Production relevance: Medium.** These results inform risk-engine design and limit calibration.
They are `RESEARCH CANDIDATE` or `MODEL-DEPENDENT` throughout and are **not** architecture
requirements.

Provenance and status vocabulary: `CORE_RESULTS.md` header. All `[briefing]`, 2026-09-06.

---

## R-20 · Pack–Cover security calculus

**Status:** `RESEARCH CANDIDATE` (SatBraid-specific construction) · **Production relevance: Medium**

Models the question: *if an attacker splits one large attack into many small ones, does security
hold?*

### Construction

Single micro-attack of scale `t`:

```
g(t)  ~  g_0 · t^r          gain per micro-attack
d(t)  ~  d_0 · t^p          deterrence per independent security unit
```

Counting how many such attacks fit, and how many security units cover them:

```
M_G(t)  ~  c_G · t^{-s_G}   gain packing count
M_D(t)  ~  c_D · t^{-s_D}   deterrence cover count
```

Aggregates:

```
G_agg(t)  ~  c_G · g_0 · t^{r - s_G}
D_agg(t)  ~  c_D · d_0 · t^{p - s_D}
```

### Fragmentation Security Exponent

```
Θ  =  (r - p)  -  (s_G - s_D)
```

| Phase | Condition | Meaning |
| --- | --- | --- |
| fragmentation-stable | `Θ > 0` | deterrence dominates as `t → 0`; splitting the attack does not help the adversary |
| critical | `Θ = 0` | scale-invariant; neither dominates |
| micro-exploit condensation | `Θ < 0` | **gain dominates as attacks shrink** — many small attacks beat the deterrence that stops one large one |

### Interpretation

The `Θ < 0` phase is the one to watch: a limit structure that safely bounds a single large trade
can be defeated by fragmenting into many small trades, each individually under every threshold.
This is a direct concern for the six exposure limits — per-payment and per-contract limits are
exactly the kind of deterrence whose cover count may not scale with the packing count.

**Terminology is SatBraid-specific.** "Fragmentation Security Exponent", "gain packing dimension"
and "deterrence cover dimension" are project research terminology, built on standard scaling/packing
ideas. **No claim of novelty in the mathematical literature is made.**

---

## R-21 · Finite-capital correction

**Status:** `RESEARCH CANDIDATE` · **Production relevance: Medium-High**

R-20 as stated lets the adversary run unboundedly many micro-attacks. The threat model says capital
is **substantial but finite**, so the correction matters.

With attacker cost per micro-attack

```
c(t)  ~  c_0 · t^a
```

and finite budget `B`, the number of attacks capital permits is:

```
M_cap(t)  ~  B / (c_0 · t^a)
```

Effective attack multiplicity is then governed by whichever binds first:

```
M_G^eff  ~  t^{ -min(s_G , a) }
```

### Interpretation

Capital truncates fragmentation. If `a > s_G`, the adversary runs out of money before it runs out
of attack slots, and the `Θ < 0` condensation phase is cut off at a finite scale. If `a < s_G`,
capital is not the binding constraint and the phase analysis of R-20 stands.

This is the correction that makes R-20 usable against a **real** adversary rather than an
idealized one, and it is why it is recorded here rather than in `ADVANCED_RESEARCH.md`.

**Assumptions:** stated up to the asymptotic forms above; the full derivation was not supplied.

---

## R-22 · Heavy-tail security

**Status:** `MODEL-DEPENDENT` · **Production relevance: Medium**

Attack ratio:

```
R(x)  =  G(x) / [ δ(x) · u(x) ]
```

| Symbol | Meaning |
| --- | --- |
| `G` | attack gain |
| `δ` | distinguishability |
| `u` | unhedgeable fraction of the loss |

`u` encodes a threat-model capability directly: the adversary may **hedge slash risk externally**,
so only the fraction `u` of a penalty is a real cost to it. A bond that is fully hedged has `u = 0`
and `R → ∞`.

### Tail result, under stated assumptions

If distinguishability itself is random with a power-law lower tail,

```
P(δ < x)  ~  c_δ · x^α          (small x)
```

and `G` is fixed at `g`, then:

```
P(R > r)  ~  c_δ · g^α · r^{-α}
```

### Interpretation

`R` inherits a **heavy tail** from the lower tail of `δ`. Rare cases of very weak
distinguishability dominate the risk, and the mean of `R` may not even exist for `α ≤ 1`. Security
calibrated on average distinguishability is therefore calibrated on the wrong statistic — the same
lesson as R-8 (adaptive selection), arriving from the distributional side.

"Security Tail Exponent" and "Scaling Dimension" are **project research terminology only**.

---

## R-23 · Joint tails and adversarial coupling

**Status:** `PLAUSIBLE` · **Production relevance: Medium**

> Independent-looking marginal tails do **not** determine the tail of `G/(δu)` when the variables
> are correlated.

An adversary selects the cases it attacks (R-8), which means `G`, `δ` and `u` are **chosen jointly,
not drawn independently**. The adversary picks high-gain, low-distinguishability, well-hedged
situations — exactly the corner where all three factors align badly.

A specific correlated example was referenced in the briefing but **not supplied**. `OPEN` —
construct one before using R-22 for calibration, since the independent-marginal version is likely
to be optimistic.

---

## R-24 · Security curl / deterrence field

**Status:** `RESEARCH CANDIDATE` · **Production relevance: Low-Medium**

A set-function framework for deterrence that is **shared** across relationships.

For state `A` and relationship `i`:

```
s_i(A)  =  δ_i(A) · Δ_i L(A)          deterrence supplied by relationship i in state A
```

Path deterrence over an attack order `π`:

```
D(π)  =  Σ_k  s_{π_k}(A_{k-1})
```

Adversarial capacity — the adversary picks the cheapest order:

```
C(S)  =  min_π  D(π)
```

Security curl, measuring order-dependence:

```
Ω_ij(A)  =  s_i(A) + s_j(A ∪ i) - s_j(A) - s_i(A ∪ j)
```

### Interpretation

`Ω_ij ≠ 0` means deterrence is **path-dependent**: attacking `i` then `j` costs the adversary a
different amount than `j` then `i`. Since the adversary chooses the order, security is `C(S)`, the
minimum over paths — not any average or any single-order calculation.

This formalizes the shared-reputation problem of `CORE_RESULTS.md` R-10: one asset covering many
relationships is consumed once, so its deterrence does not add across them.

---

## R-25 · First-hit deterrence hypergraph

**Status:** `RESEARCH CANDIDATE`, largely `NOT SUPPLIED` · **Production relevance: Low-Medium**

Model in which shared deterrence assets cover **sets** of relationships and are **lost on first
attack**:

- local bonds — cover a single relationship
- shared reputation — covers a hyperedge
- hyperedges — a deterrence asset spanning several relationships
- first-hit consumption — the asset is destroyed by the first defection it covers

The elements are named; **no formulas were supplied**. `OPEN`.

The connection to R-10 and R-24 is direct: a hyperedge asset burned once cannot deter the second
defection it nominally covered, so the joint condition `Σ_{i∈S} g_i ≤ L(S)` is the hypergraph
statement of the same fact.

---

## Production consequences

What a risk engine (queue task T6) should take from this file:

1. **Per-item limits do not compose.** R-20/R-21 say fragmentation may defeat them; R-24/R-25 say
   shared deterrence does not add. The **total open exposure** limit is the one that binds.
2. **Calibrate on worst case, not average.** R-8, R-22 and R-23 all converge on this.
3. **Assume penalties are partially hedged.** `u < 1` in R-22 is a threat-model capability, not a
   pessimistic assumption.
4. **None of these is a settled result.** Every entry here is `RESEARCH CANDIDATE`,
   `MODEL-DEPENDENT` or `PLAUSIBLE`. They inform judgment; they do not authorize a number.

---

## See also

- Two-world and detection bounds: `CORE_RESULTS.md`
- Families and composite distinguishability: `COMPOSITE_HYPOTHESES.md`
- Experimental frameworks: `ADVANCED_RESEARCH.md`
- Exposure limits in production terms: `../security/ECONOMIC_SECURITY.md`
