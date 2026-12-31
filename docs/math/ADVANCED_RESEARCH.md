# Advanced research

Experimental mathematical frameworks developed for SatBraid analysis.

> ## Read this before using anything in this file
>
> **Nothing here is an architecture requirement.** A coding model must not treat a concept in this
> file as a design constraint merely because it exists in the repository. Production-relevant
> results are in `CORE_RESULTS.md`, `COMPOSITE_HYPOTHESES.md` and `SCALING_SECURITY.md`.
>
> **No claim of mathematical novelty is made.** Every construction below applies known mathematics
> — linear algebra, duality, valuation theory, homological algebra, spectral theory — to SatBraid's
> settlement problem. The *terminology* is SatBraid-specific; the *mathematics* is not claimed as
> new, and the project has not surveyed the literature to establish otherwise.
>
> **Physics-inspired names are analogies.** Where terminology is borrowed from quantum mechanics or
> statistical mechanics, it denotes a mathematical structure with a similar shape. It does **not**
> claim any physical or quantum security property.
>
> Adapters, UI and routine coding tasks should **not** load this file (`../../CLAUDE.md`
> § Reading rules).

Provenance: all `[briefing]`, 2026-09-06, supplied as constructions without full derivations.
Status vocabulary: `CORE_RESULTS.md` header.

---

## Part 1 — Settlement representability

The question: *given what can be observed, which settlement outcomes are even expressible?*

### A-1 · Settlement-Circuit Calculus

**Status:** `RESEARCH CANDIDATE` — built on standard linear algebra and LP duality

Observation distributions `P` (rows = worlds, columns = observable transcripts), desired settlement
vector `y` (the payout each world *should* receive), settlement rule `t` over transcripts:

```
P t = y                    perfect implementability
```

**Observation Null-Circuit** — a world-combination the observations cannot see:

```
P^T λ = 0
```

**Economic charge** of that circuit:

```
Q_y(λ) = λ^T y
```

**Charged-circuit impossibility:**

```
P^T λ = 0   and   λ^T y ≠ 0     ⇒   no perfect transcript-based settlement exists
```

Interpretation: if a combination of worlds is invisible to observation (`P^Tλ = 0`) but the desired
settlement distinguishes them (`λ^Ty ≠ 0`), no rule on transcripts can implement `y`. This is R-3
(observational equivalence) in linear-algebraic form, generalized past two worlds.

**Settlement representability defect:**

```
τ_∞(P, y)  =  inf_t  || P t - y ||_∞
```

`τ_∞ = 0` iff `y` is exactly implementable. Otherwise `τ_∞` measures the unavoidable worst-case
settlement error. A dual form was referenced; **not supplied**. `OPEN`.

### A-2 · Settlement Obstruction Order

**Status:** `RESEARCH CANDIDATE`

```
k*  =  minimum support size of a charged observation circuit
```

Observation preserved from the briefing: **binary PASS/FAIL observation spaces may imply small
finite obstruction certificates** — with few observable outcomes, small `k*` is expected, meaning
short certificates of unimplementability exist.

**Terminology separation:** "circuit" here is used in the matroid/linear-dependence sense. The
SatBraid-specific part is the *economic charge* `Q_y(λ)` and the obstruction-order reading, not the
circuit concept itself.

### A-3 · Settlement Jet Geometry

**Status:** `RESEARCH CANDIDATE`

Local (rather than global) representability. For a world parameter `θ` with observation `P(θ)` and
desired settlement `y(θ)`, the `k`-th order local condition:

```
A_k t  =  b_k             local k-jet representability

J_k  =  inf_t || A_k t - b_k ||_∞
```

**Semantic Obstruction Order:**

```
k*  =  min { k : J_k > 0 }
```

The lowest derivative order at which the settlement demand stops being locally implementable.
`k* = 0` means it fails even at zeroth order; large `k*` means failures are higher-order and
possibly negligible in practice.

### A-4 · Semantic Lag

**Status:** `RESEARCH CANDIDATE` · this one has a concrete and worrying consequence

Local attack-curve analysis. Along a perturbation of size `h`:

```
TV(P_h , P_0)   =  a·|h|^q  +  o(|h|^q)        how fast observations change
|Δy(h)|         =  c·|h|^r  +  o(|h|^r)        how fast the correct settlement changes
```

**Semantic lag exponent:**

```
χ  =  q - r
```

Error bound:

```
max(|e_0| , |e_h|)  ≥  [ |Δy| - B·TV ]_+  /  2
```

**Consequence:**

```
if  q > r    ⇒   relative settlement error has an asymptotic positive lower bound
```

### Why A-4 matters

`q > r` means **observations change more slowly than the correct settlement does**. Near such a
point, a small perturbation of the world moves what *should* be paid faster than it moves what can
be *seen* — so settlement error cannot be driven to zero by any rule, however clever, and bounded
capital `B` cannot close the gap.

This is the sharpest statement of "capital does not buy information" in local form. Assumptions:
the asymptotic expansions above, bounded stake `B`, and a differentiable world parameterization.
None of these was justified in the source material. `MODEL-DEPENDENT`.

---

## Part 2 — Spectral and operator frameworks

Analogies to linear-operator theory. Structural, not physical.

### A-5 · Security Hamiltonian

**Status:** `RESEARCH CANDIDATE` — application of standard linear algebra

For an attack-configuration vector `x`:

```
attack gain      =  x^T G x
deterrence       =  x^T S x

H_sec            =  G - S

spectral criterion:   λ_max(H_sec) < 0
```

Generalized attack ratio:

```
R_sec  =  sup_{x ≠ 0}  ( x^T G x ) / ( x^T S x )
```

Reading: `λ_max(H_sec) < 0` says no attack direction has gain exceeding deterrence. `R_sec < 1` is
the same condition in ratio form (for positive-definite `S`). The content is that security must
hold in **every direction**, including mixed attacks that no single-attack analysis enumerates.

### A-6 · Non-normal and pseudospectral security

**Status:** `RESEARCH CANDIDATE`

Where the relevant matrices are **non-Hermitian**, eigenvalues alone are misleading: a system can
be spectrally stable yet exhibit large transient growth, and arbitrarily small perturbations can
change stability qualitatively.

Toy model referenced:

```
A_n  =  -m·I  +  M·N
```

with `N` nilpotent-like coupling. Perturbation behavior was referenced; **derivation not supplied**.
`OPEN`.

Project terminology: **Pseudospectral Security Distance**, **Spectral Deception Ratio**.

Security reading: a security argument resting on eigenvalues of a non-symmetric interaction matrix
may be fragile to modeling error — a real concern given that every parameter in this project is
estimated rather than known.

### A-7 · Dark states and the brightness gap

**Status:** `RESEARCH CANDIDATE`

With observation operators `J_k`:

```
D  =  Σ_k  J_k† J_k
```

A **dark direction** is a profitable `ψ` with:

```
D ψ = 0
```

> **Scaling punishment cannot fix an exactly unobservable profitable direction.**

This is R-3 again, in operator form: if a profitable attack lies in the kernel of the observation
map, no penalty magnitude reaches it. **Brightness Gap** definitions were referenced but
**not supplied**. `OPEN`.

### A-8 · Liouvillian recovery dynamics

**Status:** `RESEARCH CANDIDATE` — **explicitly an analogy**

```
Δ_L        =  Liouvillian Security Gap
τ_sec      ~  1 / Δ_L          recovery time after a perturbation
```

> **Caveat, mandatory:** this is a quantum/statistical-mechanics-*inspired* mathematical analogy.
> It asserts nothing about physical or quantum security.

Reading: a small spectral gap means slow recovery — a system that takes long to return to a secure
state after disturbance is exposed for that duration.

### A-9 · Adaptive Zeno security

**Status:** `MODEL-DEPENDENT` `RESEARCH CANDIDATE`

Toy model of audit frequency against an adapting attacker. Detection capability degrades with audit
count, and attack coupling responds:

```
d_k    =  d_0 - η·k                 detection quality after k audits
Ω(d)   =  Ω_0 · e^{-β d / 2}        attack coupling
```

Derived optimum:

```
y*  ≈  1.593624260
N*  ≈  1.593624 / (β·η)
```

`y*` is a **model constant of this toy model**, not a protocol constant and not a universal number.
The derivation was not supplied. Reading: there is an optimal audit frequency; auditing *more* can
be counterproductive once each audit degrades the informativeness of the next.

---

## Part 3 — Algebraic and geometric frameworks

Most speculative section. `HIGHLY EXPERIMENTAL` throughout.

### A-10 · Economic homological distance

**Status:** `RESEARCH CANDIDATE` — **analogy/application** of established homological algebra

```
C_2 → C_1 → C_0        with   ∂_1 ∂_2 = 0

H_1  =  ker ∂_1 / im ∂_2

d_hom  =  minimum cost of a profitable nontrivial logical exploit class
```

Reading: exploits that are *locally* consistent everywhere but not globally reducible form a
nontrivial homology class; `d_hom` is the cheapest such class. The connection to established
homology is **analogy and application, not a new theory**.

### A-11 · Settlement contextuality

**Status:** `RESEARCH CANDIDATE`

Locally consistent contexts that admit no global economic assignment: each pairwise or local view
of the settlement is coherent, yet no single global assignment reproduces all of them.

Contextuality-gap examples were referenced; **not supplied**. `OPEN`.

> **Do not overclaim physical quantum contextuality.** This is a combinatorial/logical structure of
> the same shape, nothing more.

### A-12 · Security monogamy and cloning

**Status:** `RESEARCH CANDIDATE`

Exclusive security vectors and assurance directions. For assurance directions `u_i` and a claim
direction `c`:

```
q_i  =  |⟨ u_i , c ⟩|²

bound based on   λ_max( Σ_i u_i u_i^T )
```

Reading: the same collateral cannot fully secure many directions at once — an exclusivity
constraint. This is the linear-algebraic form of the no-double-counting invariant I-13.

Project terminology: **Security Cloning Factor**.

### A-13 · Adversarial fiber / exploit-jet geometry

**Status:** `RESEARCH CANDIDATE`

Observable map `F(z)`, economic value `V(z)`. **Adversarial fiber modulus** — the most value an
adversary can gain while staying within `ε` of the same observation:

```
Ω_{z0}(ε)  =  sup { [ V(z) - V(z0) ]_+  :  z reachable,  d(F(z), F(z0)) ≤ ε }
```

Local asymptotics along a curve `γ(t)`:

```
d( F(γ(t)) , F(z0) )  =  a·|t|^q  +  …
V(γ(t)) - V(z0)       =  b·|t|^r  +  …

exploit exponent:   ν  =  r / q
```

Reading: `ν` measures how much value moves per unit of observable change. Small `ν` means large
value swings hide behind small observable differences — the local geometry of an exploit. Same
phenomenon as A-4 (semantic lag), stated on the value side.

Extreme-value results for `ν_min` were referenced; preserved **only with assumptions**, which were
not supplied. `OPEN`.

### A-14 · Transfinite settlement obstruction theory

**Status:** `HIGHLY EXPERIMENTAL RESEARCH CANDIDATE`

An evidence filtration indexed by ordinals:

```
O_0, O_1, …, O_ω, …          successively refined observation maps

K_α  =  ker O_α              relations invisible at stage α
K_λ  =  ∩_{β<λ} K_β          at limit ordinals
```

**Semantic Residual** — how much economic distinction remains invisible at stage `α`:

```
R_α  =  sup { |Y(μ)|  :  μ ∈ K_α ,  ||μ||_TV ≤ 1 }
```

**Settlement Resolution Ordinal:**

```
ρ(y)  =  inf { α : R_α = 0 }
```

Associated project terminology: **Limit Resolution Jump**, **Permanent Semantic Dark Mass**
(the part never resolved at any stage), **Semantic Resolution Cost**.

> **Do not imply transfinite evidence is required by the current product architecture.** It is not.
> This is a framework for reasoning about whether progressively better evidence *converges*, and
> `Permanent Semantic Dark Mass` is its name for the case where it does not.

### A-15 · Valuative / singularity security

**Status:** `RESEARCH CANDIDATE` — the most recent construction

For a world space `X`, observation `F` and settlement `s`, at a point `x0`:

```
Observation Ideal:   O  =  ( F_1 - F_1(x0) , … , F_m - F_m(x0) )
Semantic Ideal:      S  =  ( s )
```

For normalized valuations `v`:

```
a_v  =  v(O)                 order of vanishing of the observation
b_v  =  v(S)                 order of vanishing of the settlement demand

β_v  =  [ a_v - b_v ]_+      capital singularity

Beta_sec  =  sup_v  [ a_v - b_v ]_+
```

**Interpretation, as stated:** the minimum asymptotic capital-growth exponent required to
compensate certain information singularities **under the model**.

Reading: `a_v > b_v` is the valuative form of "observations vanish faster than the settlement
demand" — A-4's `q > r` again, in algebraic-geometry language. `Beta_sec` quantifies how badly
capital must scale to compensate, and a finite-capital adversary/protocol cannot.

**Classification: `RESEARCH CANDIDATE`.** Explicitly not a theorem, not established literature,
and not an architecture input.

### A-16 · Security exceptional locus / Newton fan

**Status:** `HIGHLY EXPERIMENTAL` — directions only, no results

Named directions: blow-ups, exceptional divisors, valuation spectra, Newton polyhedra, **security
exceptional divisors**, **security Newton fan**.

No formulas, no results. **Must not be imported into production architecture requirements.**

### A-17 · Derived security research

**Status:** `HIGHLY EXPERIMENTAL MATHEMATICAL RESEARCH`

Proposed use of the relative cotangent complex:

```
L_{X/Y}
```

and **Semantic Cotangent Cone** ideas.

> **Do not use this terminology in normal coding tasks unless specifically requested.**

---

## Recurring structure worth noting

Independently of whether any single framework above survives scrutiny, one pattern recurs across
A-1, A-4, A-7, A-13 and A-15, arriving from linear algebra, local asymptotics, operator theory,
differential geometry and valuation theory respectively:

> **There exist profitable directions along which economic value moves faster than observation
> does, and capital cannot compensate for them.**

That is `CORE_RESULTS.md` R-3 — observational equivalence — appearing in five different
mathematical languages. The convergence is suggestive but is **not** itself evidence: the same
author developing five formalisms around one intuition would produce exactly this pattern. Treat it
as a research hypothesis, not corroboration.

---

## See also

- Production results: `CORE_RESULTS.md` · `COMPOSITE_HYPOTHESES.md` · `SCALING_SECURITY.md`
- Status of every result: `RESULT_INDEX.md`
- What depends on what: `DEPENDENCY_GRAPH.md`
- Unresolved: `OPEN_QUESTIONS.md`
