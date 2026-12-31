# Result index

Every imported result, its epistemic status, and whether it constrains production code.

Read this first to orient. Follow the source link for symbols, assumptions and interpretation.
**Status must never be silently promoted.**

Provenance for every row: project-owner briefings of 2026-09-06 (`[briefing]`), unless the source
column says otherwise. No result was re-derived during the import; no derivation was supplied for
most. See `CORE_RESULTS.md` header.

---

## Production-relevant results

| ID | Result | Status | Key assumptions | Prod. relevance | Source | Superseded by | Code module |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R-1 | `D_S + D_B ≤ (B_S + B_B)·δ`, `δ = TV(P_C,P_E)` | PROVEN under model | bounded two-sided stake; two worlds | **High** | `CORE_RESULTS.md` | refined by R-16, R-19 | `contracts`, `risk` |
| R-2 | `D - X ≤ B·TV(P_C,P_E)`; `X ≥ D - Bδ` | PROVEN under model | `L(Z) ∈ [0,B]`; three worlds H/C/E | **High** | `CORE_RESULTS.md` | — | `contracts`, `verifier` |
| R-3 | `P_C = P_E` ⇒ no mechanism selectively punishes | PROVEN under model | mechanism sees only those observables | **High** | `CORE_RESULTS.md` | — | `verifier`, `contracts` |
| R-4 | `D = (p_C-p_H)B`; `B ≥ G/(p_C-p_H)` | DERIVED | `p_H > 0`; risk-neutral | **High** | `CORE_RESULTS.md` | — | `risk` |
| R-5 | `δ_* = inf TV(P_C K_C, P_E K_E)`; `δ_ε = max(0,(1-ε)δ-ε)`; collapse at `ε ≥ δ/(1+δ)` | DERIVED / MODEL-DEPENDENT | contamination model not fully supplied | **High** | `CORE_RESULTS.md` | — | `verifier` |
| R-6 | `n_eff = n/(1+(n-1)ρ)` | DERIVED | equicorrelation `ρ` | **High** | `CORE_RESULTS.md` | — | `verifier`, `market` |
| R-7 | `E_C[N] ≥ kl(1-β‖α)/D_KL(P_C‖P_E)` | DERIVED | sequential i.i.d. evidence | Medium-High | `CORE_RESULTS.md` | — | `verifier` |
| R-8 | `V(x) - B·q(x) - C(x) > 0`; `M_min = inf_x[S(x)-G(x)]` | DERIVED | attacker selects state | **High** | `CORE_RESULTS.md` | — | `risk` |
| R-9 | `P_ever = 1-(1-q)^N`; `W = E[max(V-K, γW)]`; `K ≥ F^{-1}((1-ε)^{1/N})` | DERIVED; Lambert-W form OPEN | stationary `q`; discounting | **High** | `CORE_RESULTS.md` | — | `risk` |
| R-10 | Reputation = rent to lose, not type info; `Σ_{i∈S} g_i ≤ L(S)` ∀S | DERIVED | shared reputation asset | **High** | `CORE_RESULTS.md` | supersedes naive per-pair check | `risk`, `market` |
| R-11 | `p_detect(c) = 1 - C(N-c,k)/C(N,k)`; `k* = √(rGN/c_a)` | PROVEN (combinatorial) | **objectively sampleable footprint** | Medium (conditional) | `CORE_RESULTS.md` | — | `verifier` |
| R-12 | `Q = max(0, C_S-O_S)`; `R_cap/D = 1/p` | DERIVED | narrow outside-option model | Medium | `CORE_RESULTS.md` | **supersedes** "sunk cost = hold-up rent" | `contracts` |
| R-13 | `p_d·b > c_w + β`; payment ≠ incentive | DERIVED | simplified witness model | **High** | `CORE_RESULTS.md` | — | `verifier` |
| R-14 | `U_H-U_N = E_H[T]-E_N[T]-c_w`; `M·δ_w > c_w` | DERIVED (necessary condition) | `0 ≤ T ≤ M`; H,N single worlds | **High** | `CORE_RESULTS.md` | weakened by R-16/R-17 | `contracts`, `verifier` |
| R-15 | Convex-hull trap: pairwise TV > 0 while `δ_comp = 0` | PROVEN (counterexample) | adversary may mix | **High** | `COMPOSITE_HYPOTHESES.md` | — | `verifier` |
| R-16 | `δ_comp = inf_{conv} TV(P,Q)` | DERIVED | families known | **High** | `COMPOSITE_HYPOTHESES.md` | — | `verifier` |
| R-17 | "worked"/"not worked" are families | ESTABLISHED (modeling constraint) | enumerations incomplete | **High** | `COMPOSITE_HYPOTHESES.md` | — | `verifier`, `contracts` |
| R-18 | Open world families; `(S,B) ∈ {0,1}²` + 4 further worlds | ESTABLISHED (modeling constraint) | enumeration open | **High** | `COMPOSITE_HYPOTHESES.md` | **supersedes** `{C,E}` models | `contracts` |
| R-19 | `λ·r ≤ ((B_S+B_B)/2)·‖Σλ_i P_i‖_var` | DERIVED / MODEL-DEPENDENT | zero-sum contrast; bounded stake | Medium | `COMPOSITE_HYPOTHESES.md` | generalizes R-1 | `contracts` |
| R-20 | Pack–Cover; `Θ = (r-p)-(s_G-s_D)` | RESEARCH CANDIDATE | asymptotic scaling forms | Medium | `SCALING_SECURITY.md` | corrected by R-21 | `risk` |
| R-21 | Finite capital: `M_cap ~ B/(c_0 t^a)`; `M_G^eff ~ t^{-min(s_G,a)}` | RESEARCH CANDIDATE | finite budget `B` | Medium-High | `SCALING_SECURITY.md` | **corrects** R-20 | `risk` |
| R-22 | `R = G/(δu)`; `P(R>r) ~ c_δ g^α r^{-α}` | MODEL-DEPENDENT | power-law lower tail of `δ`; independence | Medium | `SCALING_SECURITY.md` | qualified by R-23 | `risk` |
| R-23 | Correlated joint tails break R-22's independence | PLAUSIBLE | example NOT SUPPLIED | Medium | `SCALING_SECURITY.md` | **qualifies** R-22 | `risk` |
| R-24 | Security curl `Ω_ij`; `C(S) = min_π D(π)` | RESEARCH CANDIDATE | set-function deterrence | Low-Medium | `SCALING_SECURITY.md` | — | `risk` |
| R-25 | First-hit deterrence hypergraph | RESEARCH CANDIDATE; formulas NOT SUPPLIED | — | Low-Medium | `SCALING_SECURITY.md` | — | `risk` |

## Red-team results — `[redteam]` 2026-09-06, re-run by this project

`MODEL-CHECKED` means a runnable model exists **and this project executed it**. All five referenced
models ran to completion with exit 0 and every assertion holding; every numeric claim was
independently recomputed here and matched. `MODEL-CHECKED` is **not** `PROVEN` — it says the stated
model behaved as claimed, not that it is the right model.

| ID | Result | Status | Key assumptions | Prod. relevance | Source | Relation | Code module |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R-26 | Partial work: `x_k = (1-δ*)^(1/k)`, `x_k·c_w < c_w` for every finite `k` | MODEL-CHECKED | divisible work; `k` hidden checks; `P_H(PASS)=1` | **High** | `CORE_RESULTS.md` | **bounds R-11** | `verifier` |
| R-27 | Amortizable signals carry `δ_w → 0`; signals do not add | MODEL-CHECKED | amortization across a task class | **High** | `CORE_RESULTS.md` | **bounds R-14**; signal-level I-12 | `verifier` |
| R-28 | Verification recursion `B_total = c_w/(s(1-r))`, diverges at `r = 1` | MODEL-CHECKED | `s` per layer; `r = c_{i+1}/c_i`; **`s = 0.2` reconstructed here** | **High** | `CORE_RESULTS.md` | admission predicate, pairs with R-14 | `contracts`, `verifier` |
| R-29 | A unilaterally set security parameter is the attack; declared inputs check themselves | MODEL-CHECKED | three worked construction failures | **High** | `CORE_RESULTS.md` | — | `protocol`, `contracts` |
| R-30 | `K_sim ≥ max_t Σ_i L_i(t)`; only simultaneous exclusivity counts | MODEL-CHECKED | finite-capital controller; exclusive binding observable | **High** | `CORE_RESULTS.md` | **fills the import gap**; quantifies I-10/I-11 | `risk`, `market` |
| R-18a | Seller fraud under adversarially partitioned replacement market exculpates the guilty | MODEL-CHECKED | verification depends on reaching third parties | **High** | `COMPOSITE_HYPOTHESES.md` | **extends R-18** | `verifier` |

## Advanced research — **no current production relevance**

| ID | Construction | Status | Prod. relevance | Source |
| --- | --- | --- | --- | --- |
| A-1 | Settlement-Circuit Calculus; `P^Tλ=0`, `Q_y(λ)=λ^Ty`, `τ_∞` | RESEARCH CANDIDATE | None currently | `ADVANCED_RESEARCH.md` |
| A-2 | Settlement Obstruction Order `k*` | RESEARCH CANDIDATE | None currently | `ADVANCED_RESEARCH.md` |
| A-3 | Settlement Jet Geometry; `J_k`, semantic obstruction order | RESEARCH CANDIDATE | None currently | `ADVANCED_RESEARCH.md` |
| A-4 | Semantic Lag; `χ = q-r`; `q>r` ⇒ error floor | RESEARCH CANDIDATE / MODEL-DEPENDENT | None currently | `ADVANCED_RESEARCH.md` |
| A-5 | Security Hamiltonian `H_sec = G-S`; `λ_max < 0` | RESEARCH CANDIDATE | None currently | `ADVANCED_RESEARCH.md` |
| A-6 | Non-normal / pseudospectral security | RESEARCH CANDIDATE; derivation OPEN | None currently | `ADVANCED_RESEARCH.md` |
| A-7 | Dark states; `D = ΣJ_k†J_k`, `Dψ=0` | RESEARCH CANDIDATE | None currently | `ADVANCED_RESEARCH.md` |
| A-8 | Liouvillian gap `Δ_L`; `τ_sec ~ 1/Δ_L` | RESEARCH CANDIDATE (analogy) | None currently | `ADVANCED_RESEARCH.md` |
| A-9 | Adaptive Zeno; `y* ≈ 1.593624260` | MODEL-DEPENDENT | None currently | `ADVANCED_RESEARCH.md` |
| A-10 | Economic homological distance `d_hom` | RESEARCH CANDIDATE | None currently | `ADVANCED_RESEARCH.md` |
| A-11 | Settlement contextuality | RESEARCH CANDIDATE; examples OPEN | None currently | `ADVANCED_RESEARCH.md` |
| A-12 | Security monogamy; `q_i = |⟨u_i,c⟩|²` | RESEARCH CANDIDATE | None currently | `ADVANCED_RESEARCH.md` |
| A-13 | Adversarial fiber `Ω_{z0}(ε)`; `ν = r/q` | RESEARCH CANDIDATE | None currently | `ADVANCED_RESEARCH.md` |
| A-14 | Transfinite obstruction; `ρ(y)`, dark mass | HIGHLY EXPERIMENTAL | **None** | `ADVANCED_RESEARCH.md` |
| A-15 | Valuative security; `β_v`, `Beta_sec` | RESEARCH CANDIDATE | **None** | `ADVANCED_RESEARCH.md` |
| A-16 | Security exceptional locus / Newton fan | HIGHLY EXPERIMENTAL; directions only | **None** | `ADVANCED_RESEARCH.md` |
| A-17 | Cotangent complex `L_{X/Y}`; semantic cotangent cone | HIGHLY EXPERIMENTAL | **None** | `ADVANCED_RESEARCH.md` |

---

## Superseded and corrected claims

Recorded, not deleted, per the project rule that a corrected result must remain visible so the
original error is not rediscovered.

| # | Original claim | Correction | Current valid form |
| --- | --- | --- | --- |
| S-1 | "Every sunk relationship cost creates exactly equal hold-up rent." | Historical sunk cost is not the relevant quantity; the outside option determines what is extractable. | R-12: ex-post quasi-rent `Q = max(0, C_S - O_S)`, under stated outside-option assumptions. |
| S-2 | Security modeled over two worlds `{C, E}`. | Fraud/fault/work/non-work are families, possibly open or continuous; `(1,1)` both-malicious is omitted entirely by two-world models. | R-18, and `δ_comp` (R-16) in place of pairwise `δ`. |
| S-3 | Pairwise distinguishability `TV(P_i, P_j) > 0` treated as sufficient. | An adversary may mix; a mixture can sit inside the convex hull. | R-15 counterexample; use `δ_comp`. |
| S-4 | Pack–Cover fragmentation analysis with unbounded attack multiplicity. | The adversary's capital is substantial but **finite**. | R-21 caps effective multiplicity at `M_G^eff ~ t^{-min(s_G,a)}`. |
| S-5 | Heavy-tail attack ratio computed from independent marginals. | `G`, `δ` and `u` are selected jointly by the adversary. | R-23 — qualification stands; corrected form `OPEN`. |
| S-6 | Random audit secured by a sufficiently large `k`, subject only to an objectively sampleable footprint (R-11). | The adversary performs *partial* real work, so `x_k·c_w < c_w` for every finite `k`; and check cost grows linearly while savings fall. | R-26 — the optimum lies at **very few** checks (crossing at `k = 5` for the reference parameters), not at large `k`. |
| S-7 | `K_sim` as an unquantified name with its derivation `NOT PRESENT`. | Trade volume, counterparty count and graph complexity are worthless as independence signals because the same capital rotates. | R-30 — `K_sim ≥ max_t Σ_i L_i(t)`, counting **simultaneous exclusive** binding only. Still not proof of independence. |

---

## Numbers appearing in this corpus

Per project rule: **an example must never become a protocol constant.**

| Value | Meaning | Kind |
| --- | --- | --- |
| `P = 20,000 sats` | payment in the R-14 compensation example (sats, **not** msats) | **example** |
| `c_w = 4,000 sats` | cost of honest work in that example (sats, **not** msats) | **example** |
| `δ_w > 0.20` | resulting distinguishability requirement | **derived calibration** for that example only |
| `y* ≈ 1.593624260` | optimum of the A-9 adaptive-Zeno toy model | **model constant** of that toy model |
| `ε ≥ δ/(1+δ)` | contamination collapse threshold (R-5) | **structural condition**, not a number |
| `x_k = (1-δ*)^(1/k)` | partial-work fraction (R-26): 0.800000 / 0.945742 / 0.986150 / 0.999129 at `k = 1/4/16/256` | **derived calibration** at `δ* = 0.20` |
| `k = 5` | where checking starts costing more than the attack saves (R-26) | **calibration** at 50 sats/check, `c_w = 4,000` |
| `s = 0.2` | per-layer sampling rate implied by the R-28 bond table | **reconstruction** — not stated in the source |
| `r = 1` | verification-recursion divergence point (R-28) | **structural condition** |
| 51 / 21.5 sats per contract | amortized value of timestamped intermediate states / `FAIL`-artifact content (R-27) | **example**, against `c_w = 4,000` |
| `K_sim ≥ 40,000 sats` | two simultaneously exclusively bonded actors at 20,000 each (R-30) | **example** |

**No protocol constants exist yet.** No number in this corpus has been adopted as one.

All monetary figures above are **sats**, never msats. Mixing the two silently is forbidden
(`../security/CYBERSECURITY.md` § 4).
