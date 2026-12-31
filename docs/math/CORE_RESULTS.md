# Core mathematical results

Production-relevant results. These currently influence protocol, contracts, risk, verification and
settlement design. Experimental frameworks are in `ADVANCED_RESEARCH.md` and **must not** be treated
as architecture requirements.

Status vocabulary: `PROVEN`, `DERIVED`, `NUMERICALLY CHECKED`, `MODEL-DEPENDENT`, `PLAUSIBLE`,
`RESEARCH CANDIDATE`, `OPEN`, `REJECTED`. Never promote a result to a stronger status.

**Provenance.** Results R-1…R-25 were supplied by the project owner in the knowledge-import
briefings of 2026-09-06 (`[briefing]`) as statements, symbols and assumptions **without** full
derivations. Nothing there was re-derived during the import, per explicit instruction.

Results R-26…R-30 arrived on 2026-09-06 from the separate adversarial-analysis repository
(`[redteam]`; that repository is not public). They carry a stronger
provenance than the rest of this file:

> **`MODEL-CHECKED`** — a runnable model exists, and **this project re-ran it**. On 2026-09-06 all
> five referenced models (`import14_check`, `witness_incentive`, `import17_check`,
> `delta_w_sources`, `import18_check`) executed to completion with exit 0 and every assertion
> holding. Each numeric claim in the source document was additionally recomputed independently here
> and matched exactly. Two observations from that re-run are in `OPEN_QUESTIONS.md`
> § Feedback to the analysis repo.

`MODEL-CHECKED` is **not** `PROVEN`. It means the stated model was executed and behaved as claimed.
It says nothing about whether the model is the right model.

Index of every result with status and code linkage: `RESULT_INDEX.md`.
Dependency structure: `DEPENDENCY_GRAPH.md`.

---

## R-1 · Two-sided settlement bound

**Status:** `PROVEN` under model (status as stated in briefing) · **Production relevance: High**

```
D_S + D_B  ≤  (B_S + B_B) · δ
```

with

```
δ = TV(P_C, P_E)
```

### Symbols

| Symbol | Meaning |
| --- | --- |
| `C` | the world in which the **Seller cheats** |
| `E` | the world in which a **malicious Buyer extorts an honest Seller** |
| `P_C`, `P_E` | observation distributions in worlds `C` and `E` |
| `B_S`, `B_B` | bounded Seller-side and Buyer-side stake (bond / maximum loss) |
| `D_S`, `D_B` | achievable deterrence against Seller cheating and against Buyer extortion |
| `TV` | total variation distance between distributions |

### Interpretation — the load-bearing sentence

> **Capital buys economic range. It does not buy information.**

Increasing `B_S` or `B_B` scales the *magnitude* of what settlement can move. It does not increase
`δ`, which is a property of the observation channel alone. If the two worlds look alike, no bond
size makes settlement able to tell them apart.

### Limits

- Bounded stake is assumed: losses live in `[0, B]`.
- `δ` is a distance between **two** distributions. Where the real hypotheses are families rather
  than single worlds, the pairwise `δ` **overstates** what settlement can achieve — see
  `COMPOSITE_HYPOTHESES.md` R-16 (composite distinguishability) and the convex-hull trap R-15.
- **Must not** be simplified into an identity-count or majority-vote argument. More judges do not
  raise `δ` (see R-6, effective sample size).

### R-1 is a special case, and its label needs care

`[redteam]` § 4. R-1 is `PROVEN` and sharp, but it is stated over **two** worlds. The general form is
**R-19**, the `n`-world support function, and R-1 is its special case at `λ = e_C − e_E`:

```
‖P_C − P_E‖_var = 2·TV(P_C, P_E)
⇒  ((B_S + B_B)/2) · 2·TV  =  (B_S + B_B)·TV
```

Verified here on 2026-09-06 both analytically and by the source model, which reports the special case
reproducing exactly.

> **Standing caution.** As long as this corpus contains results carrying pairwise `TV` numbers,
> R-15/R-16 apply against them: **every pairwise distinguishability figure is potentially too
> optimistic.** The analysis repo carries this as an open audit debt against its own holdings, not as
> settled — and so should this one.

**Do not re-derive.** Per briefing instruction.

---

## R-2 · Bilateral dispute-information bound

**Status:** `PROVEN` under model · **Production relevance: High**

Three worlds: `H` (honest baseline), `C` (Seller cheats), `E` (malicious Buyer extorts an honest
Seller). Seller loss `L(Z) ∈ [0, B]` is a bounded function of the observed transcript `Z`.

```
D = E_C[L] - E_H[L]          (deterrence: extra loss imposed when the Seller cheats)
X = E_E[L] - E_H[L]          (coercion: extra loss imposed on an honest Seller under extortion)

D - X  ≤  B · TV(P_C, P_E)

⇒  X  ≥  D - B·δ             with  δ = TV(P_C, P_E)
```

### Interpretation

If `C` and `E` are observationally similar, **deterrence and coercion move together**. Any
mechanism that makes cheating expensive for the Seller by `D` necessarily exposes an honest Seller
to at least `D - Bδ` of extortion risk. Deterrence is not free and cannot be aimed.

This is the formal content behind invariant I-1: punishing on evidence that cannot distinguish the
worlds punishes the honest case too.

---

## R-3 · Observational-equivalence impossibility

**Status:** `PROVEN` under model · **Production relevance: High**

> If `P_C = P_E`, then no settlement mechanism — deterministic **or randomized** — using only those
> observables can selectively punish Seller cheating without corresponding Buyer-extortion exposure.

### Interpretation

```
Randomness trades errors. Randomness does not create missing information.
```

A randomized rule can move probability mass between false-positive and false-negative outcomes. It
cannot manufacture a distinction the observation channel does not carry. This is R-2 at `δ = 0`.

### Quantifiers, stated explicitly

The claim is over mechanisms whose **only** input is the observables whose distributions are `P_C`
and `P_E`. A mechanism with access to a *different* observation channel is outside the scope of the
statement. Enlarging the channel is the only escape, and it is an engineering problem, not a
settlement-rule problem.

---

## R-4 · Detection, deterrence and false positives

**Status:** `DERIVED` · **Production relevance: High**

```
p_C = P(punish | cheat)
p_H = P(punish | honest)

D = (p_C - p_H) · B

B  ≥  G / (p_C - p_H)          (bond needed to deter a gain G)
```

Honest-participation cost carries at least:

```
p_H·B  +  capital cost  +  liquidity cost  +  risk cost
```

### Interpretation — why bigger bonds are not a fix

> **Increasing `B` cannot rescue arbitrarily bad evidence without imposing costs on honest
> participants.**

As `(p_C - p_H) → 0`, the required bond diverges. And the same `B` appears in the honest
participant's expected cost through `p_H·B`. Bad evidence therefore taxes honesty at exactly the
rate it fails to deter cheating. A protocol that "solves" weak verification by raising bonds is
transferring the cost onto honest participants, not removing it.

`p_H > 0` is not a modeling nicety: the threat model admits honest participants who fail, are slow,
are offline, or run heterogeneous implementations (`../security/THREAT_MODEL.md`). Each of those
produces false positives.

---

## R-5 · Robust / adversarial evidence

**Status:** `DERIVED` · **Production relevance: High**

Against an adversary that may transform its own observable output (channels `K_C`, `K_E`):

```
δ_*  =  inf_{K_C, K_E}  TV(P_C K_C , P_E K_E)

D - X  ≤  B · δ_*
```

`δ_*` is the **robust** distinguishability: what survives an adversary that shapes what the
mechanism sees. Design must use `δ_*`, not `δ`, wherever the adversary controls any part of the
observation pipeline — which the threat model says it does (Storage, Relay, and its own reporting).

### Contamination model

With an `ε` fraction of contaminated observations:

```
δ_ε  =  max( 0 , (1-ε)·δ - ε )
```

**Collapse condition:**

```
ε  ≥  δ / (1 + δ)      ⇒   δ_ε = 0
```

### Interpretation

Distinguishability degrades **faster than linearly** in contamination, and hits exactly zero at a
finite contamination level. For weak evidence (small `δ`), the tolerable contamination is
approximately `δ` itself — a channel with `δ = 0.1` collapses at roughly 9% contamination.

**Assumption:** the specific contamination model under which this holds was not supplied in full.
Status is `MODEL-DEPENDENT`; treat the exact constant as calibration, not as a law.

---

## R-6 · Correlated panels and pseudo-independence

**Status:** `DERIVED` · **Production relevance: High**

For `n` observers with equicorrelation `ρ`:

```
n_eff  =  n / (1 + (n-1)·ρ)
```

### Interpretation

> **Large judge count does not imply large independent information.**

As `n → ∞` with fixed `ρ > 0`, `n_eff → 1/ρ`. The effective sample size **saturates**. Adding
observers past that point adds cost and adds no information.

This is invariant I-12 with a number attached. Note it holds even for observers who are
*genuinely different actors* — correlation arises from observing the same evidence, using the same
model family, or sharing a prompt. Sybil control (I-10) makes it strictly worse: there `ρ → 1` and
`n_eff → 1`.

Gaussian/KL calculations underlying this were referenced but not supplied. `OPEN`.

---

## R-7 · Evidence sample complexity

**Status:** `DERIVED` · **Production relevance: Medium-High**

For sequential i.i.d. evidence, with type-I error `α` and type-II error `β`:

```
E_C[N]  ≥  kl(1-β || α)  /  D_KL(P_C || P_E)
```

where `kl(·||·)` is the binary KL divergence and `N` the number of observations.

### Interpretation

The number of *observations* required scales inversely with the KL divergence between worlds. This
makes the distinction the project keeps insisting on quantitative:

```
number of judges     ≠     amount of independent evidence
```

Ten judges reading one artifact is `N = 1` with `n_eff` near 1 (R-6), not `N = 10`.

Numerical examples were referenced in the briefing but not supplied. `OPEN`.

---

## R-8 · Adaptive attack selection

**Status:** `DERIVED` · **Production relevance: High**

The adversary chooses **when** and **where** to attack. Attack is profitable at state `x` when:

```
V(x) - B·q(x) - C(x)  >  0
```

| Symbol | Meaning |
| --- | --- |
| `V(x)` | attacker value at state `x` |
| `q(x)` | detection probability at `x` |
| `C(x)` | attacker cost at `x` |

Robust local margin:

```
M_min  =  inf_x [ S(x) - G(x) ]
```

### Interpretation — the design error this rules out

> **Average detection probability may be irrelevant when the attacker selects low-detection
> states.**

Security is governed by the **infimum** over states, not the mean. A mechanism with 90% average
detection and one reachable state at 5% detection has 5% security against an adversary that can
wait for that state — and the threat model grants exactly that patience.

Any security claim quoting an average detection rate is therefore incomplete unless it also bounds
the worst reachable state.

---

## R-9 · Long-con attacks

**Status:** `DERIVED` · **Production relevance: High**

Probability that an adversary with per-job attack opportunity `q` ever attacks across `N` jobs:

```
P_ever  =  1 - (1-q)^N
```

Optimal-stopping value of holding the attack option:

```
W  =  E[ max(V - K , γ·W) ]
```

with `V` the attack payoff, `K` the cost of exercising, `γ` a discount factor. A Lambert-W closed
form was referenced; it is preserved **only with its assumptions**, which were not supplied.
`MODEL-DEPENDENT`, and the closed form itself is `OPEN`.

Extreme-value threshold condition:

```
K  ≥  F^{-1}( (1-ε)^{1/N} )
```

### Interpretation

> **Long-lived agents create attack-option value. Past honesty does not prove future honesty.**

An agent that has behaved honestly through `N` jobs has been *accumulating an option*, not
demonstrating a type. Over large `N`, `P_ever → 1` for any `q > 0`: given enough interactions, a
willing adversary eventually finds its moment.

Direct consequence for the risk engine: **exposure limits must not grow with history.** See R-10.

---

## R-10 · Reputation limits

**Status:** `DERIVED` · **Production relevance: High**

> A perfect long-con may produce an honest-looking history **identical** to that of an actually
> honest participant.

Therefore reputation may create:

- **economic rent to lose** — a possible deterrent conditional on the actor valuing future rent, and
- **not** information about sleeper-adversary type.

These are different things and the project must not conflate them. Modeling *rent at risk*
does not establish a positive guaranteed loss or recoverable backing. ADR-0031 assigns it zero
production security credit. Reputation as *evidence of type* is invalid for the identical
histories in this construction.

### Shared reputation and joint exit scams

For a set `S` of relationships sharing one reputation asset:

```
L(S)  = loss inflicted on the common controller if S is burned
G(S)  = gain available from defecting on all of S simultaneously
```

Local safety on each relationship is **not sufficient**. The required condition is joint:

```
Σ_{i∈S} g_i  ≤  L(S)      for all S
```

### Interpretation — the failure this catches

A shared reputation asset can satisfy every *pairwise* safety check while a **joint exit scam**
across all relationships remains profitable, because the single reputation is destroyed once but
the gains add up. This is invariant I-13 (no double-counting) stated as a set condition, and it is
why per-counterparty limits alone do not bound a Sybil (see `../security/ECONOMIC_SECURITY.md`).

Concrete worked examples where local safety passes and the joint scam is profitable were
referenced but not supplied. `OPEN` — construct one before relying on any shared-reputation design.

---

## R-11 · Random audit mathematics

**Status:** `PROVEN` (combinatorial) · **Production relevance: Medium** — conditional, see limit

For `N` units of work, `k` audited, `c` cheated:

```
p_detect(c)  =  1  -  C(N-c, k) / C(N, k)
```

For a single cheated unit:

```
p_detect  =  k / N
```

Bond condition to deter gain `G` per unit:

```
B  ≥  G · N / k
```

Combined audit and capital cost, with `r` the cost of capital and `c_a` the cost per audit:

```
C(k)  =  r·G·N/k  +  c_a·k

k*    =  sqrt( r·G·N / c_a )

C*    =  2·sqrt( r·G·N·c_a )
```

### The limit that makes this conditional — do not drop it

> This applies **only when cheating leaves an objectively sampleable footprint.**

If the cheated unit is indistinguishable on audit, `p_detect` is the probability of *sampling* the
unit, not of *detecting* the cheat, and every formula above overstates security. Random audit is a
sampling result, not a verification result — it presumes verification works on the sampled item.

This is the one constructive positive result in this file, and it is the shape the project should
look for: a mechanism whose security rests on something objectively checkable.

---

## R-12 · Hold-up and quasi-rent (O-102)

**Status:** `DERIVED`, and a **correction of an earlier claim** · **Production relevance: Medium**

### Superseded claim

> **ORIGINAL:** "Every sunk relationship cost creates exactly equal hold-up rent."
>
> **CORRECTION:** the relevant quantity is the **ex-post quasi-rent** `Q` under stated
> outside-option assumptions — not the historical sunk cost.
>
> **CURRENT VALID FORM:** as below.

```
Q  =  max(0 , C_S - O_S)
```

with `C_S` the continuation value of the relationship and `O_S` the outside option. Where an
alternative gross value `A` and a re-entry/rebuild cost `K_re` exist:

```
O  =  A - K_re
Q  =  C - A + K_re
```

If termination provides deterrence with probability `p`:

```
D      =  p·Q
R_cap  =  Q
⇒  R_cap / D  =  1/p
```

### Interpretation and limits

> **Historical sunk cost is not automatically equal to hold-up rent.**

What can be extracted is bounded by the *ex-post* difference between staying and leaving, which
depends on the outside option — not by what was historically spent. A large past investment with a
good outside option creates little exploitable rent.

`R_cap / D = 1/p` holds **under the stated narrow model only**. It says the extractable rent
exceeds the deterrence it provides by the inverse detection probability — so weak detection makes
termination-based deterrence expensive relative to the coercion it enables. Same shape as R-4.

---

## R-13 · Witness incentives (O-118)

**Status:** `DERIVED` · **Production relevance: High**

> **Payment ≠ incentive.**

Outcome-independent payment `w` solves **participation**. It does **not** automatically deliver
incentive compatibility. These are two separate conditions and must be checked separately.

Honest production dominates, under the simplified model, when:

```
p_d · b  >  c_w + β
```

| Symbol | Meaning |
| --- | --- |
| `c_w` | cost of honest witness production |
| `p_d` | probability that shirking is detected |
| `b` | witness bond |
| `β` | bribe offered for a dishonest report |

The **participation** condition is separate and must also hold; a mechanism satisfying only one is
broken.

### Consequences

- A witness paid the same for real work and for a fake FAIL has a **shirking incentive**.
- **Witness bonds only matter if shirking can be detected.** At `p_d = 0` the condition is
  unsatisfiable for any bond — the bond is a deposit, not collateral. This is I-1 applied to
  witnesses.
- **Cost incidence cannot disappear.** Witness cost may be allocated to Seller, Buyer, shared,
  a pool, or pre-funded contract cost — every allocation creates corresponding economic effects,
  and none removes the cost.
- A **common pool is vulnerable to Sybil drain** unless economically constrained: an adversary that
  creates identities cheaply (I-10) supplies its own witnesses and extracts from the pool.

Rejected witness constructions: `../security/REJECTED_MECHANISMS.md` R-1…R-3. **Read those before
designing any witness or replication mechanism.**

---

## R-14 · Compensation and work distinguishability

**Status:** `DERIVED` necessary condition · **Production relevance: High**

Two seller states:

```
H  =  worked, and then failed
N  =  did not genuinely work  (cheapest FAIL strategy)
```

For a FAIL-path transfer `T`, the incentive to actually work is:

```
U_H - U_N  =  E_H[T] - E_N[T] - c_w
```

Define work distinguishability and bound the transfer:

```
δ_w  =  TV(P_H , P_N)
0 ≤ T ≤ M
```

**Necessary condition** for a uniform positive work incentive in this bounded-transfer model
(production interpretation and full admission obligations: ADR-0030):

```
M · δ_w  >  c_w
```

### Worked example — `NUMERICALLY CHECKED`, and an **example, not a protocol constant**

```
P    =  20,000 sats     (payment; sats, not msats)
M    =  P  =  20,000 sats
c_w  =   4,000 sats     (cost of honest work)

⇒  δ_w  >  4,000 / 20,000  =  0.20
```

So compensating a failed job requires the protocol to distinguish "worked and failed" from "did not
work" with total-variation distance **above 0.20** — a substantial evidentiary demand.

> **`δ_w` is not automatically a global protocol constant.** It may be task-class dependent, and it
> may be **zero**. All three numbers above are calibration for one example, not protocol constants.

### Interpretation

Compensation cannot safely depend on work effort if the protocol has no evidence capable of
distinguishing work from cheap simulation. Two things must **not** be silently assumed to close the
gap:

- **execution introspection** — that the protocol can observe what the seller computed;
- **trusted hardware** — that an attestation establishes what ran.

Neither is assumed by SatBraid. Either would require its own ADR and threat analysis.

`H` and `N` are moreover **families, not single worlds** — see `COMPOSITE_HYPOTHESES.md` R-15,
which can drive the composite `δ_w` to zero even when every pairwise distance is positive.

---

# Red-team results (R-26…R-30)

`[redteam]` 2026-09-06, `MODEL-CHECKED` and re-run here. These **sharpen or bound** earlier results
rather than contradicting them.

## R-26 · Partial work breaks any finite sample count

**Status:** `MODEL-CHECKED` · **Production relevance: High** · **bounds R-11**

R-11 (random audit) carries one stated condition — cheating must leave an objectively sampleable
footprint. This is a **second, sharper** condition.

The adversary can perform *real work*. It therefore chooses not between "work" and "do nothing" but
the **fraction `x`** it actually computes. With `k` hidden checks and divisible work:

```
P_H(PASS) = 1
P_N(PASS) = x^k
δ         = 1 - x^k
```

To push separation down to a threshold `δ*` it suffices to set

```
x_k = (1 - δ*)^(1/k)
```

Recomputed independently here, `δ* = 0.20`, `c_w = 4,000 sats`:

| `k` | `x_k` | attacker cost |
| --- | --- | --- |
| 1 | 0.800000 | 3,200 sats |
| 4 | 0.945742 | 3,783 sats |
| 16 | 0.986150 | 3,945 sats |
| 256 | 0.999129 | 3,997 sats |

**For every finite `k`, `x_k · c_w < c_w`.** The attacker works almost fully and still pays less
than honest full work. No finite audit count closes this.

### The usable half — and it points the other way

Savings fall with `k` while **check cost rises linearly**. At 50 sats per check:

| `k` | saving | check cost | verdict |
| --- | --- | --- | --- |
| 4 | 217 | 200 | checking pays |
| **5** | **175** | **250** | **checking costs more** |
| 16 | 55 | 800 | checking costs more |

**The crossing sits between `k = 4` and `k = 5`** — our recomputation locates it one step tighter
than the source document, which contrasts `k = 4` against `k = 16`.

> **Implementation consequence.** An optimum exists and it lies at **very few checks**. An audit
> parameter turned up "to be safe" makes the system more expensive without closing the residual
> attack. Any configurable `k` must ship with the crossing computed for its own parameters.

## R-27 · Amortizable signals are not signals

**Status:** `MODEL-CHECKED` · **Production relevance: High** · **bounds R-14**

Four candidate sources for "did the seller really work" were tested:

| Source | Result |
| --- | --- |
| covert sample audits | `δ_w = s·(1-f)` exactly, `f` = fraction of auditors under attacker control. Exceeds 0.20 only for `s > 0.25` at `f = 0.2` — that is no longer sampling, it is double production |
| timestamped intermediate states | **51 sats/contract** after amortization against `c_w = 4,000`. Break-even at the **second** contract of the same class |
| resource proof / PoW | `δ_w = 0` with respect to task relevance, **and no admissible parameter range exists**: `R < c_w` is cheaper to buy than to work; `R ≥ c_w` costs more than the work it attests |
| content of the `FAIL` artifact | near-miss generator, **21.5 sats/contract**; plus a new attack surface **against honest sellers** |

**The rule:**

> A signal whose production is amortizable across the contracts of a task class carries
> asymptotically `δ_w = 0`. Every signal proposal must first answer what binds its production
> **per contract**.

### Signals do not add

A source with `δ = 0` does not lift the combination — measured 0.160 alone and combined. **`TV` is
not a sum.** This is invariant I-12 ("more judges do not add independent information") at the
*signal* level rather than the *person* level, and it holds for the same reason.

## R-28 · The verification recursion — an admission predicate

**Status:** `MODEL-CHECKED` · **Production relevance: High**

Every verification layer inherits the incentive problem of the layer below: "report without working"
dominates at any fee, because `FAIL` asserts the *absence* of an artifact (cost 0) while `PASS`
asserts its existence (cost `c_w`). Forcing layer 1 by sampling with a bond makes layer 1 need the
same, and so on. With sampling rate `s` per layer and cost ratio `r = c_{i+1}/c_i`:

```
B_total  =  c_w / ( s · (1 - r) )
```

Recomputed here, `c_w = 4,000`, **`s = 0.2`**:

| `r` | `B_total` | layers |
| --- | --- | --- |
| 0.9 | 200,000 sats (10× contract price) | 79 |
| 0.5 | 40,000 sats (2×) | 12 |
| 0.1 | 22,222 sats (1.1×) | 4 |
| 1.0 | **diverges** | — |

Layer counts verified against `c_w · r^n < 1 sat`: 79 / 12 / 4 exactly.

> **The recursion terminates exactly when verifying is strictly cheaper than producing.**

This is **not a mechanism** — it is a **predicate over task classes**, and therefore directly
implementable as an admission check. Classes with `r ≈ 1` (verifying means rebuilding) are
unreachable by any procedure and any amount of capital.

Together with R-14 this gives **two model-specific necessary conditions** (ADR-0030):

```
r < 1                    (cost)
δ_w^rob > c_w / M        (information)
```

These constrain the respective recursive-verification and failed-work compensation constructions.
They are neither sufficient admission proofs nor universal requirements for every bounded,
explicitly accepted deliverable payment. Untrusted declarations cannot establish their premises.

**Note:** `s = 0.2` is our reconstruction — the source states the table but not `s`. See
`OPEN_QUESTIONS.md` § Feedback to the analysis repo.

## R-29 · Whoever sets the parameter decides the outcome

**Status:** `MODEL-CHECKED` · **Production relevance: High**

Three consecutive construction attempts in the analysis repo died at the **same** place, none of
them at cryptography:

| Attempt | The parameter | Who set it | How it broke |
| --- | --- | --- | --- |
| second-source adjudication | `q`, the class hit rate | realized in dispute at the `π` written by the audited party | gate binds ex ante, reality decides ex post |
| no-fault default | `ρ`, the compensation share | contract negotiation, in practice market power | must be large against the extorting buyer and small against the non-delivering seller — **one quantity, two directions** |
| trace sampling | `π_step`, step costs `c_i`, `k` | entirely the buyer | compensation switchable off at zero cost; "cost-weighted" drawing is in truth **declaration-weighted**, hit probability 0.008 instead of the claimed curve |

> **A security-bearing parameter set unilaterally by one party *is* the attack — regardless of how
> the formula above it looks.** And an admission threshold built from **declared** quantities checks
> the declaration against itself. Admission thresholds need measured or on-chain-countable inputs.

**Directly affects** every contract field in `crates/protocol`: `EvidenceRequirement`, `Deadline`,
milestone shaping, and any later audit or sampling rate.

## R-30 · K_sim — the simulation-capital lower bound

**Status:** `MODEL-CHECKED` · **Production relevance: High** · **fills the gap left at import**

At import, `K_sim` was recorded as a name with its derivation `NOT PRESENT`. It is now available.

A protocol-internal predicate "A and B are economically independent" **does not exist** under the
threat model — a common controller can reproduce any finite observable transcript given the
necessary finite capital. What remains is a forgery-capital lower bound:

```
K_sim(A,B)  ≥  max_t  Σ_i L_i(t)
```

where `L_i(t)` is the capital of `i` **simultaneously and exclusively** bound at time `t`.

Two simultaneously exclusively bonded actors at 20,000 sats each give `K_sim ≥ 40,000 sats`. That
proves **no independence**; it says only: *separating these was not simulable for less than 40,000.*

### The part that hits reputation and history plans directly

Trade volume, counterparty count, graph complexity and separate on-chain provenance are
**worthless** as independence signals. **The same capital rotates:** 100 trades at 20,000 sats give
`K_sim ≥ 20,000`, **not** 2,000,000.

Only **simultaneous exclusivity** counts — a time slice through the capital-flow graph. And a time
slice without global ordering is itself an open problem (I-17).

The standing caveat survives unchanged: **`K_sim` is not proof of independence.**

---

## See also

- Families of worlds and why pairwise distance misleads: `COMPOSITE_HYPOTHESES.md`
- Fragmentation, capital scaling, tails: `SCALING_SECURITY.md`
- Experimental frameworks (not architecture): `ADVANCED_RESEARCH.md`
- Production consequences: `../security/ECONOMIC_SECURITY.md`
- Open questions: `OPEN_QUESTIONS.md`
