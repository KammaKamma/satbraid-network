# Economic security

Production-relevant economic security: what constrains the risk engine, contract settlement and
exposure accounting.

**Derivations are not repeated here.** They live in `../math/CORE_RESULTS.md` (R-1…R-14),
`../math/COMPOSITE_HYPOTHESES.md` (R-15…R-19) and `../math/SCALING_SECURITY.md` (R-20…R-25). This
file states the consequences a coding session needs.

Provenance: project-owner briefings 2026-09-06 and repository invariants. Status vocabulary:
`../math/CORE_RESULTS.md` header.

---

## 1. The governing principle

`ESTABLISHED` — invariant I-1.

> No automatic economic consequence may rely on evidence incapable of supporting that consequence.
>
> Where objective truth cannot be determined safely: **bound exposure instead of inventing truth.**

Everything below is downstream of that. SatBraid does not attempt general adjudication of
subjective quality; it attempts to make being wrong survivable.

## 2. Three results that constrain every design

Stated here because they are the ones most often forgotten.

### Capital does not create information

`R-1`: `D_S + D_B ≤ (B_S + B_B)·δ` where `δ = TV(P_C, P_E)`.

> Capital increases settlement leverage and punishment magnitude. It does **not** create
> distinguishability between worlds.

Consequence: **a bond cannot substitute for evidence.** A design that answers "the verification is
weak" with "then raise the bond" has not addressed the problem — it has moved the cost onto honest
participants (R-4), who pay `p_H·B` for the privilege.

### Deterrence and coercion move together

`R-2`: `X ≥ D - B·δ`. Deterring Seller cheating by `D` exposes an honest Seller to at least
`D - Bδ` of extortion risk. Deterrence cannot be aimed at only the guilty when the worlds look
alike.

### Identity count is not economic independence

Invariants I-10, I-11; `R-6`. One million keys controlled by one actor are one economic party.
Security weight must come from something **economically scarce or objectively verifiable** — never
from counting identities, judges, witnesses or relays.

### K_sim — now quantified

`[redteam]` 2026-09-06, `MODEL-CHECKED`. R-30. At import this was a name without a derivation; the
derivation now exists.

A protocol-internal predicate "A and B are economically independent" **does not exist** under the
threat model. What remains is a forgery-capital lower bound:

```
K_sim(A,B)  ≥  max_t  Σ_i L_i(t)
```

`L_i(t)` is the capital of `i` **simultaneously and exclusively** bound at time `t`.

**The part that governs any reputation or history feature:** trade volume, counterparty count, graph
complexity and separate on-chain provenance are **worthless** as independence signals, because the
same capital rotates. One hundred trades at 20,000 sats give `K_sim ≥ 20,000`, **not** 2,000,000.
Only simultaneous exclusivity is countable — and a time slice without global ordering is itself an
open problem (I-17).

**`K_sim` remains not proof of independence.** It says only what a separation was not simulable
below. It MUST NOT be used as an independence predicate in any settlement, limit or scoring rule.

## 3. Bounded exposure

`ESTABLISHED` — I-18, I-19. **Not implemented**; this is the specification the risk engine must
meet.

No agent may risk more than its explicit local exposure limit. Six limits, with notation:

| Symbol | Limit | Bounds |
| --- | --- | --- |
| — | maximum single payment | one authorization |
| `H_contract` | maximum contract exposure | one contract |
| `H_counterparty` | maximum counterparty exposure | all contracts with one counterparty |
| `H_global` | maximum total open exposure | the whole portfolio |
| `H_daily` | maximum daily spending | a rolling time window |
| — | human-approval threshold | above it, a person decides |

### Why the limits are a set, not a menu

`H_counterparty` bounds exposure per **identity**, and identities are free (I-10). An adversary
holding a hundred identities faces a hundred times the per-counterparty limit. **`H_global` is
therefore the limit that actually binds against a Sybil**, and no per-relationship control
substitutes for it.

`../math/SCALING_SECURITY.md` sharpens this: fragmentation (R-20) may let an attacker split one
large attack into many small ones each under every per-item threshold, bounded only by capital
(R-21). Shared deterrence does not add across relationships (R-24, R-25).

### Definition of exposure

To be fixed before the risk engine is built (ADR pending). Working definition:

> **Exposure** is the maximum amount an agent can lose from a position, counted once, at the moment
> the position is opened — not the expected loss, and not netted against amounts owed to it.

Three properties this must have:

1. **No unaccounted open exposure** (I-18). A contract with no exposure entry is a hole in the
   accounting, not a small contract.
2. **No double-counting** (I-13). Actual backing must be exclusive and enforceable before any
   credit is considered. Reputation receives zero credit, even once (ADR-0031). R-10's joint
   deterrence condition is not an exposure-accounting or collateral authorization rule.
3. **Reserved before authorized.** Exposure is reserved at authorization time, not at settlement
   time, or the window between them is unaccounted.

`OPEN`: how exposure composes across a delegation chain (A → B → C).

### Check-and-reserve must be atomic

The sharpest implementation hazard. Two concurrent intents may each observe the same remaining
budget and both pass, jointly exceeding `H_global` while each is individually valid.

**The risk engine MUST expose an atomic check-and-reserve operation, not a read-only query.** A
`check_limit() -> bool` API is the wrong shape and must not be built. See
`WALLET_SECURITY.md` § 3.

## 4. Limits MUST NOT grow with history

`ESTABLISHED` — I-14; `R-9`, `R-10`.

A perfect long con produces a history **identical** to an honest participant's. Over many jobs
`P_ever = 1 - (1-q)^N → 1`: a willing adversary eventually finds its moment, and the honest years
were option accumulation, not evidence of type.

Therefore:

- Exposure limits MUST NOT increase because a counterparty has behaved well.
- Reputation may create conditional **rent to lose**, but supplies neither a guaranteed positive
  loss to an attacker nor information distinguishing an honest participant from a perfect sleeper.

**Resolved:** zero security credit, in kernel accounting and in adapter-generated configuration.
See [ADR-0031](../ADR/0031-reputation-has-zero-security-credit.md) for the decision, attack
example and the limits of local versus network-wide budget enforcement.

Rejected: generic reputation as security collateral — `REJECTED_MECHANISMS.md` R-5.

## 5. Detection is not free

`R-4`: `D = (p_C - p_H)·B`, so `B ≥ G/(p_C - p_H)`.

Honest participants carry `p_H·B + capital cost + liquidity cost + risk cost`.

`p_H > 0` is not a modeling nicety — the threat model admits honest participants who **fail, are
slow, are offline, or run heterogeneous implementations**. Every one of those produces a false
positive.

> **Increasing `B` cannot rescue arbitrarily bad evidence without imposing costs on honest
> participants.**

And security is governed by the **worst reachable state**, not the average: the adversary chooses
when to attack (`R-8`). Any security claim quoting an average detection rate is incomplete unless
it also bounds `inf_x`.

## 6. Compensation for failed work

`R-14`: necessary condition `M · δ_w > c_w` in its bounded FAIL-path transfer model, with
`δ_w = δ_comp(H, N)` over the "worked and failed" and "did not genuinely work" families.
It is not sufficient to authorize compensation. See
[ADR-0030](../ADR/0030-failed-work-compensation-admission.md) for the resolved C-4 interpretation,
counterexample and future admission obligations. Automatic failed-work compensation is unavailable
in v0.1; task-specific feasibility remains **UNRESOLVED**.

Worked example — **an example, never a protocol constant**:

```
P = 20,000 sats,  M = P,  c_w = 4,000 sats   ⇒   δ_w > 0.20
```

(sats, not msats — see `CYBERSECURITY.md` § 4 on never mixing units.)

Three cautions:

1. `δ_w` is **not** a global protocol constant. It may be task-class dependent, and it may be zero.
2. `H` and `N` are **families, not single worlds** (R-17). The correct quantity is `δ_comp`, which
   the convex-hull trap (R-15) shows may be **zero even when every pairwise distance is positive**.
   Then no bounded `M` satisfies the condition — compensation is *unavailable* on that channel,
   not merely expensive. See `../math/OPEN_QUESTIONS.md` C-4.
3. Neither **execution introspection** nor **trusted hardware** is assumed. Either would need its
   own ADR and threat analysis.

Rejected: replacement-market compensation, which enables default farming —
`REJECTED_MECHANISMS.md` R-8.

## 7. Witness economics

`R-13`. **Payment ≠ incentive.**

Outcome-independent payment solves **participation**. It does not deliver incentive compatibility.
Both conditions must be checked separately; a mechanism satisfying only one is broken.

Honest production dominates when `p_d·b > c_w + β` (detection probability × bond, against work cost
plus bribe). Four consequences:

- A witness paid the same for real work and a fake FAIL has a **shirking incentive**.
- **Bonds only matter if shirking is detectable.** At `p_d = 0` no bond satisfies the condition —
  the bond is a deposit, not collateral. I-1 applied to witnesses.
- **Cost incidence cannot disappear.** It may be allocated to Seller, Buyer, shared, a pool, or
  pre-funded contract cost — every allocation has economic effects, none removes the cost.
- **A common pool invites Sybil drain** unless economically constrained (I-10).

**Three witness constructions are already rejected** (`REJECTED_MECHANISMS.md` R-1, R-2, R-3, and
R-10 for pools). **No construction is recorded as accepted.** Read those records before designing a
witness or replication mechanism.

## 8. Subjective work

`ESTABLISHED` — I-22.

- Do **not** attempt general adjudication.
- Use **bounded mutual exposure and small milestones**. Milestones are the granularity at which
  exposure is bounded; several small ones risk less per step than one large one.
- Automatic slashing on subjective evidence is rejected — `REJECTED_MECHANISMS.md` R-6.

## 9. Absence

`ESTABLISHED` — I-9.

A timeout or missing response **may** affect liveness: ending a contract, stopping further
exposure, releasing a refund. It **MUST NOT** automatically imply fraud or guilt, because honest
participants may be slow, offline or partitioned, and the adversary controls relay and storage
roles and can manufacture absence.

Rejected: absence as fraud — `REJECTED_MECHANISMS.md` R-7.

## 9a. Task-class admission — new, and it gates the product

`[redteam]` 2026-09-06, `MODEL-CHECKED`. R-28 with R-14.

For the recursive-verification and failed-work compensation models, the respective necessary
conditions are:

```
r < 1                    verifying is strictly cheaper than producing        (cost)
δ_w^rob > c_w / M        work is distinguishable from cheap simulation       (information)
```

`r = c_{i+1}/c_i` is the cost ratio between a verification layer and the layer below it. The
verification recursion has total bond `B_total = c_w / (s·(1-r))` and **diverges at `r = 1`**:
that recursive construction cannot obtain a finite total bond at `r >= 1`. This does not prove
that every possible verification procedure or explicitly accepted contract is impossible.

These formulas are not a directly implementable security admission check: untrusted declarations
of `r`, costs or delta do not establish their premises, and necessary conditions do not establish
a mechanism. ADR-0030 states the proof obligations. Ordinary bounded payments for accepted
deliverables do not require a proof that failed effort can be compensated.

Two adjacent results constrain how the information condition may be met:

- **R-26** — partial work defeats any finite audit count. The attacker sets the fraction it computes;
  `x_k·c_w < c_w` for every finite `k`. Audit count is not a security dial, and the cost optimum sits
  at very few checks.
- **R-27** — a signal whose production amortizes across the contracts of a task class carries
  asymptotically `δ_w = 0`, and signals **do not add**. Any proposed work signal must first state
  what binds its production per contract.

## 9b. Who sets the parameter

`[redteam]` 2026-09-06, R-29, invariant I-33.

> A security-bearing parameter set unilaterally by one party **is** the attack, regardless of how
> the formula above it looks.

Three separate construction attempts failed at exactly this point — a class hit rate realized at the
audited party's own declaration, a compensation share that must be simultaneously large and small,
and a sampling distribution the buyer alone declares. None failed at cryptography.

Corollary: an admission threshold built from **declared** quantities checks the declaration against
itself. Thresholds need measured or on-chain-countable inputs.

## 10. What a risk engine should take from this

1. Enforce all six limits; treat `H_global` as the binding one.
2. Atomic check-and-reserve, never a query.
3. No limit growth on history.
4. Every open position has an exposure entry; no double-counting of any backing asset.
5. Calibrate on the worst reachable case, not the average.
6. Assume penalties may be **externally hedged** — a forfeited bond is not necessarily a loss to
   the adversary (the `u` factor in R-22). This is a threat-model capability, not pessimism.
7. Nothing in `../math/SCALING_SECURITY.md` authorizes a number. Those results inform judgment;
   they are `RESEARCH CANDIDATE` or `MODEL-DEPENDENT`.

---

## See also

- `SECURITY_INVARIANTS.md` — normative rules, testable forms
- `THREAT_MODEL.md` — the adversary
- `VERIFICATION_LIMITS.md` — what verification can establish
- `REJECTED_MECHANISMS.md` — **read before proposing a mechanism**
- `../math/RESULT_INDEX.md` — every result, status and code linkage
- `../math/DEPENDENCY_GRAPH.md` — which results supersede which
