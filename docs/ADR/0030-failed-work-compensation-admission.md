# ADR 0030: Failed-work compensation is unavailable without a mechanism proof

- Status: Accepted
- Date: 2026-09-13
- Scope: resolves C-4's production interpretation; task-class feasibility remains UNRESOLVED.

## Context

R-14 is a necessary condition in a bounded FAIL-path transfer model, not a construction.
R-16 replaces two chosen distributions with adversarial families. These are compatible
statements: a necessary condition can be impossible to satisfy on a given evidence channel.
Neither the example threshold 0.20 nor a supplied estimate is an authorization capability.

## Decision

No automatic failed-work compensation or replacement-price award is enabled in v0.1.
FAIL, UNKNOWN, elapsed time, claimed effort, reputation and an agent-supplied delta cannot
authorize one. C-4 does not prohibit ordinary authorized payment for accepted deliverables,
or a separately specified return of unspent funds; neither proves effort or guilt. It does
not introduce a refund implementation or permit releasing an uncertain Lightning payment.

A future mechanism requires a superseding ADR and the following evidence before implementation:

1. Pin the task class, observable transcript, verification environment and reachable states.
   State honest and adversarial families, including mixtures, replay/amortization, partial
   work, collusion, role capture, partitions and replacement-price manipulation. Enumerated
   attacks are not assumed exhaustive.
2. Specify one implementable transfer rule and prove a positive uniform incentive margin
   against the allowed deviations in every admitted state, including actual work, verification,
   fees, bribery and opportunity costs. A positive TV separation alone is insufficient.
3. Bound total liabilities and reserve the full authorized payout budget before commitment;
   prohibit unfunded compensation promises and shared-pool Sybil drains. Bound honest-party
   loss and false-positive/coercion risk, not only an attacker's expected payoff.
4. Establish who authenticates each input and why it is valid in that scope. Unknown bounds,
   stale calibration, a changed environment or unverified declarations fail closed. A finite
   empirical success rate is not a worst-case adversarial guarantee.
5. Preserve I-1, I-7–I-14, I-18–I-21 and the independent authorization boundary; supply
   adversarial tests and review the actual transfer implementation, not just a formula.

No currently reviewed task class or compensation construction satisfies this admission package.
An objective proof of a useful intermediate deliverable may instead support a separately agreed
milestone payment under existing rules; it does not prove general effort or failure damages.

## Mathematical interpretation

For a fixed reachable state x, a transfer with range `0 <= T_x <= M_x` satisfies

```
E_P[T_x] - E_Q[T_x] <= M_x * TV(P, Q).
delta_comp(x) = inf { TV(P, Q) : P in conv(H_x), Q in conv(N_x) }.
```

Consequently a rule guaranteeing a uniform margin epsilon > 0 with common incremental
work cost c_x must satisfy `M_x * delta_comp(x) >= c_x + epsilon`. In this model,
`M_x * delta_comp(x) > c_x` is necessary, never sufficient for a complete secure mechanism.
For variable costs, the proof must use the actual cost difference for each deviation;
the single `c_w` formula cannot silently cover all costs. Transfers with a different range
need its range width in the bound. This is a bounded expected-utility model, not a theorem
about every possible contract or every preference model.

Taking an infimum matters: even without an attained closest pair, delta zero precludes a
uniform positive margin at bounded M. For a direct counterexample on two observable outcomes,
let `H = {(1/2, 1/2)}` and `N = {(1, 0), (0, 1)}`. Each listed pair has TV 1/2, yet the
half-and-half mixture in conv(N) equals H. Any transfer has the same expected value there.
At positive work cost, the mixture strictly dominates genuine work in this transfer model.
Increasing M cannot repair this. With `M = 20,000 sats` and `c_w = 4,000 sats`, even a genuine
delta of 0.20 leaves at most zero surplus, not a strict incentive.

The elementary bound follows by integrating `P(T_x > t) - Q(T_x > t)` over `0 <= t <= M_x`.
Its composite-testing context is also discussed in
[Lundborg, Modern Methods for Variable Significance Testing](https://api.repository.cam.ac.uk/server/api/core/bitstreams/6962f4af-3f00-45fe-bea2-fcf3ed606311/content).
The production decision and counterexample above are this repository's reasoning; the source
is not a security certification of SatBraid.

## Alternatives considered

- Treat `delta > 0.20` as a universal threshold: ignores task scope, costs and adversarial mixtures.
- Increase deposits or M: cannot create information, can increase honest-party harm.
- Pay for every FAIL from a common pool: buys participation without proving work; permits farming.
- Ban all tasks until this is solved: overgeneralizes a failed-work incentive model to bounded,
  explicitly accepted work. The recursive-verification cost condition R-28 is model-specific too.

## Consequences and verification

The production ambiguity is closed; constructing a qualifying compensation mechanism remains
UNRESOLVED. `crates/core/src/tests.rs::a_fail_or_unknown_verdict_never_reaches_the_rail`
already verifies that rejected verdicts do not consume a scripted rail outcome. Its later
authorized acceptance can still pay. Timeout tests preserve uncertain exposure and replay
protection. No settlement transition, payment authority, dependency or wire format is changed.
This focused review is not a full audit of adapters, deployments, custody or the whole project.
