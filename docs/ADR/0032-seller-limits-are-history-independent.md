# ADR 0032: Seller limits are history-independent (supersedes ADR-0029's opening gate)

- Status: Accepted
- Date: 2026-09-13
- Supersedes: the `max_unpaid_before_first_settlement` gate in
  [ADR-0029](0029-seller-side-exposure-bounding.md). The rest of ADR-0029 stands unchanged.

## Context

ADR-0029 gave `SellerLimits` four limits. Three are pure configuration. The fourth,
`max_unpaid_before_first_settlement`, applied only until a counterparty had settled something with
this agent, and then stopped applying — so that counterparty's effective budget grew once it had
paid once.

A concurrent session flagged this against [ADR-0031](0031-reputation-has-zero-security-credit.md)
while merging. The flag is correct:

- **T-14** (`docs/security/SECURITY_INVARIANTS.md`): *limits are a pure function of configuration —
  **not** of counterparty history.*
- **ADR-0031**: reputation, history, trade volume and estimated future rent receive **zero**
  security credit.

ADR-0029 defended the gate on the grounds that it "affects exactly one gate and widens no other
limit, which is what keeps this from being reputation (R-5)." **That defence is wrong.** Narrowness
is not the property T-14 asks about. T-14 asks whether a limit depends on history; this one did,
and one history-dependent limit is still history-dependent. Settling once is cheap, repeatable per
identity, and exactly the kind of "honest-looking history available to a patient attacker" that
ADR-0031 refuses to credit.

## Decision

**Remove the gate.** `SellerLimits` now carries three limits, all pure configuration:
`max_unpaid_per_contract`, `max_unpaid_per_counterparty`, `max_unpaid_global`. Nothing in
`satbraid_risk::seller` records, consults or is widened by any counterparty's settlement history;
`release_on_settlement` releases the amount and stores nothing else.

This is a restoration of compliance with an already-decided invariant, not a new trade-off. Keeping
the gate would have required an ADR superseding T-14 and ADR-0031 for the seller side, with an
argument for why *having paid once* differs categorically from *reputation*. No such argument was
available, and inventing one to keep a convenience would invert the repository's own discipline.

## What is lost, stated plainly

The gate was the only thing bounding the **opening case**: performing several milestones for a
counterparty that was never going to pay for the first one. That protection is gone. What remains:

- `max_unpaid_per_counterparty` bounds total unpaid work per key, first contract included.
- `max_unpaid_global` bounds it across all counterparties — the limit ADR-0029 already names as the
  one that actually caps loss, and the only one that binds against a Sybil holding many keys.

So an operator who wants tight opening exposure now expresses it by configuring
`max_unpaid_per_counterparty` conservatively, which is history-independent and does the same job
without the invariant conflict. That is a real reduction in expressiveness and it is the correct
trade: a limit that violates a stated invariant is not protection, it is an exception waiting to be
cited as precedent.

## Enforcement

Removing the gate is invisible to tests that merely stop exercising it, so the invariant is now
asserted directly — the same discipline this repository applies to T-15…T-17 and T-21:

- `seller::tests::t14_no_limit_widens_because_a_counterparty_has_settled_before` — two identically
  configured ledgers, one with a fully-paid history, must admit and refuse exactly the same
  amounts.
- `proptests::seller::settlement_history_never_widens_any_limit` — the same property over
  randomly generated budgets and paid amounts.

Both replace earlier tests that asserted the gate's behaviour. If the gate, or anything shaped like
it, returns, these fail.

## Note on process

The conflict was introduced by the same session that wrote ADR-0029, caught by a different session
during a merge, and is resolved here by the first. Two sessions editing the same decision register
concurrently produced this and a duplicated ADR number on the same day — worth remembering before
parallelising work on `docs/ADR/` again.
