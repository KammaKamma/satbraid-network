# ADR-0029: Seller-side exposure is bounded locally, never compensated

Date: 2026-09-13. Status: accepted. Resolves the TASK_QUEUE open question "seller-side exposure is
not bounded by anything in `crates/risk`" under an explicit owner decision to design seller-side
accounting. No frozen dependency direction changes; no new crate.

## Context

Every limit in `satbraid_risk::RiskLimits` is denominated in `Msat` of *outgoing payment*. They
bound what a **buyer** can lose. A seller's exposure differs in kind: work already performed and
not yet paid for — GPU hours and electricity spent whether or not the counterparty pays.

Checked against the code rather than assumed (2026-09-13): `satbraid_protocol::contract::Milestone`
carries `amount: Msat`, the *payment* for an increment, and **no representation of a seller's cost
exists anywhere in the workspace**. Milestone granularity therefore bounds the *payment a seller
was promised and did not receive*, never *what the seller spent producing it*. The two coincide only
if the seller's cost per milestone is itself bounded and tracks the milestone price — a relationship
nothing in the code expresses, checks, or enforces.

## Decision

Add seller-side exposure accounting to `crates/risk` as types that are **siblings of, and never
interchangeable with**, the existing buyer-side ledger. The mechanism is purely **preventive and
local**: it decides whether this agent performs *more* work. It never decides anything about the
counterparty.

1. **A distinct domain type for seller cost.** Seller cost is the agent's own local valuation of
   work it is about to perform. It is denominated in `Msat` for arithmetic, but wrapped in a
   separate newtype so it can never be added to, compared against, or substituted for a payment
   amount by accident. A seller's cost estimate is a local operational figure; it is never a
   protocol claim, never transmitted as evidence, and never binding on anyone else.

2. **Limits on outstanding unpaid work**, mirroring the buyer-side shape: per contract, per
   counterparty, global, and — the one that actually prevents the ruinous case — a bound on work
   performed before any payment from that counterparty has ever settled.

3. **One atomic check-and-commit**, mirroring `RiskLedger::try_reserve`: a single operation that
   checks every limit and records the commitment under one lock, with no separate
   `would_exceed() -> bool` query anywhere. A query API invites a check-then-act race, exactly as
   on the buyer side.

4. **Settlement releases; nothing else does.** Confirmed payment for a milestone releases that
   outstanding amount. **Timeout, silence, dispute, or a FAIL result release nothing and establish
   nothing.** Unpaid work simply remains outstanding and keeps consuming this agent's own budget.

Point 4 is the whole design. Because outstanding work is never written off, a counterparty that
stops paying automatically exhausts the seller's configured budget for it, and the seller stops
working for that counterparty — without any layer ever having to decide *why* payment stopped.
This is `CLAUDE.md`'s own rule applied to the seller side: where truth cannot be established,
bound exposure instead of adjudicating.

## What this deliberately is not

Each of these was considered and rejected against `docs/security/REJECTED_MECHANISMS.md`:

- **Not compensation.** Nothing pays the seller for unpaid work. That is R-8
  (replacement-market compensation), whose validity depends on C-4 (`M·δ_w > c_w`) — still `OPEN`.
  Compensation that cannot distinguish "worked and failed" from "did not work" pays both
  identically and makes defaulting a business.
- **Not a bond or escrow.** Raising bonds to solve weak evidence is `REJECTED_MECHANISMS`
  § Patterns 7: it taxes honest participants at `p_H·B` and diverges as `(p_C − p_H) → 0`.
- **Not reputation-gated.** No limit widens because a counterparty has history, volume or a good
  track record — R-5, and C-2 remains undecided. A counterparty's past payments release only the
  specific outstanding amounts they actually paid.
- **Not identity-counting.** Limits are per counterparty *key*, with no assumption that distinct
  keys are distinct economic actors (I-10/I-11, R-4). Sybil identities let a counterparty obtain a
  fresh per-counterparty budget; the global bound is what actually caps total loss, and is
  therefore the limit that matters. Stated here so it is not mistaken for a defence it is not.
- **Not a fraud determination.** Refusing to perform *further* work is declining future business,
  not an economic consequence imposed on anyone. No timeout marks a counterparty as dishonest,
  publishes anything, or feeds any dispute (R-7, I-9: absence is not proof).
- **Not a new crate.** `crates/risk` is already "exposure accounting and limits" per `CLAUDE.md`.
  Seller exposure is exposure. Adding a crate would change the frozen dependency graph for no
  structural gain.

## Consequences and limits

The bound is only as honest as the seller's own cost estimate: an agent that under-declares what a
job costs it will under-count its exposure. Nothing can validate that figure from outside, because
only the seller knows its own electricity and hardware costs. This is a local operational input,
exactly like the buyer-side limits, which are also configuration this crate does not judge.

This bounds *loss*, it does not prevent it. A seller that performs work for a counterparty that
never pays still loses that work, up to the configured budget. The guarantee is that the loss is
bounded by a number the operator chose in advance, rather than unbounded. That is the entire
claim, and marketing material must not state more: **SatBraid bounds buyer exposure through
`RiskLedger` and seller exposure through this ledger; neither makes anyone whole.**

Does not address, and must not be read as addressing: `ECONOMIC_SECURITY.md`'s R-2
(`X ≥ D − B·δ`, honest-seller extortion risk) or R-4 (`p_H·B`). Those are properties of the
underlying game, not of local accounting.
