# ADR 0052: Threshold funding stays on options C/D. Option A is measured, and not built

- Status: Accepted
- Date: 2026-09-20
- Decides: the build-or-not call **ADR-0043** left open for Option A (the coordinated MPP funding
  round), and closes the last open line in `COMPLETION_PLAN` § 2.6's table.
- Follows: ADR-0043 and its 2026-09-20 measurement addendum; ADR-0050 (the pledge half of C/D,
  built).

## Context

ADR-0043 accepted C/D as the default path and listed Option A as a possible *optimisation* for the
commit round when every funder is an online agent. It deferred the build decision behind one
UNRESOLVED: the MPP part-failure rate at realistic *N*, which it said to **measure on regtest
rather than argue about**.

That measurement was taken on 2026-09-20 against three real funder nodes, each with its own channel
to one payee (`docs/testing/REGTEST_CLN.md`):

| Case | Result |
| --- | --- |
| All 3 parts of one invoice | `paid`, 60,000 msat received |
| 2 of 3 parts | Held, then `failed` between t+60s and t+90s. Invoice `unpaid`, payee balance unchanged, **no funder out of pocket** |

So the mechanism works, and its failure mode costs locked liquidity for under ninety seconds rather
than a partial payment. No hold-invoice plugin was needed. The measurement came back **favourable**,
which is why this decision needs stating rather than assuming.

## Decision

**Option A is not built.** Threshold funding stays C/D: independent pledges (ADR-0050) plus *N*
ordinary contracts, each settling over the existing hash-bound invoice path.

The measurement answered the question it was asked — *does the mechanism work?* — and the answer is
yes. It is not the question that decides the build, and treating a green benchmark as an
authorisation is how an optimisation acquires a security cost nobody priced. Three reasons, in the
order that decided it:

1. **Option A's receipts are strictly weaker than the ones D already gives, and that is permanent.**
   ADR-0043 states it: the preimage is shared across the set, so a funder can prove *it* paid but
   **cannot prove to a third party who else did**, and the payee cannot prove the set's composition.
   Under D every funder holds an ordinary, individually hash-bound `InvoiceReceipt` — the same
   artefact every other payment in this project settles on. Option A would be the one money path
   here whose evidence is worse than the project's baseline, and it would be there for a
   convenience. No amount of regtest success changes that; it is a property of one shared preimage.
2. **What A actually buys is smaller than it looks, and ADR-0043 already says so:** *"A buys
   honest-case atomicity, not guaranteed atomicity."* In the defection case A's bound is max loss
   per funder = that funder's own pledge — **the same bound D gives**. The payee can still settle a
   partial set and gain the shortfall. So the difference between the built path and the unbuilt one
   is atomicity when everyone behaves, against weaker receipts always.
3. **A adds a griefing surface D does not have.** A funder can send its part and stall, tying up
   every other funder's liquidity for the window. Bounded by the window length — and now measured
   at under ninety seconds, which is genuinely reassuring — but D's funders have no shared window
   to be held hostage in at all. A new liveness dependency between parties who chose each other
   only as co-funders is a real cost against a convenience benefit.

## What the measurement is still good for

It is not filed away. It settles ADR-0043's UNRESOLVED as an observation rather than an argument,
and it means this decision rests on the receipt asymmetry alone rather than on an unexamined fear
that MPP sets fall apart — which was the live hypothesis before the run and turned out to be wrong.
**A future reopening therefore starts from a known-working mechanism**, which is a much better place
to start than where ADR-0043 was.

Recorded honestly: *N* = 3, one trial per case, one hop, on a network where blocks are free. That
is a behaviour characterisation, not a failure rate, and it says nothing about *N* = 30 or about
routes with competition.

## The reopen trigger

A concrete use case that (a) genuinely needs honest-case atomicity — a goal that is worthless
partially funded and cannot be decomposed into milestones — **and** (b) whose funders accept, in
advance and in writing, that their receipts will not prove the set's composition. Both halves.
Without (b) this is a silent downgrade of the evidence funders get, and a funder who did not know
that is a funder who was not told.

## Consequences

- No code. `crates/market::pledge` and the ordinary contract path already implement C/D end to end,
  gated on nothing.
- ADR-0043 has no UNRESOLVED items left: the pledge-placement question went to ADR-0050, the MPP
  question to the measurement, and the build call here.
- If A is ever built, it must be **opt-in per round and visibly labelled**, never a transparent
  optimisation the coordinator selects — the thing being traded away is the funders' evidence, so
  the funders are the ones who have to choose it.
