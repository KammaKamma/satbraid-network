# ADR 0035: Seller accounting — production integration obligations

- Status: Accepted, with its limit decision superseded
- Date: 2026-09-13 (renumbered 2026-09-14)
- Supersedes: ADR-0029's first-settlement exemption only; implements ADR-0031 for seller limits.
- Superseded in part by:
  [ADR-0032](0032-seller-limits-are-history-independent.md)

## Why this ADR was renumbered

This file was written as "ADR 0032" by one session while a concurrent session wrote a different
"ADR 0032" — [0032-seller-limits-are-history-independent.md](0032-seller-limits-are-history-independent.md)
— on the same day. Two accepted decision records carried the same number, and they disagreed on one
point. The collision was found during a later merge and resolved by renumbering this one to 0035.

Both agree that the first-settlement exemption must go. They disagree only on what happens to the
field: **this file kept `max_unpaid_before_first_settlement` as a permanent fixed cap for source
compatibility; ADR-0032 removed it outright.** ADR-0032 wins and is what the code implements —
`SellerLimits` carries three limits. Read the "Decision" section below with that correction in mind.

Everything else here stands, and the **Production integration obligations** section is the part
this record exists for: it is not restated in ADR-0032 and remains UNRESOLVED.

## Context

The owner confirmed separate seller bookkeeping. A buyer reserves money it may pay. A seller
reserves local production cost it may incur before receiving payment. A promised milestone price
does not cap GPU, API, energy or subcontracting costs. Neither ledger compensates the other side.

The imported WorkLedger tracks unpaid commitments, but after the first settlement removes an
opening limit. With opening limit 100 and counterparty limit 5,000, a buyer can pay one small
job and then obtain 5,000 of unpaid work. The effective ceiling increased solely from history,
contrary to I-13/I-14 and ADR-0031. Keeping the global ceiling does not remove that contradiction.

## Decision

Keep separate seller bookkeeping. Remove the history exemption: every commitment checks the
same configured limits regardless of past settlements. Preserve the public field
`max_unpaid_before_first_settlement` and error variant for source compatibility, but document
their legacy names: the cap applies permanently. The effective counterparty ceiling is the
minimum of that cap and `max_unpaid_per_counterparty`. Existing settings never become looser.
No serialized configuration or external call sites were found during this change.

Settlement releases only the matching outstanding commitment; it never changes a ceiling.
For example, a fixed 1,000-sat budget with 700 sats reserved has 300 sats remaining. Settling a
matching 400-sat cost commitment restores remaining capacity to 700 sats; the limit stays 1,000.
The cost amount released is not assumed equal to the invoice amount: the trusted integration
must bind the completed contractual payment to the exact work commitment before releasing it.
Partial payment or a message saying "paid" cannot authorize full release.

Unpaid work remains accounted for after FAIL, timeout or dispute. No automatic write-off,
compensation, penalty, inferred fraud or reputation credit is introduced. Lower ceilings may
reduce throughput; explicit owner policy changes, not history, determine acceptable risk.

## Production integration obligations

The library is not yet a deployed seller safety boundary. Repository call-site inspection found
no WorkLedger consumer outside its own module. Its state is in memory, cost is caller-supplied,
and `release_on_settlement` trusts its caller rather than validating a payment receipt.

Before a demo or installer claims enforced seller protection, a trusted host must:

- persist reservations and settlement bindings across restart, preventing reset/rollback from
  restoring consumed capacity;
- reserve an owner-approved resource cost bound before launching work, meter/enforce execution
  against it, and deny extra work when it would exceed the reservation;
- authenticate actual settlement, bind it to one commitment and reject replay or partial-payment
  releases; keep release authority and policy changes outside the untrusted agent;
- enforce a shared global budget across workers/hosts or explicitly partition the owner's budget.

An agent's cost estimate alone is not a hard bound on real resource spending. Costs already
incurred, unrealized profit and unpaid invoice value must not be conflated. Work at a price below
its actual cost can lose money even when every invoice is paid. The ledger's unpaid-cost bound
is not a lifetime profitability guarantee. These integration requirements remain UNRESOLVED
until implemented and tested end to end.

## Alternatives and verification

Keeping the first-payment exemption violates ADR-0031. Dropping the opening cap entirely could
silently widen existing settings; retaining it as a fixed cap is conservative and API-compatible.
No new kernel layer, payment mechanism or dependency is required.

Replace the previous test that expected a history-based increase with a regression that proves
settlement frees only the matching capacity and never lifts the cap. Property-test arbitrary
settlement histories against a fresh ledger with the same outstanding exposure and settings.
Retain the existing concurrent, refusal, overflow and double-release tests.
