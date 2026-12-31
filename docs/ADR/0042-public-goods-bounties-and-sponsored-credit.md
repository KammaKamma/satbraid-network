# ADR 0042: Public-goods bounties and sponsored credit without a token (proposal, not decided)

- Status: **Proposed.** Nothing here is implemented and nothing in this document authorises code.
  Owner decision required: accept, reject, or amend.
- Date: 2026-09-19
- Context: the Intelligent Internet proposal (Mostaque, Moonshots #184) funds public goods — a
  cancer knowledge supercomputer, free baseline AI for everyone — by selling a new coin whose
  proceeds go to compute, and mints "culture coins" for AI use judged beneficial. The motives are
  reasonable; the mechanism needs a new chain, a token, and an oracle for "benefit". SatBraid has
  no token (project rule) and treats subjective evidence as incapable of settlement. This ADR
  asks whether the *effect* can be had inside the existing model.

## Rejected shapes, before proposing anything

- **Pooled custody.** A shared escrow holding many donors' funds is a trusted custodian and a
  natural honeypot. It also matches the failure pattern in R-10 (a common pool without an
  economic constraint on who draws from it). Not proposed.
- **Minting per "beneficial use".** Rewarding usage measured by the agents that benefit is a
  wash-usage attack: identities generate usage to be paid for it (Assume Sybil), and "beneficial"
  is not objectively verifiable. Not proposed.
- **Paying for an outcome no objective evidence supports** ("cure cancer"). Where truth cannot be
  established, exposure is bounded, not adjudicated.

## Decision (proposed)

### 1. Bounty = a funder-held pledge, paid per objectively verified milestone

- A **pledge** is a signed, expiring offer by one funder: "up to X sats to whoever meets criterion
  C". Funds stay with the funder until payment; no third party holds them.
- A criterion C must be expressible as **objective, reproducible evidence** (a published artifact
  matching a committed hash, a benchmark result a verifier can re-run, a dataset with a committed
  digest). Criteria that need subjective judgement are not payable under this type.
- A worker who meets C forms an ordinary contract with the funder (contract-formation rules from
  the open P1-1 ADR apply; this ADR adds nothing to them). The funder's exposure is reserved in
  the funder's own `RiskLedger` at that moment and paid through the existing hash-bound invoice
  path.
- **Expiry is not failure.** An unmet or expired pledge simply lapses; the funder's money never
  left. No slashing, no fraud inference from silence (R-7).
- Many funders → many independent pledges against the same criterion. Each is a separate
  contract slice. Pledges do **not** add up into reputation or collateral for anyone.

### 2. Sponsored credit = a revocable, capped grant into an operating budget

- A sponsor issues a signed grant to a beneficiary's *operating budget* (ADR-0041): cap, expiry,
  and an allow-list of offers/categories it may be spent on. It is spendable only through the
  normal reservation → authorization path; it confers no power to mint, withdraw or transfer.
- This is the "universal basic AI" effect (someone else funds your baseline usage) as a bounded
  transfer of *budget*, not creation of money.
- One identity is not one person: grants to many identities that trace to one actor share one cap
  where the sponsor can establish that; otherwise the sponsor bears the Sybil risk knowingly.

## What this deliberately does not solve

- **All-or-nothing threshold funding** ("pays only if the whole target is raised") needs someone to
  hold funds or a multi-party atomic mechanism. **Answered 2026-09-19 by
  [ADR-0043](0043-threshold-funding-on-lightning.md)**, which is now the reference for this
  question: a shared payment hash is sound only as a single `basic_mpp` invoice (several invoices
  on one hash is a theft vector), its atomicity is the payee's choice rather than a guarantee, and
  its window is about a minute. The proposal here still works without any of it, at the cost of
  fragmented slices; ADR-0043's options are additive and need their own owner decision.
- Who decides which public goods deserve a pledge. That is outside the protocol; funders decide.

## Relationship to the other project

A service built on the open stack described in that proposal can be a normal counterparty in the
market (discovery over the existing MCP/Nostr adapters, payment in sats). An optional rail for
its coins would sit behind `PaymentRail` in `adapters/`, never as a default, with a price-risk
haircut in limits; that is a separate owner decision and is not part of this ADR.

## Consequences

If accepted: one new offer/pledge kind in discovery (a claim, never settlement authority), a
grant type in the desktop control plane, and objective-criterion templates in `verifier`. No
kernel dependency edge, no token, no new chain.
