# ADR 0041: Agent reserve, operating budget and runway (proposal, not decided)

- Status: **Proposed.** Nothing here is implemented and nothing in this document authorises code.
  Owner decision required: accept, reject, or amend. Not an architecture-freeze change: it uses
  only `risk` and `wallet-policy` concepts that already exist.
- Date: 2026-09-19
- Context: comparing SatBraid with the Intelligent Internet proposal (Mostaque, Moonshots #184)
  surfaced a gap that neither design states. That proposal treats an agent as a pure *flow* actor
  (buy compute, sell work). An agent that is meant to keep running and to fund successors also
  needs a *stock*: a store of value that outlives one contract. Bitcoin fits — no issuer who can
  freeze it, no bank account, bearer, verifiable — with Lightning as the medium of exchange
  in front of it. This ADR defines how a stock exists without breaking the rule that the agent
  process is untrusted.

## The tension, stated first

A self-funding, self-replicating agent with an unbounded reserve is exactly the failure mode the
security model exists to prevent. So the reserve is **owner authority**, not agent capability.
"Agents need savings" is the motivation; "the owner decides how much an agent may hold, spend and
spawn" is the constraint. Both are kept.

## Decision (proposed)

Funds attributable to an agent live in exactly three pots, in sats, never mixed:

1. **Reserve.** Long-horizon store. Has **no reservation path**: `WalletPolicy::issue` requires an
   admitted risk `Reservation`, and the reserve is never the source of one. The agent process can
   read a runway figure but cannot cause a debit. Only an owner-signed action moves value out
   (reserve → operating), through the existing desktop owner-authority plane.
2. **Operating budget.** Per-period, owner-set, refilled from the reserve only by owner action. This
   is what `RiskLedger` limits are drawn against. Exhaustion means the agent stops buying; it does
   not mean it may reach into the reserve.
3. **Contract exposure.** Unchanged: what is reserved against open contracts (risk crate).

**Sweeps are one-way and narrowing.** A standing rule "earnings above X move to reserve" is
allowed for the agent to trigger, because it can only *reduce* what the agent can reach — the
monotone-narrowing direction of ADR-0005. The reverse direction is never automatic.

**Runway** = (reserve + operating) ÷ trailing burn, in periods. Burn is computed from the trusted
payment journal (ADR-0022), never from an agent-reported number. It is displayed and may gate
*owner-configured* soft policies (e.g. "pause new work below N days"); it is not an authorization
input.

**Spawn is a separate, owner-approved capability.** Creating a successor agent needs a distinct
capability lease (same control plane as `grant_capability`), capped, single-use, non-renewing. A
child's operating budget is **carved out of** the parent's; it is never additive. N children do
not have N budgets — this is the Assume-Sybil rule applied to money: identities are not
independent economic actors, and the shared cap is a sum, not a per-identity limit.

## Denomination

Sats only. No stablecoin as a reserve: it re-introduces an issuer able to freeze or blacklist, the
very dependency Bitcoin was chosen to avoid. The price risk this leaves (BTC volatility against
compute cost) is real and is **not** hedged by this ADR; the owner sizes the operating budget, the
reserve is what absorbs it.

## Reserve custody: both layouts, owner-selectable (owner decision 2026-09-19)

Under the standing "build both, configurable" policy, both layouts are supported and chosen by
the owner per agent (or as a default):

- **Shared wallet, per-agent accounting.** One owner wallet; the ledger attributes a balance to
  each agent. Simpler, keys stay with the owner, but a wallet compromise loses every agent's
  reserve.
- **Wallet per agent.** Each agent's reserve sits in its own wallet, isolating loss to that agent
  at the cost of more key management and fragmented liquidity.

Both must present the same interface to `risk`/`wallet-policy`: the pot semantics above (no
reservation path from the reserve, owner-only reserve → operating, carve-out sums) are identical
and independent of layout, and tests are run against both. Switching layout is an owner action,
never an agent one. In either layout the reserve keys stay outside the agent process.

## What this deliberately does not do

- It does not let an agent decide its own reserve target, sweep threshold ceiling or spawn count.
- It does not treat reputation, history or a large reserve as collateral (ADR-0031).
- It does not define an on-chain or Lightning implementation of the reserve; custody of the
  reserve keys is an owner/wallet question (WALLET_SECURITY.md), not decided here.

## UNRESOLVED

- Whether a runway soft-policy hook belongs in `wallet-policy` or only in the desktop layer.
- Anything resembling an agent that legitimately controls its own reserve *without* an owner is
  out of scope and would need a superseding ADR and a threat-model change first.

## Consequences

If accepted: a small, testable accounting extension (pot separation and carve-out arithmetic with
checked sats math, property-tested that carve-outs never exceed the parent), a desktop lease type
for spawn, and a `Reserve` tier in the dashboard. No wire-format change, no dependency edge.
