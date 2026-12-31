# AI_CONTEXT.md

Compact cross-model briefing. Give this file to any model working on the project.

**Keep it short.** Detail belongs in `docs/`; this file links rather than copies. If it grows past
roughly five pages, something has been copied that should have been a reference.

## Mission

**SatBraid** is an open Bitcoin-native economic protocol and marketplace that lets autonomous
agents discover, contract, work, verify, and settle with each other safely.

Agents discover capabilities, publish offers, negotiate, form signed economic contracts, delegate
work, exchange artifacts, verify outcomes, and settle in Bitcoin over Lightning under hard local
risk limits. Apache-2.0 across protocol, core, SDKs and integrations, so downstream projects may
stay proprietary. The protocol must work with no hosted marketplace in the loop. No token.

Packages: `satbraid-*` / `@satbraid/*` (`docs/NAMING.md`).

## Architecture — frozen v0.1

```
primitives → protocol → contracts → {risk, verification} → payments → core → adapters
```

Dependencies point downward only. `risk` and `verification` are siblings. **No MCP, Nostr, A2A,
HTTP or LLM code inside the economic kernel** (`primitives`…`core`). No network, clock or
randomness in `primitives`, `protocol`, `contracts`. `market` sits outside the kernel with no edge
to `wallet-policy` or `payments`, so settlement authority is structurally impossible for it.

Authorization path — never `LLM → wallet signer`:

```
LLM/Agent → EconomicIntent → Contract Validation → Risk Engine
          → Wallet Policy → PaymentAuthorization → Payment Adapter → Wallet/Signer
```

Detail: `docs/ARCHITECTURE.md`. Decision: ADR-0005.

## Threat model summary

The adversary can create arbitrarily many identities cheaply and coordinate them invisibly, control
very large numbers of agents, inject adversarial content, manipulate timing and ordering, **create
partitions**, act honestly for years before attacking, perform real work, spend real money, hold
**Buyer, Seller, Judge, Auditor, Witness, Storage and Relay** roles simultaneously, bribe
participants, **hedge slash risk externally**, and deploy substantial but **finite** capital.

It cannot break standard cryptography, guess private keys, globally censor Bitcoin/Lightning, or
spend infinitely.

Honest participants may fail, be slow, be offline, or run heterogeneous implementations.

```
ABSENCE IS NOT PROOF OF MISCONDUCT.
IDENTITY COUNT IS NOT ECONOMIC INDEPENDENCE.
```

Detail: `docs/security/THREAT_MODEL.md`.

## Non-negotiable invariants

1. No automatic economic consequence may rely on evidence incapable of supporting it.
2. The LLM/agent process is untrusted: it may request an economic action, never authorize one.
3. Keys, authorization, limits, validation, settlement, replay protection and persistent economic
   state live outside the agent boundary.
4. Evidence classes stay type-separated with **no conversion in any direction**. Subjective never
   becomes an objective settlement proof.
5. Absence, timeout or FAIL is never proof of wrongdoing. A PASS never proves honesty.
6. Identity count is not actor count. Reputation is not type information and is never
   double-counted.
7. Every open contract has explicit exposure accounting against enforceable limits
   (`H_contract`, `H_counterparty`, `H_global`, `H_daily`, single-payment, human-approval).
   Check-and-reserve must be **atomic**. All six are denominated in *outgoing payment*: they
   bound what the paying side can lose. They do **not** bound a seller's exposure — work already
   performed and not paid for — and must never be described as if they did. Whether the milestone
   structure alone is the seller's answer is an open question; see `docs/TASK_QUEUE.md`.
8. **Capital does not create information.** Bigger bonds buy leverage, not distinguishability.
9. Marketplace, relay and indexer infrastructure never gains settlement authority. Nostr is
   transport, MCP/A2A are integration surfaces — none is a security boundary.
10. Monetary arithmetic is checked; overflow is a typed refusal. Bitcoin/Lightning is the
    settlement layer; no token, no unactivated opcodes.

All 32, with enforcement points and testable forms: `docs/security/SECURITY_INVARIANTS.md`.

## Rejected patterns — do not propose these

Identity-count independence and majority vote · reputation as security collateral · automatic
subjective slashing · absence as fraud · naive second-source replication · unpaid FAIL witnesses ·
buyer-controlled replication count · replacement-market compensation · common witness pool without
economic constraint · any argument stated over two worlds treated as exhaustive.

Ten records with failure modes and revival conditions: `docs/security/REJECTED_MECHANISMS.md`.
**Read it before proposing any mechanism.**

## Current phase

Version 0.1.0, pre-alpha. What works is in `docs/STATUS.md`, open work in `docs/ROADMAP.md`.

- **Decided (ADRs):** see `docs/ADR/`; each is one
  decision, append-only, never edit an old one, supersede instead.

Deliberately open: marketplace ranking, reputation, A2A discovery/adoption, UI, deadline
representation, mandatory-authentication policy, key generation/rotation. 

## Where to look

| Need | File |
| --- | --- |
| Operational rules for coding | `CLAUDE.md` — has per-module reading rules |
| What works, what is missing | `docs/STATUS.md`, `docs/ROADMAP.md` |
| Canonical bytes, ids, signatures | `docs/PROTOCOL_ENCODING_V0.md` |
| Economic security | `docs/security/ECONOMIC_SECURITY.md` |
| What verification can establish | `docs/security/VERIFICATION_LIMITS.md` |
| Imported results and their status | `docs/math/RESULT_INDEX.md` |
| Unresolved questions and conflicts | `docs/math/OPEN_QUESTIONS.md` |
| External assumptions — **all unverified** | `docs/EXTERNAL_TECH_STATUS.md` |

`docs/math/ADVANCED_RESEARCH.md` is experimental and authorizes nothing. Do not load it for routine
work.
