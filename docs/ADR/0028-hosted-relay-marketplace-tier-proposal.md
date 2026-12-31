# ADR 0028: Optional project-operated hosted relay/marketplace tier (proposal, not decided)

- Status: **Decided 2026-09-13** — accepted with amendment, superseded by
  [ADR-0034](0034-participation-in-relay-and-market-infrastructure.md). Retained for its
  reasoning; note that its central framing (a project-operated relay as a straight mission
  contradiction) was found incomplete — see ADR-0034 § Context.
  Originally: **Proposed** — requires explicit owner decision before any code
- Date: 2026-09-11

## Why this document exists, and why it is not a decision yet

The owner asked (via a `/goal` directive) for Nostr relay hosting, cloud/VPS relays, and "agent
markets in container." Part of that request — a self-hostable relay an operator runs on their own
infrastructure — needs no decision here: it already exists (`adapters/relay`, ADR-0012) and is
fully consistent with the mission. This document is about the other part: **the project itself
running relay and/or marketplace infrastructure that agents connect to by default or by
convenience.**

That is not a scoping detail. `CLAUDE.md`'s mission statement is:

> The protocol must stay usable without any hosted marketplace or company.

and ADR-0012 already legislated against exactly this failure mode:

> The concrete failure mode to legislate against: a default relay address compiled into
> `adapters/nostr`, which would quietly make the project a hosted dependency of whoever runs that
> relay.

A project-operated hosted tier is a deliberate amendment to that stance, not an implementation of
it. Per `CLAUDE.md` § Security rules and the standing instruction not to invent scope reflexively,
this ADR is written as a **proposal only** — no production code, no default configuration, and no
adapter change implements any of the below until the owner accepts, rejects, or amends it in
writing (an edit to this file's Status line, or a superseding ADR).

## What "hosted" would actually mean, concretely

Two things this project does not currently run, and would have to, for a hosted tier to exist:

1. **A relay operated by the project** (or a project-controlled cloud/VPS deployment of
   `adapters/relay`, containerized or not), reachable at an address the project publishes.
2. **A curated or aggregated marketplace surface** — e.g. an index or dashboard drawing on that
   relay, hosted and served by the project — as distinct from `crates/market::OfferIndex`, which
   is a library any operator runs themselves against relays of their own choosing.

Either one turns "the project" from a software publisher into an infrastructure operator: uptime
expectations, a target for legal process or seizure, a single point whose outage or compromise
degrades discovery for whoever depends on it, and (per NAMING.md/LICENSING.md territory, not
covered here) potentially a company in more than name.

## What would need to change, if accepted

This section is scoped for owner review, not for implementation. Nothing here is authorized by
this document alone.

- **Mission statement.** `CLAUDE.md`'s "no hosted marketplace or company" line would need to
  become something narrower and still enforceable — e.g. "no *required* hosted marketplace or
  company," with the hosted tier explicitly named as optional, never a compiled-in default, and
  never load-bearing for a fresh agent with no configuration (the same three properties ADR-0012
  already proved for the shipped bootstrap relay list — last resort, not operated-and-trusted as
  one thing, not load-bearing after first use — would need to hold for a hosted tier too, or the
  amendment is broader than intended).
- **Threat model.** `docs/security/THREAT_MODEL.md` currently assumes relays "may be run by a
  counterparty" as the adversarial default. A project-run relay changes that assumption for
  whoever uses it: the operator of the relay and the operator of the protocol become the same
  party, which is a new trust relationship the threat model does not currently model and I-11
  ("never treat multiple identities, reputation or history as independent collateral") does not by
  itself resolve — a hosted relay we operate is not a Sybil concern, but it is a centralization
  concern the model should say something about explicitly.
- **Economic kernel boundary.** No change needed here if the hosted tier stays in `adapters/*` —
  the architecture freeze (`primitives` → `core` never depending on `adapters/*`) already forbids
  the kernel from knowing this tier exists, and that must not be relaxed regardless of this ADR's
  outcome.
- **A named owner-executed launch gate**, alongside the existing ones in
  `docs/TASK_QUEUE.md` § Non-code, owner-executed (trademark, GitHub org, disclosure process): who
  operates the hosted tier, under what legal entity if any, what jurisdiction, what happens to
  discovery for existing users if it is later shut down, and a public commitment that it remains
  optional so a user's trust in "no hosted marketplace or company" is not quietly broken by a
  later default-on toggle.

## What is explicitly not proposed here

- No default relay address change. `adapters/nostr::config::DEFAULT_BOOTSTRAP_RELAYS` (ADR-0012)
  is out of scope for this document; if a hosted relay were ever added there, it would need its
  own decision satisfying ADR-0012's four conditions, not an implicit consequence of this one.
- No settlement authority. Nothing proposed here would let a hosted marketplace surface hold funds,
  adjudicate disputes, or gain any privilege `crates/market`'s own "never settlement authority"
  rule (I-15) does not already forbid a library from having.
- No specific cloud provider, container orchestration platform, or hosting cost commitment — those
  are implementation details that follow a "yes" here, not part of the decision itself.

## Decision

**ACCEPTED WITH AMENDMENT**, owner decision 2026-09-13 — see
[ADR-0034](0034-participation-in-relay-and-market-infrastructure.md). Operating relay and market
infrastructure is permitted and encouraged; what stays forbidden is *requiring* it. ADR-0012's four
bootstrap conditions are unchanged, and hosting confers no trust or economic weight. The
"Consequences if accepted" section below is therefore the operative one, with ADR-0034's three
constraints replacing this document's open questions.

## Consequences if accepted (drafted for reference, not yet true)

- `CLAUDE.md`'s mission line changes; every place that quotes it verbatim (this file included)
  needs the same edit or it becomes internally inconsistent.
- A new `adapters/*` crate (or a deployment configuration alongside the existing
  `adapters/relay`/`adapters/dashboard`) implements the hosted surface, gated behind whatever
  opt-in mechanism the owner specifies — most likely an operator explicitly adding the project's
  relay URL to their own config, never a shipped default.
- `docs/security/THREAT_MODEL.md` gains an explicit section on the project-as-relay-operator trust
  relationship.

## Consequences if rejected

No change. `adapters/relay` and its container packaging (this session's other work) remain the
full answer to "relay hosting" — self-hostable, operator-controlled, never a default.
