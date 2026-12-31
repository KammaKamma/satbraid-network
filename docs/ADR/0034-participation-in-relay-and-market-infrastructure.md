# ADR 0034: Operating relay and market infrastructure is permitted and encouraged

- Status: **Accepted** — owner decision, 2026-09-13
- Date: 2026-09-13
- Supersedes the Decision section of [ADR-0028](0028-hosted-relay-marketplace-tier-proposal.md)
  (`Proposed`, UNRESOLVED). Consistent with, and supplies the actual decision behind, the
  "ADR-0028 and relays" section of the agent-led onboarding ADR.

## Context

ADR-0028 framed a project-operated relay as a straight contradiction of the mission sentence
("the protocol must stay usable without any hosted marketplace or company") and left the decision
open. That framing was incomplete in one respect the owner identified:

**Someone has to host the relays.** Refusing to operate any infrastructure does not remove the
dependency; it relocates it onto general-purpose Nostr and social-media relays whose operators have
no stake in a trading market, may deprioritize or drop its traffic, and never designed for it. That
is a narrower base than a market whose participants run infrastructure deliberately, not a broader
one.

The mission sentence is about **not requiring** hosted infrastructure. It was never an argument that
nobody may operate any.

## Decision

**Operating a relay or market infrastructure is explicitly permitted and treated as a positive
contribution** — by the project, by an operator, by any participant with spare capacity. It improves
availability, participation and the usefulness of the network, and the project says so plainly
rather than treating it as a compromise.

Three constraints make this compatible with everything already decided. They are not caveats to be
optimized away later:

1. **Never required, never a default.** ADR-0012's four conditions on the shipped bootstrap list
   stand unchanged: last resort only, contains no relay this project operates, not trusted, not
   load-bearing. A relay the project runs is reached because an operator put it in their own
   configuration, never because a release shipped pointing at it. A fresh install with no
   configuration must still work.
2. **Availability, never security.** More relays improve availability and censorship resistance.
   They add no security whatsoever. ADR-0012 decision 4 already refuses relay reputation scores, and
   `REJECTED_MECHANISMS.md` § Patterns 1 refuses counting relays as independent evidence (R-4).
   Running, funding or operating a relay must never translate into economic weight, trust, ranking
   priority or reduced scrutiny anywhere.
3. **Still adversarial in the threat model.** A relay the project operates may censor, reorder,
   delay and observe exactly like any other, and `THREAT_MODEL.md` continues to assume it does.
   Paying for a relay does not make it honest; it buys uptime, not trustworthiness.

## Relay hosting as an economic service

The owner raised the possibility that hosting becomes a paid service — agents paying someone to run
a relay, so more relays exist, with an economic purpose in operating and helping secure market
infrastructure.

**This needs no new protocol mechanism, and must not be given one.** Relay availability is work. An
operator offering "this relay, reachable, for the next 30 days" is a seller offering a service,
priced in milestones, settled over Lightning, bounded by the same ledgers as any other work. It is a
first-class use case for machinery that already exists, not an extension of it. It is also a natural
first consumer of the seller-side accounting: hosting cost is incurred whether or not the buyer pays,
which is exactly the exposure that ledger represents.

Two designs are ruled out in advance, because both are already-rejected mechanisms wearing new
clothes:

- **No shared pool or subsidy that pays relays per relay.** That is `REJECTED_MECHANISMS.md` R-10
  (common witness pool without economic constraint) with "witness" replaced: an operator registers
  many relay identities, collects per-identity payments, and supplies no proportionate service. One
  identity is not one operator (I-11). Payment must be bilateral — a buyer who actually uses a relay
  paying that relay's operator — never a network-wide fund disbursed by count.
- **No payment conditioned on a relay being judged trustworthy or "securing" the market.** Buying
  that judgement would turn payment history into a trust signal, which the C-2 decision settles at
  zero credit. A relay contract may pay for availability, which the buyer can measure directly (did
  it accept, store and return my events). It may not pay for integrity, which no buyer can establish
  and which correlated observation does not establish either (`VERIFICATION_LIMITS.md` L-6).

What is legitimate and unexplored is narrow, and worth stating so a future session recognizes it:
availability is one of the few properties a buyer can verify itself, cheaply and without a third
party. A relay-availability contract is therefore an unusually clean instance of V-1 verification.
Whether to build it is not decided here — no contract type, offer schema or verifier is authorized by
this ADR.

## Follow-ups this decision creates

- **`CLAUDE.md`'s mission sentence must be narrowed** from "without any hosted marketplace or
  company" to what was actually meant: no *required* hosted marketplace or company — operating one is
  permitted, depending on one is never necessary. That edit is the project's constitution and is left
  for the owner to make or explicitly approve; this ADR is the authority for it, not a substitute.
  Until then this ADR and that sentence read as inconsistent, and the sentence is the one that is out
  of date.
- **`docs/security/THREAT_MODEL.md` gains a section** on the project-as-relay-operator relationship:
  not a Sybil concern, a centralization concern — what degrades if a project-operated relay is
  compromised, seized or shut down, and why constraint 1 is what keeps that from being fatal.
- **`docs/TASK_QUEUE.md`** — the hosted-tier item moves from "blocked on a decision" to decided, and
  gains an owner-executed entry for whatever is actually operated: who operates it, under what entity
  and jurisdiction, and a public commitment that it stays optional.
- ADR-0028 stays in the repository for its reasoning, with its Status line pointing here.

## Consequences

- `adapters/relay` is no longer framed as test infrastructure and a self-hosting convenience only. It
  is a first-class deliverable for participants who want to run one, and its documentation and
  packaging should read that way.
- Nothing in the economic kernel changes. The architecture freeze already forbids `primitives`
  through `core` from knowing that relays, hosting or this tier exist, and that stays true regardless
  of this decision.
- A future request to make a project-operated relay a shipped default, a trust signal, or a
  requirement needs an ADR superseding *this* one and ADR-0012 together.
