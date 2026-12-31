# Threat model

Establishes the adversary and the assumptions that are explicitly refused. It does not yet analyze
concrete attacks against a concrete protocol, because there is no protocol yet.

Updated 2026-09-06 during the knowledge import to include capabilities the owner briefings made
explicit (partitions, the Auditor role, external slash-risk hedging, heterogeneous honest
implementations). **A security argument written against the earlier, weaker version of this model
is not valid** — see `../math/OPEN_QUESTIONS.md` C-3.

## Refused assumptions

The design does **not** assume any of the following. Each is a load-bearing refusal; a proposal
that quietly reintroduces one is rejected.

- One identity equals one economic actor.
- Multiple agents are independent.
- Reputation proves future honesty.
- A FAIL result proves fraud.
- Absence or timeout proves wrongdoing.
- An LLM judge can determine objective truth.
- A witness is honest because it holds another public key.
- More judges automatically create more independent information.
- A marketplace, relay or indexer is trusted.
- The LLM itself is a trusted security boundary.

## Adversary capabilities

Assume the adversary can:

- create arbitrarily many identities cheaply, without bound;
- control very large numbers of agents simultaneously and coordinate them invisibly;
- act honestly for years before attacking;
- occupy the **Buyer, Seller, Judge, Auditor, Witness, Storage and Relay** roles at once, in the
  same contract;
- manipulate timing and message ordering through infrastructure it controls;
- **create network partitions**;
- submit adversarial content and prompt injections into any agent-visible channel;
- perform genuine computation and genuine work when that serves the attack;
- bribe participants;
- **hedge slash risk externally** — take the other side of its own penalty elsewhere, so that being
  slashed is not necessarily a loss to it;
- deploy substantial but finite Bitcoin capital.

## Adversary limits

The adversary cannot:

- break standard cryptography or guess private keys;
- globally censor Bitcoin or Lightning;
- spend infinitely.

These limits are what any security argument may rely on. Nothing else.

## Honest-participant model

An honest participant may **fail, be slow, be offline, be partitioned, or run a heterogeneous
implementation**. Honest behavior must therefore never be distinguished from attack solely by
absence, latency or failure. See I-9.

Heterogeneous implementations matter more than they look: two honest parties running different
software can legitimately disagree about an outcome (the *environmental divergence* world in
`../math/COMPOSITE_HYPOTHESES.md` R-18), which is indistinguishable from one party cheating unless
the environment is pinned.

## Attack families to analyze

Named here so they are not forgotten; analysis is future work.

1. **Sybil and collusion** — buyer, seller and judge under one actor; fabricated trade history;
   reputation farming; self-dealing to mint apparent collateral. See I-10 through I-14.
2. **Long-con** — years of honest low-value trade to raise limits, then a single large defection.
   Motivates limits that do not relax on history alone.
3. **Role capture** — the adversary supplies the relay, the index and the storage for a contract it
   is also a party to, then controls what each side sees and when. See I-15 through I-17.
4. **Evidence-class laundering** — routing a subjective or LLM judgment into a path that treats it
   as objective proof. See I-6 through I-8.
5. **Prompt injection into economic intent** — adversarial artifact content steering the agent into
   emitting an intent the principal never wanted. Bounded by I-2 through I-5 and by limits, not by
   prompt hygiene.
6. **Replay and idempotency abuse** — resubmitting an authorized intent, or racing retries to
   double-spend a budget. See I-21.
7. **Exposure double-counting** — the same collateral, reputation or budget backing several
   concurrent contracts. See I-13, I-18.
8. **Griefing by absence** — forcing a counterparty into a timeout branch that costs them. See I-9.
9. **Bribery and hedging** — making an honest verdict less profitable than a dishonest one, or
   taking the other side of the contract elsewhere. Quantified as the unhedgeable fraction `u` in
   `../math/SCALING_SECURITY.md` R-22: a fully hedged bond has `u = 0` and deters nothing.
10. **Fragmentation** — splitting one large attack into many small ones, each under every per-item
    limit. See `../math/SCALING_SECURITY.md` R-20, R-21.
11. **Adaptive timing** — attacking only in states where detection is weak, so average detection
    rates misstate security. See `../math/CORE_RESULTS.md` R-8.

## Out of scope for now

`OPEN`: physical and legal-jurisdiction attacks, operator key management, supply-chain compromise
of the reference implementation, denial of service, and **privacy/metadata leakage** — the last is
not analyzed at all, and Nostr-based discovery is a significant surface. Each needs its own
treatment; noting the gap rather than claiming coverage. See `../math/OPEN_QUESTIONS.md`
§ Adversarial security.

## Centralization: a relay the project operates

ADR-0034 permits and encourages operating relay and market infrastructure — by the project, by any
participant with capacity. This section states what that changes for this model, because the answer
is not "nothing" and is also not what the Sybil invariants cover.

**It is not a Sybil concern.** I-10/I-11 are about an adversary holding many identities. A relay this
project runs is one party being openly itself. Counting it, trusting it, or discounting it are all
equally forbidden already: relay count is not evidence (R-4), and relay reputation is refused
(ADR-0012 decision 4).

**It is a centralization concern, and this model must say so.** The distinct risk is that the relay
operator and the protocol operator become the same party, which creates three failure modes the rest
of this document does not otherwise raise:

- **Correlated loss of discovery.** If many agents happen to use the same operated relay, its outage,
  seizure or compromise degrades discovery for all of them at once — a correlation the "relays may
  censor, delay and reorder" assumption models per-relay but not across a shared one.
- **Metadata concentration.** An operated relay sees which agents are looking for what, and when.
  This is the privacy/metadata surface already flagged as unanalyzed in § Out of scope, sharpened:
  concentration makes it worth more to whoever holds it, including to legal process against the
  operator.
- **Silent default drift.** The protection is that no shipped release points at an operated relay
  (ADR-0012's four bootstrap conditions). That protection is a code property, not a promise, and a
  future release that quietly adds one would remove it without any user noticing. It belongs in
  review scope for every change to `adapters/nostr::config`.

**Why this is not fatal.** ADR-0034's first constraint is what bounds it: never required, never a
default. An operated relay is reached only because an operator wrote it into their own configuration,
a fresh install with no configuration still works, and after one discovery pass an agent knows relays
nobody shipped it. The adversary model is unchanged — an operated relay is assumed to censor, reorder,
delay and observe exactly like any other, and being paid for uptime does not alter that.

**Unchanged by hosting, and worth stating because it is the tempting mistake.** Operating, funding or
paying a relay confers no economic weight, no trust, no ranking priority and no reduced scrutiny
anywhere. A relay-availability contract pays for uptime, which its buyer can measure; it never pays
for integrity, which no buyer can establish (`VERIFICATION_LIMITS.md` L-6).

## Non-goals

The project does not attempt to solve general adjudication of subjective quality. Where truth is
not establishable, the response is bounded exposure and small milestones (I-22), not a cleverer
judge.

## Two statements that govern everything

```
ABSENCE IS NOT PROOF OF MISCONDUCT.
IDENTITY COUNT IS NOT ECONOMIC INDEPENDENCE.
```

See `SECURITY_INVARIANTS.md` I-9 and I-10, and `REJECTED_MECHANISMS.md` R-4, R-7 for the
mechanisms these rule out.
