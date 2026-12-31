# ADR 0004: Event-driven contract state

- Status: Accepted
- Date: 2026-09-06

## Context

A contract passes through states, and the parties do not share memory. State must be
reconstructible by each party independently, and the reconstructions must agree — because a
disagreement about state between two honest parties is indistinguishable from one party cheating
(`docs/math/COMPOSITE_HYPOTHESES.md` R-18, environmental divergence).

The state model must also make three things expressible that the invariants demand: replay
protection (I-21), the rule that an invalid transition has no economic effect, and the rule that a
timeout may change liveness without establishing wrongdoing (I-9).

## Decision

Contract state is a **fold over an ordered sequence of signed events**. State is derived, never
transmitted; only events are transmitted.

1. Each event carries `(ContractId, sequence, author)` inside the signed payload. The pair
   `(ContractId, sequence)` is the replay key (`docs/PROTOCOL_ENCODING_V0.md` § 5).
2. **Transitions are explicit and total.** For every `(state, event)` pair the machine either
   produces a new state or a typed rejection. There is no implicit or default transition.
3. **A rejected event has zero economic effect.** It does not advance the sequence, does not
   reserve exposure and does not authorize anything. Testable invariant T-18.
4. **Every transition names who may cause it** — by role (`PartyRole`), not by identity — and what
   evidence class it requires.
5. **Timeouts are events, not silence.** A timeout is an explicit transition applied when a
   deadline passes. It may end a contract or stop exposure; it MUST NOT produce a fraud proof
   (I-9, `docs/security/REJECTED_MECHANISMS.md` R-7).
6. **Validation authorizes nothing.** `crates/contracts` decides whether a transition is legal. It
   does not touch exposure or payment; those belong to the risk engine and wallet policy.

## Alternatives considered

- **Mutable state object synchronized between parties.** Simpler locally, but needs a
  synchronization protocol and makes disagreement unresolvable — there is no artifact to compare.
- **State transmitted with each message.** Makes the receiver trust the counterparty computation.
  Rejected: the counterparty is untrusted.
- **CRDT / commutative merge.** Attractive for partition tolerance, which the threat model makes
  relevant. Rejected for now because economic transitions are order-dependent by nature — "pay then
  refund" and "refund then pay" differ — so a commutative formulation would have to be designed
  rather than assumed. Not ruled out for a specific sub-state later.

## Consequences

- `crates/contracts` (queue task T5) implements a fold, not a mutable machine, and its tests must
  cover **illegal** transitions exhaustively, not only the happy path.
- Requires the ordering rules in `PROTOCOL_ENCODING_V0.md` § 5: strictly increasing sequence, gaps
  permitted, reordering not accepted.
- Depends on ADR-0003 — an event must be canonically encodable to be signed and identified.
- Supports I-9, I-21 and testable invariants T-18 through T-21.
- `OPEN`: whether a party may fork a contract event sequence, and what a receiver does about it.
  Signed events with a strict sequence make a fork **detectable**; the response is unspecified.
