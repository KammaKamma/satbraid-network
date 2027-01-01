# ADR 0061: Delivering again after a complaint

- Status: Accepted (owner decision, 2027-01-01). Built in `crates/contracts`.
- Carries out stage 1a of [ADR-0060](0060-optional-two-of-three-escrow.md). No other part of it.
- Supplements: ADR-0011 (verifier), ADR-0047 (acceptance is the buyer's act).
- Encoding, event kinds and contract ids stay as they are.

## Context

`Disputed` was a dead end. The seller could not correct the work and the buyer could not change their
mind, so one complaint ended the milestone without payment, even if both wanted to go on.

## Decision

1. **The seller may deliver again from `Disputed`**, at most `MAX_REDELIVERIES` = 3 times per
   milestone. It is a permission, never a duty. The number is the same for every contract until
   contracts can carry agreed terms (stage 1b).
2. **The buyer may accept from `Disputed`**, also when no redelivery is left.
3. **After a complaint only the buyer can accept.** A verifier's `Pass` no longer settles this
   milestone, not after a redelivery and not after a timeout either. Before this change a complaint
   already blocked the verifier for good. Without this rule, allowing redelivery would have let a seller and
   a verifier who work together deliver again and collect over the buyer's objection.
4. A complaint still proves nothing, costs nobody anything and releases nothing (I-9, R-6, R-7). The
   seller's exposure for the work stays reserved.

## An acceptance does not name the delivery

`MilestoneAccepted` carries the milestone, not the digest of what was delivered. Since a delivery can
now be replaced after a complaint, a buyer should sign an acceptance for **exactly the next sequence
number**. If the seller delivers something else first, that number is used up and the acceptance is
refused. An acceptance signed for a later number could hit a delivery the buyer has not seen. The same
was already true after a timeout. Naming the digest would be better and changes the encoding.
**UNRESOLVED.**

## Consequences

- SatBraid 0.2.0 and older refuse a redelivery. Both sides need the newer version to use it; with an
  older one the milestone simply stays disputed, as before. Nothing is paid by mistake.
- An honest verifier cannot end a dispute. The buyer decides, and the seller's protection is small
  steps and the right to stop.
- A buyer can still use the work and never accept. Only an escrow helps against that, at its own price.

## Tests

Maximum and acceptance afterwards, roles, the verifier rule including the way through a timeout, the
stale acceptance, the property tests against the reference model, and one test in `crates/core` that
the whole path pays exactly once.
