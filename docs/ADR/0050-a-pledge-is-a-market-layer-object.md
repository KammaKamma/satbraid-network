# ADR 0050: A pledge is a market-layer object, not a protocol object

- Status: Accepted
- Date: 2026-09-20
- Settles: **ADR-0043's first UNRESOLVED** — "whether a pledge is a protocol object (signed,
  discoverable, expiring) or purely an application concern in the market layer. Affects whether
  anything lands in `protocol`." `docs/TASK_QUEUE.md` required this be decided *in* the task rather
  than drifted into during it.
- Implements: ADR-0043's **default path (options C/D)**, the pledge/count half.
- Under: ADR-0042 (pledges), ADR-0043 (F-1…F-4), ADR-0034, I-9, I-10, I-11, I-15, I-21, R-4, R-7.

## Context

ADR-0043 accepted C/D as the default threshold-funding path and left open where a pledge lives.
The question is not stylistic: `crates/protocol` is the frozen wire layer with canonical encoding,
conformance vectors and a tag registry, and anything landing there is something every
implementation of the protocol must agree on byte for byte, forever.

## Decision

**The pledge type lives in `crates/market`. Nothing lands in `crates/protocol`.**

Three reasons, in the order that decided it:

1. **A pledge coordinates; it never settles.** Every type in `protocol` exists because two parties
   must agree on its exact bytes to move money safely — an offer that binds into a contract, a
   contract that binds a payment, an event that drives a state machine. A pledge binds nothing: when
   a round's count is reached, each funder forms an *ordinary* contract and pays over the *existing*
   hash-bound invoice path. Nothing downstream of a pledge reads it. Putting it in the wire layer
   would assert a consensus requirement that does not exist.
2. **`market` is where "counts but has no authority" is structurally true.** That crate has no
   dependency edge to `wallet-policy`, `payments`, `risk` or `core`, so it is *incapable* of
   reserving exposure or authorizing a payment rather than merely refraining (I-15). A funding
   count is exactly the kind of thing that must be incapable, not merely disciplined — ADR-0043's
   F-4 says a reached threshold carries **zero** security weight, and this is the placement that
   makes that enforceable by the dependency graph.
3. **ADR-0043's own Consequences section says "no wire-format change".** Honouring that literally is
   the conservative reading, and the conservative reading is the right default for a layer that is
   frozen.

### What is registered anyway, and why that is not a contradiction

`satbraid/v0/sig/pledge` **is** added to
[PROTOCOL_ENCODING_V0.md](../PROTOCOL_ENCODING_V0.md) § 2.2's tag table, even though the type it
signs lives outside `protocol`. The tag table is a **registry of names that must never collide**,
and its § 2.2 rule — every signed object type has its own tag, and no new type reuses an existing
one — is exactly as binding for a signed object defined a layer up. Registering the name costs
nothing and prevents a future object silently taking it. No existing object's encoding changes, and
no conformance vector moves.

## What was built

`crates/market::pledge`, with the properties ADR-0043's findings demand written into the types:

- **`Pledge`** — funder, criterion digest, amount, exclusive expiry, nonce — canonically encoded
  and signed under the pledge tag. The criterion is bound *by hash*, so a pledge cannot be
  re-presented against a goal its funder never read.
- **The nonce is load-bearing.** Without it a funder pledging the same amount to the same goal
  twice produces byte-identical bodies, and the second is indistinguishable from a replay of the
  first. With it, re-offering the *same* pledge is idempotent (`Admitted::AlreadyRecorded`) and a
  genuinely second pledge counts separately — I-21's "specify the replay behaviour" answered rather
  than left to a reader.
- **Expiry lapses; it never accuses.** An expired pledge stops counting and that is all: no
  `defaulted` state, no penalty, no flag a later layer could read as fault. A funder that does not
  pay has not been proven to have done anything wrong (I-9, R-7). The protection against pledge
  non-performance stays what it is everywhere else in this project: bound the exposure with small
  milestones, do not adjudicate.
- **`is_reached` is a display answer.** It is documented as such in the strongest terms available,
  and nothing in the module returns a figure shaped like a limit. Ten pledges from ten identities
  and one pledge from one identity reach a target identically — counting identities would be a
  Sybil measure, and this is not one (I-10, I-11, R-4). A tested consequence: an overflowing total
  answers `false` rather than guessing `true`.
- **A full round refuses rather than evicts.** The round is fed by whoever can reach the discovery
  surface; evicting an old pledge to fit a new one would let a flooding peer displace other
  funders' records.

## Consequences

- ADR-0043's default path exists in code, gated on nothing: its contract half was blocked by P1-1,
  which ADR-0044 closed earlier today, and the pledge/count half was never blocked.
- **Option A (the coordinated MPP round) is still not started, deliberately.** The queue says not
  to start it before C/D, which is now done — but ADR-0043's second UNRESOLVED (MPP part-failure
  rate at realistic *N*) is explicitly something to *measure on regtest rather than argue*, and no
  environment here can run a node (COMPLETION_PLAN § P3-1). Building A on reasoning alone is the
  thing that ADR said not to do.
- No kernel dependency edge, no wire-format change, no new primitive, no token, no custodian —
  exactly what ADR-0043 predicted the accepted option would cost.
