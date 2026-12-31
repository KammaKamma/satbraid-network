# ADR 0056: Contract formation from an accepted negotiation (decision aid)

- **Superseded by [ADR-0044](0044-contract-formation-from-an-accepted-negotiation.md)**, which decided
  the question. Renumbered from 0045 (taken) and retained for its option analysis only.

- Status: **Proposed — owner decision required.** Nothing here is decided. This file is the
  decision aid for `docs/COMPLETION_PLAN.md` § P1-1; it states four questions, the options for
  each with their consequences, and a recommendation per question. The owner picks. Once picked,
  this file's Status becomes Accepted with the chosen options named, and P1-2 may start.
- Date: 2026-09-19
- Blocks: P1-2 (implement contract formation), and therefore P1-3/P1-4 in practice.
- Touches invariants: I-1, I-6, I-7 (evidence laundering), I-9 (absence), I-10, I-11 (Sybil),
  I-17 (clocks), I-21 (replay, signature-tag separation), I-22 (bounded exposure).

## Context

The chain from discovery to settlement is built at both ends and unconnected in the middle.
`Contract::new` has no production call site anywhere in the repository. The gap is not plumbing:

- An `Accept` (`crates/protocol/src/negotiation.rs:116`) carries exactly two fields — a
  `NegotiationRef` and the `AgentId` of the accepting party. It has **no id**, is **not
  self-certifying**, and has **no signature tag** in `PROTOCOL_ENCODING_V0.md` § 2.2. An accept is
  today unforgeable only by accident, which is to say not at all.
- A `Contract` (`crates/protocol/src/contract.rs`) needs buyer, seller, a `Vec<Milestone>` and
  optionally a verifier. Each `Milestone` needs an amount, a `DeliverableRef` (a content digest),
  an `EvidenceRequirement` and a `Deadline`.
- The negotiation carries **an amount and a free-text description**, and nothing else. `Offer` is
  `{offering_party, description: String, price}`; `Quote` and `Counter` are `{…, amount}`.

So three of the five milestone fields — deliverable digest, evidence requirement, deadline — have
**no source in the negotiation at all**. Contract formation cannot be a mechanical fold of what
exists today; something must supply those fields, and where it comes from is decision Q1.

`verify_contract_signature` (`crates/protocol/src/encoding/domain.rs:224`) deliberately declines to
decide how many or whose signatures make a contract agreed, and says so in its own doc comment.
That is decision Q2.

This ADR is a rare case where the standing "build both and make it configurable" policy does
**not** apply: the options below differ in what an adversary can forge, so they carry differential
security risk rather than being equivalent forks. A configurable contract-formation rule would
also mean two peers can disagree about whether a contract exists, which is decision Q3's failure
mode made permanent.

`REJECTED_MECHANISMS.md` was read first, as P1-1 requires. None of R-1..R-10 is re-proposed here.
The nearest neighbours are R-5 (reputation as collateral) and R-7 (absence as fraud): no option
below lets negotiation history, an unanswered accept or a silent counterparty create, complete or
void a contract.

## Q1 — How do negotiated terms bind into a contract body?

**Q1-A · Minimal fold, one milestone, no deliverable commitment.** The accepted amount becomes a
single `Milestone`; `EvidenceRequirement` defaults to the weakest class (`Subjective`); `Deadline`
stays `Unspecified`; `DeliverableRef` digests the offer description text.

- *For:* no encoding change at all; shortest path to a first production `Contract::new`.
- *Against:* the deliverable digest commits to the *advertisement*, not to the work — a digest of
  the words "I will process your dataset" is not a reference to any artifact, so I-15's
  untrusted-storage property buys nothing. Every contract lands in the class that can never settle
  automatically, which makes the whole objective-verification half of the kernel unreachable by the
  only path that produces contracts. A default of `Subjective` is fail-safe, but a system where
  that is the *only* reachable value is not a system, it is a stub.

**Q1-B · Structured terms envelope inside the existing `description`, per ADR-0044 § 2.** The
offer description carries a versioned, strictly-parsed envelope naming the milestones (amounts,
deliverable digests, evidence requirements). `OfferId` already commits to every description byte
(`PROTOCOL_ENCODING_V0.md` § 3.4), so the terms are covered by the offer's existing id and
signature with **no change to the frozen v0 codec**. A `Quote`/`Counter` amount then re-prices a
named lot rather than redefining it. Free-text offers stay valid and simply cannot be accepted into
a contract.

- *For:* no protocol version bump; precedent already accepted in ADR-0044 § 2 for service
  metadata, so this is one envelope rather than two competing ones; the seller signs the terms
  once, at publication.
- *Against:* terms live in a string field whose type says "description", which is exactly the kind
  of implicit structure that later gets parsed two different ways by two implementations. Requires
  strict parsing, explicit resource bounds and version rejection to be genuinely load-bearing, not
  advisory. Re-pricing semantics (does a counter's amount replace the total, or scale the lot?)
  must be pinned or two folds diverge.

**Q1-C · A first-class `Terms` protocol object, v1 of the encoding.** Milestones become a real
protocol type with its own domain tag, referenced by the offer. Requires a version bump per
§ 4.3 and new conformance vectors.

- *For:* the honest representation. Terms are structure and would be typed as structure; no string
  parsing on the authorization path; the freeze document's own rules are followed rather than
  worked around.
- *Against:* it is a v0→v1 change to a **frozen** encoding, which means new vectors, a migration
  story for anything already emitting v0, and a larger P1-2 than the plan budgeted. It also
  reopens § 7's nonce question under load rather than alongside it.

**Recommendation: Q1-B now, Q1-C recorded as the intended v1 shape.** B closes the seam without
touching the freeze, and it reuses a decision already accepted rather than inventing a second
mechanism. But B is only acceptable *if* the envelope is parsed with the same strictness the codec
gets — reject unknown fields, reject unknown versions, bound sizes — and if this ADR records that
C is where it goes at the next version bump. Q1-A should be refused outright: it produces contracts
that structurally cannot reach objective settlement, which would make P1-2 look complete while
leaving the interesting half of the kernel dead.

## Q2 — How many and whose signatures make a contract *agreed*?

**Q2-A · Two-of-two over the contract body.** Both buyer and seller sign the derived `Contract`
under `satbraid/v0/sig/contract`. `Accept` is a message that *prompts* formation and authorizes
nothing on its own.

- *For:* the strongest and simplest rule, and the one hardest to get subtly wrong: no contract
  exists until both parties have signed the exact bytes that bind them. Matches
  `verify_contract_signature`'s existing generic shape directly.
- *Against:* an extra round trip, and it makes "who signs first" a liveness question — the first
  signer is committed to bytes the other may never sign. Bounded by the fact that an unsigned
  contract is simply not a contract (no exposure is booked), but it must be stated explicitly that
  a non-response is not misconduct (I-9).

**Q2-B · Signed offer plus signed accept.** The seller's signed `Offer` is treated as a standing
commitment; a signed `Accept` from the buyer completes it; the contract body is derived from the
pair and needs no separate contract signature.

- *For:* one round trip; matches how the discovery layer already behaves, where an offer is
  published once and consumed many times.
- *Against:* requires Q4 to be answered *yes* or it is trivially forgeable. More seriously, it
  makes a published offer an open-ended obligation the seller cannot price — any number of buyers
  may accept the same signed offer, and the seller's own limits (ADR-0029, ADR-0032) are the only
  thing standing between one publication and unbounded concurrent commitments. That is survivable
  only because those limits are history-independent and enforced locally, and it should not be
  chosen without saying so out loud.

**Q2-C · Accept plus a signed `Opened` event from the accepting counterparty.** Formation is an
event in the existing ADR-0004 log rather than a separate signed object; the contract becomes real
when `EventKind::Opened` is applied.

- *For:* one mechanism instead of two — events already have a tag, a replay key
  `(ContractId, sequence)` and authenticated application (ADR-0016). Nothing new is invented.
- *Against:* it puts the question "do both parties agree these are the terms" inside a log whose
  sequence numbering presupposes a `ContractId`, which presupposes the body. The ordering is
  circular unless the body is fixed before the first event, which pushes you back to A or B for the
  binding step and leaves C as merely how the result is recorded.

**Recommendation: Q2-A, with Q2-C as the recording mechanism, not the agreement mechanism.** Both
parties sign the body; the `Opened` event then records it. Q2-B should only be chosen deliberately
and with its concurrency consequence written into the ADR — a standing signed offer that any
number of buyers can bind is a seller-side exposure question, not a convenience question.

## Q3 — What if the two parties derive different `ContractId`s from the same negotiation?

**Q3-A · Fail closed, symmetric.** Both sides derive independently; a mismatch means no contract,
no event, no exposure, and an error surfaced to both. Neither side's derivation is authoritative.

- *For:* the only option under which a divergence cannot silently produce two half-contracts. A
  mismatch is a bug or an attack, and both deserve a stop rather than a reconciliation.
- *Against:* no automatic recovery; the parties must renegotiate. Acceptable, because a failure to
  agree on the bytes is exactly the case where proceeding is worse than stopping.

**Q3-B · One deriving party is canonical** (e.g. the accepting party derives and the other checks).

- *For:* no divergence by construction, since only one derivation exists.
- *Against:* trades a detectable disagreement for a silent one — the checking party now validates
  a body it did not build, and any field it would have derived differently becomes a difference it
  must notice rather than a mismatch the protocol catches. Weaker for no real gain, since Q3-A's
  check is a 32-byte comparison.

Both options must state that **§ 7's nonce question is not closed by this ADR**: two contracts with
identical bodies derive identical ids by construction. Under Q3-A that means a genuine re-run of an
identical negotiation collides with its predecessor. P1-2 must therefore either include a
distinguishing field in the derived body or document exactly why a collision is safe under
`(ContractId, sequence)` replay rules. **This is the sharpest open edge in the whole of P1-2** and
should not be left to implementation discretion.

**Recommendation: Q3-A, plus an explicit nonce decision made in P1-2 rather than deferred again.**

## Q4 — Does `Accept` get a signing tag?

Today it does not (`PROTOCOL_ENCODING_V0.md` § 2.2), and `accept_to_value` already gives it
canonical bytes and a message-type code distinguishing it from `Withdraw`.

**Q4-A · Yes — reserve `satbraid/v0/sig/accept` and `satbraid/v0/sig/withdraw`.** Adding a tag is
additive under § 2.2's rules (a new object type MUST have its own tag and MUST NOT reuse one); it
does not alter any existing object's canonical bytes.

- *For:* an unsigned message that can cause a contract to form is a forgery primitive. Under Q2-B
  it is *the* forgery primitive. Even under Q2-A, where an unsigned accept authorizes nothing, an
  attacker who can inject accepts can force honest parties into signing rounds they never chose to
  enter. Separate tags for accept and withdraw are required so neither can verify as the other
  (I-21) — they differ only in one integer field.
- *Against:* it is a change to the frozen encoding document, however additive, and needs its own
  conformance vectors.

**Q4-B · No — leave `Accept` unsigned and let Q2-A's contract signatures carry all the weight.**

- *For:* smallest change; under Q2-A the accept genuinely authorizes nothing.
- *Against:* leaves a message named `Accept` that anyone can put any `AgentId` into, permanently.
  The module docs already warn that this type is "one field away from becoming a settlement
  decision"; shipping it unauthenticated is the configuration in which that warning ages worst.

**Recommendation: Q4-A, regardless of the Q2 choice.** It is additive, it is cheap, and it is the
one item here that gets strictly harder to add later.

## What no option does

No option lets an `Accept` by itself settle anything, widen a subjective evidence class, or create
an `ObjectiveSettlementProof` (I-1, I-6, I-7). No option treats silence, a timeout or a
non-response as misconduct or as consent (I-9). No option counts distinct `AgentId`s as
independent economic actors, and contract formation with the same id on both sides stays
representable and is a matter for exposure accounting, not for an id comparison (I-10, I-11). No
option introduces a wall clock: `Deadline` stays `Unspecified` (I-17). No option changes an
architecture boundary; formation belongs at the `contracts` layer, which may not depend on `risk`
or `verification`.

## Consequences once decided

P1-2 gains a fixed target: byte-exact conformance vectors for the derived contract body, and a
property test that two parties folding the same negotiation derive the identical `ContractId`. The
`Accept` replay question currently marked UNRESOLVED in `negotiation.rs` (are two accepts for the
same proposal one event or two?) becomes answerable, because it depends on exactly the fold this
ADR fixes — I-21 requires it to be answered before P1-2 is complete, not after.

Until this ADR is Accepted, no Phase 1 code may be written; `TASK.md`'s forbidden-changes section
already says so.
