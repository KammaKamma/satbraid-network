# ADR 0047: A delivery binds an artifact digest; acceptance stays an explicit buyer act

- Status: Accepted
- Date: 2026-09-20
- Decides: **P2-1** and **P2-2** of [docs/COMPLETION_PLAN.md](../COMPLETION_PLAN.md). P2-2 resolves
  the `UNRESOLVED` note that has sat on `EventKind::MilestoneAccepted` since that enum was written.
- Required reading taken first: [VERIFICATION_LIMITS](../security/VERIFICATION_LIMITS.md) (L-9,
  L-13, L-14, V-1), [math/COMPOSITE_HYPOTHESES](../math/COMPOSITE_HYPOTHESES.md),
  [REJECTED_MECHANISMS](../security/REJECTED_MECHANISMS.md) (R-6 in particular).
- Under: ADR-0010 (evidence vocabulary), ADR-0011 (independent verifier), I-1, I-6, I-7, I-8.

## Context

Two gaps, and they are the same gap seen from two ends.

`EventKind::MilestoneDelivered` carried a bare `MilestoneId`. A delivery was therefore a claim that
*something* happened, with no reference to *what* was delivered. `adapters/desktop`'s
`FsArtifactStore` already produced SHA-256 content digests and `crates/protocol` already had
`ContentDigest`; nothing connected them.

`EventKind::MilestoneAccepted` carried the question of whether an `Evidence<C, T>` attaches to it,
and whether acceptance can ever be automatic for `SettlementGrade` evidence.

## Decision

### 1. A delivery names what was delivered

`MilestoneDelivered(MilestoneId, DeliverableRef)`. The seller's delivery event now commits to the
content digest of the artifact it claims to have delivered.

What this **is**: a claim pinned to a specific, content-addressed thing. A seller cannot later
substitute different bytes for the ones it claimed, and a buyer or verifier fetching the artifact
from untrusted storage can check that the bytes they received are the bytes that were claimed
(I-15 — content addressing is what lets storage stay untrusted).

What this is **not**: any statement that the artifact is correct, complete, or what was wanted. A
digest proves identity, never quality.

**The state machine does not compare the delivered digest against the milestone's own
`DeliverableRef`, and this is deliberate.** Two reasons:

- They are different things. `Milestone::deliverable()` is what the parties agreed would be
  delivered — for a contract formed by ADR-0044 it is the digest of the offer's description, a
  reference to the agreed scope. The event's digest is what actually arrived. Requiring equality
  would make delivery impossible except for bit-reproducible artifacts agreed byte-for-byte in
  advance.
- Comparing them *is verification*, and verification has a role and an evidence-class gate already
  (ADR-0011). Sliding a comparison into the delivery transition would create a second, ungated
  settlement path that no verifier signed off on.

`ContractState` records the delivered digest so a buyer or verifier can read what was claimed
without re-reading the event log.

### 2. Acceptance carries no evidence and never becomes automatic

`MilestoneAccepted` stays exactly what it is: **an explicit act by the buyer**. No `Evidence<C, T>`
attaches to it, and no evidence class — `SettlementGrade` included — causes it to happen
automatically.

This resolves P2-2 by declining to add the mechanism it asked about, which needs its reasoning
stated rather than being read as avoidance:

- **Attaching evidence to acceptance would put an evidence payload on a transition whose legality
  does not depend on it.** The buyer may accept for any reason or none. Evidence carried there
  would be decorative at best; at worst a later reader treats "acceptance carried settlement-grade
  evidence" as though the evidence caused the acceptance, which is precisely the laundering the
  type-level class separation exists to prevent (I-1, I-6).
- **Automatic acceptance on settlement-grade evidence already exists, under its own gate, and is
  the right shape.** `MilestoneVerified` requires an author holding `PartyRole::Verifier` on the
  contract, a milestone whose `EvidenceRequirement::permits_automatic_settlement()` is true, and a
  `Verdict::Pass`; `Fail` and `Unknown` are refused outright, so there is no punitive branch for
  either to reach (L-14, I-9). Adding a second automatic route through acceptance would duplicate
  that gate, and a duplicated gate is a gate that gets weakened on one side.
- **The asymmetry is intentional.** A buyer accepting subjective work is a decision. A verifier
  reporting a reproducible `Pass` is a measurement. Only the second can be automatic, and only
  where the milestone's declared evidence class already said so before any work began (R-6: never
  as *automatic* settlement).

So: the answer to "can acceptance ever be automatic for `SettlementGrade` evidence" is **no — not
through acceptance**. It is already automatic through the verifier, for exactly the milestones that
declared themselves objectively verifiable in advance.

### 3. The verifier becomes reachable (P2-3)

`crates/verifier` had two working verifiers and no caller anywhere. The route now exists without
any new crate or dependency edge: a party holding the verifier role computes a verdict locally with
`verify_digest` over (the milestone's expected digest, the delivered digest), and submits
`MilestoneVerified` through the same adapter surface as every other event. `crates/contracts` still
does not depend on `crates/verifier` — the verdict arrives as a `Verdict`, exactly as ADR-0011
specified, and the state machine trusts the verifier's authorship the same way it trusts every
other author's.

An agent-facing `verify_delivery_digest` tool exposes the comparison. It returns a verdict and
**does not** submit anything: computing a verdict and asserting one are separate acts by
construction, and only a contract's named verifier can do the second.

## Wire-format consequence

`MilestoneDelivered`'s canonical payload changes from a bare milestone id to
`[milestone id, delivered digest]` under the same event-kind code `1` — the same array shape
`MilestoneVerified` (code `4`) already uses for its two-field payload, rather than a third
convention. This is a **v0
encoding change**, made deliberately and recorded here and in
[PROTOCOL_ENCODING_V0.md](../PROTOCOL_ENCODING_V0.md). No committed conformance vector had to be
regenerated — the only frozen `EventId` vector covers `Cancelled` — and a second frozen vector was
added for the new delivery shape, so a later change to it cannot pass unnoticed. It is acceptable now, and will not be later, for one reason: no SatBraid contract has ever
been opened outside this repository's own tests, so there is nothing deployed to break. § 4's
versioning question is unchanged and still open.

## Consequences

- A delivery is a claim about a specific artifact, and untrusted storage stays untrusted.
- `MilestoneAccepted`'s `UNRESOLVED` note is resolved, by decision rather than by mechanism.
- `crates/verifier` has a caller for the first time.
- Still open, and not touched here: what economic consequence a `Fail` or `Unknown` verdict has
  (ADR-0010 leaves it open; the state machine refuses both, which is the conservative answer, not
  a complete one). V-2's random-audit case has no implementation.
