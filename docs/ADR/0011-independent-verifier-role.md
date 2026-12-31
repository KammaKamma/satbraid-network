# ADR 0011: An independent verifier role for automatic settlement

- Status: Accepted
- Date: 2026-09-06

## Context

`docs/math/OPEN_QUESTIONS.md` C-5 (found while scoping the task after Task 10): invariant I-1
permits an automatic economic consequence from settlement-grade evidence, and Task 10 built the
types to carry a `Verdict` (`crates/protocol::verdict`) and an
`ObjectiveSettlementProof<T>` (`crates/evidence::proof`). But `crates/contracts::state::PartyRole`
has exactly two roles, `Buyer` and `Seller`. If an event carrying `Verdict::Pass` were accepted
from either party, the **seller could self-attest a passing verdict on their own delivered work**
and force settlement without the buyer ever acting — the self-authorization ADR-0005 exists to
prevent, relocated one layer down from "payment" into "verification." The buyer submitting the
same event adds nothing `MilestoneAccepted` does not already do.

The blocker is narrow and structural: there is no identity in a contract that is neither the
payer nor the payee. This ADR adds one.

**What this ADR is not attempting.** It does not solve Sybil resistance (I-10, I-11): nothing here
proves a named verifier is a distinct *economic actor* from the buyer or seller, only that it is a
distinct *declared identity*, checked the same shallow way `role_of()` already checks buyer versus
seller today. `K_sim` (`ECONOMIC_SECURITY.md` § 2) already establishes that no protocol-internal
predicate proves independence; this ADR does not attempt one either. It does not add signature
verification (still gated on Task 2 / ADR-0008's open items) — the verifier's authorship is
trusted-as-given, exactly like a buyer's or seller's is today, stated with the same "this is not
authentication" caveat `crates/contracts`'s existing docs already carry.

## Decision

**1. Add `PartyRole::Verifier`** to `crates/protocol::contract::PartyRole` (already
`#[non_exhaustive]`, so this is additive).

**2. `Contract` gains an optional verifier.** A new field, `verifier: Option<AgentId>`, populated
by a new constructor `Contract::with_verifier(id, buyer, seller, milestones, verifier)` alongside
the existing `Contract::new` (which keeps its exact signature and now simply sets `verifier` to
`None`). No existing caller changes. `Contract::verifier(&self) -> Option<&AgentId>` is the
accessor. Per `crates/protocol`'s existing discipline, this constructor performs **no**
validation — a contract naming its own buyer or seller as verifier is representable, the same way
a contract with `buyer == seller` already is. Validation belongs to `crates/contracts`, per the
existing division of labor this crate already states in its own docs.

**3. `crates/contracts::state::ContractLog::apply` validates verifier distinctness at `Opened`.**
If `contract.verifier()` is `Some(v)` and `v` equals the buyer or the seller, the `Opened` event is
rejected with a new `TransitionError::VerifierNotDistinctFromParties`. This is the one place the
guarantee is actually enforced: by the time a contract is open, its verifier (if any) is
structurally guaranteed to be a different *declared identity* than either economic party. A
contract with no verifier configured simply cannot use automatic settlement at all — see Decision
5.

**4. A new event, `EventKind::MilestoneVerified(MilestoneId, Verdict)`.** Carries a bare
`Verdict` (`crates/protocol::verdict`) — **not** an `ObjectiveSettlementProof<T>`. This is a
dependency-direction requirement, not a style choice: `docs/ARCHITECTURE.md`'s frozen layering is
`primitives → protocol → contracts → {risk, verification}`, so `crates/contracts` must not depend
on `crates/evidence` or `crates/verifier` (the `verification` sibling of `risk`). `Verdict` lives
in `crates/protocol`, upstream of `contracts`, which is exactly why ADR-0010 put it there instead
of in `crates/evidence`. The verifier constructs the real `ObjectiveSettlementProof` at the point
where it ran the check; only the bare conclusion travels into the contract log — the same
"author is trusted, not cryptographically authenticated" discipline this crate already applies to
every other event.

**5. Transition rule.** `MilestoneVerified(id, verdict)` is legal only when:
   - the event's author equals the contract's configured `verifier` (a party with no configured
     verifier can never accept this event — `TransitionError::NoVerifierConfigured`);
   - milestone `id` exists and is currently `Delivered` (same precondition `MilestoneAccepted` and
     `MilestoneDisputed` already require);
   - milestone `id`'s `EvidenceRequirement::permits_automatic_settlement()` is `true` — i.e. the
     milestone actually demands `Cryptographic` or `Deterministic` evidence
     (`TransitionError::EvidenceClassDoesNotPermitAutomaticSettlement` otherwise); and
   - the verdict is `Verdict::Pass`.

   On success, the milestone transitions to `Accepted` — identical to what `MilestoneAccepted`
   produces, because from the contract's perspective an independently-verified pass and a buyer's
   manual acceptance are the same economic event: the milestone is settled.

   **`Verdict::Fail` and `Verdict::Unknown` cause the event to be rejected outright**
   (`TransitionError::VerdictDoesNotPermitAutomaticSettlement`), leaving the milestone unchanged at
   `Delivered`. This is deliberate and is what keeps I-9/L-14 trivially satisfied: there is no
   punitive branch for either verdict to reach, because there is no branch at all besides the
   ordinary "invalid transition, zero effect" refusal every other illegal event already gets. The
   buyer's existing manual paths (`MilestoneAccepted`, `MilestoneDisputed`) remain fully available
   regardless of what an independent verifier reports.

## Alternatives considered

- **Let either buyer or seller submit a verdict-carrying event.** Rejected — this is the exact
  hole C-5 names. A self-interested party's own attestation cannot be the trigger for an automatic
  consequence that benefits it.
- **Require a real signature over the verdict instead of a role check.** Rejected for *this* ADR:
  signature verification is gated on Task 2/ADR-0008's open items, and this crate's existing
  events all use the same role-trusted-as-given discipline. Adding real authentication later
  strengthens this mechanism without requiring a redesign — the event shape does not change,
  only how strongly `author` can be trusted, exactly as `crates/contracts`'s module docs already
  anticipate for every other event kind.
- **Make the verifier mandatory on every contract.** Rejected: many milestones are, and will
  remain, `Subjective` or `Probabilistic` by nature (I-22), for which automatic settlement is
  never available regardless of who attests it — see `EvidenceRequirement::
  permits_automatic_settlement`. Forcing every contract to name a verifier it may never use adds
  friction with no security benefit.
- **Let `Verdict::Fail` transition the milestone to `Disputed`.** Considered, since `Disputed`
  already exists and is economically inert on its own (a liveness state, like `TimedOut`).
  Rejected for now, kept deliberately minimal: `Disputed` today is buyer-initiated per its own
  transition rule (`require_role(..., PartyRole::Buyer)`), and having a *verifier* reach the same
  state would need its own role-check reasoning about whether that is still "the same" `Disputed`
  from a downstream consumer's point of view. Simply rejecting the event and leaving the milestone
  `Delivered` achieves the same practical outcome (no automatic settlement, human path still open)
  without deciding that question. A future ADR may revisit this if a real need for
  verifier-initiated disputes appears.
- **A generic `Vec<AgentId>` of "trusted verifiers" instead of a single optional field.** Rejected:
  unbounded plurality reopens exactly the "counting identities as independence" mistake I-10/I-11
  warn against, and adds no capability a single verifier identity doesn't already provide for the
  one thing this ADR actually authorizes (one independent identity attesting one verdict).

## Consequences

- `crates/protocol::contract`: additive changes only (`PartyRole::Verifier`, `Contract::verifier`,
  `Contract::with_verifier`). No existing constructor signature changes.
- `crates/contracts::state`: `Contract`'s verifier distinctness is checked at `Opened`;
  `EventKind` gains `MilestoneVerified`; `TransitionError` gains three variants
  (`VerifierNotDistinctFromParties`, `NoVerifierConfigured`,
  `EvidenceClassDoesNotPermitAutomaticSettlement`) plus reuses the existing "invalid transition"
  path for a non-`Pass` verdict.
- `docs/math/OPEN_QUESTIONS.md` C-5 is marked `RESOLVED 2026-09-06`, pointing here.
- **Still not solved, stated plainly:** economic independence of the verifier identity from either
  party (I-10, I-11, K_sim). A deployment relying on this mechanism is relying on whoever chooses
  the verifier (presumably both parties agreeing on one at contract-formation time, though this
  ADR does not model consent) to pick a genuinely separate actor. That is a deployment-level
  judgment this ADR structurally enables but cannot enforce — the same limitation every other role
  distinction in this project already carries.
