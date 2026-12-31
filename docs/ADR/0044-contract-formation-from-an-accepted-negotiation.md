# ADR 0044: Contract formation from an accepted negotiation

- Status: Accepted
- Date: 2026-09-20
- Decides: **P1-1** of [docs/COMPLETION_PLAN.md](../COMPLETION_PLAN.md) — "the one genuinely
  undecided design question in the chain". Unblocks P1-2 through P1-6.
- Implemented by: `crates/contracts::formation`, plus two new signing tags in
  `crates/protocol::encoding::domain`.
- Required reading taken first: [REJECTED_MECHANISMS](../security/REJECTED_MECHANISMS.md) (all ten,
  R-6 and R-7 in particular), [ECONOMIC_SECURITY](../security/ECONOMIC_SECURITY.md),
  [PROTOCOL.md](../PROTOCOL.md), [PROTOCOL_ENCODING_V0.md](../PROTOCOL_ENCODING_V0.md) §§ 2.2, 3.2.

## Context

`Contract::new` had **no production call site in the project's history**: a discovered offer could
be negotiated, but nothing turned an accepted negotiation into a contract. The state machine in
`crates/contracts` was complete and unreachable.

What an `Accept` names today is a `NegotiationRef` and an `AgentId`. What a `Contract` needs is a
buyer, a seller, milestones, and optionally a verifier. Four questions sat in that gap, and none of
them has a default that is safe to fall into.

## Decision

### 1. Terms bind by a deterministic fold over the transcript, not by agreement on a body

`form_contract(transcript, accept)` is a pure function of the messages the caller holds: no clock,
no randomness, no network. The accepted `NegotiationRef` is resolved to exactly one message, its
chain is walked back to the root offer, and the contract body is derived from what that chain says.

Consequently **both parties folding the same transcript derive the identical `ContractId`**, by
construction rather than by protocol. There is no "which contract did we agree" round-trip to get
wrong.

Structural rules, each a refusal rather than a finding of fault:

- every message's stated id must equal the id its own body derives (§ 3.2's *MUST recompute and
  MUST reject*);
- a `ProposalId` claimed by two messages is `AmbiguousProposal` — not first-wins;
- a `Counter` must respond to something recorded strictly earlier, which is what makes the walk
  finite without a visited-set and refuses a cycle instead of following it;
- terms withdrawn **by their own author** form nothing; a withdrawal by anyone else is ignored,
  because otherwise a third identity could veto a negotiation it is not part of.

### 2. Roles are anchored at the offer

The **seller is always the root offer's offering party** — an offer is a claim about work someone
can do, so its author is the side that performs. The buyer is the one other identity on the accepted
chain. More than two identities, or an accepting party that is neither, is `PartiesNotResolvable`:
which two parties a contract has must not be guessed.

A party may not accept terms it authored itself (`SelfAcceptance`). This is a structural check on
one transcript. It is **not** a Sybil defence and is not claimed as one — two distinct `AgentId`s
are still not two economic actors (I-10, I-11), and self-dealing remains exposure accounting's
problem (R-4).

### 3. Two signatures over the derived contract make it *agreed*

`verify_contract_signature` deliberately left "how many and whose signatures" to a future consumer.
This is that decision: **a contract is agreed when both the buyer and the seller have signed the
contract itself**, under the existing `satbraid/v0/sig/contract` tag (`AgreedContract::verify`).

Not one signature: a single-signed contract is an offer to be bound, not a binding.
Not a signature over the `Accept`: an accept commits its author to *terms*, but what the two sides
have to agree on is the *derived body*, and only a signature over that body proves both folded the
same transcript to the same result.

**Divergent folds are self-detecting, not adjudicated.** Two parties who derived different bodies
derived different `ContractId`s, so neither signature verifies against the other's contract and
there is simply no agreement — no tie-break rule, no "whose fold wins", nothing for an adversary to
steer. This is the direct answer to P1-1's "what happens when the two parties derive different
`ContractId`s from the same negotiation": nothing happens, which is the point.

### 4. `Accept` and `Withdraw` get their own signing tags

`satbraid/v0/sig/accept` and `satbraid/v0/sig/withdraw` are added to
[PROTOCOL_ENCODING_V0.md](../PROTOCOL_ENCODING_V0.md) § 2.2, with
`verify_accept_signature`/`verify_withdraw_signature` in `crates/protocol::encoding::domain`.

Before this, an accept was unforgeable only by accident: there was no way to sign one at all. The
two messages already carry distinct message-type codes *inside* their canonical encoding, so they
are now separated twice, independently — once by the body, once by the tag. Tests assert both
directions of that separation, and that a contract signature does not verify as an accept.

### 5. The conservative floor: formation cannot manufacture objective verifiability

A negotiation carries a price and a free-text description. It says nothing about how delivery could
be *checked*. So the derived contract has exactly one milestone, for the accepted amount, requiring
**`EvidenceRequirement::Subjective`** evidence — which `permits_automatic_settlement` answers
`false` for — with its deliverable bound by content digest to the offer's description, and
`Deadline::Unspecified` (deadline representation remains open, § 7).

Formation therefore cannot produce a contract that settles automatically. Widening a milestone to
an objective requirement takes an explicit agreement stating *how* verification happens; a bare
negotiation is not that (I-1, I-6, R-6). Multi-milestone structures and named verifiers are
likewise out of scope here: a negotiation has no place to name a verifier, and inventing one would
be exactly the "third party appears from nowhere" pattern ADR-0011 guards.

This is a floor, not a ceiling. A richer formation path may be added later — it must be a new
decision that says where the objective criterion came from, not a relaxation of this one.

### 6. Replay

Folding the same acceptance twice yields the identical contract and hence the identical
`ContractId`, so the second `Opened` event is rejected by `ContractLog::apply`'s existing
`AlreadyOpened`/sequence rules with no state change (I-21). This resolves, for the formation path
specifically, the `UNRESOLVED` replay note in `crates/protocol::negotiation`'s module docs: a
duplicate `Accept` is not a second economic event. It does **not** resolve what a duplicate
`Withdraw` means, which stays open.

## Consequences

- The vertical seam's first half exists: a discovered offer now has a path to an opened contract,
  and `Contract::new` has a production call site.
- `crates/contracts` gains no new dependency; formation is a module at the contracts layer, so the
  frozen architecture graph is unchanged.
- Anything wanting automatic settlement must go through P2-2's ADR, not through formation.

## Alternatives rejected

- **Buyer-declared contract body, seller counter-signs.** Lets the buyer choose the body being
  signed; the seller's only defence is re-deriving it anyway. The fold is that re-derivation, made
  mandatory for both.
- **Accept-signature is the agreement.** Cheaper by one signature, but it binds a party to terms
  without binding them to the body those terms produce. Every later layer consumes the body.
- **A tie-break for divergent folds** (lowest id wins, initiator wins). Every variant hands an
  adversary a steering input on a body that money is measured in. Refusing is strictly safer.
- **Defaulting the milestone to `Deterministic`** when the offer description "looks" verifiable.
  Laundering a free-text string into an automatic-settlement permission — R-6, squarely.
