# ADR 0055: Contract formation from an accepted negotiation (proposal)

- **Superseded by [ADR-0044](0044-contract-formation-from-an-accepted-negotiation.md)**, which decided
  the question and is implemented in `crates/contracts::formation`. Renumbered from 0041 (taken)
  and retained for its analysis only.

- Status: **Proposed — requires an owner decision before any code.** Three sub-questions (A, B, C
  below), each with its own options. They are separable: A and B could be decided differently from
  each other, and C mostly follows from A.
- Date: 2026-09-20
- Context: [COMPLETION_PLAN](../COMPLETION_PLAN.md) § P1-1. Everything else in Phase 1 — the
  `satbraidd` binary, rail selection, the MCP contract tools — is ordinary engineering sitting
  downstream of this. This is not.

---

## 1. What the code actually says today

Verified against the artifact on 2026-09-20, not carried over from session summaries.

### 1.1 Nothing has ever formed a contract

Stated precisely, because a looser version of this claim is easy to get wrong. There are 55
`Contract::new` / `Contract::with_verifier` call sites across 19 files. Every one of them is inside
a `#[cfg(test)]` module, a `proptests`/`conformance` module, a fuzz target, or an `#[ignore]`d
integration test — **with one exception**: `crates/protocol::encoding::parse::contract_from_value`,
a public wire *decoder* that reconstructs a `Contract` from canonical bytes. It is production code,
and it has no callers anywhere in the workspace.

So: a `Contract` can be *decoded* from the wire, and cannot currently be *composed* from anything.
There is no code path in this repository from a negotiation to a `Contract`, and none from a
`Contract` to an `EventKind::Opened` outside tests.

### 1.2 The negotiation cannot produce a contract — information is missing, not just policy

This is the fact that reframes question A, and it is easy to miss because the type names suggest
otherwise.

| Negotiation type | Fields it carries |
| --- | --- |
| `Offer` | `offering_party`, `description: String` (free text), `price: Msat` |
| `Quote` | `offer: OfferId`, `quoting_party`, `amount: Msat` |
| `Counter` | `responds_to: ProposalId`, `countering_party`, `amount: Msat` |
| `Accept` | `accepted: NegotiationRef`, `accepting_party` |

| `Contract` needs | Present anywhere in the negotiation? |
| --- | --- |
| `buyer`, `seller` | derivable from the parties, with a role-assignment convention |
| `milestones: Vec<Milestone>` | **no** |
| — `Milestone::amount` | yes (the single field that carries through) |
| — `Milestone::deliverable: DeliverableRef` (a `ContentDigest`) | **no** |
| — `Milestone::evidence_requirement` | **no** |
| — `Milestone::deadline` | **no**, and `Deadline` has only an `Unspecified` variant |
| `verifier: Option<AgentId>` | **no** |

An `Accept` is two fields: what is accepted, and who accepted. It cannot express milestone
structure, deliverable commitments, an evidence class, a deadline or a verifier, because none of
those exist upstream of it either. **Contract formation therefore cannot be a pure function of the
negotiation as currently typed.** Any option that claims otherwise is proposing to extend the
negotiation protocol, and should say so.

### 1.3 Any single party may open a contract, and no buyer signature exists anywhere

`ContractLog::apply` for `(None, EventKind::Opened(contract))` checks, in order: the event's
`contract` field matches the embedded contract's id; the id is self-certifying
(`contract.compute_id()` matches); the author holds *some* role on the contract
(`role_of(..).is_none() => NotAParty`); the verifier, if named, is not the buyer or seller;
milestone ids are unique.

It does **not** check that the other party agreed to anything. A seller can sign and submit an
`Opened` naming an arbitrary buyer, arbitrary milestone amounts and an arbitrary verifier, and the
state machine accepts it. `verify_contract_signature` exists and works, but its own doc comment
says it "decides nothing about how many or which signatures make a contract 'agreed'", and no
caller uses it in an authorization decision.

---

## 2. The finding that makes this a money question, not a bookkeeping one

Traced through `crates/core/src/kernel.rs` rather than assumed.

`Kernel::apply_event` reserves and pays on `MilestoneAccepted` **or** `MilestoneVerified(_, Pass)`.
The payment target is `state.contract().seller()` and the amount is `milestone.amount()` — both
read straight out of the contract embedded in the `Opened` event. **The kernel never checks that
its own operator is the contract's buyer.** It has no notion of its own identity on this path.

So the following chain is structurally available to a malicious seller, with every signature valid:

1. Seller composes `Contract { buyer: victim, seller: self, verifier: own_sockpuppet, milestones }`.
2. Seller signs and submits `Opened`. Accepted — the seller is a party, and the contract is
   self-certifying (which certifies the *bytes*, not anyone's consent to them).
3. Seller signs `MilestoneDelivered`.
4. Sockpuppet signs `MilestoneVerified(Pass)`. The verifier-distinctness check passes: it compares
   `AgentId`s, and a sockpuppet has a different id (I-10 — distinct ids are not distinct actors).
5. The victim's kernel treats the milestone as accepted and moves to pay.

**What bounds this today, and what does not:**

- **Bounded by:** `crates/risk`'s per-contract, per-counterparty, total-open, daily and
  single-payment limits; the human-approval threshold (ADR-0027) above a configured amount; and,
  in invoice mode, the seller-signed payment binding (ADR-0018) plus the BOLT11 validation
  boundary. In invoice mode `apply_event` only *records* acceptance — a separate `pay_invoice`
  performs admission. The mock rail pays inline, and is not production.
- **Not bounded by:** anything resembling buyer consent to the terms. Below the approval threshold
  and within limits, the victim's own configured exposure is the only ceiling, and the amount that
  ceiling is measured against comes from a document the victim never signed.

This is consistent with the project's stated philosophy — where truth cannot be established, bound
exposure rather than adjudicate — and it is *not* a claim that funds are trivially stealable. It
is a claim that **"which contracts may consume my exposure budget" is currently unanswered**, and
that question is what sub-question B is really about.

Note carefully what does *not* fix this: requiring more signatures does not make the sockpuppet
verifier independent. The sockpuppet will sign whatever it is asked to. The reason a **buyer**
signature matters is different and narrower — it converts "an arbitrary verifier can trigger my
payment" into "a verifier I explicitly agreed to can trigger my payment". That is a consent
argument, not an independence argument, and it must not be restated as the latter (R-4).

---

## 3. Sub-question A — how do negotiated terms bind to a contract?

### A1 · The contract body is authoritative; the negotiation is a hint (status quo)

One party composes a `Contract`, the counterparty signs it or does not. The negotiation informs
what is composed but is never checked against it. A `derived_from: NegotiationRef` field, if added
at all, is provenance metadata that nothing verifies.

- **For:** Honest about § 1.2 — there is no derivation to check, so it does not pretend there is.
  No protocol change to `crates/protocol`'s negotiation types. Smallest surface. The contract stays
  the single authoritative statement of terms, which is already how `ContractId` self-certification
  works.
- **Against:** "We agreed on 50 000 sats" and "the contract says 50 000 sats" are two separate
  facts with nothing tying them. A party can negotiate one price and present a contract with
  another; the counterparty's only defense is reading the contract before signing — which is
  correct but puts the whole burden on the signer. Agent-to-agent, that signer is an LLM, and
  "read carefully before signing" is precisely the assurance the architecture refuses to rely on
  elsewhere.
- **Architecture:** No new dependency edges, no encoding change, no new tag.

### A2 · Contract carries a checked back-reference to the accepted proposal

`Contract` gains `derived_from: NegotiationRef`, and `crates/contracts` checks at `Opened` that the
contract's milestone amounts sum to the accepted proposal's amount — and nothing further, since
nothing further is expressible.

- **For:** Closes the one gap that is actually checkable (price). Cheap. Makes the provenance
  auditable rather than folkloric.
- **Against:** Requires the validator to *have* the accepted `Quote`/`Counter`, which
  `crates/contracts` cannot fetch — it has no I/O by architectural rule. So the proposal must be
  carried inside the event, which means embedding negotiation objects into the contract layer and
  pulling `Offer`/`Quote` concepts into a crate that deliberately has none today. It also checks
  only the sum, leaving every other term unbound — a partial guarantee that reads as a total one.
- **Architecture:** Adds a negotiation→contract coupling at the type level. `crates/contracts`
  currently has zero references to `Offer` or `Quote`; this would end that.

### A3 · Extend the negotiation to carry full terms, derive the contract deterministically

`Quote`/`Counter` gain a full terms body (milestone list, evidence requirements, verifier,
deadlines). `Accept` then makes the contract computable by both sides independently, and both
derive the identical `ContractId`.

- **For:** The most complete answer, and the only one where "what we agreed" and "what the contract
  says" cannot diverge. Both parties compute the same `ContractId` from the same negotiation —
  self-certification then genuinely spans the whole exchange. Best for third-party
  interoperability: another implementation can follow the protocol to a contract without a
  proprietary composition step.
- **Against:** The largest change by a wide margin, and it forces two currently-open questions into
  the open before they are ready:
  - **`DeliverableRef` is a `ContentDigest` of the deliverable, and `crates/verifier::verify_digest`
    compares it against the *actual* result.** So a milestone's deliverable digest is an expected
    output. That is meaningful for `Cryptographic`/`Deterministic` work ("reproduce this build"),
    where the buyer already knows the answer — and meaningless for `Probabilistic`/`Subjective`
    work, where it cannot be known at formation time. The type does not distinguish "digest of the
    expected output" from "digest of the specification". Deriving a contract from a negotiation
    forces a decision on which it is, for every evidence class.
  - **`Deadline` has only `Unspecified`**, and is UNRESOLVED project-wide on purpose
    (`PROTOCOL_ENCODING_V0.md` § 7: wall-clock deadlines assume the parties share a clock, I-17).
    A terms body that carries deadlines has to answer that first.
- **Architecture:** Substantial `crates/protocol` change: new canonical encodings, new conformance
  vectors, changed `ProposalId` derivation. Doable while nothing is deployed; expensive later.

### A4 · A separate signed terms-sheet object between negotiation and contract

A new object — call it a `TermsSheet` — carries the full terms, gets its own id and signing tag,
is signed by both parties, and a `Contract` is derived from it mechanically.

- **For:** Keeps the negotiation types as the lightweight discovery messages their own module docs
  insist they are ("a type named `Accept` is one field away from becoming a settlement decision").
  Puts the heavyweight terms object exactly where the weight belongs.
- **Against:** It is a `Contract` with a different name. The fields would be the same fields; the
  signing story would be the same story. Two objects that must never disagree, where one would do.
  Unless a concrete reason emerges for the terms and the contract to differ, this is A3's cost with
  A1's ambiguity re-created at a new seam.
- **Architecture:** A new protocol object, a new id tag, a new signing tag, new conformance
  vectors, plus a derivation function. Most surface of any option.

---

## 4. Sub-question B — how many and whose signatures make a contract agreed?

### B1 · Status quo: one party opens; consent is per-milestone at acceptance

Any named party may open. The buyer's real consent is expressed later, by signing
`MilestoneAccepted`.

- **For:** Already implemented. Genuinely has a consent gate — the buyer's `MilestoneAccepted`
  signature — so this is not "no consent anywhere". Keeps formation cheap and asynchronous.
- **Against:** The gate is in the wrong place for three reasons. (i) It does not gate
  `MilestoneVerified`, which is the whole § 2 chain: a named verifier settles without the buyer
  ever signing anything. (ii) Unagreed contracts still enter the kernel's contract map and set the
  amounts that risk limits are measured against. (iii) The seller performs work before any
  buyer-signed statement of terms exists at all.

### B2 · `Opened` must carry both parties' signatures over the contract

`EventKind::Opened` carries the contract plus a `buyer_signature` and a `seller_signature`, each a
BIP-340 signature over `tagged_hash("satbraid/v0/sig/contract", canonical_bytes(contract))` —
the **existing** tag and the **existing** `verify_contract_signature`. `crates/contracts` verifies
both before any state change.

- **For:** Directly answers "which contracts may consume my exposure budget": only ones this agent
  signed. Closes the § 2 chain at its root — a verifier can only settle on a contract whose buyer
  signed a body naming that verifier. Needs no new tag, no new crypto, and no new dependency edge
  (`crates/contracts` already calls into `crates/protocol`'s encoding for event signatures). The
  terms signed are exactly the terms the `ContractId` commits to, so "agreed" and "identified"
  become the same act.
- **Against:** Makes formation a two-round protocol — someone must collect both signatures before
  the contract can be opened at all. Changes `EventKind::Opened`'s canonical encoding, so `EventId`
  derivation for `Opened` events changes and its conformance vectors must be regenerated. Fixed
  fields (rather than a signature list) must be used deliberately: a list invites counting, which
  is the R-4 pattern.
- **Honest limit:** this creates evidence of agreement, not enforcement of it. A buyer who signed
  can still refuse to accept every milestone. Seller-side exposure remains exactly where ADR-0029 /
  ADR-0032 put it, and this ADR must not be read as bounding it.

### B3 · Buyer signature only

The buyer signs; the seller's participation is implied by delivering.

- **For:** One round in the common case (seller composes, buyer signs, seller opens). Covers the
  money question, since the buyer is the one at risk of paying.
- **Against:** Leaves the seller bindable to terms it never signed — a buyer could open a contract
  naming a seller and a deliverable, then argue the seller is committed. Asymmetric in a protocol
  whose whole framing is that neither side is trusted. Given B2 costs one extra field for the
  symmetric version, the saving is not worth the asymmetry.

### B4 · Two events: `Opened`, then a separate countersignature event

The contract opens unagreed and becomes agreed on a later `ContractCountersigned` event.

- **For:** No change to `Opened`'s encoding. Models real asynchronous agreement, where the two
  signatures genuinely arrive at different times.
- **Against:** Creates a state — "open but unagreed" — that every downstream consumer must handle
  correctly, forever, and that an attacker will aim at. It is precisely the window B2 exists to
  eliminate. Also needs its own answer to what happens if the countersignature never arrives, and
  the only safe answer is "nothing happens", which is B2 with extra steps and a trap.

### B5 · Kernel-local check: my operator must be a party, and must have signed

Additive to any of the above: `Kernel` learns its own operator `AgentId` and refuses to act on a
contract that identity did not sign.

- **For:** Defense in depth exactly where the money is, and it is the only option that helps even
  if the protocol-level answer is later found wanting. Cheap.
- **Against:** Not a substitute for B2 — it protects this implementation, not the protocol, so an
  interoperating implementation gets nothing. Requires giving `Kernel` an identity it currently
  does not have, which is a small but real architectural addition.
- **Recommendation:** treat as complementary, not as an option competing with B2/B3/B4.

### Explicitly rejected here, before anyone proposes it

**Agreement by silence** — treating "no objection within N seconds" as consent — is
[R-7](../security/REJECTED_MECHANISMS.md) (absence as proof) applied to formation instead of
settlement, and is forbidden for the same reason: the threat model grants the adversary the ability
to manufacture absence by partitioning or withholding messages. A timeout may end a negotiation. It
may never create a contract.

---

## 5. Sub-question C — does `Accept` get a signing tag?

### C1 · No tag; `Accept` stays a transport-level message with no economic weight

- **For:** Consistent with `crates/protocol::negotiation`'s own module docs, which go out of their
  way to state that an `Accept` "does not establish that a contract now exists". Under A1 with B2,
  the contract signature *is* the consent artifact, and a signed `Accept` would be a second
  consent-shaped object that can disagree with the first. One artifact is better than two.
- **Against:** Leaves negotiation messages unauthenticated at the protocol layer — anyone can
  fabricate an `Accept` attributed to anyone. Since nothing economic depends on it, this is a
  nuisance (spam, confusion) rather than a vulnerability — but it means the negotiation layer
  offers no non-repudiation at all.

### C2 · New tag `satbraid/v0/sig/accept`; the signed `Accept` is the consent artifact

- **For:** Makes the acceptance itself attributable. Necessary if A3 is chosen, because there the
  `Accept` is what makes the contract computable and must therefore be authentic.
- **Against:** Under A1, creates exactly the two-artifact ambiguity C1 avoids. Also needs an answer
  to `negotiation.rs`'s own UNRESOLVED replay note (I-21): are two `Accept` messages for the same
  `ProposalId` from the same party one event or two? Signing a message whose replay semantics are
  undefined is how replayable authorizations get built — the same class of defect as the 2026-09-19
  `PaymentApproval` nonce finding.

### C3 · Sign the terms, not the acceptance

Give `Quote`/`Counter` a signing tag so the *priced terms* are attributable, and leave `Accept`
unsigned.

- **For:** Puts authenticity on the object that carries value (the price), not the one that carries
  a reference. A signed quote is a real commitment to a price; an `Accept` naming it adds little.
- **Against:** Partial — the acceptance is still forgeable. Under A1+B2 it is unnecessary; under A3
  it is insufficient. Most defensible as a later, independent addition for negotiation
  non-repudiation, decided on its own merits rather than as part of this ADR.

Note: `satbraid/v0/sig/offer` is **already reserved** in `PROTOCOL_ENCODING_V0.md` § 2.2 and
nothing signs offers. Whatever is decided here, that row should either be used or removed, so the
registry stops describing a capability that does not exist.

---

## 6. Interacting open questions this decision must not silently settle

Each is already open in the repository. A contract-formation design can easily decide one by
accident; flagging them so that does not happen.

1. **What a `DeliverableRef` commits to** (§ 3, A3). Expected output or specification? The answer
   likely differs per `EvidenceRequirement`, and the type currently cannot express the difference.
2. **`Deadline` representation** — `PROTOCOL_ENCODING_V0.md` § 7, UNRESOLVED on purpose (I-17).
   Milestones presently have no deadlines, so contracts have no liveness bound at all.
3. **`ContractId` collision / nonce policy** — § 7 again. Two contracts with identical bodies derive
   identical ids. Under B2, two identical agreements between the same parties are indistinguishable,
   which makes "is this a replay of an agreement, or a second identical one?" a live question rather
   than a theoretical one.
4. **Replay semantics for negotiation messages** — `negotiation.rs`'s own UNRESOLVED note. Gates C2.
5. **Verifier consent.** A contract may name any `AgentId` as verifier without that party agreeing.
   Under B2 the *buyer* has consented to that verifier, which is the property that matters for the
   § 2 chain; whether the verifier must also sign is a separate, smaller question, and a verifier
   signature would not establish independence (R-4).

---

## 7. Recommendation

**A1 + B2 + C1**, with **B5** as complementary defense in depth.

The reasoning, in order of weight:

1. **§ 1.2 is decisive for A.** The negotiation cannot produce a contract, so A2 and A3 are not
   "checking the derivation" — they are proposals to build a derivation that does not exist, and
   A3 in particular cannot be specified without first settling what a `DeliverableRef` means and
   how a `Deadline` is represented. A1 is the only option that does not require answering two
   UNRESOLVED questions as a side effect of answering this one.
2. **§ 2 is decisive for B.** "Which contracts may consume my exposure budget" needs an answer, and
   B2 gives the narrowest defensible one: contracts this agent signed. It reuses the existing tag,
   the existing verification function and the existing self-certification property, and it closes
   the sockpuppet-verifier chain at its root rather than downstream of it.
3. **C1 follows from A1+B2.** With the contract signature as the consent artifact, a signed
   `Accept` would be a second one — and it would need the replay question (§ 6.4) answered first.

**What this recommendation explicitly does not do**, so it is not later read as doing it: it does
not bound seller-side exposure; it does not make a signed contract enforceable; it does not
establish that a verifier is economically independent of the parties; and it does not remove the
need to read a contract before signing it — it makes the signature the point at which that reading
is required, instead of leaving the terms unattributed.

**If A3 is preferred anyway** — and there is a real interoperability argument for it, since it is
the only option where a third-party implementation can reach a contract by following the protocol
alone — then it should be sequenced as its own task *after* the `DeliverableRef` and `Deadline`
questions are decided, with A1+B2 built first as the near-term answer. A1+B2 does not foreclose
A3: adding a checked derivation later is additive to a contract object that is already
self-certifying and already both-party-signed.

## 8. Cost, for sequencing

| Option | `crates/protocol` | `crates/contracts` | Encoding / vectors | New tags |
| --- | --- | --- | --- | --- |
| A1 | none | none | none | none |
| A2 | `Contract` field | negotiation coupling | contract body + `ContractId` | none |
| A3 | large | moderate | `Quote`/`Counter`/`ProposalId` + contract | possibly |
| A4 | new object | derivation | new object + vectors | 2 (id + sig) |
| B2 | none | `Opened` verification | `Opened` body + `EventId` vectors | none |
| B5 | none | none | none | none (kernel-local) |
| C2 | `Accept` encoding | none | `Accept` + vectors | 1 |
