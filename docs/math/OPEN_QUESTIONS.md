# Open questions

Unresolved research questions and unreconciled conflicts. **Nothing here was resolved during the
knowledge import** — that was explicitly out of scope.

Grouped by area. Result IDs: `RESULT_INDEX.md`.

---

## Feedback to the analysis repo

The adversarial-analysis repository (not public) asked three things back. Answers as of 2026-09-06, plus what our
re-run found.

### Which models we re-ran, and what deviated

All five referenced models were executed here on 2026-09-06 — `import14_check`,
`witness_incentive`, `import17_check`, `delta_w_sources`, `import18_check`. **All exit 0, all
assertions hold.** Every numeric claim in the document was additionally recomputed independently and
matched exactly: the `x_k` table, the level counts (79 / 12 / 4 against `c_w·r^n < 1`), the
`K_sim` rotation arithmetic, and `R-1` as the `λ = e_C − e_E` special case of `R-19`
(`‖P_C − P_E‖_var = 2·TV`, so the factor `(B_S+B_B)/2` reproduces `(B_S+B_B)·TV` exactly).

**Two deviations, both minor and both in our favour as sharpenings:**

1. **§2.3 does not state `s`.** The bond table (200,000 / 40,000 / 22,222) is reproducible only
   under a per-level sampling rate of `s = 0.2`, which the document never names. We reconstructed it
   and recorded the reconstruction explicitly in R-28. Worth stating in the source, since the table
   is otherwise not checkable.
2. **§2.1 understates its own result.** The document contrasts `k = 4` (saving 217 > check cost 200)
   with `k = 16` (55 < 800). The crossing is actually between **`k = 4` and `k = 5`** (175 < 250).
   The conclusion "the optimum lies at very few checks" is therefore stronger than presented.

### Which task classes v0.1 targets

**Not yet decided, and this is the honest answer.** No task class has been selected. It is the
largest open item on our side too. R-28's `r < 1` and R-14's `δ_w^rob > c_w/M` constrain the
recursive-verification and failed-work compensation models respectively. They are not universal
admission conditions for all bounded, explicitly accepted work; see ADR-0030.

Current leaning, unvalidated: classes where verification is *structurally* cheaper than production —
a test suite on a pinned environment, a proof-checking step, a digest comparison — rather than
classes where verifying means rebuilding. Nothing is committed. See `../security/VERIFICATION_LIMITS.md`
V-1.

### Whether we adopt a disclosure-budget invariant

**Recorded as I-37 (PROPOSED), not adopted.** It requires an owner decision because it introduces a
confidentiality dimension the project has not modelled at all. The argument is accepted; the cost is
not yet assessed.

## Conflicts requiring decision

Where two project sources disagree. **Do not pick one silently.** Each entry records both
statements, why they conflict, and the security impact.

### C-1 · Evidence-class vocabulary

- **A:** `crates/protocol/src/evidence.rs` implements four classes — `Cryptographic`,
  `Deterministic`, `Probabilistic`, `Subjective` — with `SettlementGrade` implemented for the first
  two. Source: repository, commit `f45534a`.
- **B:** the briefings name `ObjectiveVerification`, `ProbabilisticEvidence`, `SubjectiveEvaluation`
  and `ObjectiveSettlementProof`. Source: owner briefings, 2026-09-06.
- **Why they conflict:** the sets are not a renaming of each other. `ObjectiveSettlementProof`
  reads as a *conclusion* ("this may settle") rather than a *class of evidence*, and vocabulary B
  has no separate term for the cryptographic/deterministic distinction that A makes.
- **Security impact:** medium. Both express invariant I-7, so neither is unsafe. The risk is drift:
  two vocabularies for one concept invites a future adapter that "translates" between them and
  creates the upgrade path the type separation exists to prevent.
- **Recommendation:** treat `ObjectiveSettlementProof` as a distinct fifth concept — the *output of
  a verifier*, constructible only from settlement-grade evidence — rather than as a rename of a
  class. **Decided — see `../ADR/0010-evidence-vocabulary-and-objective-settlement-proof.md`.**
  `RESOLVED 2026-09-06`.

### C-2 · Is reputation collateral at all?

- **A:** `../security/SECURITY_INVARIANTS.md` I-13: "Reputation and historical success are **not
  collateral**. They must never be counted as economic backing."
- **B:** R-10 and the briefings: reputation "may create economic **rent to lose**" — a real
  deterrent — but not information about type; and must not be counted *repeatedly*.
- **Why they conflict:** A bars reputation from the collateral role entirely. B permits it as
  deterrence while barring double-counting and type-inference.
- **Security impact:** **high.** Under B a risk engine may credit reputation-backed deterrence
  subject to the joint condition `Σ_{i∈S} g_i ≤ L(S)`; under A it may not credit it at all. This
  changes what limits are computed.
- **Resolution:** reputation and future rent receive zero production security credit, including
  in adapter-generated configuration. Conditional deterrence is not recoverable backing or a
  certified lower bound. See [ADR-0031](../ADR/0031-reputation-has-zero-security-credit.md).
  `RESOLVED 2026-09-13` as policy; no universal deterrence theorem is claimed.

### C-3 · Adversary-model scope

- **A:** `../security/THREAT_MODEL.md` as originally written lists roles buyer, seller, judge,
  witness, relay, storage; mentions timing and ordering manipulation.
- **B:** briefings add the **Auditor** role, **partitions**, **external slash-risk hedging**, and
  **heterogeneous honest implementations**.
- **Why they conflict:** not contradictory — B is strictly stronger. Recorded because a security
  argument written against A is invalid under B.
- **Security impact:** medium-high. External hedging in particular breaks any argument that assumes
  a forfeited bond is a real loss to the adversary (see `u` in R-22).
- **Resolution:** THREAT_MODEL.md was **updated** during the import to include B. Consider this
  resolved, but re-check any earlier reasoning that predates it. `RESOLVED 2026-09-06`.

### C-4 · Status of `M·δ_w > c_w` as usable

- **A:** R-14 states it as a `DERIVED` necessary condition with a worked example yielding
  `δ_w > 0.20`.
- **B:** R-16/R-17 imply `δ_w` should be `δ_comp` over families, which R-15 shows may be zero.
- **Why they conflict:** under B the condition may be **unsatisfiable for any bounded `M`**, making
  A's calibration misleading — it suggests a threshold that can be met.
- **Security impact:** **high.** A compensation mechanism designed against A's number would be
  insecure if the true `δ_comp` is near zero.
- **Recommendation:** treat `δ_w > 0.20` as an example, never a target, and require any
  compensation design to state the family enumeration it assumes. `OPEN` as written — superseded
  by the Resolution below, which is the current status.
- **Resolution:** the condition is necessary within its bounded-transfer model, never a
  production admission proof. No automatic failed-work compensation is enabled; a future
  construction must satisfy [ADR-0030](../ADR/0030-failed-work-compensation-admission.md).
  `RESOLVED 2026-09-13` as interpretation and policy. Task-specific robust separation and a
  secure compensation construction remain **UNRESOLVED**.
- **Corroborating evidence, 2026-09-13 (supports the resolution above, does not alter it):** R-27
  (`MODEL-CHECKED`, indexed in `RESULT_INDEX.md` as "bounds R-14") tested four concrete candidate
  signals for "did the seller really work" and found each amortizes to `δ_w ≈ 0` across a task
  class — covert audits need `s > 0.25` ("no longer sampling, it is double production");
  timestamped intermediate states amortize to 51 sats against `c_w = 4,000`; the `FAIL` artifact to
  21.5 sats plus a new attack surface against honest sellers; and resource proof/PoW has **no
  admissible parameter range at all**. Signals also do not add — TV is not a sum. This is direct
  evidence for ADR-0030's "no currently reviewed task class or compensation construction satisfies
  this admission package", and is where a future proposal's point 1 should be tested first.

### C-5 · Automatic settlement from an objective verdict needs a third role

`[session]` 2026-09-06, found while scoping the task after Task 10 (`Verdict` +
`ObjectiveSettlementProof`, ADR-0010).

- **The gap:** `docs/security/ECONOMIC_SECURITY.md` / I-1 permit an automatic economic consequence
  from settlement-grade evidence. `crates/contracts::state::PartyRole` has exactly two roles,
  `Buyer` and `Seller`. If a contract event carrying a `Verdict::Pass` were accepted from either
  party, the **seller** could self-attest a passing verdict on their own delivered work and force
  settlement without the buyer ever acting — exactly the self-authorization ADR-0005 exists to
  prevent, just relocated one layer down into "verification" instead of "payment." The buyer
  submitting the same event adds nothing beyond what `MilestoneAccepted` already does.
- **Why this wasn't caught earlier:** Task 10 deliberately scoped `Verdict` and
  `ObjectiveSettlementProof` without wiring them into `crates/contracts`, precisely because "what
  consequence follows a verdict" was flagged as undecided. This entry names the specific reason it
  cannot be a small follow-up: it needs either (a) a new `PartyRole::Verifier` (or equivalent)
  distinct from both economic parties, with its own role-check discipline, or (b) some other
  structural guarantee that a verdict was produced independently of whichever party benefits from
  it — and no such mechanism exists anywhere in the repository today. `crates/contracts` had no
  signature verification yet either at the time this was written (gated on Task 2, which has
  since landed — see the Resolution below), so even "prove a specific known-independent key
  signed this verdict" was not available as a building block when this gap was found.
- **Security impact:** **high**, but only once someone tries to wire this — no code currently
  attempts automatic settlement, so nothing is exploitable today. Recorded so a future session
  does not casually add a `MilestoneVerified`-style event without first resolving who may submit
  one.
- **Resolution:** option (a) was chosen. **Decided — see
  `../ADR/0011-independent-verifier-role.md`.** `crates/contracts::state::PartyRole` gained a third
  `Verifier` variant, checked distinct from both economic parties at `Opened`; a
  `MilestoneVerified(MilestoneId, Verdict)` event is legal only from that configured verifier, and
  only `Verdict::Pass` triggers `Accepted` — `Fail`/`Unknown` are rejected outright, with no
  punitive branch either way. `RESOLVED 2026-09-06` (queue Task 12). The signature-verification
  caveat two paragraphs up is now only partly stale: `crates/contracts` still does not
  cryptographically check *who* submitted a `MilestoneVerified` event (role-checked, not
  signature-checked — see `docs/TASK_QUEUE.md` § C-6), but the structural "which role may even
  attempt it" gap this entry is about is closed.
- **Recommendation:** resolve with its own ADR before any code lets a `Verdict` reach
  `crates/contracts`. The ADR needs to decide the third-role question above, not merely add a new
  `EventKind` variant. **Decided — see `../ADR/0011-independent-verifier-role.md`.** `RESOLVED
  2026-09-06`. Economic independence of the verifier identity (I-10, I-11, K_sim) is explicitly
  *not* solved by this — only that it is a distinct declared identity, checked the same shallow
  way buyer/seller distinctness already is.

---

## Protocol

- ~~Canonical encoding: ... Remaining open: whether the version field belongs inside or outside
  the signed payload~~ — **stale, found and corrected 2026-09-07.** This was never actually open:
  ADR-0003's Decision § item 4 ("Explicit version inside the signed payload") and
  `../PROTOCOL_ENCODING_V0.md` § 4.1 ("Every signed object MUST carry a `v` field as its **first**
  map key... The version is **inside** the signed payload, so it is covered by the signature and
  cannot be altered in transit") both already answer this, with the reasoning stated. This line
  predates one or both of those and was never removed. Canonical encoding overall: decided in
  ADR-0003, specified in `../PROTOCOL_ENCODING_V0.md`, Task 2 parts 1–3 implement the value codec,
  hashing, and `ContractId`/`EventId` derivation. **Genuinely remaining**, not stale: whether the
  `ContractId`/`EventId` derivation bodies (§ 3.2/3.3, which exclude only the id and signatures)
  are themselves "signed objects" under § 4.1's rule and therefore need the `v` field too, or
  whether versioning applies only to the outer § 6 envelope payload wrapping an already-identified
  object. Not decided by Task 2 parts 1–3, which derive `ContractId`/`EventId` without a version
  field present in the hashed body — revisit before implementing § 6, since retrofitting a version
  field into the id-derivation body would change every `ContractId`/`EventId` already computed.
- How exposure composes across a **delegation chain** (A subcontracts to B subcontracts to C). No
  analysis exists.
- Whether a payment preimage plus invoice can bind to a **specific contract and milestone**, and
  what that binding proves beyond the payment itself.
- Deadline representation under an adversary-influenced clock (I-17). Deliberately unresolved.

## Bitcoin

- Bond construction: what makes forfeiture enforceable without trusting the counterparty, and how
  to prevent bonded capital from simultaneously backing other obligations (I-13 applied to capital).
- Refund and recovery path design. Proposed in
  [ADR-0060](../ADR/0060-optional-two-of-three-escrow.md); not built, not reviewed.
- Whether MuSig2 is appropriate for any SatBraid construction. No prior discussion exists.
- Confirmation-depth policy: any statement that a payment is final must name a depth and a reorg
  cost assumption. None exists.

## Lightning

- Whether hold invoices are usable for any SatBraid construction given that they are **not**
  universal escrow — and if so, for which narrow case.
- Receipt semantics: what a preimage proves, in protocol terms.
- BOLT12 availability across implementations, and whether the protocol may depend on it.

## Verification

- **C-1 above** — the evidence-class vocabulary. `RESOLVED 2026-09-06`, ADR-0010.
- Enumerating the world families of R-17/R-18. Both lists are explicitly incomplete, and `δ_comp`
  cannot be computed without them.
- A concrete correlated example for R-23. Without it, R-22 is calibrated on an assumption known to
  be wrong.
- Numerical examples for R-7 sample complexity; the Gaussian/KL calculations behind R-6.
- Whether any verifier construction survives R-13's five witness findings. **None is recorded as
  accepted.**

## Economic security

- **C-2/C-4 follow-up research:** positive robust task-specific separation and a complete
  compensation mechanism remain UNRESOLVED; production policy is resolved by ADR-0031/0030.
- Quantitative long-con treatment: the profitability condition, optimal defection point, and the
  relationship between limit growth and attacker patience. R-9 gives the option-value frame; the
  Lambert-W closed form and its assumptions were not supplied.
- `K_sim` — the simulation-cost lower bound. Concept recorded; **derivation not supplied**. Must not
  appear in any settlement, limit or scoring rule until reconstructed. Named but uncontented:
  relationship-specific sunk costs, hold-up rent beyond R-12, joint exit scam worked examples.
- Worked examples where local reputation safety passes and a joint exit scam is profitable (R-10).
- R-25 first-hit hypergraph formulas.

## Adversarial security

- Prompt-injection handling: no filtering, tagging or content-provenance mechanism is designed.
- Sandbox design: technology choice and threat analysis. Requirements exist; no design does.
- Privacy and metadata leakage — **not analyzed at all**. Nostr-based discovery is a significant
  surface.
- Denial of service against SatBraid infrastructure.
- Supply-chain compromise of the SatBraid reference implementation itself.
- Physical, legal-jurisdiction and operator-custody attacks.

## Marketplace

- Ranking, discovery and reputation display — deliberately `OPEN`, per the architecture freeze.
- How an indexer can be useful while provably lacking settlement authority beyond the current
  structural argument (no dependency edge).

## Integration

- Which A2A specification is meant. The briefings name it without a reference; the import declined
  to guess.
- MCP authorization model, and whether any MCP feature can be relied on. Currently assumed: none.
- Agent↔kernel transport and authentication (ADR pending, queue task T9).

## Advanced research

Each `A-*` entry in `ADVANCED_RESEARCH.md` is open by construction. The ones with specific missing
pieces:

- A-1 dual form of `τ_∞`; A-6 perturbation derivation; A-7 Brightness Gap definitions;
  A-11 contextuality-gap examples; A-13 extreme-value results for `ν_min` with assumptions;
  A-16 has directions only, no results.
- Whether the recurrence of "observation moves slower than value" across A-1, A-4, A-7, A-13 and
  A-15 is corroboration or an artifact of one author's intuition expressed five ways. Currently
  treated as the latter.
