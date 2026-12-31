# Rejected mechanisms

**Read this before proposing any major architecture change.**

Its purpose is to stop future sessions from rediscovering rejected architecture and reintroducing
it as though it were new. A mechanism here has been investigated and abandoned; it must never
reappear as active architecture.

Each record states: what it was, what it was for, exactly how it failed, the adversarial strategy
that breaks it, the assumption it violated, whether rejection is **universal** or
**model-dependent**, and the conditions under which it could become valid again.

Provenance: project-owner briefings, 2026-09-06 (`[briefing]`), plus repository invariants
(`SECURITY_INVARIANTS.md`). Supporting mathematics: `../math/CORE_RESULTS.md`.

---

## R-1 · Naive second-source replication

- **Mechanism.** Have a second agent redo the work; compare outputs; settle on agreement.
- **Purpose.** Objective verification without a trusted judge.
- **Failure.** The second source is not independent. It may be the same actor (I-10, I-11), it may
  observe the same evidence, or it may use the same model family — so the correlation `ρ` is high
  and the effective sample size saturates near `1/ρ`, not `n` (R-6).
- **Adversarial strategy.** Supply both sources. Or supply one and rely on the honest second source
  being correlated with the first through a shared model or shared inputs.
- **Assumption violated.** That distinct keys imply distinct economic controllers, and that two
  observations of the same artifact are two independent pieces of evidence.
- **Rejection scope.** **Universal** for the naive form.
- **Could become valid if.** The replicas are provably independent in a way that survives I-10 —
  which requires something economically scarce or objectively verifiable, not identity count. No
  such construction is recorded.

## R-2 · Unpaid FAIL witnesses

- **Mechanism.** Witnesses attest to outcomes; they are paid only when they report PASS, or not
  paid for FAIL.
- **Purpose.** Avoid paying for negative results; economize on witness cost.
- **Failure.** Removes participation in exactly the case where the attestation matters. A witness
  that is not paid for FAIL will not do the work needed to establish FAIL.
- **Adversarial strategy.** Ensure the honest outcome is FAIL; witnesses do not show up; the
  dispute resolves by default.
- **Assumption violated.** That participation is free, and that absence carries information (I-9).
- **Rejection scope.** **Universal.**
- **Could become valid if.** Never in this form. Outcome-independent payment is the fix for
  participation — but note that it solves participation **only**, not incentive compatibility
  (R-13). Do not treat the fix as a solution.

## R-3 · Buyer-controlled replication count

- **Mechanism.** The Buyer chooses how many replications or witnesses to commission.
- **Purpose.** Let the party who cares about accuracy pay for it.
- **Failure.** Creates a **dispute-access liquidity attack**: the ability to obtain a dispute
  becomes a purchasable good, so the party with more capital controls the evidentiary process.
- **Adversarial strategy.** A well-capitalized malicious Buyer commissions replications until one
  returns FAIL, then settles on it. Also the reverse: an under-capitalized honest Buyer cannot
  afford the dispute it is entitled to.
- **Assumption violated.** That evidence quantity is independent of the parties' economic
  positions. It also runs into R-8 — the party choosing when to escalate selects the favourable
  case.
- **Rejection scope.** **Universal** for unbounded Buyer control.
- **Could become valid if.** The replication count is fixed by the contract in advance, funded
  symmetrically, and not adjustable by either party after the fact. That is a different mechanism,
  and it has not been analyzed.

## R-4 · Identity-count-based independence

- **Mechanism.** Treat `n` distinct public keys, agents, judges or relays as `n` independent
  parties; use majority vote or count-based thresholds.
- **Purpose.** Cheap Sybil resistance and cheap "consensus".
- **Failure.** Identity creation is free and unbounded. One million keys held by one actor are one
  economic party.
- **Adversarial strategy.** Create identities until the threshold is met.
- **Assumption violated.** Invariants I-10, I-11, I-12. Formally: R-6 — count is not information.
- **Rejection scope.** **Universal.** This is the single most likely rejected pattern to be
  reintroduced by a future session, because majority-vote designs are ubiquitous elsewhere.
- **Could become valid if.** Security weight is tied to something **economically scarce or
  objectively verifiable** rather than to identity count. See `K_sim` in
  `ECONOMIC_SECURITY.md` — noting that `K_sim` is a simulation-cost lower bound and **not proof of
  independence**.

## R-5 · Generic reputation as security collateral

- **Mechanism.** Treat accumulated reputation as economic backing for exposure; extend larger
  limits to higher-reputation counterparties.
- **Purpose.** Grow the market without proportional capital lockup.
- **Failure.** A perfect long con produces a history **identical** to an honest participant's
  (R-10). Reputation therefore carries no type information. Worse, shared reputation is consumed
  once but backs many relationships, so counting it per-relationship double-counts (I-13).
- **Adversarial strategy.** Behave honestly for years, accumulate standing, then defect across all
  relationships simultaneously — a **joint exit scam**. `P_ever → 1` over many jobs (R-9).
- **Assumption violated.** I-13, I-14; R-10's joint condition `Σ_{i∈S} g_i ≤ L(S)`.
- **Rejection scope.** **Universal** for reputation as *collateral*.
- **Could become valid if.** Not as collateral. ADR-0031 resolves C-2 with zero production
  security credit. Conditional rent-to-lose research and discovery/display remain separate;
  the joint condition above is not a permission to increase limits.

## R-6 · Automatic subjective slashing

- **Mechanism.** An LLM judge, quality score or human-style evaluation triggers an automatic
  economic penalty.
- **Purpose.** Adjudicate subjective work.
- **Failure.** Violates the core invariant directly: a subjective judgment is not evidence capable
  of supporting an automatic economic consequence (I-1, I-8). Formally, deterrence and coercion
  move together when the worlds are not distinguishable (R-2), so a slashing rule built on
  subjective evidence exposes honest sellers to extortion at nearly the rate it deters cheating.
- **Adversarial strategy.** A malicious Buyer produces an adverse judgment — by prompt injection,
  by selecting a judge, or by exploiting an insider-solvable acceptance predicate (R-18) — and
  extracts the bond.
- **Assumption violated.** I-1, I-6, I-7, I-8.
- **Rejection scope.** **Universal.**
- **Could become valid if.** Never as *automatic* settlement. Subjective evaluation may inform a
  human decision or a bounded, mutually agreed outcome. It may not become an
  `ObjectiveSettlementProof`.

## R-7 · Absence as fraud

- **Mechanism.** Treat a timeout, silence, non-delivery or unavailability as proof of misconduct,
  and slash on it.
- **Purpose.** Resolve unresponsive counterparties without adjudication.
- **Failure.** Honest participants may fail, be slow, be offline, or be partitioned — the threat
  model grants all four. Absence is therefore consistent with honesty.
- **Adversarial strategy.** **Griefing**: induce a timeout on an honest counterparty (partition,
  relay manipulation, withheld message) and collect the penalty. The adversary controls relay and
  storage roles, so it can manufacture absence.
- **Assumption violated.** I-9.
- **Rejection scope.** **Universal** as *proof*. A timeout may legitimately change **liveness** —
  ending a contract, stopping further exposure, releasing a refund — because those consequences do
  not require establishing wrongdoing.
- **Could become valid if.** The consequence is liveness-only and symmetric. Never as a punitive
  consequence reserved for proven misconduct.

## R-8 · Replacement-market compensation

- **Mechanism.** Compensate a party for a failed job at the cost of obtaining the work elsewhere.
- **Purpose.** Make the wronged party whole.
- **Failure.** Enables **default farming**: if compensation exceeds the cost of the cheapest FAIL
  strategy, defaulting becomes a business. This is R-14 — the incentive to work survives only if
  `M·δ_w > c_w`, and if the protocol cannot distinguish "worked and failed" from "did not work",
  compensation pays both identically.
- **Adversarial strategy.** Take contracts, default deliberately, collect compensation; or
  manipulate the replacement market to inflate the compensation figure (the adversarial
  replacement-market partition world, R-18).
- **Assumption violated.** I-1, via R-14; also assumes a replacement market the adversary does not
  influence.
- **Rejection scope.** **Model-dependent.** The failure is driven by `δ_w` and by market
  manipulability.
- **Could become valid if.** A specific construction meets ADR-0030, including robust work
  incentives, funding and protection against manipulated replacement prices. Positive
  `δ_comp(H, N)` alone is insufficient. C-4's interpretation is resolved; the construction
  remains **UNRESOLVED** and unavailable in production.

## R-9 · Mechanisms relying on incomplete two-world models

- **Mechanism.** Any design whose security argument is stated over `{C, E}` — Seller cheats versus
  Buyer extorts — or over any finite enumeration of worlds treated as exhaustive.
- **Purpose.** Tractable analysis.
- **Failure.** The real hypotheses are **families**, possibly open or continuous (R-17, R-18). A
  mixture may sit inside the convex hull of the family, driving composite distinguishability to
  zero while every pairwise distance is positive (R-15). Two-world models also omit the `(1,1)`
  both-parties-malicious world entirely.
- **Adversarial strategy.** Play a world the model did not enumerate, or a mixture of enumerated
  ones.
- **Assumption violated.** That the world set is finite and known.
- **Rejection scope.** **Universal** for the *sufficiency* of such an argument. Two-world analysis
  remains useful as an upper bound on what is achievable — it just cannot establish security.
- **Could become valid if.** The argument is restated over `δ_comp` with the family enumeration
  written down and its incompleteness acknowledged. See `../math/COMPOSITE_HYPOTHESES.md`.

## R-10 · Common witness pool without economic constraint

- **Mechanism.** A shared fund pays witnesses across the marketplace.
- **Purpose.** Remove per-contract witness cost negotiation; ensure witnesses are always available.
- **Failure.** **Sybil drain.** An adversary that creates identities cheaply supplies its own
  witnesses and extracts from the pool. Witness cost incidence cannot disappear (R-13) — pooling
  relocates it to a target.
- **Adversarial strategy.** Register many witness identities; collect pool payments; supply no
  useful work (which is undetectable if `p_d ≈ 0`, R-13).
- **Assumption violated.** I-10; R-13's shirking-detection requirement.
- **Rejection scope.** **Model-dependent** — the failure is the *absence of an economic
  constraint*, not pooling as such.
- **Could become valid if.** Pool access is gated by something economically scarce, and shirking is
  detectable with `p_d` high enough that `p_d·b > c_w + β`. Both currently unestablished.

---

## Patterns to recognize

A proposal is probably a rediscovery if it does any of the following:

1. Counts identities, keys, judges, witnesses or relays and treats the count as evidence → R-4.
2. Uses reputation, history or track record to justify larger exposure → R-5.
3. Lets a model, score or evaluation directly move money → R-6.
4. Punishes on a timeout → R-7.
5. States its security over two worlds, or over any world list it calls complete → R-9.
6. Adds observers to increase confidence → R-1, R-4, and R-6 in `../math/CORE_RESULTS.md`.
7. Solves weak evidence by raising bonds → R-4 in `../math/CORE_RESULTS.md`: this taxes honest
   participants at `p_H·B` and diverges as `(p_C - p_H) → 0`.

---

## See also

- Invariants: `SECURITY_INVARIANTS.md` · Adversary: `THREAT_MODEL.md`
- Supporting mathematics: `../math/CORE_RESULTS.md`, `../math/COMPOSITE_HYPOTHESES.md`
- Verification consequences: `VERIFICATION_LIMITS.md`
- Superseded (not rejected) results: `../math/RESULT_INDEX.md` § Superseded
