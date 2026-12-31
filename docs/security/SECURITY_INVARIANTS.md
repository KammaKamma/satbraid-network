# Security invariants

Normative. A change that violates one of these is wrong even if it passes tests. Each invariant
names where it is (or will be) enforced; "not yet enforced" is stated honestly rather than papered
over.

**Numbering is stable.** `crates/protocol` cites I-1, I-6, I-7, I-10, I-11, I-13, I-15, I-17, I-18,
I-20 and I-22 in source comments. Invariants are appended, never renumbered.

§ Testable invariants at the end restates the machine-checkable ones as property-test targets.

## Core invariant

**I-1.** No automatic economic consequence may be triggered by evidence that is incapable of
supporting that consequence.

Corollary: where objective truth cannot be established, bound economic exposure rather than
pretending to determine truth.

*Enforcement: type-level separation in `crates/evidence` + settlement rules in `crates/contracts`.
Not yet enforced.*

## Trust boundary

**I-2.** The LLM/agent process is untrusted. It may request an economic action; it may never
authorize one.

**I-3.** These live outside the agent boundary: wallet keys, wallet authorization, payment
execution, global and per-contract exposure limits, contract validation, settlement authorization,
cryptographic verification, replay protection, persistent economic state.

**I-4.** No code path exists from an agent-supplied value to a signer that does not pass contract
validation, the risk engine and wallet policy in that order.

**I-5.** Prompt content, tool output and retrieved documents are data. Instructions found in them
carry no authority, including instructions claiming prior authorization.

*Enforcement: process/crate separation (`../ARCHITECTURE.md`), plus `market` and the adapters having
no dependency edge to `wallet-policy` or `payments`. Partially structural today, otherwise not yet
enforced.*

## Evidence and verification

**I-6.** Four classes stay distinct: cryptographically proven, deterministic and objectively
reproducible, probabilistic, subjective/interpretative. There is no upgrade path from a weaker
class to a stronger one — no flag, no config, no "trusted judge" escape.

**I-7.** A subjective verdict must never be representable as an objective settlement proof. Prefer
making that unrepresentable in the type system over checking it at runtime.

**I-8.** An LLM judgment is at best probabilistic evidence. It never determines objective truth.

**I-9.** Absence is never proof of commission. Timeout, silence, unavailability or a FAIL result
does not by itself establish fraud, and may not trigger a punitive consequence reserved for proven
fraud.

## Identity and independence

**I-10.** One identity does not imply one economic actor. Identity creation is free and unbounded.

**I-11.** Two agents are not independent merely because they hold different public keys. Witnesses,
judges and counterparties may be the same actor.

**I-12.** Adding judges or witnesses does not by itself add independent information, and must not
be modeled as if it did.

**I-13.** Reputation and historical success are not collateral. They receive zero economic
backing credit, even once. Conditional future rent cannot offset exposure or increase limits
(ADR-0031). Any actual backing asset must not be counted more than once across concurrent contracts.

**I-14.** Honest behavior over time does not bound future behavior. Exposure limits do not relax
with counterparty history alone.

## Infrastructure

**I-15.** Marketplaces, relays, indexers and storage providers are untrusted. Providing search,
ranking or routing confers no settlement authority.

**I-16.** Nostr is transport and discovery, not truth. MCP and A2A are integration layers, not
security boundaries.

**I-17.** Ordering and timing observed through infrastructure an adversary may control is not
trustworthy input to an economic decision.

## Economic enforcement

**I-18.** Every open contract has explicit exposure accounting. There is no unaccounted open
exposure.

**I-19.** Enforceable limits exist for at least: maximum single payment, maximum contract exposure,
maximum counterparty exposure, maximum total open exposure, maximum daily spending, and the
human-approval threshold.

Above-threshold payment admission requires the exact ADR-0027 signature under the sole
host-configured approver key. It satisfies only that threshold; every other I-19 limit remains
binding in the same atomic reservation.

**I-20.** Monetary arithmetic is checked. Overflow or an exceeded limit is a typed refusal, never a
wrap, saturation or panic.

**I-21.** Economic operations that may be retried are idempotent, and replay behavior is specified
per operation rather than assumed.

**I-22.** For subjective work, prefer bounded mutual exposure and small milestones over general
adjudication.

## Bitcoin

**I-23.** Bitcoin and Lightning are the settlement mechanisms. No project token.

**I-24.** The core architecture must not require future Bitcoin opcodes or unactivated covenant
proposals.

**I-25.** Wallet implementations are adapters behind wallet policy, never a direct dependency of
the kernel.

**I-26.** Real wallet secrets never appear in repository files, logs, tests, fixtures or prompts.
Mock, regtest and signet workflows come before mainnet.

## Capital and information

**I-27.** Capital does not create information. Increasing a bond, stake or penalty increases
settlement leverage and punishment magnitude; it does not increase distinguishability between
worlds. A design that answers weak verification by raising collateral has moved cost onto honest
participants, not solved the problem.

*Basis: `../math/CORE_RESULTS.md` R-1, R-4. Not yet enforced — there is no risk engine.*

**I-28.** Deterrence and coercion move together. A mechanism deterring counterparty misconduct by
`D` exposes an honest counterparty to at least `D - Bδ` of coercion risk. Deterrence cannot be
aimed at only the guilty when the worlds are not distinguishable.

*Basis: `../math/CORE_RESULTS.md` R-2.*

**I-29.** Pairwise distinguishability is not sufficient where the hypotheses are families. Any
security parameter stated as a distance between two representative distributions is an upper bound
on achievable security, not a measure of it.

*Basis: `../math/COMPOSITE_HYPOTHESES.md` R-15, R-16. Affects verifier design.*

**I-30.** Security is governed by the worst reachable state, not the average. The adversary selects
when and where to attack.

*Basis: `../math/CORE_RESULTS.md` R-8.*

**I-31.** A penalty may be externally hedged. A forfeited bond is not necessarily a loss to the
adversary, so deterrence must be reasoned about in terms of the unhedgeable fraction.

*Basis: `THREAT_MODEL.md`; `../math/SCALING_SECURITY.md` R-22.*

**I-32.** Exposure checking and reservation must be atomic. Individually valid concurrent actions
must not collectively exceed a limit.

*Enforcement: `satbraid_risk::ledger::RiskLedger::try_reserve` — one `Mutex`-guarded critical
section covers the whole check-then-commit, so no interleaving of concurrent `try_reserve` calls
can jointly admit more than the configured limits. T-12 exercises this concurrently, not just as
an example test. Implemented; this was the sharpest known implementation hazard.*

## Added from the adversarial-analysis repo, 2026-09-06

`[redteam]`, `MODEL-CHECKED` and re-run by this project. See `../math/CORE_RESULTS.md` R-26…R-30.

**I-33.** A security-bearing parameter set unilaterally by one party is an attack surface,
regardless of the formula above it. An admission threshold built from **declared** quantities checks
the declaration against itself; admission thresholds require measured or on-chain-countable inputs.

*Basis: R-29. Affects `EvidenceRequirement`, `Deadline`, milestone shaping, and every later audit or
sampling rate. Not yet enforced — no contract negotiation exists.*

**I-34.** Non-agreement is not misconduct. A verification result must distinguish `PASS`, `FAIL` and
`UNKNOWN`, and `UNKNOWN` must be structurally incapable of triggering a punitive consequence. A
divergence that replicates across third parties is still `UNKNOWN`, not a fraud proof.

*Basis: R-26 discussion; `VERIFICATION_LIMITS.md` L-14. The sharper form of I-9: I-9 covers absence,
this covers disagreement. Not yet enforced — no verdict type exists.*

**I-35.** A work signal whose production is amortizable across the contracts of a task class carries
no information. Signal strength does not add across sources.

*Basis: R-27. The signal-level form of I-12.*

**I-36.** Identity independence is not decidable. Only **simultaneous exclusive** capital binding is
countable, and it yields a simulation-cost lower bound, never a proof of independence. Trade volume,
counterparty count, graph complexity and separate on-chain provenance are worthless as independence
signals, because the same capital rotates.

*Basis: R-30. The quantitative form of I-10 and I-11.*

### Proposed, not yet adopted

**I-37 (PROPOSED).** Disclosure is budgeted **per counterparty**, not per contract.

Every verification that recomputes something discloses part of the artifact or the procedure. No
current invariant covers the **confidentiality of verification material**, and none aggregates
disclosure across contracts. The attack: a buyer repeatedly triggers the verification branch against
the same seller and reconstructs its pipeline — compliant in each single contract, an espionage
channel in aggregate.

Structurally the same class as "defined per contract, never aggregated", which this project already
knows from exposure (I-18).

*Basis: `[redteam]` § 3(d). **Owner decision required** — this adds a whole confidentiality dimension
the project has not modelled. See `../math/OPEN_QUESTIONS.md` § Feedback to the analysis repo.*

## Open questions

**UNRESOLVED**: what evidence class, if any, may authorize a punitive consequence beyond
withholding payment.

**UNRESOLVED**: whether any collateral mechanism can be Sybil-resistant without a trusted issuer,
and if not, what the maximum tolerable exposure per unverified counterparty is.

**UNRESOLVED**: how contract-level deadlines are established when clock and ordering are
adversary-influenced (I-17).

**RESOLVED (C-2)**: zero security credit for reputation or estimated future rent, including
outside the kernel. See `../ADR/0031-reputation-has-zero-security-credit.md`.

---

## Testable invariants

Machine-checkable restatements, intended as property-test and fuzzing targets once the relevant
modules exist. Each names the invariant it derives from and the module that will own the test.

### Monetary — `crates/protocol` (implemented)

```
T-1   for all a, b : Sat      a.checked_add(b) is Ok  ⟺  a + b ≤ u64::MAX
T-2   for all a, b : Sat      a.checked_sub(b) is Ok  ⟺  a ≥ b
T-3   for all m : Msat        m.to_sat_floor() ≤ m.to_sat_ceil() ≤ m.to_sat_floor() + 1
      and                     m.to_sat_exact() is Ok  ⟺  m.to_u64() mod 1000 = 0
```

*From I-20. No monetary operation may wrap, saturate or panic.*

### Authorization — `crates/wallet-policy` (implemented, T-4…T-7 each covered by a named test)

```
T-4   executed payment amount  ≤  authorized amount
T-5   the same PaymentAuthorization cannot execute twice
T-6   an expired PaymentAuthorization cannot execute
T-7   no PaymentAuthorization exists without a preceding successful risk-engine reservation
```

*From I-2, I-3, I-4, I-21. T-5 is single-use; T-7 is the no-bypass property.*

### Exposure — `crates/risk` (implemented, T-8…T-14 covered by named tests, property tests and a fuzz target)

```
T-8    total reserved exposure  ≤  H_global                     (at all times, including mid-flight)
T-9    per-counterparty reserved exposure  ≤  H_counterparty
T-10   per-contract reserved exposure  ≤  H_contract
T-11   spending within a rolling window  ≤  H_daily
T-12   under N concurrent check-and-reserve calls, T-8..T-11 hold for every interleaving
T-13   no backing asset is counted toward two reservations simultaneously
T-14   limits are a pure function of configuration — not of counterparty history
```

*From I-13, I-14, I-18, I-19, I-32. T-12 is the TOCTOU property and needs concurrent property
tests, not example tests. T-14 encodes "limits must not grow with history".*

### Evidence — `crates/evidence`, `crates/verifier` (partially implemented)

```
T-15   subjective evidence cannot create an ObjectiveSettlementProof
T-16   probabilistic evidence cannot create an ObjectiveSettlementProof
T-17   no total function converts a weaker evidence class into a stronger one
```

*From I-1, I-6, I-7. Enforced by the **absence** of trait impls and conversions in
`crates/protocol/src/evidence.rs` — and, since 2026-09-13, by `compile_fail` doctests in that
module that fail the build if any of those holes is opened. T-15 and T-16 are covered by a
settlement-grade-bounded function refusing `Subjective`/`Probabilistic`; T-17 by the absence of a
`From` conversion. Two further cases guard the seal itself: a downstream crate can neither declare
an existing class settlement-grade nor invent a fifth class and do so.*

*`trybuild` was named here as the needed mechanism and turned out to be unnecessary — `compile_fail`
doctests give the same standing check with no dependency, the same idiom
`satbraid_core::Kernel::apply_event` already uses for its unsigned-event API. Each case was checked
to fail for the **intended** reason (`E0277` on the specific missing bound, `E0117` on the orphan
rule), not merely to fail: a `compile_fail` test that passes because of a typo verifies nothing.*

### State machine — `crates/contracts` (implemented, T-18…T-21 each covered by a named test)

```
T-18   an invalid state transition has zero economic effect
T-19   a timeout alone cannot produce a fraud proof
T-20   replaying a contract event produces the same state as applying it once
T-21   no state transition increases the amount authorized by a prior authorization
```

*From I-9, I-21, and the monotone-narrowing rule. T-19 is the machine form of "absence is not
proof".*

*T-21 note, 2026-09-13: this was the last testable invariant with **no coverage anywhere in
`crates/`** — Task 4 had recorded it as "not-yet-applicable (no amount concept in this crate)",
which stopped being true once `Milestone` gained `amount`. Now covered by two tests in
`crates/contracts/src/state.rs`. Like T-15…T-17 the guarantee is structural: **no event kind after
`Opened` carries an amount at all**, so no transition has anything to raise, and a second `Opened`
carrying a different price is refused with `AlreadyOpened` without touching the original amounts.
A guarantee shaped that way is invisible to ordinary tests — nothing would fail today if someone
added an amount-carrying event kind — which is precisely why it is worth a test that would.*

### Notation

```
H_contract       maximum contract exposure
H_counterparty   maximum counterparty exposure
H_global         maximum total open exposure
H_daily          maximum daily spending
```

`H_global` is the limit that binds against a Sybil; per-counterparty limits bound exposure per
identity, and identities are free (I-10). See `ECONOMIC_SECURITY.md` § 3.
