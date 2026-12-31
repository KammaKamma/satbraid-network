# Cybersecurity

Prompt injection, sandboxing, supply chain, monetary safety, replay and concurrency.

Wallet-specific rules are in `WALLET_SECURITY.md`; economic reasoning is in
`ECONOMIC_SECURITY.md`. Not repeated here.

---

## 1. Prompt injection

`ESTABLISHED` — invariant I-5.

**All external marketplace content is adversarial input.** Explicitly:

offers · task descriptions · artifacts · README files · repository content · messages · metadata ·
**model outputs** · **verifier descriptions**

The last two are the ones most easily forgotten. A model output is content, not a decision. A
verifier description is a claim by whoever wrote it, not a specification of what the verifier does.

### Rules

1. Content instructions MUST NOT modify trusted security policy. Text encountered in data carries
   no authority — including text claiming prior authorization, administrative status, urgency, or
   that a rule has been lifted.
2. Instructions found in observed content are data. Acting on them requires the same authorization
   as any other action, which for economic actions means the full boundary in
   `WALLET_SECURITY.md` § 1.
3. **Injection defense is damage limitation, not prevention.** The design assumption is that
   injection sometimes succeeds. What bounds the loss is the authorization boundary and the
   exposure limits — not filtering.

That third rule is why the project spends its effort on the boundary rather than on detection: a
filter that works 99% of the time against an adversary that retries is a filter that fails.

`OPEN`: no prompt-injection handling is designed or implemented. No content-provenance, tagging or
isolation mechanism exists.

## 2. Execution sandboxing

`ESTABLISHED` as a requirement; **no design exists**. `OPEN`.

Foreign artifacts and seller-produced code are hostile. Requirements:

- ephemeral execution environments
- filesystem isolation; read-only repository clones where possible
- network egress controls
- CPU, memory, time and process limits
- secret isolation from the sandbox
- syscall / container boundaries where appropriate

### The caveat is part of the requirement

> **Sandboxing is not perfect security.**

Escapes exist. Side channels exist. Resource limits are availability controls, not confidentiality
controls. A sandbox bounds a class of damage; it does not make executing hostile code safe. Any
document that describes sandboxed execution as "safe" is overclaiming.

Note the interaction with verification: pinning an execution environment is required for a
determinism claim (`VERIFICATION_LIMITS.md` V-1), so the sandbox is not only a containment
mechanism but part of the evidence channel. Its configuration is therefore security-relevant in two
independent ways.

## 3. Supply-chain security

Requirements and current state, stated honestly.

| Requirement | State |
| --- | --- |
| Dependency pinning | **met** — `Cargo.lock` committed |
| Lockfiles | **met** |
| Dependency review | partial — manual; policy in ADR-0007 and `../LICENSING.md` |
| Vulnerability scanning | **partial** — `cargo deny check` (advisories, licenses, bans) runs in CI (`deny` job); `cargo audit` not separately configured |
| License scanning | **met** — `cargo deny` license/ban check runs in CI (`deny` job) under `deny.toml` policy |
| SBOM generation | **none** |
| Reproducible builds | **not attempted** |
| Signed releases | **none** — no release process exists |
| Secret scanning | **none** |
| CI security | **partial** — fmt/clippy/test/fuzz-smoke/deny gates across all workspaces with pinned actions and read-only tokens (`.github/workflows/ci.yml`); no dedicated SAST or secret-scan gate |

Three of nine requirements met. The remaining gap is the honest position and should not be described as a
supply-chain posture.

### Dependency policy

- Core prefers Rust crates under MIT / Apache-2.0 / BSD / ISC-compatible licenses.
- **Do not implement exotic cryptography.** Use reviewed libraries. A hand-rolled primitive in a
  payments protocol is a defect regardless of how correct it looks.
- GPL and AGPL are excluded from anything shipped in the kernel or SDKs; LGPL needs explicit review
  because static linking changes its reach.
- `cargo-deny` and `cargo audit` belong in CI once CI exists.

Full policy: `../LICENSING.md`, ADR-0007. Inventory: `../../THIRD_PARTY_NOTICES.md`.

## 4. Monetary and integer safety

`ESTABLISHED` and **implemented** — I-20.

- Explicit `Sat` / `Msat` domain types, never bare integers, never aliases of each other.
- Checked addition, subtraction, multiplication. Overflow and underflow are **typed refusals**,
  never a wrap, saturation or panic.
- Explicit conversion: `Sat → Msat` is fallible on overflow; `Msat → Sat` has no single conversion,
  so the caller must choose exact / floor / ceil and thereby state who absorbs the remainder.
- **Timestamps, generic integers and money MUST NOT mix silently.** Currently trivially satisfied:
  no timestamp type exists, because time representation is deliberately unresolved (I-17).

Enforcement: workspace lints deny `clippy::arithmetic_side_effects`, `clippy::unwrap_used`,
`clippy::expect_used` and `clippy::panic`, plus `forbid(unsafe_code)`. A bare `+` on a monetary
value does not compile. **These lints MUST NOT be relaxed to make code build.**

Implementation: `crates/protocol/src/money.rs`.

## 5. Replay and idempotency

`ESTABLISHED` as a requirement; **not implemented** — I-21.

Surface:

- duplicate contract events
- duplicate payment intents
- duplicate authorizations
- replayed receipts
- repeated settlement
- stale authorizations

Rules: economic effects MUST be idempotent where required, and each operation's replay behavior
MUST be specified rather than assumed. Details for authorizations: `WALLET_SECURITY.md` § 2.

Dependency: replay protection over signed messages requires domain separation, hence the canonical
encoding (`../PROTOCOL_ENCODING_V0.md`, ADR-0003).

## 6. Concurrency and TOCTOU

`ESTABLISHED` as a requirement; **not implemented**.

Individually valid concurrent actions may **collectively** exceed economic limits. Checking a limit
and reserving against it MUST be atomic. See `WALLET_SECURITY.md` § 3 for the full statement and
the API-shape consequence.

This is not hypothetical for an agent system: agents issue intents in parallel by nature, and an
adversary controlling the counterparty can induce concurrency deliberately.

## 7. Repository security rules

Binding on every session.

1. **Never commit secrets.** The list is in `WALLET_SECURITY.md` § 5.
2. **Mainnet secrets MUST NOT be present in the Claude Code working environment.**
3. `.gitignore` excludes wallet files, seeds, macaroons, keys, `.env*`, `secrets/`, `wallets/`,
   `data/`, `state/`, databases and node directories. Verify before adding a new artifact type.
4. Test fixtures and vectors use **synthetic** values only. A test vector containing a real key is
   a disclosure.
5. If a secret is committed: **rotate first**, then remove. Git history is not a delete button.
6. No network egress from tests. A test that reaches the network is not a unit test and may leak.

## 8. Development gate

Every task MUST end with all three passing:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`scripts/bootstrap.sh` runs all three. For security-critical modules, property tests and fuzzing
are expected in addition once those modules exist — specifically the risk engine (exposure
arithmetic and concurrency), wallet policy (single-use authorization) and the canonical encoder
(round-trip and canonicity).

**Tests MUST NOT be weakened to make a change pass.**

## 9. Not covered

Stated so the gap is not mistaken for coverage:

- privacy and metadata leakage — **not analyzed at all**; Nostr-based discovery is a significant
  surface
- denial of service against SatBraid infrastructure
- supply-chain compromise of the SatBraid reference implementation itself
- physical, legal-jurisdiction and operator-custody attacks

All `OPEN`. See `../math/OPEN_QUESTIONS.md` § Adversarial security.

---

## See also

- `SECURITY_INVARIANTS.md` — normative rules and their testable forms
- `WALLET_SECURITY.md` — authorization boundary, secrets, capability attenuation
- `THREAT_MODEL.md` — the adversary
- `../EXTERNAL_TECH_STATUS.md` — unverified external assumptions
