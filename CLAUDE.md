# CLAUDE.md

Working rules for AI coding agents and for people. To *use* SatBraid as an agent, read
[AGENT_SETUP.md](AGENT_SETUP.md) instead.

## Mission

**SatBraid — the open economic network for autonomous agents.**

SatBraid is an open Bitcoin-native economic protocol and marketplace that lets autonomous agents
discover, contract, work, verify, and settle with each other safely — under hard, locally enforced
risk limits, with Bitcoin over Lightning as the settlement layer.

The protocol must stay usable without any **required** hosted marketplace or company — a fresh
install with no configuration works, and no relay, index or service this project runs is ever a
default, a dependency or a trust signal. Operating one is permitted and welcome; depending on one is
never necessary (ADR-0034). Full context:
[AI_CONTEXT.md](AI_CONTEXT.md). Naming and brand structure: [docs/NAMING.md](docs/NAMING.md).
`AgentPay` and `AgentMarketplace` are retired working titles — do not use them in new material.

## Repository state

What works is in [docs/STATUS.md](docs/STATUS.md) and open work is in
[docs/ROADMAP.md](docs/ROADMAP.md). Read both before a substantial change and update them with it.
The declared minimum Rust version is 1.75 for `crates/*`; do not use a newer feature there without
raising it deliberately.

## Commands

```bash
scripts/bootstrap.sh          # full gate: root workspace + every adapter workspace
scripts/bootstrap.sh --root-only   # root workspace only (fast path while iterating on crates/*)
scripts/fuzz.sh [seconds]     # build + briefly run every fuzz target (needs nightly + cargo-fuzz)
cargo build --workspace
cargo test --workspace
cargo test -p satbraid-protocol            # one crate
cargo test -p satbraid-protocol -- --exact tests::name_of_test   # one test
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

Crate names are prefixed: directory `crates/risk` → package `satbraid-risk`. Naming is fixed —
`satbraid-*` for Rust and Python, `@satbraid/*` for npm. Do not invent a new prefix or publish under
a namespace the project does not hold ([docs/NAMING.md](docs/NAMING.md)).

## Architecture boundaries

**Frozen v0.1** — see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) § Architecture freeze. Do not
change these without a superseding ADR.

```
primitives → protocol → contracts → {risk, verification} → payments → core → adapters
```

Dependencies point downward only. `risk` and `verification` are siblings and MUST NOT depend on
each other. **No MCP, Nostr, A2A, HTTP or LLM code inside the economic kernel** (`primitives`
through `core`) — integration lives in `adapters` only. No network, clock or randomness in
`primitives`, `protocol` or `contracts`.

Crate detail:

```
crates/protocol        wire + domain types, deterministic serialization   (no I/O, no policy)
crates/contracts       contract state machine
crates/risk            exposure accounting and limits
crates/wallet-policy   authorization boundary between intent and signer
crates/payments        payment rail trait + mock rail
crates/evidence        evidence classes, type-level separated
crates/verifier        objective/reproducible verification
crates/market          discovery + indexing — NEVER settlement authority
crates/core           hosts the economic kernel
adapters/*             outside the kernel; each its own standalone Cargo workspace
```

The adapters that actually exist, and nothing else — do not treat a name absent from this list as
merely unwritten scaffolding, there is none:

```
adapters/ark           InvoiceExecutor over bark-wallet (signet only)
adapters/breez         InvoiceExecutor + SparkPaymentRail over breez-sdk-spark
adapters/dashboard     read-only local HTTP viewer over the event log
adapters/desktop       owner-authority capability/sandbox control plane (+ Tauri UI)
adapters/events        local append-only business-event journal
adapters/kernel-host   satbraidd and satbraidctl: the payment host behind authenticated local IPC
adapters/lightning     BOLT11 validation boundary + Core Lightning RPC executor
adapters/market-safety jurisdiction/legality dispatch gating
adapters/mcp           MCP integration surface — discovery and negotiation only
adapters/nostr         Nostr client, discovery and transport
adapters/relay         an optional, self-hostable Nostr relay
```

An `a2a`, `nwc` or `lnd` adapter is named nowhere but in prose: none has been started. Whether to
build them at all is open — see [docs/COMPLETION_PLAN.md](docs/COMPLETION_PLAN.md) § P4-2.

Dependency direction is one-way inward. `protocol` depends on nothing in the workspace. Adapters
and `market` may depend on the kernel; the kernel must never depend on them.

## Security rules (non-negotiable)

These are invariants, not preferences. See [docs/security/SECURITY_INVARIANTS.md](docs/security/SECURITY_INVARIANTS.md)
and [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md).

- **The LLM/agent process is untrusted.** It may *request* an economic action; it may never
  *authorize* one. Keys, wallet authorization, payment execution, limit enforcement, contract
  validation, settlement authorization, replay protection and persistent economic state all live
  outside the agent boundary.
- **No automatic economic consequence from evidence incapable of supporting it.** Subjective or
  probabilistic evidence must never widen into an objective settlement proof — enforce this with
  distinct types, not comments.
- **Absence is not proof.** Timeout, silence or a FAIL result never by itself establishes fraud.
- **Assume Sybil.** One identity ≠ one economic actor. Never treat multiple identities, reputation
  or history as independent collateral, and never count shared reputation twice.
- Where truth cannot be established, bound exposure instead of adjudicating.
- No token. No dependency on unactivated Bitcoin opcodes or covenant proposals.
- Never place real wallet secrets in files, tests, fixtures, logs or prompts. Mock/regtest/signet
  before mainnet.

## Coding conventions

- Every crate carries `#![forbid(unsafe_code)]` and denies `unwrap_used`, `expect_used`, `panic`
  and `arithmetic_side_effects`. Do not relax these lints to make code compile.
- Explicit error enums via `thiserror`; no panic-driven control flow in reachable paths.
- Monetary values use explicit domain types (sats/msats), never bare integers, with checked
  arithmetic.
- Deterministic serialization requires committed test vectors.
- Treat all externally supplied data as adversarial. State transitions explicit; economic
  operations idempotent where required, with replay behavior specified.
- Small modules and explicit interfaces over clever abstractions. No new frameworks.
- Do not weaken a test to make a change pass.
- Flag any dependency whose license is restrictive or Apache-2.0-incompatible for review rather
  than adding it; record it in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Before a substantial change

Always: [HANDOFF.md](HANDOFF.md) (current state) → [TASK.md](TASK.md) (the one active task). Then
`git status` and recent history, then the baseline tests.

Follow TASK.md narrowly. It lists allowed files and forbidden changes; do not redesign unrelated
modules. Only one task is active at a time.

### Selective reading rules

Load what the area needs — **not** the whole corpus. Loading everything for routine work wastes
context and buries the rules that matter.

| Modifying | Read first |
| --- | --- |
| `crates/primitives`, `crates/protocol` | [docs/PROTOCOL.md](docs/PROTOCOL.md) · [docs/PROTOCOL_ENCODING_V0.md](docs/PROTOCOL_ENCODING_V0.md) · [SECURITY_INVARIANTS](docs/security/SECURITY_INVARIANTS.md) |
| `crates/contracts` | [ECONOMIC_SECURITY](docs/security/ECONOMIC_SECURITY.md) · [REJECTED_MECHANISMS](docs/security/REJECTED_MECHANISMS.md) · [PROTOCOL.md](docs/PROTOCOL.md) |
| `crates/risk` | [SECURITY_INVARIANTS](docs/security/SECURITY_INVARIANTS.md) · [ECONOMIC_SECURITY](docs/security/ECONOMIC_SECURITY.md) · [math/CORE_RESULTS](docs/math/CORE_RESULTS.md) |
| `crates/verifier`, `crates/evidence` | [VERIFICATION_LIMITS](docs/security/VERIFICATION_LIMITS.md) · [math/COMPOSITE_HYPOTHESES](docs/math/COMPOSITE_HYPOTHESES.md) · [REJECTED_MECHANISMS](docs/security/REJECTED_MECHANISMS.md) |
| `crates/wallet-policy`, `crates/payments` | [WALLET_SECURITY](docs/security/WALLET_SECURITY.md) · [CYBERSECURITY](docs/security/CYBERSECURITY.md) · [SECURITY_INVARIANTS](docs/security/SECURITY_INVARIANTS.md) · [TECHNICAL_KNOWLEDGE](docs/TECHNICAL_KNOWLEDGE.md) |
| `crates/market`, `adapters/*`, UI | [CYBERSECURITY](docs/security/CYBERSECURITY.md) and the architecture freeze. **Do not load `docs/math/ADVANCED_RESEARCH.md`.** |
| Major architecture | additionally [math/OPEN_QUESTIONS.md](docs/math/OPEN_QUESTIONS.md) and the relevant [ADRs](docs/ADR/) |

Two standing rules:

- **Before proposing any mechanism**, read [REJECTED_MECHANISMS](docs/security/REJECTED_MECHANISMS.md).
  Ten mechanisms are already rejected with reasons; rediscovering one is the most likely failure
  mode of a fresh session.
- **`docs/math/ADVANCED_RESEARCH.md` is not an architecture requirement.** A concept existing in
  that file authorizes nothing. Production-relevant results are flagged in
  [math/RESULT_INDEX.md](docs/math/RESULT_INDEX.md).

## Documentation contract

Each file has one job — do not duplicate content across them, cross-reference instead.

| File | Role |
| --- | --- |
| `CLAUDE.md` | working rules (this file); `AGENTS.md` points here |
| `AGENT_SETUP.md` | how an agent installs and connects itself |
| `docs/STATUS.md` | what works today, with evidence; the only place that says so |
| `docs/ROADMAP.md` | open work |
| `docs/CONFIGURATION.md` | every setting |
| `AI_CONTEXT.md` | compact cross-model briefing |
| `HANDOFF.md` | volatile session state; rewrite each session, never architecture |
| `TASK.md` | the single active implementation task |
| `docs/TASK_QUEUE.md`, `docs/COMPLETION_PLAN.md` | closed; they explain codes used in older documents |
| `docs/NAMING.md`, `docs/LICENSING.md` | naming/namespace and licence rules |
| `docs/AI_INIT_PROMPT.md` | canonical briefing prompt for a fresh session |
| `docs/ARCHITECTURE.md`, `docs/PROTOCOL.md`, `docs/security/THREAT_MODEL.md`, `docs/security/SECURITY_INVARIANTS.md` | durable specification |
| `docs/security/MAINNET_GATE.md` | the eight things an operator must satisfy before real funds; none is satisfied by this repository |
| `docs/ADR/` | one decision per file, append-only; supersede rather than edit |

Mark unresolved areas as **UNRESOLVED** rather than inventing an answer.

## Development gate

Every task ends with all three passing — `scripts/bootstrap.sh` runs them:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

**These three cover `crates/*` only.** Every `adapters/*` directory is its own Cargo workspace
root (deliberately — the kernel workspace must never gain a dependency edge on an adapter), so
`--workspace` does not reach them. `scripts/bootstrap.sh` with no flag runs the same three checks
in each adapter workspace afterwards, and `.github/workflows/ci.yml` mirrors it with one job per
adapter. If you touch an adapter, run the unflagged script — `--root-only` will report success
without having checked your change at all.

Property tests and fuzzing are expected additionally for the risk engine (exposure arithmetic,
concurrency), wallet policy (single-use authorization) and the canonical encoder (round-trip,
canonicity). Testable invariants are listed in
[SECURITY_INVARIANTS § Testable invariants](docs/security/SECURITY_INVARIANTS.md).

All three exist, plus targets for the kernel-host protocol and Lightning invoice parsing. Each
lives in a **detached** workspace (`*/fuzz`, its own `[workspace]` table), so neither gate command
above compiles them — run `scripts/fuzz.sh` after changing a fuzzed surface. A short run only
proves the target still builds and survives shallow input; it is not a security argument.

`scripts/fuzz.sh` needs Linux or macOS; it does not link on Windows-MSVC. There, use a container:

```bash
docker run --rm -v "$PWD:/repo" -w /repo rust:latest bash -c \
  'apt-get update -qq && apt-get install -y -qq clang protobuf-compiler >/dev/null \
   && rustup toolchain install nightly --profile minimal \
   && cargo +nightly install cargo-fuzz --locked \
   && scripts/fuzz.sh 20'
```

Do not record a fuzzed surface as covered without having run one of these for real.

**Never weaken a test to make a change pass.**

## Commits

Small and semantically meaningful. Never rewrite unrelated code for stylistic reasons. Never push
to a remote unless explicitly instructed. Never put names, e-mail addresses or local paths in a commit. The same holds for every published file, also in
hashed form: release files are built only by the release workflow, never on a private computer, and
`scripts/check_private.py` has to pass. Never commit secrets. Update HANDOFF.md as part of the
work, not afterwards.
