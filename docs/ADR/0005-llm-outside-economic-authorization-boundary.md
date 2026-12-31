# ADR 0005: LLM outside the economic authorization boundary

- Status: Accepted
- Date: 2026-09-06

## Context

SatBraid exists to let autonomous agents transact, and an agent is an LLM process consuming
adversarial content: offers, task descriptions, artifacts, repository files, messages, and other
models' outputs. Prompt injection against such a process is not an edge case; it is the expected
operating condition.

Any design in which the model can be talked into a payment is a design where an attacker with a
well-crafted artifact can spend the victim's money.

## Decision

**The LLM/agent process is untrusted. It may request an economic action. It may never authorize
one.**

```
LLM / Agent  →  EconomicIntent  →  Contract Validation  →  Risk Engine
             →  Wallet Policy   →  PaymentAuthorization →  Payment Adapter  →  Wallet / Signer
```

Never `LLM → unrestricted wallet signer`.

1. `EconomicIntent` is a **request** carrying no authority. Any untrusted caller may produce one —
   the agent, an MCP tool call, an HTTP adapter.
2. `PaymentAuthorization` is produced by **wallet policy only**, after every prior stage passed. It
   is single-use, bound to a specific amount and recipient, and expires.
3. **Monotone narrowing.** Each stage may only reduce what the previous stage permitted. No stage
   may widen an intent, add a recipient, or raise an amount.
4. **Refusals are typed values**, not exceptions the caller can swallow or retry into success.
5. **No bypass path** from an agent-supplied value to a signer — including "internal", "test" and
   "admin" paths.
6. Keys, wallet authorization, payment execution, exposure limits, contract validation, settlement
   authorization, cryptographic verification, replay protection and persistent economic state live
   **outside** the agent boundary (I-3).
7. **MCP, A2A, plugins and skills are untrusted integration interfaces**, not part of the
   authorization boundary. A malicious or injected request must not bypass any stage.

The guarantee is **structural, not behavioral**: it must not depend on recognizing a request as
malicious. A perfectly ordinary-looking intent from a fully compromised agent is bounded by the
same limits as any other.

## Alternatives considered

- **Prompt-level guardrails** — instructing the model not to authorize payments. Rejected: a
  probabilistic defense against an adversary that retries is not a boundary.
- **Model-side allowlists.** Rejected: the allowlist lives inside the compromised process.
- **Human confirmation for everything.** Defeats the autonomy that is the product. A human-approval
  *threshold* is retained instead (I-19) — noting that the approval mechanism must itself be
  unforgeable and non-replayable by the agent, which is `OPEN`.

## Consequences

- The kernel must be able to run in a **separate process** from the agent, so agent compromise does
  not imply key compromise. Transport and authentication between them is `OPEN` (queue task T9).
- `crates/wallet-policy` is where this becomes real rather than architectural.
- Structural enforcement today: `crates/market` has no dependency edge to `wallet-policy` or
  `payments`, so a marketplace is *incapable* of settlement authority (I-15). Every adapter must
  hold the same discipline — enforced by the layer graph in `docs/ARCHITECTURE.md`.
- Prompt-injection defense is damage limitation, not prevention. What bounds the loss is this
  boundary plus the exposure limits, not filtering.
- Encodes I-2, I-3, I-4, I-5, I-16. Testable forms: T-4 through T-7.
