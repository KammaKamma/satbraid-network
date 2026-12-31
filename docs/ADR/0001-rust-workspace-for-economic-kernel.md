# ADR 0001: Rust workspace for the economic kernel

- Status: Accepted
- Date: 2026-09-06

## Context

The kernel enforces monetary limits and settlement authorization against an adversary that
controls its inputs. It must be memory-safe, must not panic in reachable paths, and must make
overflow and evidence-class confusion into compile-time or typed-refusal problems rather than
runtime surprises. It also has to be embeddable next to agent harnesses written in other
languages.

## Decision

The security-critical core is a Rust workspace under `crates/`. Integrations live outside it under
`adapters/`. Crate boundaries mirror the trust layering in `docs/ARCHITECTURE.md`, so that a
dependency edge that would violate a boundary — `market` reaching `wallet-policy`, for instance —
does not exist and is visible in review when someone tries to add it.

Every crate sets `#![forbid(unsafe_code)]` and denies `unwrap_used`, `expect_used`, `panic` and
`arithmetic_side_effects`.

Later TypeScript and Python SDKs may handle encoding and ergonomics, but must not duplicate
contract validation, risk accounting or wallet policy. Duplicated security logic drifts, and the
weaker copy becomes the attack surface.

## Alternatives considered

- **TypeScript core** — fastest path to agent-ecosystem integration, but no comparable defense
  against arithmetic and panic hazards, and the kernel would sit in the same runtime as the agent,
  weakening I-2.
- **Go core** — memory-safe and easy to deploy, but a weaker type system for the evidence-class
  separation I-6 and I-7 want to make unrepresentable rather than merely checked.
- **Single crate** — simpler, but the trust layering would be a convention instead of a structural
  fact.

## Consequences

Depends on and supports I-2, I-3, I-4, I-6, I-7, I-20. Contributors need a Rust toolchain. Crate
granularity is fixed early and is mildly awkward to change; the layering is what it buys.
