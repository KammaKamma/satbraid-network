# ADR 0025: Trusted time at the hardened payment boundary

- Status: Accepted
- Date: 2026-09-11
- Scope: expiry and rolling-risk time for rollback-anchored payments

## Context

The original kernel APIs accept caller-supplied `Timestamp`. That is appropriate for deterministic
kernel tests, but an untrusted agent could submit an older value to revive expired authority or
age rolling spend incorrectly. ADR-0024 prevents payment-journal rollback; it does not make the
caller's wall clock trustworthy.

## Decision

Add `HardenedKernel`, a wrapper that owns the rollback-anchored invoice kernel, a host-supplied
`TrustedTimeSource`, and an independently durable `TrustedTimeAnchor`. It exposes no underlying
`Kernel`, `Deref`, `AsRef`, public field or method accepting `Timestamp`. Existing caller-time APIs
remain explicitly for non-mainnet development and deterministic tests.

The source returns authenticated Unix seconds or a typed failure. The host must ensure its time is
meaningful for BOLT11 absolute expiry. The time anchor stores one `u64` high-water second outside
the payment journal's rollback domain and must atomically compare-and-advance an exclusively scoped
slot. On construction and every observation, equality is accepted, forward movement is anchored,
and any decrease, unavailability or CAS conflict is refused. The time anchor and ADR-0024 journal
anchor are separate trust slots; advancing time before a journal operation and then crashing is
conservative because it only moves the expiry/risk view forward.

The host fixes risk limits, maximum fee and authorization lifetime in `HardenedKernelConfig`.
Authorization lifetime must be 1 through 3,600 seconds and checked addition must fit `u64`.
`apply_event` obtains one trusted observation internally. `pay_invoice` obtains one observation for
binding/invoice checks, risk admission and authorization issuance, durably admits through the
journal anchor, then obtains a second trusted observation immediately before consuming the permit.
That final observation may only narrow validity. If it fails or reaches the exclusive expiry, the
admitted attempt becomes `Uncertain`, remains reserved and cannot be retried. Reconciliation also
checks time continuity but never dispatches a payment.

The concrete Core Lightning executor still performs its own defensive wall-clock checks. They are
not the hardened authorization clock: by the time the adapter receives a permit, the wallet policy
has consumed it once under the final trusted observation.

## Consequences

The hardened API cannot be called with agent-owned time, detects a time-source rollback across
restart, and uses the same trusted scale for expiry and the risk ledger's 86,400-second rolling
window. Clock failure is a refusal and says nothing about whether an admitted Lightning attempt
paid.

This interface deliberately supplies no network time service or hardware implementation. Mainnet
also still requires separate-process kernel/wallet ownership with authenticated local IPC and
hardened filesystem permissions, plus an unforgeable non-replayable human-approval channel.
