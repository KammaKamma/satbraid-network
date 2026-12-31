# ADR-0027: Exact human approval for above-threshold payments

**Status:** Accepted  
**Date:** 2026-09-11

## Context

The risk engine previously refused every payment above `human_approval_threshold`. That was safe
but offered no way for a human to approve one known invoice. The agent and local IPC client are
untrusted and cannot be allowed to select an approver, assert an unsigned decision, or turn a
session credential into spending authority.

## Decision

The hardened host may configure one BIP-340 approver public key. A separate trusted human-facing
signer signs the exact canonical scope defined in `docs/PAYMENT_APPROVAL_V0.md`. This repository
contains verification and relay types only; it contains no private key or signing API.

`RiskLedger::try_reserve_with_approval` verifies the fixed key, signature, exact reservation,
nonzero nonce and exclusive trusted-time expiry before entering the ordinary atomic limit checks.
Only the human-threshold rejection is satisfied. The core independently matches contract,
counterparty, milestone, invoice digest, payment hash, recipient amount and fee-inclusive maximum
debit to the authenticated seller binding and host fee policy.

The established IPC pay request remains unchanged. A new request kind carries the public approval
body and signature. Approved admission likewise uses a new journal record kind; all existing
canonical payment and journal bytes remain unchanged. Recovery verifies the approval at its
original admission timestamp and restores the same durable replay state without dispatch.

## Consequences

An agent cannot approve its own payment unless it controls the independently configured human
signing key. A valid approval cannot authorize another invoice or a widened debit. Concurrent and
repeated calls still produce at most one durable admission and dispatch.

Deployment must keep the approval signer and its private key outside the agent and payment-host
processes, display every signed field to the human, generate unpredictable nonzero nonces, and
protect approver-key configuration from agent modification. Concrete signer UX, key rotation and
external anchor/time implementations remain deployment responsibilities.
