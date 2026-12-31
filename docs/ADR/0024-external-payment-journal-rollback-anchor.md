# ADR 0024: External payment-journal rollback anchor

- Status: Accepted
- Date: 2026-09-11
- Scope: rollback continuity for the durable payment journal

## Context

ADR-0022's synchronized hash-chained journal detects torn writes and modification, but an attacker
who controls its filesystem can restore an older, internally valid prefix. That can erase consumed
payment hashes, uncertain attempts and rolling spend without breaking the local hash chain. A
checkpoint stored beside the journal shares the same rollback domain and cannot fix this.

## Decision

`satbraid-core` defines a public `JournalCheckpoint` containing only a `u64` complete-record count
and the 32-byte digest at the head of ADR-0022's existing hash chain. It also defines a
host-implemented `RollbackAnchor` with two operations:

1. `load` returns the exact independently durable checkpoint, or `None` only for a never-used
   anchor slot.
2. `compare_and_advance(expected, next)` atomically stores `next` only when the current value is
   exactly `expected`. A conflict changes nothing.

The host must give one anchor slot exclusively to one journal and store it outside the journal's
rollback domain in a system that is independently durable and monotone. The interface carries no
journal payload, invoice, preimage, private key or wallet credential. This crate deliberately does
not provide a filesystem anchor implementation.

`Kernel::with_anchored_persistent_invoice_rail` acquires the journal's lifetime file lock, validates
and replays its complete frames, then compares the resulting checkpoint with the anchor. A new
empty journal initializes only by compare-and-advance from `None` to `(0, zero_digest)`. Any older,
newer or divergent anchor, missing anchor for nonempty history, unavailable load, or concurrent
initialization conflict refuses startup.

For every later record the order is:

1. append the unchanged ADR-0022 frame and complete local `sync_data`;
2. compare-and-advance the anchor from the exact previous checkpoint to the exact successor; and
3. expose the event/admission/success effect in memory or dispatch an admitted permit.

An append or anchor error poisons that journal instance. If local sync succeeded but anchor
advancement failed, the local journal is ahead; a normal restart fails with `AnchorMismatch`.
Recovery requires an operator to establish the correct checkpoint from independent evidence and
repair the external anchor. SatBraid does not guess, discard the synchronized record, retry a
payment or infer nonpayment. If the failure happened while writing success after the rail returned,
the in-memory attempt stays `Uncertain` and its replay key remains consumed.

## Consequences

The hardened constructor detects restoration of an older valid journal when its anchor satisfies
the stated trust contract. The existing unanchored persistent constructor remains available for
explicit non-mainnet development and tests.

This decision does not authorize mainnet. Trusted monotonic time, separate-process kernel/wallet
ownership with authenticated local IPC and hardened filesystem permissions, and an unforgeable,
non-replayable human-approval channel remain unresolved and must be tested together before mainnet
can become representable.
