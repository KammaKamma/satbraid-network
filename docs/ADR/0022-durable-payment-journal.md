# ADR 0022: Durable payment journal and conservative recovery

- Status: Accepted
- Date: 2026-09-10
- Scope: BTC/LN/payment durability before node execution

## Context

ADR-0020 admits an exact seller-bound BOLT11 payment and consumes its milestone and payment hash
before dispatch, but all of that state is in memory. Restart can therefore forget a possibly paid
attempt and authorize it again. The risk ledger also retains successful reservations forever
because it does not yet distinguish open exposure from completed rolling spend. Both gaps must be
closed by one ordering rule: durable economic state precedes an external payment effect.

## Decision

`crates/core` owns an append-only payment journal. A persistent invoice kernel obtains an exclusive
OS file lock for its full lifetime, replays the journal before serving calls, and refuses a second
owner. The file starts with a fixed magic/version header. Each bounded record contains canonical
CBOR, its byte length, and a SHA-256 chain digest over the preceding digest and current payload.
Unknown versions or record kinds, non-canonical data, invalid signatures/transitions, semantic
duplicates, length violations and digest mismatches fail closed. Recovery may truncate only a final
incomplete frame, the result of a crash during append; it never repairs a complete corrupt frame.

Version 1 is byte-exact. The header is ASCII `SATBRAID-PAYJ`, followed by `00 01`. Each frame is
`u32be(payload_length) || canonical_cbor_payload || digest`. Payload length is 1 through 1,048,576
bytes. The first prior digest is 32 zero bytes; each stored digest is
`SHA256(prior_digest || canonical_cbor_payload)`. Payloads are integer-key maps:

- kind 0: `{0: 0, 1: canonical_event_body_bytes, 2: event_signature_64}`;
- kind 1: `{0: 1, 1: canonical_payment_binding_body_bytes, 2: binding_signature_64,
  3: reserved_msat, 4: admitted_unix_seconds}`; and
- kind 2: `{0: 2, 1: contract_id_32, 2: milestone_u32, 3: payment_hash_32,
  4: actual_debit_msat}`.

The nested event and binding bodies retain their existing canonical formats and signature domains;
the journal does not define competing encodings. Integers are unsigned and every byte array has the
exact stated length. All other field sets are rejected.

The journal records:

1. every authenticated contract event, including its external BIP-340 signature;
2. an exact seller-signed payment binding, fee-inclusive reservation and admission time; and
3. a validated successful total debit for that admission.

Event application first authenticates and validates a cloned contract log, then appends and
synchronizes the event, then exposes the new in-memory state. Payment admission validates the
invoice and limits, issues a scoped authorization, appends and synchronizes the admission, and only
then consumes the authorization into a permit that can reach the adapter. If the append fails, the
reservation is released and the adapter is never called. A crash or failure after the admission
record is conservative: recovery marks it `Uncertain`, keeps its reservation open, and permanently
retains both milestone and global payment-hash replay keys.

A valid success receipt is checked before a success record is appended. Only after that record is
synchronized does risk accounting replace the fee-inclusive open reservation with the actual
reported debit in completed rolling spend. Contract, counterparty and global limits measure open
exposure. `H_daily` measures open admissions plus completed debits in its rolling window, so success
does not reset daily capacity and unused routing-fee headroom becomes available.

The invoice rail gains a lookup operation keyed by payment hash. Reconciliation never dispatches
or retries. A valid succeeded lookup may append the success record and settle accounting;
pending, failed, absent or unavailable results remain `Uncertain` with exposure reserved. Absence
continues to prove nothing.

## Durability boundary and limits

Each economic record is flushed and `sync_data` completes before its effect is returned or a permit
is dispatched. The journal contains no invoice string, preimage, wallet credential or private key.
It stores digests, public signatures, public contract events and amounts needed for recovery.

The digest chain detects accidental corruption and partial writes; it is not an authentication key
and cannot by itself detect restoration of an older, internally valid copy by an attacker
controlling the filesystem. ADR-0024 adds an optional hardened constructor and host-supplied,
independently durable compare-and-advance anchor for that continuity check. Host-clock rollback,
restrictive filesystem ownership, process isolation and trusted time remain required before
mainnet. Persistent construction therefore remains non-mainnet and this ADR does not authorize
real funds.

## Alternatives considered

- A mutable JSON snapshot was rejected because replacing it around dispatch creates ambiguous
  crash windows and makes append ordering/audit harder to inspect.
- Retrying after restart was rejected because a missing response cannot establish nonpayment.
- Releasing all successful reservations was rejected because it resets `H_daily` and permits more
  completed spend than configured.
- Persisting only payment hashes was rejected because contract acceptance, exact seller binding and
  risk state must be reconstructed and checked together.

## Consequences

Persistent startup may refuse tighter limits that cannot cover recovered open/rolling state. This
is fail-closed and requires owner action, not silent data loss. Journal growth is unbounded in this
version; compaction requires a later snapshot/checkpoint ADR that preserves the hash and replay
history. The legacy mock and explicitly in-memory invoice constructors keep their current role for
tests and non-mainnet development.
