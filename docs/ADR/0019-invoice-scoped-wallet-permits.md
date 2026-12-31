# ADR 0019: Invoice-scoped wallet permits

- Status: Accepted
- Date: 2026-09-09
- Scope: prerequisite to authenticated invoice execution in the BTC/LN/payment goal

## Decision

Wallet policy adds PaymentScope binding the exact contract, milestone, invoice content digest,
Lightning hash and recipient amount. The reservation still supplies the recipient and total
fee-inclusive debit ceiling. Scoped issuance refuses another contract, zero recipient amount or
an amount exceeding reserved exposure. Kernel integration must supply the scope only after
seller binding, invoice, contract-state and risk checks; this layer does not repeat those checks.

Scoped execution requires exact equality with the issued scope, the reserved recipient, and a
debit ceiling between recipient amount and reserved total. It returns one privately constructed,
non-cloneable PaymentPermit. That value is permission for the future executor, never a receipt.
Its expiry is exclusive and execution before issuance is refused. Legacy execute cannot consume
a scoped authorization; scoped execute cannot upgrade a legacy authorization. Legacy mock expiry
semantics are retained to avoid changing unrelated behavior.

Within one WalletPolicy, one ReservationId may issue at most one authorization, across both APIs.
Issuance and reservation consumption occur under the same mutex; rejected issuance consumes no
reservation. The policy belongs to one RiskLedger because reservation ids are ledger-local.
Keep reservation-use records after execution and expiry; do not evict them into renewed authority.

## Limits

All state is in-memory. Recreating policy/ledger, restoring older state, or handing a previously
released Reservation to policy is not protected by this API. It cannot check live ledger state;
the trusted kernel must keep reservations alive and enforce durable single-use/reconciliation.
Non-cloneable Rust ownership is not durable replay protection. The eventual rail must consume the
permit, recheck expiry and exact invoice/fee bounds before dispatch, and deduplicate payment hashes.
Caller time must be trusted; no persistent monotonic clock or host rollback defense is added.

No dependency changes, signing, networking, new wire object or mainnet path. The existing kernel
still uses the legacy mock API; replacing that path with seller bindings and permits is next.
