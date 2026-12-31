# ADR 0036: Seller work guard placement — sibling in core, enforcement in the trusted host

- Status: Accepted
- Date: 2026-09-14
- Decides: the open architecture question from ADR-0029 ("where seller-side work commitment
  happens"), left explicitly open there and restated as an architecture decision in later
  sessions.
- Resolves: the **Production integration obligations** of
  [ADR-0035](0035-seller-accounting-production-integration-obligations.md), the part of that
  record that survived ADR-0032 and stayed UNRESOLVED.
- Implements under: ADR-0029 (ledger), ADR-0031/0032 (history-independence), I-9, T-14, I-10/I-11,
  I-15/I-16, REJECTED_MECHANISMS Patterns 7 and R-8.

## Context

`WorkLedger` (`satbraid-risk::seller`) bounds seller exposure as pure library accounting with no
caller: nothing in `core` or the adapters constructs one. Three placements were considered.

## Decision

**Not in `Kernel`.** The kernel's authorization path is buyer-side by construction (contract
validation → exposure reservation against outgoing payment → wallet authorization → rail
dispatch). Seller exposure is a different quantity in different units, and the kernel can
neither meter a seller's cost nor authenticate a counterparty's settlement: `WorkCost` is
caller-supplied (`seller.rs`), `release_on_settlement` trusts its caller. Folding seller
admission into `Kernel` would mix buyer and seller roles and widen the trusted surface for
no structural gain.

**Not adapter-only.** Adapters sit outside every persistence and trust boundary that matters
here: without a persistent, single-writer binding, a reset or rollback becomes free capacity
(ADR-0035 §§55–75). Metering may live in an adapter, but the budget it meters against must not.

**Sibling in `core` plus trusted host.** `WorkLedger` stays a library in `risk` (no new crate,
per ADR-0029 — seller exposure is exposure, and a new crate would move the frozen graph for
no gain). `core` gains a sibling type beside `Kernel`, `SellerWorkGuard`, with exactly
`try_begin_work()` / `release_on_authenticated_settlement()` and construction — no
`would_exceed`, no write-off, no expiry. Persistence, metering hooks and settlement
authentication live in the trusted host (`adapters/kernel-host` pattern: peer UID,
0700/0600, journal plus anchor discipline per ADR-0022/ADR-0024).

## Normative rules (the minimum this ADR carries)

1. **Only authenticated settlement releases, bound to the exact commitment.** Partial
   settlement, paid-messages, timeouts, silence, disputes and FAIL verdicts release nothing
   and establish nothing (I-9). Settlement history widens no limit (T-14, ADR-0032):
   payment restores matching capacity, never raises a ceiling.
2. **The cost bound is owner-approved before work starts; estimation is not a bound.**
   Enforcement runs where the work runs (sandbox/cgroup, kill on overrun) where the
   platform supports it. What the ledger enforces always is the admission bound; what the
   sandbox enforces best-effort is the runtime. An estimate that understates spend exhausts
   the budget sooner — the failure direction is stop-work, never silent overrun.
3. **Journal: versioned, checksummed, single-writer, restart-replay-safe.** Reservations
   carry their settlement binding (payment hash, amount, contract); replay restores
   `Reserved`-minus-`Released`. A torn trailing record truncates; any other corruption
   fails the open. Unacknowledged admissions (caller never received `Ok`) may evaporate on
   restart — safe, because unacknowledged means unacted-on.
4. **One global budget per host process, shared across workers — or explicitly partitioned,
   never per key.** Per-counterparty accounting is bookkeeping, not Sybil defence (I-10, I-11):
   only the shared global actually caps loss.
5. **Forbidden:** seller logic in `market`/MCP/Nostr (I-15/I-16 — discovery and integration
   surfaces hold no budget state); `WorkCost` over any wire (local estimate, unvalidatable
   from outside); reputation, bonds or compensation gating work (REJECTED_MECHANISMS
   Patterns 7, R-8, ADR-0030/0031).

## Implementation notes (this session; detail, not law)

- `WorkLedger::restore_reserved` replays journaled commitments with verbatim ids. It skips
  limit re-checks (the journal is committed past; limits govern new work prospectively) and
  refuses duplicate ids; restored totals bind all later admissions, so tightening limits
  cannot be bypassed and replay cannot brick the host. `try_commit_work` now refuses on id
  exhaustion instead of wrapping (`IdSpaceExhausted`, `DuplicateCommitmentId` added;
  `SellerError` is non-exhaustive, so downstream matches keep compiling).
- No new IPC messages were added: the ledger is driven in-process by the trusted host.
  Exposing admission over the host socket is a separate, explicitly staged slice — as is
  the production call site that consults the guard before spawning seller work.
- The `u64::MAX` id edge is handled, tested, and unreachable in practice; it is not a
  security argument, just closed arithmetic.

## Gates (acceptance for this decision)

- E2E (`seller_settlement_regtest`, Linux regtest): budget holds under silence, forged
  settlement notes refuse, only the real receipt reopens, restart preserves outstanding,
  released stays released.
- Unit/restart/concurrency: journal roundtrip, torn-tail truncation, corruption fail-closed,
  concurrent admissions hold the global, duplicate bindings refused.
- Invariants: history-independence at guard level (settlement on key A never widens key B),
  all-or-nothing restore, no double release — including across restarts.
