# adapters/events

A small local-first, append-only business event log used by SatBraid adapters to record "what
did my agent do" — for a local dashboard (`adapters/dashboard`) to read, not for any protocol
purpose.

## What this is not

Not the kernel's own event system (`crates/contracts::ContractEvent`). That type is
kernel-internal, carries settlement semantics, and per `docs/ARCHITECTURE.md`'s architecture
freeze must never be reused outside `primitives` through `core`. This crate depends on nothing in
the kernel workspace and asserts nothing about settlement, contract validity, or verification.

## Public vs. local — the data boundary

**Everything written to this log is 100% local operator data.** It is never published to Nostr,
never sent to a relay, never part of any wire protocol, and never read by any kernel crate. An
event about an offer only ever repeats information already made public by `adapters/mcp`'s own
tools (an offer id, its price, its publishing party) — never a private key, seed, prompt, or
anything not already visible through those tools. A test (`no_forbidden_fields_in_a_sample_event`
in `src/lib.rs`) asserts that a serialized `BusinessEvent` never carries a field whose name
contains `secret`, `private_key`, `seed`, or `prompt`.

## Format

One JSON object per line ([JSON Lines](https://jsonlines.org/)), appended to a single file — never
rewritten. Example line:

```json
{"timestamp":"2026-09-08T12:34:56Z","agent_id":"11...11","event_type":"offer_published","offer_id":"22...22","amount_msat":50000}
```

Fields: `timestamp` (RFC 3339 UTC), `agent_id`, `event_type` (see below), and optional
`correlation_id`, `offer_id`, `peer_id`, `amount_msat`, `cost_msat`, `revenue_msat`, `status`,
`metadata`. Optional fields are omitted (not written as `null`) when absent.

### Event types

See `EventType` in `src/lib.rs` for the full list and doc comments. Only `OfferPublished`,
`OfferWithdrawn`, `AgentStarted`, and `AgentError` have a real emitter today, wired into
`adapters/mcp`. The remaining variants (negotiation, task execution, payments, resource
allocation, relay lifecycle, `OfferDiscovered`) exist so the model does not need a breaking
rebuild once those adapters exist, but nothing emits them yet.

## Path

Set via `SATBRAID_EVENTS_LOG`. If unset, `EventLog::from_env()` returns `None` and a caller must
treat that as "event emission is a no-op" — this crate never silently defaults to a path inside
the repository. Adapters that do want a default path of their own should put it under the OS temp
directory (e.g. `std::env::temp_dir()`), never inside a git-tracked directory.

## Concurrency

**Concurrent-append safety across multiple processes is explicitly not claimed.** A single-line
append is favorable compared to `adapters/mcp`'s whole-file-rewrite `Store` (a short `O_APPEND`
write is atomic on most POSIX filesystems), but this crate does not verify that on every
platform/filesystem it might run on, and does not lock the file. The accepted failure mode is: at
most the last line of the file might be torn under a race. `EventLog::read_all` tolerates exactly
that — a line that fails to parse is skipped, with its line number recorded in a returned warnings
list, rather than failing the whole read.

## Building and testing

This is its own standalone Cargo workspace (see the comment at the top of `Cargo.toml`), like
`adapters/mcp`. Build and test from `adapters/events` directly:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```
