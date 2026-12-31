# satbraid-market-safety

Local policy evaluation and bounded trusted-host dispatch orchestration. Not wired to marketplace,
desktop execution or kernel settlement. No production evidence verifier, legal rule database,
safety bonds or rollback-resistant store is supplied.

See [implementation and limits](../../docs/security/MARKET_SAFETY.md),
[ADR-0014](../../docs/ADR/0014-local-market-safety.md) and
[ADR-0015](../../docs/ADR/0015-market-safety-dispatch-session.md).

## Use from a trusted host

Construct one long-lived `session::DispatchSession` with the operator's `Constitution`, an owned
`DispatchHost`, and a capacity from 1 through `MAX_REVIEWS` (4096). Share that session with `Arc`
when multiple threads serve requests. The host supplies evidence checks, trusted time and the
synchronous executor callback. Agent request data must not select any of these implementations.

1. `register(request)` pins the complete request under its contract root. Identical duplicates
   return retained status; changing the request is a binding conflict.
2. `refresh(contract)` reevaluates a pending review when the host has new evidence. DENY cannot
   be cleared by a later ALLOW, a duplicate registration or a backwards clock.
3. `dispatch(contract)` checks fresh evidence and time, then marks the attempt before calling
   the host with the stored request and its binding. A failed callback cannot be retried.
4. `revoke(contract)` disables a known pending review. `close()` stops new registration and
   dispatch for the whole session. Neither claims to terminate work already spawned by the host.

The session serializes these operations. The host callback must be bounded and must not reenter
the session. A panicking host poisons the lock and subsequent calls fail closed. Retained revoked
and attempted entries consume capacity; there is no eviction or reset API.

`Status` is observational: its `last_verdict` is not an execution token. `Attempted` means a local
callback attempt, not proof of external completion. No value here authorizes payment or punishment.

Never create a new session per request, reconnect or retry. Independent sessions and process
restarts do not share history. Production use still requires a durable authority/recovery design,
authenticated admission and real executor capability enforcement. The test host is synthetic.

For analysis alone, `assess` returns separate global-safety, legality and authorization verdicts;
`Review` binds full values and maintains a denial latch plus a local timestamp high-water mark.
Raw reviews must not be used to bypass a dispatch session's retained decisions.

## Validate

Run independently of the economic kernel workspace:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Tests cover exact bindings, evidence changes, expiry, replay, capacity, terminal-state retention,
concurrent registration/dispatch/revocation, session closure and a failing/panicking host.
