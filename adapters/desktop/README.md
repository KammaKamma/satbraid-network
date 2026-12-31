# adapters/desktop

The first, narrowest slice of the SatBraid Desktop control-plane architecture: a capability-lease
policy engine, sandbox process manager, and role-separated authenticated local IPC transport.
**No wallet wiring or kernel dependency.** See `src/lib.rs`'s module docs for the full "what this is
and is not" statement.

**Full architecture**: [`ARCHITECTURE.md`](ARCHITECTURE.md) — the complete design document (trust
modes, capability model, sandbox/browser/wallet/Nostr/verification architecture, the
interoperability appendix, MVP staging, risks, required ADRs). §30 of that document is a quick
"what's built vs. designed" table — most of it is design, not code, and the document says so
explicitly throughout. **UI/UX visual spec**: [`design/README.md`](design/README.md) and
[`design/tokens.css`](design/tokens.css) — also a specification, not yet consumed by any UI.

Why this slice specifically: the full architecture's own risk analysis names "capability engine bugs
that fail open" as the single highest-consequence risk in the whole product. This crate builds and
gates that one component — plus the authenticated-IPC transport it will eventually be reached
through — in isolation, deny-by-default, before a UI, a sandbox manager, or a wallet-policy bridge is
layered on top of it. Mirrors how `adapters/nostr` and `adapters/mcp` were each built and gated
standalone first.

## Modules

| Module | What it is |
| --- | --- |
| `capability` | The `Lease` data model: typed, scoped, TTL-bound grants — never a boolean setting. |
| `policy` | `PolicyEngine`: issues, evaluates, delegates, and revokes leases. Deny-by-default throughout; delegation enforces a structural ceiling (a sub-lease can never exceed its parent's scope or outlive its remaining TTL). |
| `ipc` | Authenticated local IPC transport — loopback-only by default, with distinct agent-request and owner-control credentials. Agent authentication cannot reach approval or execution commands. |
| `gateway` | `AgentGateway` trait + `SubprocessGateway`, the one concrete implementation: runs any CLI-shaped harness as one bounded, opaque subprocess. Convenience constructors exist for Claude Code (`claude -p`), Codex (`codex exec`), and Hermes Agent (`hermes chat --oneshot -q`) — each backed by that tool's own documented non-interactive invocation. Devin (local) and Antigravity were investigated and found not addable in this shape (see the module's own docs and `HANDOFF.md`'s 2026-09-12 entry). A harness-specific gateway (structured tool-call streaming, `FullyObservable`/`PartiallyObservable`) remains unresearched for every harness, including the ones above. |
| `artifact` | Content-addressed `FsArtifactStore` using SHA-256 digests for tool results. Deduplicates identical content on disk and re-verifies SHA-256 integrity on read. |

## Running the IPC skeleton

This is its own standalone Cargo workspace (see the comment at the top of `Cargo.toml`), like every
other `adapters/*` crate. From `adapters/desktop`:

```bash
SATBRAID_DESKTOP_IPC_TOKEN=<agent-request-secret> \
SATBRAID_DESKTOP_OWNER_IPC_TOKEN=<different-owner-secret> \
cargo run --release
```

Both tokens are **required, non-empty, and distinct**. The binary refuses to start otherwise.
`SATBRAID_DESKTOP_IPC_TOKEN` authenticates an untrusted agent request surface: it can create a
pending request only. `SATBRAID_DESKTOP_OWNER_IPC_TOKEN` authenticates approval, inspection,
execution, revocation, and emergency stop. The crate does not generate either token itself.

Then, from another shell:

```bash
printf 'AUTH <agent-request-secret>\nGRANT agent-1 60\nQUIT\n' | nc 127.0.0.1 4488
```

A correct agent token gets `OK` then `PENDING <id>`. It cannot pass an approval mode or use a lease.
The owner connects separately with the owner token to inspect and decide the pending request. A
wrong token gets `DENIED` and the connection is dropped.

## Port and bind address

- `SATBRAID_DESKTOP_IPC_PORT` — defaults to `4488` (distinct from `adapters/dashboard`'s `4477` so
  both can run on one machine at once).
- `SATBRAID_DESKTOP_IPC_HOST` — defaults to `127.0.0.1`. **The server refuses to bind any
  non-loopback address unless `SATBRAID_DESKTOP_IPC_ALLOW_REMOTE=1` is also set** — the same hard
  security default `adapters/dashboard` uses, applied here even though this crate *does* authenticate
  connections, because role-separated bearer tokens are not a substitute for TLS on a real network.

## Authority boundary, today

`AUTH <token>` selects a host-controlled trust class; no request field can promote an agent to
owner. Agents can issue only `GRANT <agent_id> <ttl_secs>`, which records a pending request.
`agent_id` is untrusted review metadata. Owners may list/approve/deny requests, grant preapproved
leases, spawn, revoke, and kill through their separate connection. Because lease ids are numeric
references rather than unforgeable per-agent bearer secrets, agents cannot present lease ids at
all in this bounded implementation.

The stdio MCP server follows the same boundary and exposes only `request_capability`. In
particular it does not expose approval, pending-list, spawn, revoke, or kill tools to the agent.
Per-agent credentials and autonomous consumption of subject-bound capabilities remain unresolved.

## Building and testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

`ipc`'s test suite includes a real end-to-end test: an actual `TcpListener` on an OS-assigned
ephemeral loopback port, a real `TcpStream` client, the real `AUTH`/`OK`/`DENIED`/`PING`/`PONG`
handshake — not just unit-testing the connection-handling function in isolation, matching
`adapters/dashboard/tests/http.rs`'s convention for its own hand-rolled transport.

`policy`'s test suite specifically exercises every delegation-ceiling rejection path (scope escape,
TTL outliving the parent, resource-kind switch, delegating from a revoked or expired parent, and a
two-hop chain that tries to widen scope back out) — this is the highest-risk logic in the crate, so
it is the most heavily tested.

Delegated leases require every ancestor to remain valid. Finite parents cannot issue indefinite children. Daemon REVOKE stops tracked processes throughout the delegation tree while preserving unrelated leases. Expiry prevents new execution; no timer terminates already running processes at expiry.
