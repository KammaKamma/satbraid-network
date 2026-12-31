# ADR 0009: Agent↔kernel transport and process boundary

- Status: Accepted
- Date: 2026-09-06

## Context

`docs/ARCHITECTURE.md` § Process and trust boundaries leaves two questions **UNRESOLVED**:

1. The transport and authentication between the agent process and the kernel process (local
   socket, gRPC, capability tokens).
2. Whether single-process embedding (agent and kernel in the same OS process) is ever permitted.

ADR-0005 already requires the kernel be able to run in a **separate** process from the agent, so
that agent compromise does not imply key compromise. This ADR answers *how* that separation is
implemented, without inventing a wire byte format — the canonical encoding (queue Task 2) is still
blocked on `EXTERNAL_TECH_STATUS.md` items 1–3, and deciding a message format ahead of that
decision would mean deciding the encoding twice, the same reasoning that has kept Task 2 itself
blocked.

## Decision

**Transport substrate: a local-only IPC channel, not a network protocol.** A Unix domain socket on
Unix-like systems, a named pipe on Windows. Not gRPC, not HTTP, not any TLS-terminated network
listener. Reasons:

- The kernel and agent share a machine by construction in every deployment this project targets
  today (`docs/ARCHITECTURE.md` gives no multi-host kernel scenario). A local-only channel cannot
  be reached from the network by definition, which removes an entire class of remote attack
  surface a network listener would otherwise require separate hardening for.
- `docs/ADR/0007-dependency-and-license-policy.md` sets a high bar for new dependencies and has no
  async runtime dependency in the workspace yet. gRPC in Rust means pulling in an async runtime,
  TLS, and a code-generation pipeline — a large addition this task does not justify when a local
  socket needs none of it.
- Nothing rules out layering a network-capable transport later **in `adapters/*`**, outside the
  kernel, if a deployment genuinely needs kernel and agent on separate hosts. That would be a new
  ADR, not a revision of this one — this ADR governs the default, kernel-side transport only.

**Message format: deferred to Task 2.** This ADR fixes the substrate (a byte stream over a local
socket/pipe) but not the framing or encoding of what travels over it. Once the canonical encoding
lands, messages on this channel use it, length-prefixed. Until then, **no cross-process transport
is implemented** — `crates/core`'s `Kernel` type (this task's actual deliverable) is an in-process
Rust API only. A future task wires a thin IPC shim around it once Task 2 unblocks a message format
worth committing to.

**Authentication: a capability token, not a wallet key or a network credential.** At kernel
startup, the kernel mints an opaque bearer token and makes it available to the agent process
through an out-of-band channel the OS already provides (e.g. a file the kernel writes with
restrictive permissions, or an environment variable set by whatever supervises both processes) —
mechanism TBD when the IPC shim is actually built, since it depends on what that shim's transport
turns out to need. What is decided now: the token authenticates *that a caller is the paired
agent process*, nothing more. It is never a signing key, never wallet-scoped, and its compromise
must not by itself authorize any economic action — every economic action still passes through
contract validation, the risk engine and wallet policy regardless of which authenticated caller
requested it. This is the same non-negotiable ADR-0005 structure applied one layer down: the
agent's transport-level identity, like the agent's economic requests, carries no authority by
itself.

**Single-process embedding: permitted for non-mainnet only, and only as an explicit,
loud opt-in.** Regtest, signet, and local development may embed the kernel in the same process as
the agent, because the entire point of that mode is fast iteration without key-compromise
consequences (no real funds are at risk on regtest/signet). Mainnet MUST use separate processes —
this is where ADR-0005's guarantee actually matters, and a single-process mainnet deployment
silently defeats it while looking identical to the safe configuration from the outside. Enforcing
this at the type level (so an embedded mainnet kernel cannot be constructed) is a `crates/core`
implementation concern for whichever task first wires a real network/chain selector; this ADR
records the rule so that task has something to enforce against rather than deciding it ad hoc.

## What remains UNRESOLVED

- **Persistence engine and durability guarantee.** `docs/ARCHITECTURE.md`'s second UNRESOLVED
  bullet. This ADR does not touch it. `crates/core`'s `Kernel` as delivered by Task 8 is in-memory
  only, stated loudly in that crate's own docs — not a decision that in-memory is sufficient, only
  that this task does not decide durability.
- **The actual IPC shim implementation** (framing, the out-of-band token handoff mechanism,
  reconnection behavior). Deferred to a task after Task 2 lands, per the Decision above.
- **Whether a network-capable adapter transport is ever built**, and if so, its authentication —
  that is a new ADR when a concrete deployment need exists, not a speculative extension of this
  one.

## Alternatives considered

- **gRPC over a local or network socket.** Rejected for now: pulls in an async runtime and TLS
  stack this workspace does not otherwise need, for a same-machine channel that does not need
  network-grade transport security. Not ruled out permanently for a future network-capable
  adapter — see Decision.
- **A REST/HTTP API on localhost.** Rejected: HTTP on localhost is still a listening socket other
  local processes can probe, offers no authentication by default, and buys nothing a Unix
  socket/named pipe (whose filesystem permissions already restrict which local users can connect)
  does not already provide more simply.
- **No separate process ever; kernel always embedded.** Rejected outright by ADR-0005's premise —
  agent compromise must not imply key compromise, which a shared process cannot guarantee.
- **Mutual TLS with per-agent certificates instead of a bearer capability token.** Rejected for
  the *local* channel specifically: certificate issuance and rotation is complexity aimed at
  network-level threats (a network attacker impersonating an endpoint), which a local-only socket
  does not face in the same way. Revisit if/when a network-capable transport is actually built.

## Consequences

- `crates/core` gains an in-process `Kernel` type this task implements; it gains no IPC server,
  no listener, and no network dependency yet.
- Task 2 (canonical encoding) now has one more consumer waiting on it: the future IPC shim, in
  addition to wire signing already noted in `docs/security/WALLET_SECURITY.md` § 2.
- `docs/ARCHITECTURE.md` § Process and trust boundaries should be updated to point here instead of
  carrying its own UNRESOLVED transport bullet — done as part of this task alongside this ADR.
