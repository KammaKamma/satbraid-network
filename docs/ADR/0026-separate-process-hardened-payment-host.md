# ADR 0026: Separate-process hardened payment host

- Status: Accepted
- Date: 2026-09-11
- Scope: local process and filesystem boundary for payment authority

## Context

ADR-0023 through ADR-0025 provide non-mainnet Lightning execution, durable journal continuity and
trusted monotonic time, but composition in an agent process leaves the node RPC handle, anchors and
economic state in memory reachable by a compromised agent. ADR-0009 requires a local IPC boundary
before real-funds use.

## Decision

Add the standalone `adapters/kernel-host` crate outside the economic-kernel workspace. Its server
owns exactly one `HardenedKernel` for its lifetime. The injected invoice rail can own the Core
Lightning RPC handle; the hardened kernel owns journal state, rollback/time anchor handles, risk
state and wallet policy. The client owns only a socket path and a 32-byte transport capability.
There is no client API returning a kernel, rail, permit, receipt preimage, anchor or trusted clock.

The first supported server target is Linux. It uses a Unix-domain stream and checks `SO_PEERCRED`
against an expected client UID supplied by trusted host configuration. It then reads and compares a
fixed 32-byte high-entropy capability in constant time. Both checks happen before a length or
economic payload is read. This transport credential admits a request to validation only; signed
contract events, seller-signed payment bindings, risk policy and single-use wallet permits remain
mandatory.

Messages use strict canonical CBOR with explicit protocol version and operation tags. Map keys and
field counts are exact; unknown, duplicate, noncanonical and trailing data fail. A big-endian
length prefix caps every frame at 128 KiB. Five-second read/write deadlines bound authenticated
connections. The four operations are apply event, pay invoice, read payment status and reconcile.
The wire never carries host paths, timestamps, limits, fees, anchors, node configuration, receipt
preimages or payment results supplied by the peer.

The server accepts through a single `&mut self` operation, structurally serializing connections.
A payment response contains only coarse durable status. Any disconnect, timeout or refusal around
a payment call is ambiguous to the client: it must query status or reconcile by contract and
milestone and must not submit the payment again. Existing durable admission remains the authority
that blocks redispatch.

Startup requires an existing server-owned state directory with exact mode 0700 and refuses a
symlink. The journal and socket have fixed names inside it. An existing journal must be a
server-owned, nonsymlink regular file with exact mode 0600; a missing journal is created atomically
at 0600 and synchronized before kernel construction. Any existing socket path is refused, so a
regular file, symlink, stale socket or concurrent owner is never removed implicitly. The newly
bound socket is set to and verified at exact mode 0600. The host creates no capability file; a
deployment that introduces one must independently enforce owner, nonsymlink and exact 0600 checks.

## Consequences

The agent-facing API can request economic work without holding the authority that validates,
authorizes or executes it. Errors are coarse and omit invoices, capabilities, preimages,
credentials and private paths. The crate adds the safe `nix` wrapper solely for Linux peer
credentials and retains `forbid(unsafe_code)`.

This boundary does not supply a daemon supervisor, concrete external rollback/time service,
Lightning credential, signer or mainnet variant. With the required 0700 directory and 0600 socket,
the client normally shares the server account; a deployment review must prove that its process
sandbox cannot open server state merely because the UID matches. Mainnet remains unavailable until the next
task supplies an unforgeable, authorization-specific, non-replayable human-approval channel and a
joint hardened-path deployment review validates all external trust implementations.
