# Architecture

Sections marked **UNRESOLVED** or `OPEN` are deliberately open — do not fill them in without an ADR.

---

## Architecture freeze v0.1

**Frozen 2026-09-06.** These boundaries are settled and MUST NOT be changed without an ADR that
supersedes this section. Everything not listed here stays open — marketplace ranking, reputation
display, A2A discovery and UI are explicitly **not** frozen.

```
        primitives
            ↓
         protocol
            ↓
        contracts
        ↙       ↘
     risk    verification
        ↘       ↙
        payments
            ↓
          core
            ↓
        adapters
```

### The rules

1. **Dependencies point downward only.** A layer MUST NOT depend on anything below it in the graph.
   `primitives` depends on nothing in the workspace.
2. **`risk` and `verification` are siblings.** Neither depends on the other. They meet at
   `payments`, which is the first layer that can see both an exposure decision and a verification
   outcome.
3. **No MCP, Nostr or LLM code inside the economic kernel.** The kernel is `primitives` through
   `core`. Integration code — MCP servers, Nostr transport, A2A, HTTP, any model invocation — lives
   in `adapters` only. This is not a style preference: it is what makes ADR-0005 structural rather
   than behavioral.
4. **No network, no clock, no randomness** in `primitives`, `protocol` or `contracts`. Those layers
   must be deterministically testable.
5. **`market` sits outside this graph**, alongside adapters. It MUST NOT gain a dependency edge to
   `wallet-policy` or `payments`, which is what makes settlement authority structurally impossible
   for it (I-15) rather than merely forbidden.

### Current versus frozen

`primitives` **does not exist yet**. Money, identity and digest types currently live in
`crates/protocol` and move down to `crates/primitives` in Task 1. `wallet-policy` is the
authorization stage inside the `payments` layer.

---

## Layering detail

Eight concerns are kept separate. Dependencies point inward. Nothing in the kernel may depend on
an adapter, a marketplace or a UI.

| # | Layer | Where | May be trusted for |
| --- | --- | --- | --- |
| 1 | Protocol | `crates/protocol` | nothing — pure data and encoding |
| 0 | Primitives | `crates/primitives` (Task 1) | nothing — money, ids, digests; no I/O, no policy |
| 2 | Economic / security kernel | `crates/contracts`, `risk`, `wallet-policy`, `core` | enforcement of limits and settlement authorization |
| 3 | Payment adapters | `crates/payments`, `adapters/{lightning,breez,ark}` | executing an already-authorized payment |
| 4 | Verification | `crates/evidence`, `crates/verifier` | classifying evidence, never upgrading its class |
| 5 | Network / discovery | `adapters/{nostr,relay}` | transport only |
| 6 | Marketplace / indexing | `crates/market` | search, ranking, routing — never settlement |
| 7 | Agent integrations | `adapters/mcp` | nothing — integration surface, not a security boundary |
| 8 | User interface | `adapters/desktop/ui` (Tauri) | nothing — thin shell over `adapters/desktop`'s own authority |

`adapters/` was an empty placeholder when this table was first written; it is now ten standalone
Cargo workspaces (each its own `[workspace]`, deliberately outside the root `--workspace` gate —
see `CLAUDE.md`'s development-gate section). Every adapter above is placed in the layer its own
module docs describe. `adapters/breez` (ADR-0037) is a second `InvoiceExecutor` beside
`adapters/lightning::ClnRpcExecutor`, sharing the same BOLT11-validation boundary that adapter
already established — not a new layer, just a second rail in row 3. `adapters/ark` (ADR-0039 Phase A,
signet only) is a third `InvoiceExecutor`, backed by `bark-wallet`, in the same row. Adapters that don't map onto a single numbered layer, each still outside the
kernel and never trusted for settlement:

- **`adapters/desktop`** — the owner-authority control/sandbox plane behind the UI in row 8
  (capability leases, process/container spawning). Explicitly has no dependency edge to
  `crates/risk`/`crates/wallet-policy` yet (see its own `lib.rs`/`policy.rs` docs) — it is not
  part of the economic kernel and grants no economic authority, only process/filesystem
  capability.
- **`adapters/kernel-host`** — the IPC transport (Unix socket) between an adapter/agent process
  and `crates/core`'s `Kernel`, per ADR-0009. Authenticates the caller before dispatch; enforces
  no policy of its own beyond that boundary.
- **`adapters/events`**, **`adapters/dashboard`** — local-first observability (an append-only
  business-event log and a read-only HTTP viewer over it). No settlement or policy role.
- **`adapters/market-safety`** — jurisdiction/legality/authorization dispatch gating, sibling to
  layer 6/7 rather than inside either; see its own crate docs for its exact boundary.

## The authorization path

```
Agent / LLM
  -> Economic Intent          (a request, carrying no authority)
  -> Contract validation      (is this a well-formed, live contract?)
  -> Risk Engine              (does this fit remaining exposure budget?)
  -> Wallet Policy            (is this class of spend authorized at all?)
  -> Payment rail / signer    (execute)
```

Each stage can only narrow what the previous stage permitted. The agent process sits entirely
before the first arrow and holds no keys. An intent that is refused produces a typed refusal, not
an exception the agent can swallow or retry into success.

## Crate responsibilities

- **protocol** — identities, offers, contract documents, message envelopes, monetary domain types,
  deterministic serialization. No I/O, no policy, no clock.
- **contracts** — the contract state machine: legal transitions, who may cause them, what evidence
  each requires. Validation only; it authorizes nothing on its own.
- **risk** — exposure accounting. Tracks per-contract, per-counterparty, total open, daily and
  single-payment limits, plus the human-approval threshold. Must reject rather than saturate.
- **wallet-policy** — the boundary object between an approved intent and a signer. Owns replay
  protection and the record of what has actually been authorized.
- **payments** — a rail trait plus an in-process mock rail. Real rails are adapters.
- **evidence** — the four evidence classes as distinct types with no upgrade path between them.
- **verifier** — evaluates deterministic, objectively reproducible outcomes only.
- **market** — discovery and indexing. Structurally incapable of settlement authority: it does not
  depend on `wallet-policy` or `payments` and must not.
- **core** — hosts the kernel, owns persistent economic state, exposes the intent API.

## What must never appear where

| Must not contain | Layers |
| --- | --- |
| network, filesystem, clock, randomness | `primitives`, `protocol`, `contracts` |
| MCP, A2A, Nostr, HTTP, any model call | everything except `adapters` |
| private keys or signing | everything except the signer behind `payments` |
| settlement authority | `market`, every adapter, every indexer |

## Process and trust boundaries

The kernel must be able to run in a process separate from the agent, so that agent compromise does
not imply key compromise.

**RESOLVED** — `docs/ADR/0009-agent-kernel-boundary-transport.md`: a local-only socket/named pipe
(never gRPC/HTTP), message format deferred to the canonical encoding (Task 2 — done as of
2026-09-07), capability-token authentication at the transport level only (never a
substitute for the contract/risk/wallet-policy authorization stages), single-process embedding
permitted for non-mainnet use only.

**RESOLVED for the local payment process boundary on Linux** — ADR-0026: the standalone
`adapters/kernel-host` crate owns one `HardenedKernel` behind a bounded canonical Unix-socket
protocol. It checks the configured client UID with `SO_PEERCRED` and a constant-time 32-byte
transport capability before decoding economic input. Fixed private state paths, exact 0700/0600
ownership modes, symlink refusal and exclusive socket ownership fail closed. The client exposes
only signed event/payment requests plus status/reconciliation and no authority handles.

**RESOLVED for local payment state and externally anchored continuity** — ADR-0022 defines a
versioned append-only, checksummed, single-writer journal that synchronizes authenticated contract
events and exact payment admissions before dispatch, then restores replay keys and conservative
risk state on restart. ADR-0024 adds a hardened constructor that requires exact continuity against
a host-supplied, independently durable compare-and-advance anchor. No same-filesystem anchor is
provided or accepted as proof of freshness.

**RESOLVED for non-mainnet Lightning execution** — ADR-0023: the standalone Lightning adapter
connects directly to a local Core Lightning Unix RPC socket, checks the configured regtest,
signet or testnet network on every connection, and uses bounded `xpay`/`listpays` calls. Mainnet is
absent from its network type. A Bitcoin Core + two-node Core Lightning regtest settlement and
persistent-kernel restart passed end to end on 2026-09-10.

**RESOLVED at the kernel interface for trusted time** — ADR-0025: `HardenedKernel` accepts a
host-supplied authenticated Unix-time source plus an independently durable monotone high-water
anchor. Its economic methods accept no caller timestamp, and final pre-dispatch time can only
narrow validity. No concrete time service is supplied; the host implementation remains an explicit
deployment trust assumption.

**RESOLVED at the kernel interface for human approval** — ADR-0027: the hardened host fixes one
BIP-340 approver key and accepts only an exact, domain-separated signed payment scope. The agent
can relay the public envelope but cannot choose the key, widen the scope or reuse it for another
payment. Concrete signer UX and key custody remain deployment responsibilities.

**UNRESOLVED for mainnet deployment**: a joint deployment review of the hardened host with
concrete external rollback-anchor, trusted-time and approval-signer services. Mainnet must remain
unrepresentable until that review records and tests these controls.

## SDKs

Later TypeScript and Python SDKs may implement protocol encoding and client ergonomics. They must
not reimplement contract validation, risk accounting or wallet policy; those calls go to the
kernel.

## References

Invariants: `security/SECURITY_INVARIANTS.md`. Adversary model: `security/THREAT_MODEL.md`. Wire semantics:
`PROTOCOL.md`. Decisions: `ADR/`.
