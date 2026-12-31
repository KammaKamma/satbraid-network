# ADR 0048: No SDKs, and no `a2a`/`nwc`/`lnd` adapters — the claims are retracted, not deferred quietly

- Status: Accepted
- Date: 2026-09-20
- Decides: **P4-1** and **P4-2** of [docs/COMPLETION_PLAN.md](../COMPLETION_PLAN.md), each of which
  was posed as "build it, or retract the claim".
- Under: ADR-0005 (MCP is an integration surface with no authority), ADR-0034 (nothing this project
  runs is ever a dependency), [docs/NAMING.md](../NAMING.md).

## Context

`README.md` and `docs/NAMING.md` advertised a **SatBraid SDK** — TypeScript and Python client
libraries — that does not exist in any form. `CLAUDE.md`'s crate table used to list
`adapters/{a2a,nwc,lnd}`, none of which has ever been started (already corrected in P0-2; this ADR
records *why* they stay unstarted rather than leaving it to a table edit).

Both are the same failure mode: a roadmap item that reads, in a table, exactly like a shipped one.

## Decision

### 1. No SDKs. The rows come out.

An SDK here would be a thin client over a surface that already has clients:

- **The MCP surface is the integration surface**, and every agent harness this project targets
  already speaks MCP. A TypeScript "SDK" over it would mostly re-encode hex arguments into the same
  JSON-RPC calls the harness can already make, and would then have to be kept in step with every
  tool-schema change — a second surface to break.
- **The IPC surface is deliberately hostile to thin clients.** `satbraidd` authenticates by
  Unix-socket peer credentials and takes canonical CBOR; a client library that made that *easy*
  from another language would be a client library encouraging the agent process to hold the
  capability, which is the opposite of what the boundary is for.
- **Nothing could be published anyway.** No npm scope, PyPI name or crates.io name is reserved —
  that is owner-executed work sequenced last on purpose (Phase 5). Building packages that cannot be
  named is building a name-shaped hole.

So the rows are removed from `README.md` and `docs/NAMING.md`, and the canonical-name list keeps
`satbraid-sdk` / `@satbraid/sdk` **reserved but unused**, marked as such, so a future SDK cannot
pick a colliding name.

This is a retraction, not a rejection: if a real consumer appears who cannot speak MCP, an SDK is
the obvious answer and this ADR should be superseded. What is not acceptable is a README that
promises a package which does not exist.

### 2. No `a2a`, `nwc` or `lnd` adapter now — and NWC is the interesting one

- **`a2a`** — a candidate spec exists (a2a-protocol.org v1.0.0) and adoption is genuinely
  undecided. Nothing blocks it technically; there is simply no user for it yet.
- **`lnd`** — a second Lightning rail is duplicated work, not new capability, while *no rail at all
  has ever moved a satoshi* (P3-1). Verified detail worth keeping: LND macaroons carry no native
  amount or expiry caveat, while CLN runes support both natively — so an `lnd` adapter would be a
  slightly weaker authorization boundary than the CLN one already built.
- **`nwc`** — the one worth stating rather than merely postponing. NIP-47 defines **no actual
  budget-enforcement mechanism**; it names budgets as a design aspiration. A wallet reached over
  NWC would therefore be a wallet this project cannot bound, which is a weaker boundary than the
  one `crates/wallet-policy` already enforces locally. An NWC adapter is not a missing feature; it
  is a downgrade wearing a feature's name, and adopting it would need an argument this ADR does not
  have.

## Consequences

- `README.md`'s component table and `docs/NAMING.md`'s brand table no longer advertise
  unimplemented client libraries. The reserved names stay reserved and are labelled unused.
- P4-1 and P4-2 are closed. Neither becomes silently open again by a later reader finding the name
  in a list.
- What remains genuinely open in Phase 4 is P4-3 (desktop, three owner decisions) and P4-4 (the
  relay DoS remedy).
