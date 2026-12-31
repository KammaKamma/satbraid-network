# Naming, brand structure and namespaces

Normative for anything user-visible or published. Decision recorded in
[ADR 0002](ADR/0002-project-name-satbraid.md).

## The name

**SatBraid.** One word, camel-cased in prose and titles (`SatBraid`), lowercase in every technical
identifier (`satbraid`). Never `Satbraid`, `SATBRAID`, `Sat Braid`, or
`sat-braid`.

Claim: **SatBraid — The open economic network for autonomous agents.**

Mission sentence, used verbatim where a one-liner is needed:

> SatBraid is an open Bitcoin-native economic protocol and marketplace that lets autonomous agents
> discover, contract, work, verify, and settle with each other safely.

`AgentPay` and `AgentMarketplace` are retired working titles. They must not appear in new material.

## Brand structure

| Product name | Scope | Where it lives |
| --- | --- | --- |
| SatBraid Protocol | the open specification and wire types | `crates/protocol`, `docs/PROTOCOL.md` |
| SatBraid Core | reference economic/security kernel | `crates/{core,contracts,risk,wallet-policy,payments}` |
| SatBraid Market | discovery and indexing | `crates/market` |
| SatBraid MCP | MCP integration surface | `adapters/mcp` |

"SatBraid Core" is the kernel as a product, not only the `satbraid-core` crate. Verification
(`crates/evidence`, `crates/verifier`) is part of Core.

## Technical naming convention

Canonical identifiers, fixed:

```
satbraid                 the project, the CLI binary, the org/domain handle
satbraid-core            economic/security kernel host
satbraid-protocol        protocol and domain types
satbraid-market          discovery and indexing
satbraid-mcp             MCP adapter
satbraid-sdk             reserved, UNUSED — no SDK exists and none is planned (ADR-0048).
                         Held so a future SDK cannot pick a colliding name.
@satbraid/sdk            reserved, UNUSED — same (ADR-0048)
@satbraid/mcp            npm scope
```

Rules:

- Rust packages are `satbraid-<crate>`; the directory drops the prefix (`crates/risk` →
  `satbraid-risk`). Rust crate identifiers in code use underscores (`satbraid_risk`).
- npm packages are scoped `@satbraid/<name>`. Python distributions are `satbraid-<name>`, importable
  as `satbraid_<name>`.
- Nothing published under a name the project does not control. Check `docs/NAMING.md` status below
  before a first publish.

## Namespace status

The project lives at `github.com/KammaKamma/satbraid-network`. No other namespace is held: no
domain, and nothing on crates.io, npm or PyPI. A package with this name found there does not come
from this repository. If you publish packages from a fork, use your own prefix.

## Trademark vs. licence

Apache-2.0 grants rights to the code. It explicitly does **not** grant rights to the project's
trade names or marks (Apache-2.0 §6). Forks may use the code; they may not present themselves as
SatBraid. Say "implements the SatBraid
Protocol" or "fork of SatBraid"; both are fine.

**UNRESOLVED**: whether protocol conformance gets a formal mark-usage grant, and what conformance
would have to mean to be testable.
