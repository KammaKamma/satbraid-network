# ADR 0002: Project name SatBraid, brand structure and namespaces

- Status: Accepted
- Date: 2026-09-06

## Context

The project ran under the working titles `AgentPay` and `AgentMarketplace`. Both are descriptive to
the point of being weak: hard to register as a trademark, near-impossible to secure as namespaces,
and easily confused with unrelated products. The name has to be settled before anything is
published, because package names, the org, the domain and the wire-level identifiers all inherit
it, and a rename after launch is expensive across every downstream integration.

The name also has to work as the technical prefix for Rust crates, an npm scope, a Python
distribution prefix and a CLI binary — so it must be short, unambiguous when lowercased, and free
of separator ambiguity (`satbraid` vs `sat-braid` vs `sat_braid`).

## Decision

The project is **SatBraid**. `AgentPay` and `AgentMarketplace` become retired working titles.

- Prose form `SatBraid`, technical form `satbraid`, no hyphen inside the name itself.
- Brand structure: SatBraid Protocol, SatBraid Core, SatBraid Market, SatBraid SDK, SatBraid MCP.
- Package convention: `satbraid-*` for Rust and Python, `@satbraid/*` for npm.
- The Rust workspace is renamed accordingly, and `crates/core-daemon` becomes `crates/core` so the
  directory matches the `satbraid-core` product name.
- Claim: "SatBraid — The open economic network for autonomous agents."
- Apache-2.0 applies across protocol, core, SDKs, skills and integrations, deliberately including
  the integration layers so downstream commercial adopters face one licence, not a patchwork.

Namespace acquisition and the trademark path are owner-executed and tracked with explicit status in
`docs/NAMING.md`. Nothing is published under a namespace the project does not yet hold.

## Alternatives considered

- **Keep `AgentMarketplace`** — accurate but generic, and it foregrounds the marketplace, which is
  precisely the component that must never be load-bearing (I-15). The name would work against the
  architecture it describes.
- **Keep `AgentPay`** — narrower than the project, implies payments are the product when the
  product is the contract and risk machinery around them. Also crowded as a name.
- **A separate protocol name and product name** — cleaner in theory for signalling that the
  protocol outlives any one implementation, but doubles the namespace and clearance work at a stage
  where neither is secured. Deferred: `docs/NAMING.md` leaves mark-usage for independent
  implementations UNRESOLVED, which is the part that actually matters.

## Consequences

Every package identifier, the org, the domain and the eventual protocol identifiers are committed
to this name. Reversing it after the first publish would break every downstream dependency, so the
trademark clearance in `docs/NAMING.md` is genuinely blocking on public launch rather than a
formality.

Does not affect any security invariant. The rename is naming only; no trust boundary moved.
