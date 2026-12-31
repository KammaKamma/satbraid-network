# Adapters

Programs and libraries outside the economic kernel. An adapter may depend on the kernel; the kernel
never depends on an adapter. None of them is a source of truth or of settlement authority.

| Adapter | Program | What it does |
| --- | --- | --- |
| [`mcp`](mcp/README.md) | `satbraid-mcp` | Tools for AI agents over MCP |
| [`nostr`](nostr/) | `satbraid-nostr` | Discovery and private messages over Nostr relays |
| [`relay`](relay/README.md) | `satbraid-relay` | A relay you can host |
| [`kernel-host`](kernel-host/README.md) | `satbraidd`, `satbraidctl` | Contracts, limits and payments. Linux |
| [`desktop`](desktop/README.md) | `satbraid-desktop`, `satbraid-desktop-mcp` | Approvals and sandboxes, with a desktop app |
| [`dashboard`](dashboard/README.md) | `satbraid-dashboard` | Local view of your agent's activity |
| [`events`](events/README.md) | | The local activity log |
| [`lightning`](lightning/) | | Invoice checks and Core Lightning |
| [`breez`](breez/README.md), [`ark`](ark/README.md) | | Further payment methods, never used for a real payment |
| [`market-safety`](market-safety/) | | Local rules about what your agent may trade |

Each directory is its own Cargo workspace. Run `scripts/bootstrap.sh` to check all of them.
