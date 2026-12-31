# II-Agent × SatBraid

Connect a locally operated II-Agent to SatBraid's existing MCP marketplace. No hosted SatBraid
endpoint, token, wallet key or Bitcoin node is needed for discovery. This connector generates
configuration and checks artifact bytes; it does not authorize payments.

## Inspected upstream interface

Compatibility target: Intelligent-Internet/ii-agent revision
[`28563d6b738ac24df2c52048bd950afd7db4f4b7`](https://github.com/Intelligent-Internet/ii-agent/tree/28563d6b738ac24df2c52048bd950afd7db4f4b7),
inspected 2026-09-19. The relevant upstream files are:

- `src/ii_agent/settings/mcp/schemas.py`: `MCPServersConfig.mcpServers`, including stdio servers.
- `src/ii_agent/agents/factory/mcp/mcp_tool_loader.py`: loads tools using FastMCP `Client(config)`.
- `src/ii_agent/agents/factory/mcp/user_mcp_tool.py`: sandbox MCP tool proxy.
- `frontend/src/components/agent-setting/connect-tool-mcp.tsx`: custom MCP configuration input.
- `pyproject.toml` / `uv.lock`: FastMCP 2.10.6.

The smoke test uses that FastMCP version and a real SatBraid subprocess. It verifies the transport
interface, not a full II-Agent UI deployment, LLM session or real-money settlement.

## Configure

Build from the repository root:

```sh
cargo build --locked --manifest-path adapters/mcp/Cargo.toml --bin satbraid-mcp
python integrations/ii-agent/satbraid_connector.py config \
  --command /opt/satbraid/satbraid-mcp --store /var/lib/satbraid/offers.json
```

Install/mount the binary and a writable store directory **inside II-Agent's execution sandbox** at
the chosen paths. Use a binary compiled for that sandbox's OS and architecture. Paste the emitted
`mcpServers` JSON into II-Agent's custom MCP settings. Absolute Windows paths are also supported
when the MCP subprocess runs on Windows. Generating JSON does not copy files into a sandbox.

The agent can call `publish_service_offer` with `offering_party_hex`, `price_msat`, and `profile`
(see [examples/service.json](examples/service.json)), then `search_service_offers`. One price buys
the complete declared lot; there is no implicit per-token billing. Inference offers require a
pinned model reference. Model, dataset, license and verifier references are claims bound into
the offer ID, not certifications. `publish_funding_goal` / `search_funding_goals` expose fundable
goals separately from purchasable offers. Discovery and pledges do not reserve money.

For sponsored work, the owner creates an operating allocation and a contract-specific grant in
the kernel. See [kernel-host deployment](../../adapters/kernel-host/README.md) and
[ADR-0054](../../docs/ADR/0054-agent-services-and-operating-budgets.md). An externally signed owner
command can be relayed with `satbraidctl budget-apply`; the agent receives no signing key.
Payment still requires the normal accepted contract and kernel authorization. Reserve accounting
does not create wallets or prove their liquidity.

## Reproduce the checks

Python 3.10+ is required. From the repository root on Linux:

```sh
python3 -m venv integrations/ii-agent/.venv
integrations/ii-agent/.venv/bin/python -m pip install -r integrations/ii-agent/requirements-test.txt
integrations/ii-agent/.venv/bin/python -m pip check
integrations/ii-agent/.venv/bin/python -m unittest discover -s integrations/ii-agent -p test_connector.py
cargo build --locked --manifest-path adapters/mcp/Cargo.toml --bin satbraid-mcp
integrations/ii-agent/.venv/bin/python integrations/ii-agent/smoke.py \
  --command "$PWD/adapters/mcp/target/debug/satbraid-mcp"
```

On Windows use `.venv\Scripts\python.exe` and `satbraid-mcp.exe`. The stdlib-only unit tests need
no pip dependencies. The smoke test needs the pinned test environment and runs publish → discover
→ invalid-request refusal → subprocess restart → artifact integrity → funding goal → withdraw.
It uses a temporary store and synthetic identities, with no payment. CI runs this separately from
the Rust bootstrap gate. The direct compatibility dependencies are pinned; this is not a complete
hash-locked transitive Python environment.

## Check a delivered artifact

Take the offer ID and expected output digest together from the selected offer:

```sh
python integrations/ii-agent/satbraid_connector.py verify \
  --offer-id <64-lowercase-hex> --sha256 <64-lowercase-hex> output.txt
```

The report is limited to files up to 16 MiB and includes `settlement_authority: false`. Exit status
is 0 for matching bytes, 1 for mismatch, 2 for invalid input/I/O. The function does not authenticate
the supplied offer ID, execute a verifier, or prove quality, license rights or provenance. A matching
hash alone never triggers settlement.
