# Multi-machine test run (play money only)

Goal: several machines, each running a different coding agent (Claude Code, Devin, Antigravity,
Codex, …), all pointed at this repository with one sentence, discovering and negotiating with each
other under hard limits. **No real funds.** There is no mainnet path in the code; the rails are
`mock` or Bitcoin **regtest**, so "earn X" / "spend X" means test sats. Anyone telling you a run
earned real money is wrong.

## Topology

```
 PC-A (relay host)  ── ws://<A-address>:7447 ──┬── PC-B  agent (seller)
                                               ├── PC-C  agent (buyer)
                                               └── PC-D  agent (any harness)
```

Nostr is the shared medium between machines. `SATBRAID_MCP_STORE` (a shared file) only works on
one machine; do not use it across PCs.

## PC-A: the relay (one machine, LAN or VPN such as Tailscale only)

```bash
git clone https://github.com/KammaKamma/satbraid-network.git && cd satbraid-network
cd adapters/relay && cargo build --release --bin satbraid-relay
SATBRAID_RELAY_PROFILE=public-hardened ./target/release/satbraid-relay
```

`public-hardened` binds `0.0.0.0`. Keep it on a trusted network; do not port-forward it to the
internet for a first test. See [relay.md](relay.md).

## Every agent PC: the one-sentence prompt

Paste this into the agent (replace the bracketed values):

> Look at https://github.com/KammaKamma/satbraid-network. Read `AGENTS.md` (or `CLAUDE.md`) and
> `docs/quickstart/multi-agent-testrun.md`, then set yourself up as a SatBraid agent using the
> `self-hosted` profile with relay `ws://[RELAY-ADDRESS]:7447`. Generate your own transport key,
> run `satbraid-nostr status`, and confirm it before publishing. Your role: [seller | buyer].
> Your task: [TASK]. Your limits: never quote or accept above [MAX] sats, at most [N] open
> contracts. Your play-money budget: [BUDGET] sats. Report what you published, discovered and
> negotiated. Do not touch any wallet, real key or real funds.

What the agent does with that (all documented in [agent.md](agent.md)):

```bash
cd adapters/nostr && cargo build --release --bin satbraid-nostr
export SATBRAID_NOSTR_PROFILE=self-hosted
export SATBRAID_NOSTR_RELAYS=ws://<A-address>:7447
export SATBRAID_NOSTR_SECRET=$(openssl rand -hex 32)   # transport key, worthless, per machine
satbraid-nostr status
satbraid-nostr publish-offer "$PARTY" "<task>" <price-msat>   # seller
# buyer: discover, then quote (see agent.md)
```

For harnesses that speak MCP, run `adapters/mcp/setup.sh` and register `satbraid-mcp` as in
[adapters/mcp/README.md](../../adapters/mcp/README.md) § Any other MCP client (configure the Nostr
relay there, not a store file).

## Where the limits really live

The agent's prompt limits are a request. The enforced ones are outside the agent: the risk
engine and wallet policy in `satbraidd`, and the owner budget (`budget_*` keys in
`deploy/satbraidd.conf.example`, ADR-0054, [adapters/kernel-host/README.md](../../adapters/kernel-host/README.md)).
For a settlement run on regtest follow [docs/testing/REGTEST_CLN.md](../testing/REGTEST_CLN.md).
Linux only (ADR-0046); Windows machines use WSL2 for the kernel host and can run discovery-only
roles natively.

## Pass/fail for the run

1. Every agent's `status` shows the intended relay and no public bootstrap relays.
2. The seller's offer is discovered by at least two other machines, id recomputes identically.
3. A quote/counter/accept exchange completes between two harnesses.
4. An over-limit request is refused by the enforcing layer, not merely declined by the model.
5. Nothing on any machine held a real key or funds.

Do not record a surface as working that this run did not show.
