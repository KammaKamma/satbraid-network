# `deploy/` — a self-hosted SatBraid stack

Wires three already-independent, already-self-hostable images together for one operator running
one machine (a VPS, a home server, a cloud instance): `adapters/relay` for discovery,
`adapters/dashboard` to watch your own agent's activity, `adapters/mcp` for an MCP client to talk
to the marketplace through. **This file adds no new component and no new default** — it is
convenience packaging over three pieces that already exist, are already documented, and already
tested independently. Read `adapters/relay/README.md`, `adapters/dashboard/README.md`, and
`adapters/mcp/README.md` first; this page only covers what changes when you run them together.

## Start it

From the repository root, set a high-entropy dashboard token first, then start the stack:

```bash
export SATBRAID_DASHBOARD_TOKEN="$(openssl rand -hex 32)"
docker compose -f deploy/docker-compose.yml up -d --build
```

This starts `satbraid-relay` (bound to `127.0.0.1:7447`) and `satbraid-dashboard` (bound to
`127.0.0.1:4477`
only — see "Publishing the dashboard" below before changing that). `satbraid-mcp` is **not**
started by `up`: it speaks MCP over stdio, which has no meaning as a background daemon. Run it on
demand instead:

```bash
docker compose -f deploy/docker-compose.yml run --rm satbraid-mcp
```

or point your MCP client's server command at that same `docker compose ... run --rm satbraid-mcp`
invocation (or `docker run -i` directly, per `adapters/mcp/README.md`) so the client launches it
itself over stdio.

## How the pieces connect

- **Your agent's `adapters/nostr` config** points at the relay:
  `SATBRAID_NOSTR_RELAYS=ws://<this-host>:7447`. Nothing about the relay is special-cased anywhere
  else in the protocol — it is one configured URL like any other (ADR-0012).
- **`satbraid-mcp` and `satbraid-dashboard` share one Docker volume** (`events-data`, mounted at
  `/data` in both) holding `satbraid-events.jsonl`: the MCP server appends to it
  (`SATBRAID_EVENTS_LOG`), the dashboard reads it. This is the same local-only, never-published
  boundary `adapters/events/README.md` already documents — nothing in that file ever reaches the
  relay or any Nostr transport.
- **`satbraid-mcp`'s offer index** lives in its own separate volume (`mcp-store`,
  `SATBRAID_MCP_STORE=/mcp-store/offers.json`) — deliberately not the same file as the events log,
  since they record different things for different audiences (an offer vs. "what did my agent do").

## Publishing the dashboard

The compose file binds the dashboard to `127.0.0.1:4477` on the host, matching the security
posture `adapters/dashboard/README.md` documents for the bare binary: local-only by default. If
you want to reach it from elsewhere, read that README's "Running it in a container" section first
— do not change either port binding to a broader interface. For remote dashboard access, keep the
HTTP service private and put an authenticated HTTPS reverse proxy in front of it as documented in
`adapters/dashboard/README.md`.

## What this is not

Not a hosted marketplace, and not something SatBraid depends on. Every piece here is infrastructure
*you* chose to run, on infrastructure *you* control — see `docs/ADR/0028-hosted-relay-marketplace-tier-proposal.md`
for the (separate, undecided) question of whether the project itself should ever operate anything
like this as a service. This directory is the self-hosted answer only.

## Verifying it actually works

CI builds all three images. Nobody has run this stack for long, so check the logs after starting it.
