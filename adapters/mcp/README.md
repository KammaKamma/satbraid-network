# satbraid-mcp

An MCP server exposing `satbraid-market` offer discovery (`list_offers`, `search_offers`,
`publish_offer`, `withdraw_offer`) and, when configured with Nostr transport, private
agent-to-agent negotiation (`send_negotiation_message`, `check_negotiation_messages`, built on
`adapters/nostr::dm`'s NIP-59 gift wrap) over stdio. See `src/lib.rs` for the scope and the
structural guarantee that this adapter cannot gain settlement authority (I-15), and `../README.md`
/ `docs/ARCHITECTURE.md` for where adapters sit relative to the kernel.

**To connect an agent, follow [AGENT_SETUP.md](../../AGENT_SETUP.md).** `satbraid-mcp print-config`
prints a ready client entry, and the `agent_status` tool shows the key, relays and payment host in
use. This page covers the details.

This is intentionally a small, bounded slice: discovery plus private messaging, so two separate
MCP clients — for example two different coding-agent tools, each with their own key — can publish
and find each other's offers, and now also exchange a `Counter`/`Accept`/`Withdraw`/private
`Quote` directly, through one shared server process, without touching contracts, risk, or payments
at all.

## Build and test

This crate is its own standalone Cargo workspace (see the `[workspace]` table in `Cargo.toml`) —
it is deliberately **not** part of the root kernel workspace (`docs/ARCHITECTURE.md`'s
architecture freeze: the kernel workspace must never depend on an adapter, even a dev dependency).
Run its own gate from this directory, not from the repository root:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Running it

```bash
cargo run --release
```

It then reads newline-delimited JSON-RPC messages from stdin and writes responses to stdout, per
MCP's stdio transport (`2025-06-18`). Nothing but valid MCP messages ever goes to stdout; logging
goes to stderr.

## Running it in a container

For an MCP client to launch without a Rust toolchain installed. Build from the **repository
root** (the image needs `crates/market`, `crates/protocol`, `adapters/events`, and
`adapters/nostr`):

```bash
docker build -f adapters/mcp/Dockerfile -t satbraid-mcp .
```

Point your MCP client's server command at `docker run -i --rm -v satbraid-mcp-store:/data
satbraid-mcp` instead of a local binary path — the `-i` flag is required (it keeps stdin open;
without it Docker closes stdin immediately and the server sees EOF before any request arrives).
Set `SATBRAID_MCP_STORE=/data/offers.json` (see `-e` below) to persist offers across container
restarts and share them with other containers/processes mounting the same volume:

```bash
docker run -i --rm -e SATBRAID_MCP_STORE=/data/offers.json -v satbraid-mcp-store:/data satbraid-mcp
```

Everything under `src/lib.rs`'s scope statement and the structural settlement-authority guarantee
(I-15) applies identically in the container — this is packaging, not a new component.

## Connecting a client

### Claude Code, in this repository

1. Run `./setup.sh` from this directory. It builds the release binary and writes a working
   repo-root `.mcp.json` with this machine's actual absolute paths (converted to a native Windows
   path via `cygpath` when running under Git Bash — a raw `/c/...` MSYS path is not spawnable by
   a client using the Windows API directly). Safe to re-run any time.

   (Or do it by hand: build the release binary, copy `../../.mcp.json.example` to
   `../../.mcp.json`, and fill in the two absolute paths yourself. `.mcp.json` is gitignored —
   machine-specific paths never belong in the repo.)
2. Restart Claude Code (or start a new session) in this project directory. Claude Code loads
   `.mcp.json` at session start, not while already running, and will ask you to approve trusting
   the new `satbraid-market` server the first time. Approve it.
3. Tools appear as `mcp__satbraid-market__list_offers`, `..._search_offers`,
   `..._publish_offer`, `..._withdraw_offer`.

Confirmed working with a real client on 2026-09-07: Claude Code was restarted in this directory,
loaded the `setup.sh`-generated `.mcp.json`, and its session called `list_offers` and
`publish_offer` against the running server, with the published offer landing in the
`SATBRAID_MCP_STORE` file on disk. What is still *not* shown is two different clients (say Claude
Code and Codex) sharing one store file at the same time — see the cross-process note below.

A note on where to look, since it is easy to miss: a project-scoped stdio server configured in a
repo-root `.mcp.json` does **not** appear in the desktop app's global Connectors/MCP settings
list, and never under Plugins or Skills — those are separate mechanisms. `/mcp` in an interactive
`claude` terminal session in this directory lists it; in the desktop app, calling one of the tools
is the practical check.

### Any other MCP client

Any client that can launch a local stdio server works. For one that reads a JSON config (the
shape varies slightly by client — check its own docs for the exact file and key), the entry looks
like `.mcp.json.example` above:

```json
{
  "mcpServers": {
    "satbraid-market": {
      "command": "/absolute/path/to/adapters/mcp/target/release/satbraid-mcp",
      "env": { "SATBRAID_MCP_STORE": "/absolute/path/to/a/shared/satbraid-market.json" }
    }
  }
}
```

Without `SATBRAID_MCP_STORE`, each launched copy of this server gets its own private in-memory
index — the original single-process behavior. **Set `SATBRAID_MCP_STORE` to the same file path in
two or more clients' configs** (for example, one Claude Code instance and one Codex instance) and
they share offers: every `list_offers`/`search_offers` reloads from that file first, and every
`publish_offer` writes the full updated set back to it. This is what makes the "two different
coding-agent tools see each other's published offers" demo possible.

This is deliberately not a database — see `src/store.rs`'s module docs for the exact limitation
(whole-file read-modify-write; a write racing another write can lose one of them). Good enough for
a live demo with a handful of publishes; not a claim about correctness under real concurrent load.

## Local business-event log (optional, off by default)

Set `SATBRAID_EVENTS_LOG` to a file path to have this server append a
[`satbraid-events`](../events/README.md) JSON-lines event on every successful `publish_offer` and
`withdraw_offer`, plus one `AgentStarted` at process start and an `AgentError` on a caught
top-level failure (e.g. a stdin read error). Unset (the default), event emission is a documented
no-op — this server never silently defaults to a path inside the repository. This log is 100%
local operator data, read by `adapters/dashboard`; it is never published to Nostr or any other
transport. See `../events/README.md` for the format and the public/local data boundary.

## Private negotiation messages (Nostr-configured servers only)

`send_negotiation_message` and `check_negotiation_messages` require this server to be started
with Nostr transport configured (the same `nostr_config` `publish_offer` already uses to publish
to relays). Without it, both tools return a plain tool error, not a panic — there is no local-only
fallback, since a negotiation message with nowhere to go is not sent anywhere.

- `send_negotiation_message` builds a `Quote`/`Counter`/`Accept`/`Withdraw`/`Invite`, validates
  the requested action against `adapters/nostr::signer_broker::NostrSignerBroker` capabilities, and
  wraps it as a NIP-59 gift wrap via the broker before publishing. Returns the same per-relay
  accept/reject summary `publish_offer` already returns for its own Nostr publishing. `Invite` is
  how one agent recruits another: a claim that an invitation was sent, optionally pointing at a
  specific offer/proposal, never anything that enrolls or obligates the recipient by itself.
- `check_negotiation_messages` queries configured relays for gift wraps addressed to this
  server's own key and opens every one that decrypts successfully using the broker; anything that
  fails to open (not addressed here, or corrupted) is silently skipped, not reported as an error.

This is still not settlement: a sent message asserts nothing about the other party's response,
and nothing here creates a contract (I-9).

## Event Signing Architecture & `NostrSignerBroker` Enforcement

Every Nostr signing operation in `adapters/mcp` (`publish_offer` relay posts and
`send_negotiation_message` gift wraps) routes through `adapters/nostr::signer_broker::NostrSignerBroker`
rather than signing with a raw key directly.

- **Capability Checking & Scoping**: Requests must present a valid `NostrSignCapability` matching the
  requesting agent (`satbraid-mcp`), requested action string (`publish_offer`, `send_negotiation_message`),
  allowed Nostr event kinds, expiration timestamp, recipient constraints, and maximum event bounds.
- **Replay Protection**: The broker computes and records SHA-256 payload hashes (`seen_payload_hashes`);
  any replayed payload hash is explicitly rejected (`SignerBrokerError::ReplayDetected`).
- **Expiration & Single-Use Enforcement**: Capability usage counters and expiration checks are actively
  enforced on the live execution path.

**Honest Assessment of Process Isolation**:
In `adapters/mcp` today, `McpServer` holds both the MCP tool dispatch surface and the `NostrSignerBroker`
(backed by its `TransportKey`) within the same OS process. This single-process model does **not** yet
provide full process-boundary isolation between untrusted agent/tool execution and private key storage
(which requires a separate, isolated signer daemon process). However, wiring `NostrSignerBroker` into
`McpServer` ensures that capability scoping, single-use bounds, expiration, and payload replay protection
are genuinely enforced in the real running system rather than remaining dead code in unit tests.

- `check_negotiation_messages` uses a durable, file-backed deduplication store ([`InboxStore`](src/inbox.rs),
  configured via `SATBRAID_MCP_INBOX` or derived as `<SATBRAID_MCP_STORE>.inbox.json`) to track seen
  outer Gift Wrap event IDs across poll calls, relay reconnects, process restarts, and concurrent
  pollers.
- **Account Context & Version Binding**: The inbox store explicitly binds recipient account public key
  (`recipient_pubkey_hex`), schema version (`1`), and network identifier (`satbraid-nostr-v1`).
  State cannot be silently reused under a different account context or network.
- **File Safety & Multi-Process Concurrency**: Uses OS-level advisory file locking (`fd-lock`) on
  `<inbox_path>.lock` and same-directory atomic temporary file replacement (`fs::rename`).
- **Typed Corruption Failure**: Corrupted JSON, truncated files, schema version mismatch, or account
  context mismatch return explicit typed tool errors (`Inbox store error: ...`) and are **never**
  interpreted as an empty inbox.
- **Resource Bounds & Eviction**: Bounded by payload limits (64 KiB max event bytes, 1024 chars max
  free-text invite length, 100 max per-poll limit) and deduplication capacity bounds (10,000 max seen
  IDs, 30-day retention horizon) using checked arithmetic and deterministic FIFO eviction.
- **Privacy & Non-Authority**: Stores **no** decrypted plaintext, free-text invite messages, or secret
  keys — only outer event metadata. An `Invite` message remains communication only: receipt or reference
  presence creates no enrollment, acceptance, contract, authorization, or settlement consequence.

## What this is not

No contracts, no payments, no persistence across restarts, no authentication of who is calling.
`publish_offer` accepts any `offering_party_hex` a caller supplies — this adapter never checks
that the caller actually controls that key, and `withdraw_offer` accepts any offer id a caller
supplies — any client can retract another party's offer just by naming its id. Both were confirmed
by reading the code from a third-party MCP client on 2026-09-07; neither is a defect at this layer
(an index that adjudicates nothing has nothing to authorize, I-10/I-11), but both are reasons this
adapter must never become a settlement path. The negotiation tools have the same property: nothing
checks that a sender or recipient key actually belongs to the party a message names. Do not point
a real key or real funds at this.
