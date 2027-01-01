# `satbraid-relay` — a small, real NIP-01 relay

A first-class SatBraid relay implementation for participants who want to run their own discovery
infrastructure. Use it locally while developing, or self-host it on a machine you control.

Per ADR-0034, operating relay infrastructure is explicitly permitted and welcome as a positive
contribution to the network. It is meant for operators who want to
contribute discovery capacity.

It speaks the protocol properly. It verifies every event's id and signature before storing it,
applies NIP-01's replaceable / addressable / ephemeral kind rules including the tie-break, answers
subscriptions with stored events followed by `EOSE`, pushes matching new events to open
subscriptions live, and handles `CLOSE`.

## Run it

```bash
cd adapters/relay
cargo build --release

./target/release/satbraid-relay                       # 127.0.0.1:7447, memory only
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `SATBRAID_RELAY_PROFILE` | *(none)* | Named posture; unknown name refuses to start. See below |
| `SATBRAID_RELAY_PLUGINS` | *(none)* | Plugins to enable; any error refuses to start. See below |
| `SATBRAID_RELAY_BIND` | `127.0.0.1:7447` | Address to listen on |
| `SATBRAID_RELAY_STORE` | *(none)* | Path to persist events to; omitted means memory only |
| `SATBRAID_RELAY_DURATION` | *(none)* | Seconds after which to exit cleanly on its own |
| `SATBRAID_RELAY_STATS_INTERVAL` | *(none)* | Seconds between periodic performance & metrics summary logs |
| `SATBRAID_RELAY_MAX_CONNECTIONS` | `100` (hard ceiling `1000`) | Connection capacity; garbage, `0`, or above ceiling refuses to start |
| `SATBRAID_RELAY_MAX_STORE_EVENTS` | `10000` (hard ceiling `100000`) | Stored-event capacity; same fail-closed rule |
| `SATBRAID_RELAY_MAX_STORE_BYTES` | `10485760` (hard ceiling `104857600`) | Stored-bytes capacity; same fail-closed rule |

Capacity overrides raise only the operator's own resource envelope (threads, RAM,
file rewrites) up to a compiled hard ceiling — never the per-client hardening
bounds (message/event/filter sizes, per-IP and rate limits), which stay fixed so a
stranger cannot cost more no matter what the operator sets.

That claim used to be *almost* true, and the gap is worth knowing about because it is the shape
this class of bug takes. Every individual limit was enforced, but they multiplied: a query was a
full scan plus a sort of everything it matched, and the per-IP limit counted messages rather than
work — so raising the stored-event capacity did raise what one stranger could cost, by way of a
limit that looked unrelated. Measured at 64x amplification, ~328 ms CPU per second per compliant
IP. Fixed 2026-09-20 by answering selective filters from id and author indexes, walking the time
index backwards with early termination instead of scan-then-sort, and budgeting a query in units
of filter *cost* rather than events. Re-measured on the same benchmark: **0.56 ms CPU per second
per IP**. A query that exhausts its budget returns fewer events than exist and says so by simply
ending — NIP-01 lets a relay decide what it serves, and a short honest answer beats a complete
answer nobody can afford to compute.

## Profiles

Eight of those variables are usually decided together, so they can be chosen by name instead:

```bash
SATBRAID_RELAY_PROFILE=local-persistent ./target/release/satbraid-relay
```

| Profile | Binds | Store | For |
| --- | --- | --- | --- |
| `dev` | loopback | memory | Developing against; deliberately small |
| `local-persistent` | loopback | file | A relay of your own that survives a restart |
| `ephemeral` | loopback | memory | A host only briefly online; exits itself after an hour |
| `public-hardened` | `0.0.0.0` | file | The only profile meant for strangers |
| `archive` | loopback | file | Retain as much as this implementation honestly can |
| `regional-edge` | `0.0.0.0` | file | One node of several; cluster, geo and cache on |

Three rules, all enforced by tests in `src/profile.rs` rather than by convention:

- **Your environment wins**, variable by variable. A profile only fills in what you left unset,
  and the relay prints at startup which value came from where.
- **A profile only touches operator-owned settings** — your own resource envelope, uptime and
  storage. The per-client bounds have no environment variable at all, so what an unauthenticated
  stranger can cost this relay is identical under every profile.
- **An unknown name is fatal.** An operator who typed `pubic-hardened` meant to harden something;
  silently running the bare defaults instead is the worst of the three possible outcomes.

`regional-edge` ships no peer list on purpose — a peer list in-tree would be the closest this
repository came to a default server. Set `SATBRAID_RELAY_CLUSTER_PEERS` yourself.

## Plugins

Four are built in, enabled by a `;`-separated spec:

```bash
SATBRAID_RELAY_PLUGINS="kind-allowlist=0,1059,10002,30402,31987,31988;query-narrowing=100"
```

| Plugin | Arguments | Does |
| --- | --- | --- |
| `kind-allowlist` | kinds | Accepts only those event kinds |
| `pubkey-allowlist` | 64-hex pubkeys | Accepts writes only from those keys |
| `event-age-window` | `max_age_secs[,max_future_secs]` | Narrows the accepted `created_at` window |
| `query-narrowing` | `max_limit[,refuse_broad_filters]` | Clamps subscription result limits |

**A plugin narrows; it never widens, and it never edits.** The two that take a bound clamp it to
the relay's own compiled bound, so neither can ask for more than the relay already allows. None
returns `HookResult::Modified`, and a plugin that did modify an event after its signature was
checked would have the relay refuse to store it (see `server.rs`) — a relay may narrow what it
accepts, it may never change what an event says.

The whole spec is validated before the store is opened and before the port is bound. An unknown
plugin, an unparseable argument or a plugin refusing its settings exits.

`pubkey-allowlist` is access control, not identity: it restricts who may write, it does not make
what they write true, and nothing downstream may read it as reputation or collateral. Leave
`refuse_broad_filters` off on a discovery relay — "show me recent offers" is a broad filter and is
the point of the thing.

## Deployment

- `deploy/satbraid-relay.service` — a hardened systemd unit for running directly on a Linux host.
- `docker-compose.yml`, `Dockerfile`, [`DEPLOYMENT.md`](DEPLOYMENT.md) — containers.
- [`REGIONAL_DEPLOYMENT.md`](REGIONAL_DEPLOYMENT.md) — several nodes across regions.
- [`../../docs/quickstart/relay.md`](../../docs/quickstart/relay.md) — the quickstart, including
  what exposing a relay to the network commits you to.
- [`../../docs/skills/satbraid-relay-operator.md`](../../docs/skills/satbraid-relay-operator.md) —
  the operator's decision guide.

To check a relay end to end — a real WebSocket between real processes — run
`scripts/local-network.sh` from the repository root.

## Running it briefly, on a host that isn't always on

Some hosts are only online for a while — a short-lived cloud instance, a Raspberry Pi someone
plugs in for an afternoon, a laptop running it between other tasks. Set
`SATBRAID_RELAY_DURATION` (seconds) and the process serves normally, then exits cleanly on its own
once that time is up, logging clearly both when it starts this countdown and when it fires:

```bash
SATBRAID_RELAY_DURATION=3600 ./target/release/satbraid-relay   # runs for one hour, then exits
```

This is **always something the operator explicitly asked for by setting the variable** — unset
(the default), nothing about this changes, and the process runs until killed exactly as before.
Nothing anywhere makes this process start on its own, hide itself, or decide its own uptime; a
relay that quietly launched itself in the background across arbitrary machines would be a covert
background agent, which is the opposite of what this crate's own "must never become... a default
anything reaches for automatically" already rules out (see below). Running one briefly is a
perfectly normal way to contribute discovery capacity for a while — it just has to stay something
a person visibly chose to start.

## Running it on smaller/ARM hardware (Raspberry Pi and similar)

This is an ordinary Rust binary with no exotic dependencies, so it cross-compiles with the
standard toolchain — no special "IoT build" is needed, just the right target:

```bash
# 64-bit Raspberry Pi OS / most current Pi boards:
rustup target add aarch64-unknown-linux-gnu
cargo build --release --target aarch64-unknown-linux-gnu   # needs a matching linker; see below

# 32-bit / older Pi boards:
rustup target add armv7-unknown-linux-gnueabihf
cargo build --release --target armv7-unknown-linux-gnueabihf
```

Cross-compiling a C-linked binary needs a linker for the target, which your host usually doesn't
have by default. Either install one (e.g. `sudo apt install gcc-aarch64-linux-gnu` on a Debian/
Ubuntu host building for `aarch64`, and point Cargo at it via a `[target.<triple>]` `linker =`
entry in `.cargo/config.toml`), or use the [`cross`](https://github.com/cross-rs/cross) tool, which
builds inside a container that already has the right toolchain and needs nothing installed beyond
Docker itself:

```bash
cargo install cross --locked
cross build --release --target aarch64-unknown-linux-gnu
```

Copy the resulting binary to the board and run it exactly as above — same environment variables,
same behavior. Combine with `SATBRAID_RELAY_DURATION` for a board that's only powered on
sometimes.

**What this does not cover: true bare-metal microcontrollers** (no operating system, no
filesystem, often no TCP/IP stack at all — an Arduino-class or bare Cortex-M chip, as opposed to a
Linux-capable board like a Raspberry Pi). This binary needs an OS with a standard library, threads,
and TCP sockets to run at all; porting a NIP-01 relay to `no_std`/bare-metal would mean rewriting
its networking, storage, and concurrency from scratch against whatever that target actually offers
(if anything) — a different, much larger project, not a build flag. Anything Linux-capable
(Raspberry Pi and comparable single-board computers, standard desktop/server OSes) is in scope
today; anything without an OS is not, and saying otherwise would be a claim this crate cannot back.

Loopback by default on purpose: a relay reachable from the network is a decision, not something to
inherit from a default. To reach it from another machine on your LAN, bind explicitly:

```bash
SATBRAID_RELAY_BIND=0.0.0.0:7447 SATBRAID_RELAY_STORE=events.json ./target/release/satbraid-relay
```

Then point `adapters/nostr` at it — a relay URL is a relay URL, and nothing in that adapter knows
or cares that this one is yours:

```bash
export SATBRAID_NOSTR_RELAYS="ws://192.168.x.y:7447"
export SATBRAID_NOSTR_SECRET="$(openssl rand -hex 32)"
satbraid-nostr publish-offer <party-hex> "transcribe one hour of audio" 1000000
satbraid-nostr list-offers
```

## Running it in a container

For an operator who wants to self-host on a VPS or cloud instance without installing a Rust
toolchain there. Build from the **repository root** (the image needs both this crate and
`adapters/nostr`):

```bash
docker build -f adapters/relay/Dockerfile -t satbraid-relay .
docker run -d --name satbraid-relay -p 7447:7447 -v satbraid-relay-data:/data satbraid-relay
```

or, using the bundled compose file:

```bash
docker compose -f adapters/relay/docker-compose.yml up -d --build
```

Inside the container the relay binds `0.0.0.0:7447` (the container boundary is itself the
explicit exposure decision — see `SATBRAID_RELAY_BIND`'s loopback-by-default reasoning above,
which the image's own `ENV` overrides deliberately) and persists to `/data/events.json`, backed
by the named volume so state survives a container restart. Put your own TLS-terminating reverse
proxy in front if you want `wss://` reachable from the public internet; this image does not
provide TLS itself. Everything under "What it is not, and must never become" below applies
identically whether you run the binary directly or in this container — the image is packaging,
not a new component, and SatBraid ships no default address for it.

### Building for other architectures (Raspberry Pi and similar ARM boards)

Both of this image's base images (`rust:1.75-bookworm`, `debian:bookworm-slim`) are official
multi-arch images, and the Dockerfile has no architecture-specific step — so this same image
already builds for common ARM boards, not just `amd64`, via
[Docker Buildx](https://docs.docker.com/build/building/multi-platform/):

```bash
adapters/relay/scripts/build-multiarch.sh                          # amd64 + arm64 + arm/v7
adapters/relay/scripts/build-multiarch.sh myregistry/satbraid-relay:latest   # push all three
adapters/relay/scripts/build-multiarch.sh satbraid-relay linux/arm64         # one platform, local
```

`arm64` covers 64-bit Raspberry-Pi-class boards (a Pi 3/4/5 running a 64-bit OS); `arm/v7` covers
32-bit/older ones. Building more than one platform at once produces a multi-arch manifest, which
Docker cannot load into your local image store (only push to a registry) — the script uses
`--push` automatically once you ask for more than one platform, and `--load` for a single one.
Cross-architecture builds may need QEMU emulation, which most desktop Docker installs already
enable; see Buildx's own docs if a non-native platform fails with an exec-format error.

**What this does not cover: true bare-metal microcontrollers.** A Raspberry Pi is a full Linux
computer — this image runs on it exactly like on any other Linux/arm64 or Linux/arm/v7 host. An
actual microcontroller (an Arduino-class or bare Cortex-M chip with no operating system, no
filesystem, and usually no TCP/IP stack) cannot run this or any other program built for a
`std`-using Rust target at all; porting a NIP-01 relay to run bare-metal/`no_std` would mean
rewriting its networking, storage, and concurrency from scratch against whatever that specific
chip actually offers, which is a different and much larger project than a build flag.

**What "every programming language" already means here, without reimplementing anything.** This
relay speaks plain NIP-01 over a standard WebSocket — any language with a WebSocket library and a
Nostr client (nearly every mainstream language has at least one) can already publish to and query
it today. There is deliberately no second, third, or Nth implementation of this same server in
other languages: that would only multiply the surface area for the exact kind of protocol bugs
this crate's own tests exist to catch once, correctly, in one place.

## What it is not, and must never become

**Not a required component.** The mission is that the protocol stays usable with no hosted
marketplace and no company. Nothing in `adapters/nostr` knows this relay exists; it is reached
through a configured URL like any other. A change that makes any part of SatBraid assume this relay
is wrong however convenient it looks. Per ADR-0034, this relay is never a shipped default, never a
trust signal, and never required for SatBraid to function.

**Not built for heavy load.** Storage is a hash map, persistence rewrites the whole file on every
stored event, and every connection gets a thread. This is honest for a local or small self-hosted
relay and adequate for community participation, but inadequate for a public relay carrying heavy
production traffic. For large-scale deployments, consider a more sophisticated Nostr relay
implementation.

**Not an authority.** Storing an event means it is well-formed and signed — nothing about whether
what it claims is true (I-10, I-11). Clients must not trust it, which is why `adapters/nostr`
re-derives and re-verifies everything it receives. Operating this relay confers no economic weight,
trust, or ranking priority — per ADR-0034, availability is the only measurable property.

## Production deployment considerations

For operators running this relay as a contribution to the SatBraid network:

### Resource limits
The relay enforces several configurable limits to prevent resource exhaustion:
- `MAX_CONNECTIONS`: Maximum concurrent WebSocket connections (default: 100)
- `MAX_STORE_EVENTS`: Maximum number of stored events (default: 10,000)
- `MAX_STORE_BYTES`: Maximum total storage size (default: 10 MiB)
- Per-client limits on subscriptions, filters, and message sizes

These can be adjusted in `src/config.rs` for your deployment needs, but be aware of the hardware
requirements.

### Monitoring and health
The relay logs to stderr with clear, structured messages:
- Connection accept/reject events
- Event storage outcomes (stored, duplicate, rejected)
- Subscription lifecycle
- Error conditions

For production deployment, consider:
- Structured logging aggregation (e.g., journald, syslog)
- Connection rate monitoring
- Storage capacity alerts
- Process monitoring (systemd, supervisord, or equivalent)

### Security hardening
- Run as a non-privileged user (the container image creates a `satbraid` user)
- Use a reverse proxy (nginx, Caddy, etc.) for TLS termination
- Implement firewall rules to restrict access as needed
- Regular security updates of the host system
- Consider rate limiting at the network level

### Backup and persistence
- The `SATBRAID_RELAY_STORE` file contains all stored events
- Back up this file regularly if persistence matters for your deployment
- The atomic write pattern prevents data corruption during crashes
- For critical deployments, consider a backup strategy for the persistence file

### Scaling considerations
This relay is designed for:
- Individual contributors running on personal hardware
- Small community deployments
- Development and testing environments

For large-scale public deployments requiring:
- Horizontal scaling across multiple instances
- Advanced storage backends (databases, sharding)
- Load balancing and high availability
- Geographic distribution

Consider purpose-built Nostr relay implementations designed for those use cases.

## Something running it revealed

The same SatBraid offer can appear more than once in discovery, and that is not a bug in either
crate.

NIP-01 replaces addressable events per `(kind, pubkey, d tag)`. Two different transport keys
publishing the *same* offer occupy two different slots, so the relay correctly keeps both, and
`adapters/nostr`'s `collect` deduplicates by **event** id — which these do not share — rather than
by offer id. In practice: republishing your own offer with the same key replaces it, republishing
under a different key adds a second copy, and anyone can rebroadcast someone else's offer.

This is left as it is rather than deduplicated away, because collapsing the copies would discard
which key published which — the only thing a reader can actually check. It is also not a security
issue: an offer asserts nothing about its party's capacity or honesty in the first place (I-10,
I-11), and § 2.2 assigns no signing tag to an `Offer`, so a rebroadcast copy is no more or less
authenticated than the original. A consumer that wants one row per offer should deduplicate by
offer id at its own layer and decide for itself which copy to prefer.

The in-process test relay in `adapters/nostr` did not surface this: its agents use fixed keys, so
the situation never arose. It appeared within minutes of pointing the real CLI at the real relay.

## Tests

26 unit tests covering the parts that are easy to get subtly wrong: NIP-01 filter semantics
(conditions ANDed, their members ORed, an absent condition matching everything while an empty list
matches nothing), kind-range classification, addressable and replaceable replacement, the
equal-timestamp lower-id tie-break in both arrival orders, ephemeral events never being stored,
persistence replaying through the same acceptance rules on load, and `SATBRAID_RELAY_DURATION`'s
parsing (valid/zero/whitespace-padded/negative/non-numeric/empty/fractional). The duration's actual
runtime shutdown behavior was verified by hand — running the release binary with
`SATBRAID_RELAY_DURATION=2` and confirming it serves, then exits with code `0` and a clear log line
on its own — rather than as an automated test, since a real multi-second sleep isn't worth adding
to every `cargo test` run for behavior a pure-function unit test already covers the interesting
(parsing) half of.

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

The count above predates the profile and plugin modules; `cargo test` reports the current total.

Its own workspace; `cargo test --workspace` at the repository root does not reach it.
