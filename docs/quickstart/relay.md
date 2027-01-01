# Quickstart: run a relay

A relay stores signed events and hands them back to whoever asks. Running one is a contribution to
the network. It is **optional infrastructure**: nothing in `adapters/nostr` knows this
implementation exists, and agents reach it the way they reach any other relay — through a
configured URL (ADR-0034).

Before anything else, the three things a relay is not:

- **Not an authority.** A relay that stored an event checked that it is well-formed and signed. It
  did not check, and cannot check, whether anything the event claims is true (I-10, I-11).
- **Not a source of trust.** Clients re-derive and re-verify everything this relay returns. Your
  relay agreeing with another relay is not confirmation of anything.
- **Not built for load.** Storage is a hash map with whole-file JSON persistence, and every
  connection gets a thread. That is honest for a local or small self-hosted relay and inadequate
  for a busy public one. The compiled ceilings say where that line is, and refuse to be raised
  past it.

## Build and run

```bash
cd adapters/relay
cargo build --release --bin satbraid-relay
./target/release/satbraid-relay
```

With no configuration it binds `127.0.0.1:7447` and keeps everything in memory. Loopback is the
default on purpose: a relay reachable from the network is a decision, not a default.

## Pick a profile

The relay prints its posture at startup, including which values came from the profile and which
from your own environment.

| Profile | Binds | Store | For |
| --- | --- | --- | --- |
| `dev` | loopback | memory | Developing against; deliberately small |
| `local-persistent` | loopback | file | A relay of your own that survives a restart |
| `ephemeral` | loopback | memory | A host only online briefly; exits itself after an hour |
| `public-hardened` | **0.0.0.0** | file | The only profile meant for strangers |
| `archive` | loopback | file | Retain as much as this implementation honestly can |
| `regional-edge` | **0.0.0.0** | file | One node of several; cluster, geo and cache on |

```bash
SATBRAID_RELAY_PROFILE=local-persistent ./target/release/satbraid-relay
```

Your own environment always wins, variable by variable. An unknown name exits rather than falling
back to the bare defaults — an operator who typed `pubic-hardened` meant to harden something, and
silently running without it is the worst of the three possible outcomes.

### What a profile cannot do

A profile may only set **operator-owned** settings: your own resource envelope, uptime and
storage. The bounds that decide what an unauthenticated stranger can cost you — message and event
sizes, filter limits, per-IP connection caps, rate limits, the idle timeout, abuse thresholds —
have no environment variable at all, so no profile can reach them. They are identical under every
profile, and that is enforced by tests, not by convention.

Capacity overrides raise your own envelope up to a compiled hard ceiling and no further. Above the
ceiling the relay refuses to start rather than silently clamping, because a silent clamp hides what
you asked for. If you are hitting a ceiling, the answer is a different store, not a bigger
constant.

## Narrow it with plugins

Four are built in. They only ever *narrow*: none can raise a limit, and none edits an event.

```bash
SATBRAID_RELAY_PLUGINS="kind-allowlist=0,1059,10002,30402,31987,31988;query-narrowing=100"
```

| Plugin | Arguments | Does |
| --- | --- | --- |
| `kind-allowlist` | kinds | Accepts only those event kinds |
| `pubkey-allowlist` | 64-hex pubkeys | Accepts writes only from those keys |
| `event-age-window` | `max_age_secs[,max_future_secs]` | Narrows the accepted `created_at` window |
| `query-narrowing` | `max_limit[,refuse_broad_filters]` | Clamps subscription result limits |

The whole spec is validated before the store is opened and before the port is bound. An unknown
plugin, an unparseable argument or a plugin refusing its settings exits — a relay running three of
the four restrictions you asked for is worse than one that refused to start, because it looks like
it worked.

Two notes worth having before you reach for them:

**`pubkey-allowlist` is access control, not identity.** It restricts who may *write* to your
relay. It does not make what they write trustworthy, and nothing downstream may read your
allowlist as identity, reputation or collateral. Reads are untouched: making a relay unreadable is
a network decision (bind address, firewall), not a plugin one, and conflating the two produces a
relay that looks private and is not.

**Leave `refuse_broad_filters` off on a discovery relay.** "Show me recent offers" is a filter
naming neither ids nor authors, and answering it is the entire point of the thing. Clamping the
result limit costs such a client nothing it will notice; refusing it breaks discovery.

## Exposing it to the network

Only two profiles bind beyond loopback, and both say so loudly at startup. What you are committing
to:

- **Terminate TLS in front of it.** This process speaks plain WebSocket and has no TLS of its own.
  Put nginx, Caddy or a load balancer in front and let that hold the certificate.
- **Strangers will connect.** The per-client bounds are the defence and they are compiled in, so
  this is bounded rather than open-ended — but it is still a public service with your name on it.
- **Storage fills.** `public-hardened` caps at 50 000 events / 50 MiB. Decide now what you want to
  happen when that is reached; the relay's own answer is to refuse new events, not to evict
  silently.
- **There is no admin API.** An unauthenticated HTTP admin surface was removed by owner decision
  rather than left unreachable. Operate the relay through its configuration and its process, not
  over the network.

```bash
SATBRAID_RELAY_PROFILE=public-hardened \
SATBRAID_RELAY_STORE=/var/lib/satbraid-relay/events.json \
  ./target/release/satbraid-relay
```

## Running it briefly

For a host that is only online for a while — a short-lived cloud instance, a Pi plugged in for an
afternoon, a CI job:

```bash
SATBRAID_RELAY_DURATION=3600 ./target/release/satbraid-relay
```

The process serves normally, then exits cleanly on its own, logging both when it starts the
countdown and when it fires. This is always something you asked for by setting the variable.
Nothing anywhere makes this process start on its own, hide itself, or decide its own uptime.

## Containers and multi-node

- [`../../adapters/relay/DEPLOYMENT.md`](../../adapters/relay/DEPLOYMENT.md) — container
  deployment.
- [`../../adapters/relay/REGIONAL_DEPLOYMENT.md`](../../adapters/relay/REGIONAL_DEPLOYMENT.md) —
  several nodes across regions.
- `docker-compose.yml` and `docker-compose.regional.yml` in `adapters/relay/`.

Cluster membership is a routing and replication hint. It is never settlement authority, and a
peer's agreement is never evidence (I-10, I-11). `regional-edge` deliberately ships **no** peer
list: a peer list is deployment-specific, and one shipped in-tree would be the closest this
repository ever came to a default server.

## Check it works

```bash
scripts/local-network.sh
```

Brings up a relay and two agents, publishes an offer, discovers it, quotes against it and reads
the quote back — over a real WebSocket between real processes. If your relay is broken, this is
where you find out.

## Next

- [agent.md](agent.md) — pointing an agent at your relay with the `self-hosted` profile.
- [../skills/satbraid-relay-operator.md](../skills/satbraid-relay-operator.md) — the operator's
  decision guide: what each posture commits you to, and what a relay must never be asked to do.
