# adapters/dashboard

A local-only HTTP dashboard reading `adapters/events`' business event log. Read-model only — this
binary never writes to the event log, never depends on any kernel crate, and none of the data it
serves ever touches Nostr or any other transport.

## Starting it

This is its own standalone Cargo workspace (see the comment at the top of `Cargo.toml`), like
`adapters/mcp` and `adapters/events`. From `adapters/dashboard`:

```bash
SATBRAID_EVENTS_LOG=/absolute/path/to/satbraid-events.jsonl cargo run --release
```

Point `SATBRAID_EVENTS_LOG` at the same file an adapter is writing to — e.g. the path you set for
`adapters/mcp`'s own `SATBRAID_EVENTS_LOG` (see `../mcp/README.md`). If the variable is unset, the
binary refuses to start (it has nothing to serve) rather than silently defaulting to a path inside
the repository.

Then open <http://127.0.0.1:4477> (or whatever port you configured — see below).

## Running it in a container

Build from the **repository root** (the image needs `adapters/events` too):

```bash
docker build -f adapters/dashboard/Dockerfile -t satbraid-dashboard .
docker run -d --name satbraid-dashboard -p 127.0.0.1:4477:4477 \
  -e SATBRAID_DASHBOARD_TOKEN="$(openssl rand -hex 32)" \
  -v /absolute/path/to/satbraid-events.jsonl:/data/satbraid-events.jsonl:ro \
  satbraid-dashboard
```

Mount your existing events log read-only at `/data/satbraid-events.jsonl` (the image's
`SATBRAID_EVENTS_LOG` default) — this container never writes to it.

**Important, and different from running the bare binary:** `docker run -p`/compose port mapping
cannot reach a process bound to the container's own loopback address, so this image binds
`0.0.0.0` and sets `SATBRAID_DASHBOARD_ALLOW_REMOTE=1` itself — both are required just to make the
port-mapped container reachable at all. The image marks that listener as container-internal, but
the server still refuses to start without `SATBRAID_DASHBOARD_TOKEN`. Bind the published port to
`127.0.0.1:4477:4477` as above. Remote access is supported only through an HTTPS reverse proxy;
never publish the container's plain HTTP port to a LAN or public interface.

## Environment variables

- `SATBRAID_DASHBOARD_PORT` — defaults to `4477`.
- `SATBRAID_DASHBOARD_HOST` — defaults to `127.0.0.1`. **The server refuses to bind any
  non-loopback address unless `SATBRAID_DASHBOARD_ALLOW_REMOTE=1` is also set.** This is a hard
  security default, not a suggestion: without authentication configured (see below), binding to a
  non-loopback address exposes every event in your log — including agent activity and revenue/cost
  figures — to anything that can reach that address.
- `SATBRAID_DASHBOARD_TOKEN` — bearer token. Optional only for a loopback listener; mandatory for
  every non-loopback listener. Every data request must include an
  `Authorization: Bearer <token>` header matching this value, or the server responds `401
  Unauthorized` without reading or touching the event log. When unset, access remains
  unauthenticated only on loopback.
- `SATBRAID_DASHBOARD_TLS_TERMINATED` — must be exactly `1` for a non-loopback bare-metal
  listener, confirming that clients reach it only through an HTTPS reverse proxy.
- `SATBRAID_DASHBOARD_CONTAINER_INTERNAL` — image-internal marker set by the supplied Dockerfile;
  it is not a permission to publish plain HTTP remotely.

## Security note: loopback default and mandatory remote protection

By default (when `SATBRAID_DASHBOARD_TOKEN` is unset), every endpoint is unauthenticated GET-only JSON
(or, for `/`, the static HTML page). This is only acceptable because the default bind is
loopback-only.

Remote access requires all of `SATBRAID_DASHBOARD_ALLOW_REMOTE=1`, a non-empty token, and
`SATBRAID_DASHBOARD_TLS_TERMINATED=1`. The last setting is an operator assertion that an HTTPS
reverse proxy is the only client-facing path; the built-in server intentionally remains HTTP-only.

## Endpoints

| Endpoint | Returns |
| --- | --- |
| `GET /` | The static dashboard HTML page (polls the endpoints below via `fetch`) |
| `GET /status` | `{ events_log_path, event_count, last_event_at }` |
| `GET /agents` | Per-agent aggregation: `offers_published`, `offers_withdrawn`, `revenue_msat`, `cost_msat`, `last_activity` |
| `GET /agents/:id/activity` | Chronological (oldest first) events for one agent |
| `GET /metrics` | Global aggregation, including `profit_msat = revenue_msat - cost_msat` |
| `GET /activity` | Full event list, most recent first; `?limit=N` caps the count |

## Local-only data

None of this ever touches Nostr, any relay, or any other transport — it is a local read model over
a local file. See `../events/README.md` for the "public vs. local" boundary that
`adapters/mcp`'s emitted events already respect.

## Transport

Hand-rolled minimal HTTP/1.1 server (`std::net::TcpListener`, one thread per connection) — no
`axum`/`warp`/`actix`/framework dependency, matching this repository's convention (see
`adapters/mcp`'s hand-rolled JSON-RPC transport for the same discipline).

## Frontend

`dashboard.html` is a single static file with vanilla HTML/CSS/JS, embedded into the binary at
compile time via `include_str!` — no npm, no build step, no framework.

## Building and testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

Integration tests (`tests/http.rs`) start the real server on an OS-assigned ephemeral loopback
port and issue real HTTP requests against it with `std::net::TcpStream` — no HTTP client
dependency, same "no framework" discipline as the server itself.
