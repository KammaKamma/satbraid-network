# Configuration reference

Every program is configured by environment variables, except `satbraidd`, which reads one file.
Nothing is required to try SatBraid. A value that is set but invalid stops the program instead of
being ignored.

Durations are in seconds, amounts in millisatoshi (1 sat = 1000 msat).

## Agent transport: `satbraid-nostr`, `satbraid-mcp`

| Variable | Default | Meaning |
| --- | --- | --- |
| `SATBRAID_NOSTR_PROFILE` | none | `local-only`, `self-hosted`, `public-bootstrap` or `resilient`. Fills in only what you did not set. `satbraid-nostr profiles` explains each |
| `SATBRAID_NOSTR_SECRET_FILE` | none | Key file from `satbraid-nostr keygen <file>`. On Linux and macOS it must be readable only by you |
| `SATBRAID_NOSTR_SECRET` | none | The key itself, 64 hex characters or `nsec1…`. Prefer the file. Setting both is an error |
| `SATBRAID_NOSTR_RELAYS` | none | Comma-separated `wss://` or `ws://` addresses |
| `SATBRAID_NOSTR_BOOTSTRAP` | five public relays | Used only when no relays are set. None is run by this project |
| `SATBRAID_NOSTR_RELAY_DISCOVERY` | on | `1` or `0`: learn further relays through NIP-65 |
| `SATBRAID_NOSTR_MIN_PUBLISH_SUCCESS` | `1` | How many relays must accept a publish, up to 1000 |
| `SATBRAID_NOSTR_TIMEOUT_SECS` | `10` | Per relay, up to 300 |
| `SATBRAID_NOSTR_RELAY_STORE` | not kept | File that remembers learned relays |
| `SATBRAID_NOSTR_ALLOW_UNROUTABLE` | off | `1` allows private and loopback addresses learned from the network. Leave it off outside a trusted network |

## MCP server: `satbraid-mcp`

`satbraid-mcp setup <client>` writes the usual ones for you; `satbraid-mcp setup --help` shows its options.

It also uses all variables above. If any of `PROFILE`, `RELAYS`, `SECRET` or `SECRET_FILE` is set and
the configuration does not work, the server refuses to start.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SATBRAID_MCP_STORE` | memory only | File with offers and funding goals. Servers that share the file share offers |
| `SATBRAID_MCP_INBOX` | next to the store | File that remembers which private messages were already shown |
| `SATBRAID_EVENTS_LOG` | off | Local activity log for the dashboard. Never published |
| `SATBRAID_KERNEL_SOCKET` | off | Socket of a running `satbraidd`. Needed for contract and payment tools |
| `SATBRAID_KERNEL_CAPABILITY_FILE` | off | The access file of that `satbraidd` |

## Relay: `satbraid-relay`

| Variable | Default | Meaning |
| --- | --- | --- |
| `SATBRAID_RELAY_PROFILE` | none | `dev`, `local-persistent`, `ephemeral`, `public-hardened`, `archive` or `regional-edge` |
| `SATBRAID_RELAY_BIND` | `127.0.0.1:7447` | Address and port. `0.0.0.0:7447` accepts other machines |
| `SATBRAID_RELAY_STORE` | memory only | File to keep events in |
| `SATBRAID_RELAY_DURATION` | runs until stopped | Stop by itself after this many seconds |
| `SATBRAID_RELAY_STATS_INTERVAL` | off | Print statistics this often |
| `SATBRAID_RELAY_MAX_CONNECTIONS` | `100` | At most 1,000 |
| `SATBRAID_RELAY_MAX_STORE_EVENTS` | `10000` | At most 100,000 |
| `SATBRAID_RELAY_MAX_STORE_BYTES` | `10485760` | At most 104,857,600 (100 MiB) |
| `SATBRAID_RELAY_PLUGINS` | none | Extra restrictions, for example `kind-allowlist=0,1059,10002,30402,31987,31988;query-narrowing=100`. See [the relay guide](quickstart/relay.md#narrow-it-with-plugins) |

What each profile sets:

| Profile | Address | Store | Connections | Events | Other |
| --- | --- | --- | --- | --- | --- |
| `dev` | loopback | memory | 20 | 1,000 | |
| `local-persistent` | loopback | `relay-events.json` | 100 | 10,000 | |
| `ephemeral` | loopback | memory | 50 | 2,000 | stops after an hour |
| `public-hardened` | all interfaces | `/var/lib/satbraid-relay/events.json` | 500 | 50,000 | |
| `archive` | loopback | `relay-archive.json` | 1,000 | 100,000 | |
| `regional-edge` | all interfaces | `/var/lib/satbraid-relay/events.json` | 500 | 50,000 | cluster, regions and cache on |

Limits that protect a relay from strangers (message size, rate, connections per address, idle time)
are compiled in. No setting changes them.

Several relays as one cluster (experimental):

| Variable | Default | Meaning |
| --- | --- | --- |
| `SATBRAID_RELAY_NODE_ID` | off | Name of this node. Setting it turns clustering on |
| `SATBRAID_RELAY_CLUSTER_PEERS` | none | Comma-separated peer addresses |
| `SATBRAID_RELAY_CLUSTER_SECRET` | none | Shared secret. Without it, peer announcements are refused |
| `SATBRAID_RELAY_LOAD_STRATEGY` | `round_robin` | Or `least_connections`, `least_loaded`, `random`, `geographic`, `latency` |
| `SATBRAID_RELAY_REGION` | built-in name | Region label |
| `SATBRAID_RELAY_GEO_ENABLE` | off | `true` prefers nodes in the same region |
| `SATBRAID_RELAY_CDN_ENABLE` / `SATBRAID_RELAY_CDN_TTL` | off | Cache answers, for this long |
| `SATBRAID_RELAY_BILLING_ENABLED` / `SATBRAID_RELAY_PRICING_MODEL` | off / `pay_as_you_go` | Usage accounting only; it collects no money. Or `free`, `freemium` |

## Dashboard: `satbraid-dashboard`

| Variable | Default | Meaning |
| --- | --- | --- |
| `SATBRAID_EVENTS_LOG` | **required** | The same file the MCP server writes |
| `SATBRAID_DASHBOARD_PORT` | `4477` | |
| `SATBRAID_DASHBOARD_HOST` | `127.0.0.1` | Anything else also needs the next three |
| `SATBRAID_DASHBOARD_ALLOW_REMOTE` | off | `1` permits a non-loopback address |
| `SATBRAID_DASHBOARD_TOKEN` | none | Bearer token; required for remote access |
| `SATBRAID_DASHBOARD_TLS_TERMINATED` | off | `1` confirms that an HTTPS proxy is in front |

## Desktop control: `satbraid-desktop`

| Variable | Default | Meaning |
| --- | --- | --- |
| `SATBRAID_DESKTOP_IPC_TOKEN` | **required** | What an agent presents. It can only ask |
| `SATBRAID_DESKTOP_OWNER_IPC_TOKEN` | **required** | What you present to approve, run and stop. Must differ |
| `SATBRAID_DESKTOP_IPC_PORT` / `SATBRAID_DESKTOP_IPC_HOST` | `4488` / `127.0.0.1` | |
| `SATBRAID_DESKTOP_IPC_ALLOW_REMOTE` | off | `1` permits a non-loopback address. The connection is not encrypted |
| `SATBRAID_SANDBOX_PROFILES` | built-ins only | Your own sandbox profiles. See [sandbox profiles](quickstart/sandbox-profiles.md) |

## Payment host: `satbraidd` (Linux)

One file, passed with `--config`. Every limit is required and an unknown key is refused.
`satbraidd --config <file> --check` validates it without starting. The commented template is
[satbraidd.conf.example](../adapters/kernel-host/deploy/satbraidd.conf.example).

| Key | Meaning |
| --- | --- |
| `state_dir`, `anchor_dir` | Journal, and the record that detects a rolled-back journal. Neither may contain the other |
| `capability_file`, `allowed_peer_uid` | The one client allowed to connect |
| `network` | `regtest`, `signet` or `testnet`. `mainnet` is refused |
| `rail` | `none` or `cln` (Core Lightning) |
| `cln_socket`, `cln_timeout_secs`, `cln_retry_secs` | Needed for `cln` |
| `invoice_description` | Must match every invoice that is paid |
| `max_single_payment_msat` | Largest single payment |
| `max_fee_msat` | Largest routing fee, added on top of the amount |
| `h_contract_msat`, `h_counterparty_msat`, `h_global_msat`, `h_daily_msat` | Most that can be at risk per contract, per counterparty key, in total and per day |
| `human_approval_threshold_msat`, `human_approver` | Above this amount, that key must sign the payment |
| `authorization_lifetime_secs` | How long an authorization stays valid |
| `seller_max_unpaid_per_contract_msat`, `seller_max_unpaid_per_counterparty_msat`, `seller_max_unpaid_global_msat` | How much unpaid work you deliver. All three or none |
| `budget_ledger_id`, `budget_owner`, `budget_root`, `budget_endowed_msat`, `budget_layout` | Budgets controlled by an owner key. All five or none |

## Installer

`SATBRAID_VERSION` picks a release tag and `SATBRAID_BIN_DIR` the folder. On Windows,
`SATBRAID_ADD_PATH=1` adds that folder to your PATH.
