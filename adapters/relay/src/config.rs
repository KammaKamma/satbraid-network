//! Resource limits and configuration constants for `satbraid-relay`.
//!
//! Today the relay must not permit a single client to grow memory/disk/work without explicit
//! bounds. All bounds use explicit named constants and typed errors.

/// Maximum allowed WebSocket message size in bytes (128 KiB).
pub const MAX_MESSAGE_BYTES: usize = 128 * 1024;

/// Maximum allowed JSON serialized event size in bytes (64 KiB).
pub const MAX_EVENT_BYTES: usize = 64 * 1024;

/// Maximum number of tags allowed per event.
pub const MAX_EVENT_TAGS: usize = 100;

/// Maximum number of values allowed per tag array.
pub const MAX_TAG_VALUES: usize = 20;

/// Maximum length of string fields (e.g. tag value strings, pubkeys, ids) in characters/bytes.
pub const MAX_STRING_LEN: usize = 1024;

/// Maximum length of event content field in bytes (32 KiB).
pub const MAX_CONTENT_LEN: usize = 32 * 1024;

/// Maximum length of a subscription ID string in characters.
pub const MAX_SUB_ID_LEN: usize = 64;

/// Maximum concurrent active subscriptions allowed per client connection.
pub const MAX_SUBS_PER_CONN: usize = 20;

/// Maximum number of filter objects per `REQ` message.
pub const MAX_FILTERS_PER_REQ: usize = 10;

/// Maximum number of IDs in a filter `ids` array.
pub const MAX_FILTER_IDS: usize = 100;

/// Maximum number of pubkeys in a filter `authors` array.
pub const MAX_FILTER_AUTHORS: usize = 100;

/// Maximum number of kind numbers in a filter `kinds` array.
pub const MAX_FILTER_KINDS: usize = 20;

/// Maximum number of `#x` tag conditions in a filter.
pub const MAX_FILTER_TAG_CONDITIONS: usize = 10;

/// Maximum number of values in a filter `#x` tag values array.
pub const MAX_FILTER_TAG_VALUES: usize = 100;

/// Default limit on query results when a client omits the `limit` field.
pub const DEFAULT_QUERY_LIMIT: usize = 100;

/// Maximum allowed query result limit even if a client requests more.
pub const MAX_QUERY_LIMIT: usize = 500;

/// Maximum number of stored events in memory/disk.
///
/// The most *work* one REQ may cost, in values compared, before the relay stops looking and
/// answers with what it found.
///
/// Budgeting in events would not have fixed anything: the measured worst case was not "examines
/// many events", it was "examines every event at a thousand times the per-event cost of a normal
/// query, for the same one-message rate-limit charge". A budget denominated in
/// `Filter::match_cost` scales the right way round — a cheap filter gets full coverage of a store
/// far larger than the default capacity, while a filter carrying a hundred ids, a hundred authors
/// and ten tag conditions is cut off after a few hundred events.
pub const MAX_QUERY_WORK: usize = 2_000_000;

/// The most stored events one REQ may examine, across all its filters, before the relay stops
/// looking and answers with what it found.
///
/// This is the bound that makes the per-IP *message* rate limit a bound on *work*. Without it the
/// limits in this file multiply: a few-hundred-byte REQ whose filters match nothing was measured
/// at 64x amplification (~328 ms CPU per second from one rate-limit-compliant IP), because the
/// worst case — matching nothing — had to look at everything.
///
/// Answering with fewer events than exist is explicitly allowed by NIP-01 (a relay decides what it
/// serves), and it is the honest failure: the relay says what it found and sends EOSE, rather than
/// pretending the result is complete or dropping the connection. Set well above any legitimate
/// query against the default capacity, so ordinary use never reaches it.
pub const MAX_QUERY_SCAN: usize = 20_000;

/// Default capacity. Raisable per operator via `ENV_MAX_STORE_EVENTS`, but never
/// above `HARD_MAX_STORE_EVENTS`.
pub const MAX_STORE_EVENTS: usize = 10_000;

/// Maximum total size of stored events in bytes (10 MiB).
///
/// Default capacity. Raisable per operator via `ENV_MAX_STORE_BYTES`, but never
/// above `HARD_MAX_STORE_BYTES`.
pub const MAX_STORE_BYTES: usize = 10 * 1024 * 1024;

/// Maximum number of concurrent WebSocket connections.
///
/// Default capacity. Raisable per operator via `ENV_MAX_CONNECTIONS`, but never
/// above `HARD_MAX_CONNECTIONS`.
pub const MAX_CONNECTIONS: usize = 100;

/// Absolute ceiling for concurrent WebSocket connections.
///
/// Justification: every connection gets its own thread (`server.rs` spawns per
/// accept). Beyond ~1_000 threads this architecture stops being honest — it needs
/// async I/O or a connection pool, not a bigger number. An operator asking for
/// more is misconfigured, not under-provisioned: refuse instead of OOMing the host.
pub const HARD_MAX_CONNECTIONS: usize = 1_000;

/// Absolute ceiling for stored events.
///
/// Justification: storage is a hash map plus a whole-file JSON rewrite on every
/// stored event. 100_000 events is already generous for that design; beyond it the
/// operator needs a real store, not a bigger constant.
pub const HARD_MAX_STORE_EVENTS: usize = 100_000;

/// Absolute ceiling for total stored bytes (100 MiB).
///
/// Same justification as `HARD_MAX_STORE_EVENTS`: bounds the rewrite cost and the
/// RAM footprint of the in-memory map.
pub const HARD_MAX_STORE_BYTES: usize = 100 * 1024 * 1024;

/// Environment variable overriding the connection capacity (see `MAX_CONNECTIONS`).
pub const ENV_MAX_CONNECTIONS: &str = "SATBRAID_RELAY_MAX_CONNECTIONS";

/// Environment variable overriding the stored-event capacity (see `MAX_STORE_EVENTS`).
pub const ENV_MAX_STORE_EVENTS: &str = "SATBRAID_RELAY_MAX_STORE_EVENTS";

/// Environment variable overriding the stored-bytes capacity (see `MAX_STORE_BYTES`).
pub const ENV_MAX_STORE_BYTES: &str = "SATBRAID_RELAY_MAX_STORE_BYTES";

/// Why a capacity-limit override was refused.
///
/// Returned by `resolve_capacity_limit`; the caller (`main.rs`) treats every
/// variant as fatal and exits instead of guessing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapacityLimitError {
    /// Set but not a non-negative integer (`"abc"`, `"-5"`, `"1.5"`, `""`).
    InvalidNumber(String),
    /// Parses but is zero — a relay that accepts nothing or stores nothing.
    ZeroNotAllowed(String),
    /// Parses but exceeds the hard ceiling — misconfiguration, not headroom.
    ExceedsHardCeiling {
        var: String,
        got: usize,
        hard: usize,
    },
}

impl core::fmt::Display for CapacityLimitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidNumber(var) => {
                write!(
                    f,
                    "{var} is set but is not a non-negative integer — refusing to guess"
                )
            }
            Self::ZeroNotAllowed(var) => {
                write!(
                    f,
                    "{var} is set to 0, which would disable the relay — refusing to guess"
                )
            }
            Self::ExceedsHardCeiling { var, got, hard } => write!(
                f,
                "{var}={got} exceeds the hard ceiling ({hard}) — refusing to start"
            ),
        }
    }
}

impl std::error::Error for CapacityLimitError {}

/// Resolves one capacity limit from `default`, an optional raw env string, and a
/// hard ceiling.
///
/// Pure function so it is unit-testable without touching the process environment:
/// - `None` (env unset) → `Ok(default)`.
/// - `Some(s)` parses as `usize` (whitespace tolerated), must be non-zero and
///   `<= hard`, else `Err`. Values between `default + 1` and `hard` are allowed —
///   the caller logs a warning for those — values above `hard` are refused, never
///   silently clamped (a silent clamp hides the operator's intent).
pub fn parse_capacity_limit(
    var: &str,
    raw: Option<&str>,
    default: usize,
    hard: usize,
) -> Result<usize, CapacityLimitError> {
    let Some(text) = raw else {
        return Ok(default);
    };
    let value: usize = text
        .trim()
        .parse()
        .map_err(|_| CapacityLimitError::InvalidNumber(var.to_owned()))?;
    if value == 0 {
        return Err(CapacityLimitError::ZeroNotAllowed(var.to_owned()));
    }
    if value > hard {
        return Err(CapacityLimitError::ExceedsHardCeiling {
            var: var.to_owned(),
            got: value,
            hard,
        });
    }
    Ok(value)
}

/// Reads one capacity limit from the process environment, fail-closed.
///
/// Unset → `Ok(default)`. Set → `parse_capacity_limit`. Never falls back silently.
pub fn resolve_capacity_limit(
    env_var: &str,
    default: usize,
    hard: usize,
) -> Result<usize, CapacityLimitError> {
    let raw = std::env::var(env_var).ok();
    parse_capacity_limit(env_var, raw.as_deref(), default, hard)
}

/// Capacity of the bounded fan-out channel for each subscriber connection.
pub const SUB_CHANNEL_CAPACITY: usize = 256;

/// Maximum active concurrent connections permitted per individual IP address.
pub const MAX_CONNECTIONS_PER_IP: usize = 10;

/// Connection rate limit window in seconds.
pub const CONN_RATE_WINDOW_SECS: u64 = 60;

/// Maximum number of connection attempts allowed per IP within `CONN_RATE_WINDOW_SECS`.
pub const MAX_CONN_PER_WINDOW: usize = 30;

/// Message rate limit window in seconds per connection / IP.
pub const MSG_RATE_WINDOW_SECS: u64 = 10;

/// Maximum number of WebSocket messages allowed per IP within `MSG_RATE_WINDOW_SECS`.
pub const MAX_MSG_PER_WINDOW: usize = 100;

/// How long a connection may go with no traffic in either direction before it is closed.
///
/// Without this, a client that completes the WebSocket handshake and then simply stops talking
/// holds its connection slot forever: the read loop only ever sees `WouldBlock`/`TimedOut`, sleeps,
/// and loops again. `MAX_CONNECTIONS` idle sockets — reachable from `MAX_CONNECTIONS_PER_IP`
/// (10) across ten addresses — then lock every legitimate client out, at nearly no cost to the
/// attacker. That is the classic slowloris shape.
///
/// The clock is reset by traffic in **either** direction, not just inbound. A subscriber that sits
/// quietly while the relay pushes matching events to it is doing exactly what a relay is for, and
/// must not be disconnected for it; only a connection that is genuinely carrying nothing ages out.
/// Five minutes is deliberately generous for that reason.
pub const IDLE_TIMEOUT_SECS: u64 = 300;

/// Number of security/protocol violations before an IP is temporarily banned.
pub const ABUSE_FAILURE_THRESHOLD: u32 = 10;

/// Duration (in seconds) of temporary IP ban upon reaching abuse failure threshold.
pub const ABUSE_BAN_DURATION_SECS: u64 = 300;

/// Maximum number of tracked IP states in memory before pruning stale entries.
pub const MAX_TRACKED_IPS: usize = 5_000;

/// Maximum allowed drift in seconds for `created_at` into the future (e.g. 15 minutes).
pub const EVENT_MAX_FUTURE_SECS: u64 = 900;

/// Maximum allowed drift in seconds for `created_at` into the past (e.g. 3 years).
pub const EVENT_MAX_PAST_SECS: u64 = 3 * 365 * 86400;

/// Default heartbeat timeout in seconds for cluster peer health checks.
pub const CLUSTER_HEARTBEAT_TIMEOUT_SECS: u64 = 30;

/// Environment variable for cluster node ID.
pub const ENV_CLUSTER_NODE_ID: &str = "SATBRAID_RELAY_NODE_ID";

/// Environment variable for comma-separated peer addresses.
pub const ENV_CLUSTER_PEERS: &str = "SATBRAID_RELAY_CLUSTER_PEERS";

/// Environment variable for load balancing strategy.
pub const ENV_CLUSTER_STRATEGY: &str = "SATBRAID_RELAY_LOAD_STRATEGY";

/// Shared secret authenticating `CLUSTER_PING` gossip between relay nodes.
///
/// Cluster gossip writes straight into `PeerDiscovery`, and the load balancer reads that state to
/// choose nodes — so an unauthenticated `CLUSTER_PING` lets any client invent peers, report
/// attacker-chosen connection and event counts to steer `LeastConnections`/`LeastLoaded`
/// selection, and evict real peers by filling the table to `MAX_CLUSTER_PEERS`.
///
/// There is deliberately no default. With this unset, `CLUSTER_PING` is refused outright rather
/// than accepted from anyone: an operator who has not configured a cluster secret does not have an
/// authenticated cluster, and silently trusting gossip is the failure being fixed.
pub const ENV_CLUSTER_SECRET: &str = "SATBRAID_RELAY_CLUSTER_SECRET";

/// Maximum number of historical event IDs retained for replication deduplication.
pub const MAX_RETAINED_REPLICATED_EVENTS: usize = 50_000;

/// Default relay region code if unspecified.
pub const DEFAULT_RELAY_REGION: &str = "us-east";

/// Environment variable name for relay region configuration.
pub const ENV_RELAY_REGION: &str = "SATBRAID_RELAY_REGION";

/// Environment variable name for enabling geolocation routing.
pub const ENV_GEO_ENABLE: &str = "SATBRAID_RELAY_GEO_ENABLE";

/// Environment variable name for enabling CDN static content caching.
pub const ENV_CDN_ENABLE: &str = "SATBRAID_RELAY_CDN_ENABLE";

/// Environment variable name for CDN NIP-11 information cache TTL in seconds.
pub const ENV_CDN_TTL: &str = "SATBRAID_RELAY_CDN_TTL";

/// Default CDN cache TTL for NIP-11 relay information in seconds (5 minutes).
pub const DEFAULT_CDN_NIP11_TTL_SECS: u32 = 300;

/// Default CDN cache TTL for static assets/metadata in seconds (24 hours).
pub const DEFAULT_CDN_STATIC_TTL_SECS: u32 = 86400;

/// Default CDN stale-while-revalidate window in seconds (1 minute).
pub const DEFAULT_CDN_STALE_WHILE_REVALIDATE_SECS: u32 = 60;

/// Maximum number of registered regional relay nodes.
pub const MAX_REGIONAL_NODES: usize = 100;
/// Environment variable for enabling commercial billing integration ("true" or "false").
pub const ENV_BILLING_ENABLED: &str = "SATBRAID_RELAY_BILLING_ENABLED";

/// Environment variable specifying the commercial pricing model ("pay_as_you_go", "freemium", "free").
pub const ENV_BILLING_PRICING_MODEL: &str = "SATBRAID_RELAY_PRICING_MODEL";

/// Default storage cost rate in satoshis per MB-month.
pub const DEFAULT_STORAGE_SATS_PER_MB_MONTH: f64 = 10.0;

/// Default egress bandwidth cost rate in satoshis per GB.
pub const DEFAULT_EGRESS_SATS_PER_GB: f64 = 100.0;

/// Default ingress bandwidth cost rate in satoshis per GB.
pub const DEFAULT_INGRESS_SATS_PER_GB: f64 = 10.0;

const _: () = {
    assert!(HARD_MAX_CONNECTIONS > MAX_CONNECTIONS);
    assert!(HARD_MAX_STORE_EVENTS > MAX_STORE_EVENTS);
    assert!(HARD_MAX_STORE_BYTES > MAX_STORE_BYTES);
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const DEF: usize = 100;
    const HARD: usize = 1_000;

    #[test]
    fn unset_means_default() {
        assert_eq!(parse_capacity_limit("V", None, DEF, HARD), Ok(DEF));
    }

    #[test]
    fn lowering_is_allowed() {
        assert_eq!(parse_capacity_limit("V", Some("10"), DEF, HARD), Ok(10));
    }

    #[test]
    fn raising_within_the_ceiling_is_allowed() {
        assert_eq!(parse_capacity_limit("V", Some("500"), DEF, HARD), Ok(500));
        assert_eq!(parse_capacity_limit("V", Some("1000"), DEF, HARD), Ok(HARD));
    }

    #[test]
    fn above_the_ceiling_is_refused_never_clamped() {
        assert_eq!(
            parse_capacity_limit("V", Some("1001"), DEF, HARD),
            Err(CapacityLimitError::ExceedsHardCeiling {
                var: "V".to_owned(),
                got: 1001,
                hard: HARD,
            })
        );
    }

    #[test]
    fn zero_is_refused() {
        assert_eq!(
            parse_capacity_limit("V", Some("0"), DEF, HARD),
            Err(CapacityLimitError::ZeroNotAllowed("V".to_owned()))
        );
    }

    #[test]
    fn garbage_is_refused_never_silent_default() {
        for raw in ["", "  ", "abc", "12x", "-5", "1.5"] {
            assert_eq!(
                parse_capacity_limit("V", Some(raw), DEF, HARD),
                Err(CapacityLimitError::InvalidNumber("V".to_owned())),
                "input {raw:?} must fail closed"
            );
        }
    }

    #[test]
    fn surrounding_whitespace_is_tolerated() {
        assert_eq!(
            parse_capacity_limit("V", Some("  250  "), DEF, HARD),
            Ok(250)
        );
    }
}
