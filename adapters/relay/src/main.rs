//! `satbraid-relay` — a small but real NIP-01 Nostr relay.
//!
//! # Why this exists
//!
//! To run and test SatBraid discovery without depending on someone else's server. It speaks the
//! protocol properly: it verifies every event's id and signature before storing it, applies
//! NIP-01's replaceable, addressable and ephemeral kind rules, answers subscriptions with stored
//! events followed by `EOSE`, and pushes matching new events to open subscriptions live.
//!
//! # What it is not, and must never become
//!
//! **Not a required component.** `CLAUDE.md`'s mission is that the protocol stays usable with no
//! hosted marketplace and no company. Nothing in `adapters/nostr` knows this relay exists — it
//! reaches it exactly the way it reaches any other, through a configured URL. If a future change
//! makes any part of SatBraid assume this relay, that change is wrong regardless of how convenient
//! it looks.
//!
//! **Not a relay for load.** Storage is a hash map with whole-file JSON persistence, and every
//! connection gets a thread. That is honest for a local or small self-hosted relay and inadequate
//! for a public one carrying real traffic.
//!
//! **Not an authority.** A relay that stores an event has checked that it is well-formed and
//! signed. It has not checked, and cannot check, whether anything the event claims is true
//! (I-10, I-11). It also cannot be trusted by clients — which is why `adapters/nostr` re-derives
//! and re-verifies everything this relay hands back.
//!
//! # Running it
//!
//! ```text
//! satbraid-relay                       # 127.0.0.1:7447, in memory
//! SATBRAID_RELAY_BIND=0.0.0.0:7447 \
//! SATBRAID_RELAY_STORE=events.json satbraid-relay
//! SATBRAID_RELAY_DURATION=3600 satbraid-relay   # exits cleanly on its own after one hour
//! ```
//!
//! The default bind address is loopback on purpose: a relay reachable from the network is a
//! decision, not a default. `SATBRAID_RELAY_DURATION` is the same discipline applied to uptime:
//! unset, this process runs until killed; set, it exits itself after that many seconds, loudly,
//! for a host (a short-lived cloud instance, a Raspberry Pi someone plugs in for a while) that is
//! only online briefly. Always something the operator asked for by setting the variable — never
//! inferred, never triggered by anything else.

use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use satbraid_relay::billing::{
    BillingEngine, InfrastructureCostRates, PricingModel, PricingModelType, RateCard, UsageRecord,
};
use satbraid_relay::cdn::{CdnCache, CdnConfig};
use satbraid_relay::cluster::{ClusterCoordinator, LoadBalanceStrategy, PeerNode};
use satbraid_relay::config::{
    parse_capacity_limit, CLUSTER_HEARTBEAT_TIMEOUT_SECS, DEFAULT_RELAY_REGION,
    ENV_CLUSTER_NODE_ID, ENV_CLUSTER_PEERS, ENV_CLUSTER_SECRET, ENV_CLUSTER_STRATEGY,
    ENV_MAX_CONNECTIONS, ENV_MAX_STORE_BYTES, ENV_MAX_STORE_EVENTS, ENV_RELAY_REGION,
    HARD_MAX_CONNECTIONS, HARD_MAX_STORE_BYTES, HARD_MAX_STORE_EVENTS, MAX_CONNECTIONS,
    MAX_RETAINED_REPLICATED_EVENTS, MAX_STORE_BYTES, MAX_STORE_EVENTS,
};
use satbraid_relay::geo::{self, GeoRouter};
use satbraid_relay::plugins::{self, ENV_PLUGINS};
use satbraid_relay::profile::{
    known_names, EnvResolver, Source, ENV_BIND, ENV_DURATION, ENV_PROFILE, ENV_STATS_INTERVAL,
    ENV_STORE,
};
use satbraid_relay::server::{run_listener_with_relay, Relay};
use satbraid_relay::store::Store;

/// Loopback by default: exposing a relay to the network must be an explicit choice.
const DEFAULT_BIND: &str = "127.0.0.1:7447";

fn parse_duration_secs(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok()
}

const USAGE: &str = "usage: satbraid-relay [--version | --help]\n\
\n\
Configured by environment only. The most used variables:\n\
\x20 SATBRAID_RELAY_PROFILE  dev | local-persistent | ephemeral | public-hardened | archive | regional-edge\n\
\x20 SATBRAID_RELAY_BIND     address:port, default 127.0.0.1:7447\n\
\x20 SATBRAID_RELAY_STORE    file to persist events in, default memory only\n\
All variables: docs/CONFIGURATION.md";

fn main() -> std::process::ExitCode {
    // Answered before anything is read, bound or created. Configuration is by environment, so any
    // other argument is a misunderstanding worth reporting rather than ignoring.
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--version" | "-V") => {
            println!("satbraid-relay {}", env!("CARGO_PKG_VERSION"));
            return std::process::ExitCode::SUCCESS;
        }
        Some("--help" | "-h") => {
            println!("{USAGE}");
            return std::process::ExitCode::SUCCESS;
        }
        Some(other) => {
            eprintln!("satbraid-relay: unexpected argument {other:?}\n{USAGE}");
            return std::process::ExitCode::FAILURE;
        }
    }
    // Configuration is resolved through one place from here on: the operator's own environment
    // first, the named profile (if any) second, nothing third. Building it is the first thing
    // that happens, and an unknown profile name is fatal — see `profile.rs` for why silently
    // running the bare defaults is the worst available outcome.
    let env = match EnvResolver::from_env() {
        Ok(env) => env,
        Err(err) => {
            eprintln!("satbraid-relay: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };
    match env.profile() {
        Some(profile) => {
            eprintln!(
                "satbraid-relay: {ENV_PROFILE}={} — {}",
                profile.name, profile.summary
            );
            for (var, value, source) in env.effective_profile_settings() {
                let origin = match source {
                    Source::Operator => "your environment (overrides the profile)",
                    Source::Profile => "profile",
                };
                eprintln!("satbraid-relay:   {var}={value} [{origin}]");
            }
            if profile.exposes_network {
                eprintln!(
                    "satbraid-relay: WARNING: profile {:?} binds beyond loopback — this relay                      will be reachable by strangers. It speaks plain WebSocket; terminate TLS in                      front of it. Per-client limits are compiled in and unchanged.",
                    profile.name
                );
            }
        }
        None => eprintln!(
            "satbraid-relay: no {ENV_PROFILE} set, using bare defaults. Named profiles: {}.",
            known_names().join(", ")
        ),
    }

    if let Some(raw) = env.get(ENV_DURATION) {
        match parse_duration_secs(&raw) {
            Some(seconds) => {
                eprintln!(
                    "satbraid-relay: {ENV_DURATION}={seconds} set — this process will exit on \
                     its own after {seconds} second(s), for a host that is only online briefly. \
                     Unset {ENV_DURATION} to run until killed instead."
                );
                thread::spawn(move || {
                    thread::sleep(Duration::from_secs(seconds));
                    eprintln!(
                        "satbraid-relay: {ENV_DURATION} elapsed ({seconds}s) — exiting cleanly, \
                         as configured. This is not a crash."
                    );
                    std::process::exit(0);
                });
            }
            None => {
                eprintln!(
                    "satbraid-relay: {ENV_DURATION} is set to {raw:?}, which is not a \
                     non-negative integer number of seconds — refusing to guess, exiting"
                );
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    let bind = env.get(ENV_BIND).unwrap_or_else(|| DEFAULT_BIND.to_owned());
    let region = env
        .get(ENV_RELAY_REGION)
        .unwrap_or_else(|| DEFAULT_RELAY_REGION.to_owned());

    // Capacity limits: operator-owned, fail-closed. Unset means the compiled
    // default; set-but-invalid (garbage, zero, above the hard ceiling) refuses to
    // start rather than guessing. Raising within the ceiling is allowed but logged
    // loudly, since every connection costs a thread and every stored event costs a
    // full file rewrite. Per-client hardening bounds (message/event/filter sizes,
    // per-IP and rate limits) deliberately have no env knob — those bound what an
    // unauthenticated stranger may cost us, and an operator raising them only
    // widens the attack surface.
    let max_connections = match parse_capacity_limit(
        ENV_MAX_CONNECTIONS,
        env.get(ENV_MAX_CONNECTIONS).as_deref(),
        MAX_CONNECTIONS,
        HARD_MAX_CONNECTIONS,
    ) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("satbraid-relay: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let max_store_events = match parse_capacity_limit(
        ENV_MAX_STORE_EVENTS,
        env.get(ENV_MAX_STORE_EVENTS).as_deref(),
        MAX_STORE_EVENTS,
        HARD_MAX_STORE_EVENTS,
    ) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("satbraid-relay: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let max_store_bytes = match parse_capacity_limit(
        ENV_MAX_STORE_BYTES,
        env.get(ENV_MAX_STORE_BYTES).as_deref(),
        MAX_STORE_BYTES,
        HARD_MAX_STORE_BYTES,
    ) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("satbraid-relay: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };
    if max_connections > MAX_CONNECTIONS {
        eprintln!(
            "satbraid-relay: warning: {ENV_MAX_CONNECTIONS}={max_connections} exceeds the \
             default ({MAX_CONNECTIONS}) — every connection costs a thread; ensure the host \
             can carry it"
        );
    }
    if max_store_events > MAX_STORE_EVENTS || max_store_bytes > MAX_STORE_BYTES {
        eprintln!(
            "satbraid-relay: warning: store capacity raised \
             ({ENV_MAX_STORE_EVENTS}={max_store_events}, {ENV_MAX_STORE_BYTES}={max_store_bytes}) — \
             persistence rewrites the whole file on every stored event"
        );
    }
    eprintln!(
        "satbraid-relay: limits max_connections={max_connections}, \
         max_store_events={max_store_events}, max_store_bytes={max_store_bytes}"
    );

    // Plugins narrow what this relay accepts and answers. Built here, before anything is opened
    // or bound, and fail-closed: a relay that came up with three of the four restrictions its
    // operator asked for is worse than one that refused to start, because it looks like it
    // worked. Registering them happens later, once the relay object exists; validating them does
    // not wait for that, so a typo never costs a bound port or a touched store file.
    let configured_plugins = match plugins::from_spec(&env.get(ENV_PLUGINS).unwrap_or_default()) {
        Ok(built) => built,
        Err(err) => {
            eprintln!("satbraid-relay: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };

    let store = match env.get(ENV_STORE) {
        Some(path) => match Store::at_with_limits(&path, max_store_events, max_store_bytes) {
            Ok(store) => {
                eprintln!("satbraid-relay: loaded {} events from {path}", store.len());
                store
            }
            Err(err) => {
                eprintln!("satbraid-relay: cannot use store {path}: {err}");
                return std::process::ExitCode::FAILURE;
            }
        },
        None => {
            eprintln!("satbraid-relay: no {ENV_STORE} set, running in memory only");
            Store::with_limits(max_store_events, max_store_bytes)
        }
    };

    let listener = match TcpListener::bind(&bind) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("satbraid-relay: cannot bind {bind}: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };
    eprintln!("satbraid-relay: listening on ws://{bind} (region: {region})");

    let geo_router = Arc::new(Mutex::new(GeoRouter::new(&region)));
    let cdn_cache = Arc::new(CdnCache::new(CdnConfig::default()));

    let cluster = if let Some(node_id) = env.get(ENV_CLUSTER_NODE_ID) {
        let strategy_str = env
            .get(ENV_CLUSTER_STRATEGY)
            .unwrap_or_else(|| "round_robin".to_owned());
        let strategy = match strategy_str.to_lowercase().as_str() {
            "least_connections" => LoadBalanceStrategy::LeastConnections,
            "least_loaded" => LoadBalanceStrategy::LeastLoaded,
            "random" => LoadBalanceStrategy::Random,
            "geographic" | "geo" => LoadBalanceStrategy::Geographic,
            "latency" | "latency_aware" => LoadBalanceStrategy::LatencyAware,
            _ => LoadBalanceStrategy::RoundRobin,
        };

        let coordinator = ClusterCoordinator::new_with_region(
            node_id.clone(),
            bind.clone(),
            region.clone(),
            true,
            strategy,
            CLUSTER_HEARTBEAT_TIMEOUT_SECS,
            MAX_RETAINED_REPLICATED_EVENTS,
        );

        if let Some(peers_raw) = env.get(ENV_CLUSTER_PEERS) {
            let mut disc = coordinator
                .discovery
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for (idx, peer_addr) in peers_raw.split(',').enumerate() {
                let peer_addr = peer_addr.trim();
                if !peer_addr.is_empty() {
                    let peer_id = format!("peer-{}", idx + 1);
                    let peer =
                        PeerNode::new_with_region(peer_id, peer_addr.to_owned(), region.clone());
                    disc.register_peer(peer.clone());
                    if let Ok(mut gr) = geo_router.lock() {
                        gr.register_node(geo::RegionalNode::new(
                            &peer.node_id,
                            &peer.address,
                            &peer.region,
                        ));
                    }
                }
            }
        }

        eprintln!("satbraid-relay: cluster enabled (node_id={node_id}, region={region}, strategy={strategy:?})");
        Some(coordinator)
    } else {
        None
    };

    let billing_engine = if env
        .get(satbraid_relay::config::ENV_BILLING_ENABLED)
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        let model_str = env
            .get(satbraid_relay::config::ENV_BILLING_PRICING_MODEL)
            .unwrap_or_else(|| "pay_as_you_go".to_owned());
        let pricing_model = match model_str.to_lowercase().as_str() {
            "freemium" => PricingModel::freemium(
                UsageRecord {
                    ingress_bytes: 10_000_000,
                    queries_executed: 1_000,
                    ..Default::default()
                },
                RateCard::default(),
            ),
            "free" => PricingModel {
                model_type: PricingModelType::Free,
                rate_card: RateCard::default(),
                tiers: Vec::new(),
            },
            _ => PricingModel::pay_as_you_go(RateCard::default()),
        };

        let engine = BillingEngine::new(InfrastructureCostRates::default());
        let _ = engine.register_account(
            "default_ip_account".to_owned(),
            None,
            100_000,
            pricing_model,
        );
        eprintln!("satbraid-relay: commercial billing integration enabled");
        Some(engine)
    } else {
        None
    };

    let mut relay_obj = Relay::new_full(store, region, cluster, Some(geo_router), Some(cdn_cache))
        .with_max_connections(max_connections);
    relay_obj.billing_engine = billing_engine;
    // Absent secret leaves this None, which refuses CLUSTER_PING outright rather than trusting
    // gossip from anyone (see `config::ENV_CLUSTER_SECRET`).
    relay_obj.cluster_secret = env.get(ENV_CLUSTER_SECRET).filter(|s| !s.is_empty());

    for plugin in configured_plugins {
        eprintln!(
            "satbraid-relay: plugin {} v{} — {}",
            plugin.name(),
            plugin.version(),
            plugin.description()
        );
        relay_obj.plugins.register_plugin(plugin);
    }

    let relay = Arc::new(relay_obj);

    if let Some(raw) = env.get(ENV_STATS_INTERVAL) {
        if let Some(secs) = parse_duration_secs(&raw) {
            if secs > 0 {
                let relay_clone = Arc::clone(&relay);
                thread::spawn(move || loop {
                    thread::sleep(Duration::from_secs(secs));
                    eprintln!("{}", relay_clone.metrics.summary_report());
                });
            }
        }
    }

    if relay.cluster.is_some() {
        let relay_cluster_clone = Arc::clone(&relay);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(CLUSTER_HEARTBEAT_TIMEOUT_SECS / 2));
            if let Some(ref cluster) = relay_cluster_clone.cluster {
                let mut disc = cluster.discovery.lock().unwrap_or_else(|p| p.into_inner());
                let expired = disc.prune_stale_peers();
                if !expired.is_empty() {
                    eprintln!(
                        "satbraid-relay: cluster pruned unreachable peers: {:?}",
                        expired
                    );
                }
            }
        });
    }

    if let Err(err) = run_listener_with_relay(listener, relay, None) {
        eprintln!("satbraid-relay: listener failed: {err}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::parse_duration_secs;

    #[test]
    fn a_plain_integer_parses() {
        assert_eq!(parse_duration_secs("300"), Some(300));
    }

    #[test]
    fn zero_is_a_valid_duration() {
        assert_eq!(parse_duration_secs("0"), Some(0));
    }

    #[test]
    fn surrounding_whitespace_is_tolerated() {
        assert_eq!(parse_duration_secs("  120  "), Some(120));
    }

    #[test]
    fn a_negative_number_is_rejected() {
        assert_eq!(parse_duration_secs("-5"), None);
    }

    #[test]
    fn non_numeric_text_is_rejected() {
        assert_eq!(parse_duration_secs("forever"), None);
    }

    #[test]
    fn an_empty_string_is_rejected() {
        assert_eq!(parse_duration_secs(""), None);
    }

    #[test]
    fn a_fractional_value_is_rejected() {
        assert_eq!(parse_duration_secs("1.5"), None);
    }
}
