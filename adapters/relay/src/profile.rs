//! Named configuration profiles for `satbraid-relay`.
//!
//! # Why this exists
//!
//! The relay has sixteen environment variables. A new operator who wants "a relay on my laptop I
//! can develop against" or "a relay on a VPS that persists and survives strangers" should not have
//! to derive eight values from first principles, and — worse — should not have to *guess* which
//! of them are safe to raise. A profile is a named, reviewed, in-tree set of those values.
//!
//! # What a profile is not
//!
//! **Not a new authority.** A profile only supplies *defaults for variables the operator has not
//! set themselves*. The operator's own environment always wins, variable by variable
//! ([`EnvResolver::get`]). There is no merge order to reason about beyond that one rule.
//!
//! **Not a way past a bound.** Every value a profile may supply is an *operator-owned* setting —
//! its own resource envelope, its own uptime, its own storage. The per-client hardening bounds
//! (message/event/filter sizes, per-IP caps, rate limits, idle timeout, abuse thresholds) have no
//! environment variable at all, deliberately, and a profile therefore cannot touch them: what an
//! unauthenticated stranger can cost this relay is identical under every profile.
//! [`SETTABLE_VARS`] is that rule as data, and `only_operator_owned_vars_are_settable` is it as a
//! test.
//!
//! **Not a silent network exposure.** Two profiles bind beyond loopback. That is the whole point
//! of choosing them by name, but it is still the single most consequential thing a profile does,
//! so it is declared ([`Profile::exposes_network`]), asserted against the actual bind value in
//! `declared_exposure_matches_the_bind_address`, and logged loudly at startup.
//!
//! **Not a default.** No profile is applied unless `SATBRAID_RELAY_PROFILE` names one. Unset, the
//! relay behaves exactly as it did before this module existed. An unknown name is fatal rather
//! than ignored — an operator who typed `pubic-hardened` meant to harden something, and silently
//! running the bare defaults instead would be the worst of the three possible outcomes.

use crate::config::{
    ENV_BILLING_ENABLED, ENV_BILLING_PRICING_MODEL, ENV_CDN_ENABLE, ENV_CDN_TTL,
    ENV_CLUSTER_NODE_ID, ENV_CLUSTER_PEERS, ENV_CLUSTER_STRATEGY, ENV_GEO_ENABLE,
    ENV_MAX_CONNECTIONS, ENV_MAX_STORE_BYTES, ENV_MAX_STORE_EVENTS, ENV_RELAY_REGION,
};

/// Environment variable naming the profile to apply. Unset means "no profile".
pub const ENV_PROFILE: &str = "SATBRAID_RELAY_PROFILE";

/// Address to bind. Mirrors `main.rs`; profiles need it by name.
pub const ENV_BIND: &str = "SATBRAID_RELAY_BIND";
/// Path to persist events to. Mirrors `main.rs`.
pub const ENV_STORE: &str = "SATBRAID_RELAY_STORE";
/// Seconds after which the process exits cleanly on its own. Mirrors `main.rs`.
pub const ENV_DURATION: &str = "SATBRAID_RELAY_DURATION";
/// Seconds between periodic metrics summaries. Mirrors `main.rs`.
pub const ENV_STATS_INTERVAL: &str = "SATBRAID_RELAY_STATS_INTERVAL";

/// Every variable a profile is permitted to supply.
///
/// This is an allowlist, not documentation: `only_operator_owned_vars_are_settable` fails if any
/// profile sets something absent here. Adding an entry is a deliberate decision that the setting
/// bounds the *operator's own* cost and not what a stranger may impose on them.
pub const SETTABLE_VARS: &[&str] = &[
    ENV_BIND,
    ENV_STORE,
    ENV_DURATION,
    ENV_STATS_INTERVAL,
    ENV_MAX_CONNECTIONS,
    ENV_MAX_STORE_EVENTS,
    ENV_MAX_STORE_BYTES,
    ENV_RELAY_REGION,
    ENV_CLUSTER_NODE_ID,
    ENV_CLUSTER_PEERS,
    ENV_CLUSTER_STRATEGY,
    ENV_GEO_ENABLE,
    ENV_CDN_ENABLE,
    ENV_CDN_TTL,
    ENV_BILLING_ENABLED,
    ENV_BILLING_PRICING_MODEL,
];

/// A named set of defaults for operator-owned settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// The name an operator writes into `SATBRAID_RELAY_PROFILE`.
    pub name: &'static str,
    /// One line describing who this profile is for.
    pub summary: &'static str,
    /// Why the values are what they are — the part that stops the next edit being arbitrary.
    pub rationale: &'static str,
    /// True when this profile binds beyond loopback. Asserted against `ENV_BIND` by test.
    pub exposes_network: bool,
    /// `(variable, value)` defaults, applied only where the operator set nothing.
    pub settings: &'static [(&'static str, &'static str)],
}

/// Every profile shipped in-tree.
pub const PROFILES: &[Profile] = &[
    Profile {
        name: "dev",
        summary: "Loopback, memory only, deliberately small. For developing against.",
        rationale:
            "Nothing persists, so a bad experiment is cleared by restarting. Capacities are \
                    far below the defaults because a laptop relay serving one developer that \
                    quietly grows to 10k events is a debugging problem, not headroom. Stats every \
                    30s so you can see what your own client is doing.",
        exposes_network: false,
        settings: &[
            (ENV_BIND, "127.0.0.1:7447"),
            (ENV_MAX_CONNECTIONS, "20"),
            (ENV_MAX_STORE_EVENTS, "1000"),
            (ENV_MAX_STORE_BYTES, "1048576"),
            (ENV_STATS_INTERVAL, "30"),
        ],
    },
    Profile {
        name: "local-persistent",
        summary: "Loopback, persists to a file. A relay of your own that survives a restart.",
        rationale: "The same posture as `dev` plus durability, for an operator who wants their \
                    own published offers and discovery state to still be there tomorrow. Still \
                    loopback: persistence and reachability are separate decisions and are kept \
                    separate here.",
        exposes_network: false,
        settings: &[
            (ENV_BIND, "127.0.0.1:7447"),
            (ENV_STORE, "relay-events.json"),
            (ENV_STATS_INTERVAL, "300"),
        ],
    },
    Profile {
        name: "ephemeral",
        summary: "Loopback, memory only, exits by itself after an hour.",
        rationale: "For a host that is only online briefly — a short-lived cloud instance, a Pi \
                    plugged in for an afternoon, a CI job. `SATBRAID_RELAY_DURATION` is the \
                    operator asking for that shutdown explicitly; set it to something else, or a \
                    different profile, if an hour is wrong. Nothing here makes the process start \
                    itself or decide its own uptime.",
        exposes_network: false,
        settings: &[
            (ENV_BIND, "127.0.0.1:7447"),
            (ENV_DURATION, "3600"),
            (ENV_MAX_CONNECTIONS, "50"),
            (ENV_MAX_STORE_EVENTS, "2000"),
            (ENV_MAX_STORE_BYTES, "2097152"),
        ],
    },
    Profile {
        name: "public-hardened",
        summary: "Reachable from the network, persistent, raised operator envelope. Read the \
                  docs before choosing this one.",
        rationale: "The only profile meant for strangers. Capacities are raised but stay well \
                    under the compiled ceilings, because the architecture behind them (a thread \
                    per connection, a whole-file rewrite per stored event) is honest at this size \
                    and dishonest above it. Nothing a client can do costs more under this profile \
                    than under `dev`: the per-client bounds are compiled in and identical. Put it \
                    behind a TLS terminator; this process speaks plain WebSocket.",
        exposes_network: true,
        settings: &[
            (ENV_BIND, "0.0.0.0:7447"),
            (ENV_STORE, "/var/lib/satbraid-relay/events.json"),
            (ENV_MAX_CONNECTIONS, "500"),
            (ENV_MAX_STORE_EVENTS, "50000"),
            (ENV_MAX_STORE_BYTES, "52428800"),
            (ENV_STATS_INTERVAL, "300"),
        ],
    },
    Profile {
        name: "archive",
        summary: "Loopback, persistent, every capacity at its compiled ceiling.",
        rationale: "For an operator who wants to retain as much as this implementation honestly \
                    can — a local index, a research corpus, a soak test. At the ceiling by \
                    design, which also means there is no headroom left: if this fills up, the \
                    answer is a real store, not a larger constant. Loopback, because an archive \
                    is a thing you keep, not a thing you serve.",
        exposes_network: false,
        settings: &[
            (ENV_BIND, "127.0.0.1:7447"),
            (ENV_STORE, "relay-archive.json"),
            (ENV_MAX_CONNECTIONS, "1000"),
            (ENV_MAX_STORE_EVENTS, "100000"),
            (ENV_MAX_STORE_BYTES, "104857600"),
            (ENV_STATS_INTERVAL, "600"),
        ],
    },
    Profile {
        name: "regional-edge",
        summary: "Reachable, persistent, cluster/geo/CDN features on. One node of several.",
        rationale: "`public-hardened` plus the multi-node features: a node id, geographic routing \
                    and the query cache. Peers are deliberately left unset — a peer list is \
                    deployment-specific and inventing one would be the closest this repository \
                    ever came to shipping a default server. Set `SATBRAID_RELAY_CLUSTER_PEERS` \
                    yourself. Cluster membership is a routing and replication hint, never \
                    settlement authority (I-10, I-11).",
        exposes_network: true,
        settings: &[
            (ENV_BIND, "0.0.0.0:7447"),
            (ENV_STORE, "/var/lib/satbraid-relay/events.json"),
            (ENV_MAX_CONNECTIONS, "500"),
            (ENV_MAX_STORE_EVENTS, "50000"),
            (ENV_MAX_STORE_BYTES, "52428800"),
            (ENV_STATS_INTERVAL, "300"),
            (ENV_CLUSTER_NODE_ID, "edge-1"),
            (ENV_CLUSTER_STRATEGY, "geographic"),
            (ENV_GEO_ENABLE, "true"),
            (ENV_CDN_ENABLE, "true"),
            (ENV_CDN_TTL, "60"),
        ],
    },
];

/// Why a profile could not be resolved. Every variant is fatal at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// `SATBRAID_RELAY_PROFILE` was set to something no profile is named.
    Unknown(String),
    /// `SATBRAID_RELAY_PROFILE` was set to whitespace or the empty string.
    Empty,
}

impl core::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unknown(name) => write!(
                f,
                "{ENV_PROFILE} is set to {name:?}, which is not a known profile. Known profiles: \
                 {}. Refusing to fall back to the bare defaults — an operator who names a profile \
                 wants its posture, and silently running without it is the worst of the available \
                 outcomes.",
                known_names().join(", ")
            ),
            Self::Empty => write!(
                f,
                "{ENV_PROFILE} is set but empty. Unset it to run without a profile, or name one \
                 of: {}.",
                known_names().join(", ")
            ),
        }
    }
}

impl std::error::Error for ProfileError {}

/// The names of every known profile, in declaration order.
pub fn known_names() -> Vec<&'static str> {
    PROFILES.iter().map(|p| p.name).collect()
}

/// Looks a profile up by name, case-insensitively, tolerating surrounding whitespace.
///
/// Fail-closed: an unknown or empty name is an error, never a silent fallback.
pub fn lookup(name: &str) -> Result<&'static Profile, ProfileError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ProfileError::Empty);
    }
    PROFILES
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(trimmed))
        .ok_or_else(|| ProfileError::Unknown(trimmed.to_owned()))
}

/// Where a resolved setting's value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The operator set this variable in the environment; it wins over any profile.
    Operator,
    /// The active profile supplied it.
    Profile,
}

/// Resolves configuration variables, operator environment first, profile second.
///
/// Holds an owned snapshot of the operator's environment so the whole of `main`'s configuration
/// can be exercised in tests without mutating process state.
pub struct EnvResolver {
    profile: Option<&'static Profile>,
    operator: Vec<(String, String)>,
}

impl EnvResolver {
    /// Builds a resolver over an explicit operator environment. Used by tests.
    pub fn new(profile: Option<&'static Profile>, operator: Vec<(String, String)>) -> Self {
        Self { profile, operator }
    }

    /// Builds a resolver from the real process environment.
    ///
    /// Returns `Err` if `SATBRAID_RELAY_PROFILE` is set to an unknown or empty name.
    pub fn from_env() -> Result<Self, ProfileError> {
        let profile = match std::env::var(ENV_PROFILE) {
            Ok(raw) => Some(lookup(&raw)?),
            Err(_) => None,
        };
        Ok(Self {
            profile,
            operator: std::env::vars().collect(),
        })
    }

    /// The active profile, if any.
    pub const fn profile(&self) -> Option<&'static Profile> {
        self.profile
    }

    /// The value for `var`: the operator's if they set it, else the profile's, else none.
    ///
    /// An operator value that is present but empty still wins — deliberately. `FOO=` is how an
    /// operator says "not this one" for a variable whose presence alone is meaningful, and a
    /// profile overriding that would be the resolver second-guessing them.
    pub fn get(&self, var: &str) -> Option<String> {
        self.get_with_source(var).map(|(value, _)| value)
    }

    /// Like [`Self::get`], also reporting where the value came from. For startup logging.
    pub fn get_with_source(&self, var: &str) -> Option<(String, Source)> {
        if let Some((_, value)) = self.operator.iter().find(|(k, _)| k == var) {
            return Some((value.clone(), Source::Operator));
        }
        self.profile
            .and_then(|p| p.settings.iter().find(|(k, _)| *k == var))
            .map(|(_, v)| ((*v).to_owned(), Source::Profile))
    }

    /// Every variable the active profile supplies, with the value in force and its source.
    ///
    /// Empty when no profile is active. Order follows the profile's declaration order so the
    /// startup log is stable.
    pub fn effective_profile_settings(&self) -> Vec<(&'static str, String, Source)> {
        let Some(profile) = self.profile else {
            return Vec::new();
        };
        profile
            .settings
            .iter()
            .filter_map(|(var, _)| {
                self.get_with_source(var)
                    .map(|(value, source)| (*var, value, source))
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::config::{
        parse_capacity_limit, HARD_MAX_CONNECTIONS, HARD_MAX_STORE_BYTES, HARD_MAX_STORE_EVENTS,
        MAX_CONNECTIONS, MAX_STORE_BYTES, MAX_STORE_EVENTS,
    };

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn every_profile_has_a_unique_name() {
        let mut names = known_names();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), before, "profile names must be unique");
    }

    #[test]
    fn only_operator_owned_vars_are_settable() {
        for profile in PROFILES {
            for (var, _) in profile.settings {
                assert!(
                    SETTABLE_VARS.contains(var),
                    "profile {:?} sets {var}, which is not an operator-owned variable. \
                     Per-client hardening bounds must never be reachable from a profile.",
                    profile.name
                );
            }
        }
    }

    #[test]
    fn no_profile_sets_the_same_var_twice() {
        for profile in PROFILES {
            let mut seen: Vec<&str> = profile.settings.iter().map(|(k, _)| *k).collect();
            let before = seen.len();
            seen.sort_unstable();
            seen.dedup();
            assert_eq!(
                seen.len(),
                before,
                "profile {:?} repeats a var",
                profile.name
            );
        }
    }

    #[test]
    fn every_capacity_value_is_accepted_by_the_capacity_parser() {
        let caps = [
            (ENV_MAX_CONNECTIONS, MAX_CONNECTIONS, HARD_MAX_CONNECTIONS),
            (
                ENV_MAX_STORE_EVENTS,
                MAX_STORE_EVENTS,
                HARD_MAX_STORE_EVENTS,
            ),
            (ENV_MAX_STORE_BYTES, MAX_STORE_BYTES, HARD_MAX_STORE_BYTES),
        ];
        for profile in PROFILES {
            for (var, value) in profile.settings {
                if let Some((_, default, hard)) = caps.iter().find(|(v, _, _)| v == var) {
                    let parsed = parse_capacity_limit(var, Some(value), *default, *hard);
                    assert!(
                        parsed.is_ok(),
                        "profile {:?} sets {var}={value}, which the relay would refuse to start \
                         with: {parsed:?}",
                        profile.name
                    );
                }
            }
        }
    }

    #[test]
    fn declared_exposure_matches_the_bind_address() {
        for profile in PROFILES {
            let bind = profile
                .settings
                .iter()
                .find(|(k, _)| *k == ENV_BIND)
                .map(|(_, v)| *v)
                .unwrap_or("127.0.0.1:7447");
            let loopback = bind.starts_with("127.") || bind.starts_with("[::1]");
            assert_eq!(
                profile.exposes_network, !loopback,
                "profile {:?} binds {bind} but declares exposes_network={}",
                profile.name, profile.exposes_network
            );
        }
    }

    #[test]
    fn every_duration_value_is_a_non_negative_integer() {
        for profile in PROFILES {
            for (var, value) in profile.settings {
                if *var == ENV_DURATION || *var == ENV_STATS_INTERVAL || *var == ENV_CDN_TTL {
                    assert!(
                        value.parse::<u64>().is_ok(),
                        "profile {:?} sets {var}={value}, which is not a second count",
                        profile.name
                    );
                }
            }
        }
    }

    #[test]
    fn no_profile_enables_billing() {
        // Billing registers an account and starts metering. Nothing shipped in-tree should turn
        // that on for an operator who only picked a posture; it is its own decision.
        for profile in PROFILES {
            assert!(
                !profile
                    .settings
                    .iter()
                    .any(|(k, _)| *k == ENV_BILLING_ENABLED),
                "profile {:?} enables billing",
                profile.name
            );
        }
    }

    #[test]
    fn regional_edge_supplies_no_peer_list() {
        let profile = lookup("regional-edge").unwrap();
        assert!(
            !profile
                .settings
                .iter()
                .any(|(k, _)| *k == ENV_CLUSTER_PEERS),
            "a shipped peer list would be a default server"
        );
    }

    #[test]
    fn lookup_is_case_insensitive_and_trims() {
        assert_eq!(lookup("  DEV  ").unwrap().name, "dev");
    }

    #[test]
    fn an_unknown_profile_is_an_error_not_a_fallback() {
        assert_eq!(
            lookup("pubic-hardened"),
            Err(ProfileError::Unknown("pubic-hardened".to_owned()))
        );
    }

    #[test]
    fn an_empty_profile_name_is_an_error() {
        assert_eq!(lookup("   "), Err(ProfileError::Empty));
    }

    #[test]
    fn the_error_message_lists_the_known_profiles() {
        let msg = lookup("nope").unwrap_err().to_string();
        for name in known_names() {
            assert!(msg.contains(name), "error should mention {name}: {msg}");
        }
    }

    #[test]
    fn with_no_profile_only_operator_values_resolve() {
        let resolver = EnvResolver::new(None, env(&[(ENV_BIND, "0.0.0.0:9999")]));
        assert_eq!(resolver.get(ENV_BIND).as_deref(), Some("0.0.0.0:9999"));
        assert_eq!(resolver.get(ENV_STORE), None);
        assert!(resolver.effective_profile_settings().is_empty());
    }

    #[test]
    fn a_profile_supplies_values_the_operator_omitted() {
        let resolver = EnvResolver::new(Some(lookup("dev").unwrap()), Vec::new());
        assert_eq!(resolver.get(ENV_BIND).as_deref(), Some("127.0.0.1:7447"));
        assert_eq!(resolver.get(ENV_MAX_CONNECTIONS).as_deref(), Some("20"));
    }

    #[test]
    fn the_operator_always_wins_over_the_profile() {
        let resolver = EnvResolver::new(
            Some(lookup("dev").unwrap()),
            env(&[(ENV_MAX_CONNECTIONS, "7")]),
        );
        assert_eq!(
            resolver.get_with_source(ENV_MAX_CONNECTIONS),
            Some(("7".to_owned(), Source::Operator))
        );
        assert_eq!(
            resolver.get_with_source(ENV_BIND),
            Some(("127.0.0.1:7447".to_owned(), Source::Profile))
        );
    }

    #[test]
    fn an_explicitly_empty_operator_value_still_wins() {
        let resolver = EnvResolver::new(Some(lookup("dev").unwrap()), env(&[(ENV_BIND, "")]));
        assert_eq!(
            resolver.get_with_source(ENV_BIND),
            Some((String::new(), Source::Operator))
        );
    }

    #[test]
    fn a_profile_never_supplies_a_var_outside_its_own_settings() {
        let resolver = EnvResolver::new(Some(lookup("dev").unwrap()), Vec::new());
        assert_eq!(resolver.get(ENV_CLUSTER_PEERS), None);
        assert_eq!(resolver.get(ENV_BILLING_ENABLED), None);
    }

    #[test]
    fn effective_settings_report_both_sources_in_declaration_order() {
        let resolver = EnvResolver::new(
            Some(lookup("dev").unwrap()),
            env(&[(ENV_MAX_CONNECTIONS, "7")]),
        );
        let effective = resolver.effective_profile_settings();
        assert_eq!(effective.first().map(|(v, _, _)| *v), Some(ENV_BIND));
        let raised = effective
            .iter()
            .find(|(v, _, _)| *v == ENV_MAX_CONNECTIONS)
            .unwrap();
        assert_eq!(raised.1, "7");
        assert_eq!(raised.2, Source::Operator);
    }

    #[test]
    fn no_profile_can_widen_a_per_client_bound() {
        // The bounds that decide what a stranger may cost us are compiled constants with no
        // environment variable. This asserts the property at the level that matters: no profile
        // mentions any of their names, under any spelling.
        const PER_CLIENT: &[&str] = &[
            "MAX_MESSAGE_BYTES",
            "MAX_EVENT_BYTES",
            "MAX_CONNECTIONS_PER_IP",
            "MAX_MSG_PER_WINDOW",
            "MAX_CONN_PER_WINDOW",
            "IDLE_TIMEOUT",
            "ABUSE_",
            "MAX_QUERY_LIMIT",
            "MAX_SUBS_PER_CONN",
            "MAX_FILTERS_PER_REQ",
        ];
        for profile in PROFILES {
            for (var, _) in profile.settings {
                for bound in PER_CLIENT {
                    assert!(
                        !var.contains(bound),
                        "profile {:?} sets {var}, which looks like the per-client bound {bound}",
                        profile.name
                    );
                }
            }
        }
    }
}
