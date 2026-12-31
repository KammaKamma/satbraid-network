//! Named connection profiles for a SatBraid node's Nostr transport.
//!
//! # Why this exists
//!
//! [`crate::config::Config::from_env`] reads eight environment variables, and the interesting
//! decisions between them are not independent: "talk only to the relay I run" is a relay list
//! *and* discovery off *and* tolerating an unroutable address, and getting two of those three
//! right produces a node that silently does something else. A node profile is a named, reviewed
//! set of those values, so that posture is one decision rather than eight.
//!
//! # What a node profile is not
//!
//! **Not a default.** No profile is applied unless `SATBRAID_NOSTR_PROFILE` names one. Unset, a
//! node behaves exactly as it did before this module existed. An unknown name is fatal, never a
//! silent fallback — a node that quietly joined the public bootstrap relays when its operator
//! asked for `local-only` would be publishing to strangers against an explicit instruction.
//!
//! **Not an override of the operator.** A profile supplies values only for variables the operator
//! did not set. Their environment wins, variable by variable.
//!
//! **Not infrastructure.** No profile names a relay this project operates — there is none, and
//! [`ONLY_LOOPBACK_RELAYS_MAY_BE_PINNED`] plus its test keep it that way. `local-only` pins
//! loopback, which is the operator's own machine; every other profile either uses the shipped
//! third-party bootstrap list (already documented in [`crate::config`] as a starting point, not a
//! dependency) or requires the operator to name their own relays and refuses to start otherwise.
//!
//! **Not a trust signal.** `resilient` asks more relays to accept a publish before it counts. That
//! bounds *one relay silently dropping your event*; it is a delivery property. It is not evidence,
//! it does not make an offer truer, and several relays agreeing is never confirmation (I-11).

use crate::config::{
    ENV_ALLOW_UNROUTABLE, ENV_DISCOVERY, ENV_MIN_PUBLISH, ENV_RELAYS, ENV_RELAY_STORE, ENV_TIMEOUT,
};

/// Environment variable naming the node profile to apply. Unset means "no profile".
pub const ENV_NODE_PROFILE: &str = "SATBRAID_NOSTR_PROFILE";

/// The only relay addresses a profile is permitted to pin.
///
/// A profile that names a relay is telling a node where to publish. That is acceptable only for
/// the operator's own machine; anything else would make this repository the entry point to the
/// network, which the architecture forbids (ADR-0034). Enforced by
/// `pinned_relays_are_loopback_only`.
pub const ONLY_LOOPBACK_RELAYS_MAY_BE_PINNED: &[&str] = &[
    "ws://127.0.0.1:7447",
    "ws://[::1]:7447",
    "ws://localhost:7447",
];

/// A named set of transport defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeProfile {
    /// The name an operator writes into `SATBRAID_NOSTR_PROFILE`.
    pub name: &'static str,
    /// One line describing who this profile is for.
    pub summary: &'static str,
    /// Why the values are what they are.
    pub rationale: &'static str,
    /// True when this profile leaves the relay list to the shipped third-party bootstrap set.
    pub uses_public_bootstrap: bool,
    /// True when this profile refuses to run unless the operator named their own relays.
    pub requires_operator_relays: bool,
    /// `(variable, value)` defaults, applied only where the operator set nothing.
    pub settings: &'static [(&'static str, &'static str)],
}

/// Every node profile shipped in-tree.
pub const NODE_PROFILES: &[NodeProfile] = &[
    NodeProfile {
        name: "local-only",
        summary: "Talks to a relay on this machine and nowhere else. Pairs with the relay's `dev` \
                  profile.",
        rationale: "For developing, testing and demos: nothing this node publishes leaves the \
                    host. Discovery is off because learning relays from the wider network is \
                    exactly what this posture is refusing to do, and unroutable addresses are \
                    allowed because loopback is one — that widening is confined to this profile \
                    and is the reason it may pin a relay at all. A node here is fully functional \
                    and completely alone; that is the point, not a limitation to work around.",
        uses_public_bootstrap: false,
        requires_operator_relays: false,
        settings: &[
            (ENV_RELAYS, "ws://127.0.0.1:7447"),
            (ENV_DISCOVERY, "0"),
            (ENV_ALLOW_UNROUTABLE, "1"),
            (ENV_MIN_PUBLISH, "1"),
            (ENV_TIMEOUT, "5"),
        ],
    },
    NodeProfile {
        name: "self-hosted",
        summary: "Talks only to relays you name. Refuses to start if you name none.",
        rationale: "For an operator running their own relay, or a known set of them, who does not \
                    want the shipped bootstrap list used as a fallback. Discovery is off: the \
                    point of this posture is a closed, known relay set, and NIP-65 discovery would \
                    quietly reopen it. Because the fallback is deliberately removed, forgetting \
                    `SATBRAID_NOSTR_RELAYS` is fatal rather than silently public.",
        uses_public_bootstrap: false,
        requires_operator_relays: true,
        settings: &[
            (ENV_DISCOVERY, "0"),
            (ENV_MIN_PUBLISH, "1"),
            (ENV_TIMEOUT, "10"),
        ],
    },
    NodeProfile {
        name: "public-bootstrap",
        summary: "The ordinary posture: shipped bootstrap relays, discovery on.",
        rationale: "What a fresh install does today, named so it can be chosen on purpose rather \
                    than arrived at by omission. Two relays must accept a publish for it to count, \
                    because on a public relay set a single acceptance is one stranger's server \
                    having said yes. Discovery is on so the node learns better relays than the \
                    shipped ones and stops depending on them.",
        uses_public_bootstrap: true,
        requires_operator_relays: false,
        settings: &[
            (ENV_DISCOVERY, "1"),
            (ENV_MIN_PUBLISH, "2"),
            (ENV_TIMEOUT, "10"),
        ],
    },
    NodeProfile {
        name: "resilient",
        summary: "Wider reach, a persisted relay book, more relays required per publish.",
        rationale: "For a node that stays up and wants its published offers to survive individual \
                    relays dropping them or going away. The relay book is persisted so what it \
                    learned is not relearned from the bootstrap list on every restart — which is \
                    how a node stops depending on that list at all. Three acceptances bound silent \
                    non-delivery; they are not corroboration, and nothing here may ever be read as \
                    making an offer more likely to be true (I-11).",
        uses_public_bootstrap: true,
        requires_operator_relays: false,
        settings: &[
            (ENV_DISCOVERY, "1"),
            (ENV_MIN_PUBLISH, "3"),
            (ENV_TIMEOUT, "20"),
            (ENV_RELAY_STORE, "relay-book.json"),
        ],
    },
];

/// Why a node profile could not be resolved. Every variant is fatal at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NodeProfileError {
    /// `SATBRAID_NOSTR_PROFILE` named something no profile is called.
    Unknown(String),
    /// `SATBRAID_NOSTR_PROFILE` was set to whitespace or the empty string.
    Empty,
    /// The profile requires the operator to name relays, and they did not.
    RelaysRequired(&'static str),
}

impl core::fmt::Display for NodeProfileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unknown(name) => write!(
                f,
                "{ENV_NODE_PROFILE} is set to {name:?}, which is not a known node profile. Known \
                 profiles: {}. Refusing to fall back — a node that quietly used a different relay \
                 set than the one asked for would publish to the wrong audience.",
                known_node_profile_names().join(", ")
            ),
            Self::Empty => write!(
                f,
                "{ENV_NODE_PROFILE} is set but empty. Unset it to run without a profile, or name \
                 one of: {}.",
                known_node_profile_names().join(", ")
            ),
            Self::RelaysRequired(name) => write!(
                f,
                "node profile {name:?} has no relay fallback by design — set {ENV_RELAYS} to the \
                 relay(s) you run. Falling back to the shipped bootstrap list here would publish \
                 to public third-party relays an operator explicitly chose not to use."
            ),
        }
    }
}

impl std::error::Error for NodeProfileError {}

/// The names of every known node profile, in declaration order.
#[must_use]
pub fn known_node_profile_names() -> Vec<&'static str> {
    NODE_PROFILES.iter().map(|p| p.name).collect()
}

/// Looks a node profile up by name, case-insensitively, tolerating surrounding whitespace.
///
/// # Errors
///
/// [`NodeProfileError::Unknown`] or [`NodeProfileError::Empty`]. Never falls back silently.
pub fn lookup_node_profile(name: &str) -> Result<&'static NodeProfile, NodeProfileError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(NodeProfileError::Empty);
    }
    NODE_PROFILES
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(trimmed))
        .ok_or_else(|| NodeProfileError::Unknown(trimmed.to_owned()))
}

/// Resolves transport variables: the operator's environment first, the profile second.
///
/// Holds an owned snapshot of the environment so configuration can be exercised in tests without
/// mutating process state.
pub struct NodeEnv {
    profile: Option<&'static NodeProfile>,
    operator: Vec<(String, String)>,
}

impl NodeEnv {
    /// Builds a resolver over an explicit operator environment. Used by tests.
    #[must_use]
    pub fn new(profile: Option<&'static NodeProfile>, operator: Vec<(String, String)>) -> Self {
        Self { profile, operator }
    }

    /// Builds a resolver from the real process environment.
    ///
    /// # Errors
    ///
    /// [`NodeProfileError`] if `SATBRAID_NOSTR_PROFILE` names an unknown or empty profile, or if
    /// the named profile requires operator relays and none are set.
    pub fn from_env() -> Result<Self, NodeProfileError> {
        let profile = match std::env::var(ENV_NODE_PROFILE) {
            Ok(raw) => Some(lookup_node_profile(&raw)?),
            Err(_) => None,
        };
        let resolver = Self {
            profile,
            operator: std::env::vars().collect(),
        };
        resolver.check_required_relays()?;
        Ok(resolver)
    }

    /// The active node profile, if any.
    #[must_use]
    pub const fn profile(&self) -> Option<&'static NodeProfile> {
        self.profile
    }

    /// Fails when the active profile requires operator-named relays and none are configured.
    ///
    /// # Errors
    ///
    /// [`NodeProfileError::RelaysRequired`].
    pub fn check_required_relays(&self) -> Result<(), NodeProfileError> {
        let Some(profile) = self.profile else {
            return Ok(());
        };
        if !profile.requires_operator_relays {
            return Ok(());
        }
        match self.get(ENV_RELAYS) {
            Some(value) if !value.trim().is_empty() => Ok(()),
            _ => Err(NodeProfileError::RelaysRequired(profile.name)),
        }
    }

    /// The value for `var`: the operator's if they set it, else the profile's, else none.
    #[must_use]
    pub fn get(&self, var: &str) -> Option<String> {
        if let Some((_, value)) = self.operator.iter().find(|(k, _)| k == var) {
            return Some(value.clone());
        }
        self.profile
            .and_then(|p| p.settings.iter().find(|(k, _)| *k == var))
            .map(|(_, v)| (*v).to_owned())
    }

    /// Every variable the active profile supplies, with the value actually in force.
    ///
    /// Empty when no profile is active. Declaration order, so startup logging is stable.
    #[must_use]
    pub fn effective_settings(&self) -> Vec<(&'static str, String)> {
        let Some(profile) = self.profile else {
            return Vec::new();
        };
        profile
            .settings
            .iter()
            .filter_map(|(var, _)| self.get(var).map(|value| (*var, value)))
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_BOOTSTRAP_RELAYS;

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn every_node_profile_has_a_unique_name() {
        let mut names = known_node_profile_names();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), before);
    }

    #[test]
    fn pinned_relays_are_loopback_only() {
        for profile in NODE_PROFILES {
            let Some((_, relays)) = profile.settings.iter().find(|(k, _)| *k == ENV_RELAYS) else {
                continue;
            };
            for relay in relays.split(',') {
                assert!(
                    ONLY_LOOPBACK_RELAYS_MAY_BE_PINNED.contains(&relay.trim()),
                    "profile {:?} pins {relay}, which is not this operator's own machine. A \
                     shipped relay address would make this repository an entry point.",
                    profile.name
                );
            }
        }
    }

    #[test]
    fn no_profile_names_a_public_relay() {
        // Distinct from the test above and worth stating separately: not only must a pinned relay
        // be loopback, it must specifically never be one of the shipped third-party bootstrap
        // relays. Those are a fallback of last resort, never something a profile hardcodes.
        for profile in NODE_PROFILES {
            for (_, value) in profile.settings {
                for public in DEFAULT_BOOTSTRAP_RELAYS {
                    assert!(
                        !value.contains(public),
                        "profile {:?} hardcodes the bootstrap relay {public}",
                        profile.name
                    );
                }
            }
        }
    }

    #[test]
    fn unroutable_relays_are_only_allowed_where_a_loopback_relay_is_pinned() {
        for profile in NODE_PROFILES {
            let allows = profile
                .settings
                .iter()
                .any(|(k, v)| *k == ENV_ALLOW_UNROUTABLE && matches!(v.trim(), "1" | "true"));
            if !allows {
                continue;
            }
            let pins_loopback = profile
                .settings
                .iter()
                .find(|(k, _)| *k == ENV_RELAYS)
                .is_some_and(|(_, relays)| {
                    relays
                        .split(',')
                        .all(|r| ONLY_LOOPBACK_RELAYS_MAY_BE_PINNED.contains(&r.trim()))
                });
            assert!(
                pins_loopback,
                "profile {:?} allows unroutable relays without confining itself to loopback",
                profile.name
            );
        }
    }

    #[test]
    fn a_profile_that_forbids_the_bootstrap_fallback_requires_operator_relays_or_pins_its_own() {
        for profile in NODE_PROFILES {
            if profile.uses_public_bootstrap {
                continue;
            }
            let pins = profile.settings.iter().any(|(k, _)| *k == ENV_RELAYS);
            assert!(
                pins || profile.requires_operator_relays,
                "profile {:?} uses neither the bootstrap list, its own pin, nor a requirement — \
                 it has no relays at all",
                profile.name
            );
        }
    }

    #[test]
    fn every_numeric_value_parses() {
        for profile in NODE_PROFILES {
            for (var, value) in profile.settings {
                if *var == ENV_MIN_PUBLISH || *var == ENV_TIMEOUT {
                    assert!(
                        value.parse::<u64>().is_ok(),
                        "profile {:?} sets {var}={value}",
                        profile.name
                    );
                }
            }
        }
    }

    #[test]
    fn an_unknown_profile_is_an_error() {
        assert_eq!(
            lookup_node_profile("local_only"),
            Err(NodeProfileError::Unknown("local_only".to_owned()))
        );
    }

    #[test]
    fn an_empty_profile_name_is_an_error() {
        assert_eq!(lookup_node_profile("  "), Err(NodeProfileError::Empty));
    }

    #[test]
    fn the_unknown_error_lists_the_known_names() {
        let msg = lookup_node_profile("nope").unwrap_err().to_string();
        for name in known_node_profile_names() {
            assert!(msg.contains(name), "{msg}");
        }
    }

    #[test]
    fn lookup_trims_and_ignores_case() {
        assert_eq!(
            lookup_node_profile(" RESILIENT ").unwrap().name,
            "resilient"
        );
    }

    #[test]
    fn local_only_supplies_a_loopback_relay_and_disables_discovery() {
        let resolver = NodeEnv::new(Some(lookup_node_profile("local-only").unwrap()), Vec::new());
        assert_eq!(
            resolver.get(ENV_RELAYS).as_deref(),
            Some("ws://127.0.0.1:7447")
        );
        assert_eq!(resolver.get(ENV_DISCOVERY).as_deref(), Some("0"));
    }

    #[test]
    fn the_operator_relay_list_wins_over_a_pinned_one() {
        let resolver = NodeEnv::new(
            Some(lookup_node_profile("local-only").unwrap()),
            env(&[(ENV_RELAYS, "wss://relay.example.test")]),
        );
        assert_eq!(
            resolver.get(ENV_RELAYS).as_deref(),
            Some("wss://relay.example.test")
        );
    }

    #[test]
    fn self_hosted_without_relays_is_refused() {
        let resolver = NodeEnv::new(
            Some(lookup_node_profile("self-hosted").unwrap()),
            Vec::new(),
        );
        assert_eq!(
            resolver.check_required_relays(),
            Err(NodeProfileError::RelaysRequired("self-hosted"))
        );
    }

    #[test]
    fn self_hosted_with_blank_relays_is_refused_too() {
        let resolver = NodeEnv::new(
            Some(lookup_node_profile("self-hosted").unwrap()),
            env(&[(ENV_RELAYS, "   ")]),
        );
        assert!(resolver.check_required_relays().is_err());
    }

    #[test]
    fn self_hosted_with_relays_is_accepted() {
        let resolver = NodeEnv::new(
            Some(lookup_node_profile("self-hosted").unwrap()),
            env(&[(ENV_RELAYS, "wss://relay.example.test")]),
        );
        assert_eq!(resolver.check_required_relays(), Ok(()));
    }

    #[test]
    fn no_profile_means_no_supplied_values_and_no_requirement() {
        let resolver = NodeEnv::new(None, Vec::new());
        assert_eq!(resolver.get(ENV_RELAYS), None);
        assert_eq!(resolver.get(ENV_DISCOVERY), None);
        assert!(resolver.effective_settings().is_empty());
        assert_eq!(resolver.check_required_relays(), Ok(()));
    }

    #[test]
    fn effective_settings_report_the_value_in_force() {
        let resolver = NodeEnv::new(
            Some(lookup_node_profile("resilient").unwrap()),
            env(&[(ENV_MIN_PUBLISH, "1")]),
        );
        let effective = resolver.effective_settings();
        let min = effective
            .iter()
            .find(|(v, _)| *v == ENV_MIN_PUBLISH)
            .unwrap();
        assert_eq!(min.1, "1");
    }
}
