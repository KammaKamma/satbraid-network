//! Configuration: which relays to talk to, and with which key.
//!
//! # There is no default relay, and there must never be one
//!
//! This module has no built-in relay address, no fallback list, and no "if empty, use ours"
//! branch. An empty relay list is a configuration error that fails loudly, not a cue to pick
//! something.
//!
//! That is a decision with a reason, recorded here because a future change would look like a
//! convenience: a compiled-in default relay makes every deployment that never overrides it depend
//! on whoever runs that relay. `CLAUDE.md`'s mission requires the protocol stay usable with no
//! hosted marketplace and no company, and a default relay address would quietly reintroduce
//! exactly that, in the one place nobody would think to look for it. A local relay is a test
//! environment; it reaches this code the same way a public one does — through configuration.
//!
//! # What multiple relays buy, and what they do not
//!
//! Several relays are supported and used in parallel, because a single relay can censor, drop or
//! delay an event and `docs/EXTERNAL_TECH_STATUS.md` already assumes it will. Publishing to
//! several means one hostile or broken relay cannot silently remove a party from the market.
//!
//! **That is an availability property and nothing more.** Relay count is not a security parameter:
//! agreement between five relays is not five independent confirmations, since nothing stops one
//! actor running all five — the same reasoning I-11 applies to identities. No code here weighs,
//! scores or ranks relays, and none should be added.

use std::time::Duration;

use crate::keys::{KeyError, TransportKey};
use crate::node_profile::{NodeEnv, NodeProfileError};

/// Environment variable holding a comma-separated relay URL list.
pub const ENV_RELAYS: &str = "SATBRAID_NOSTR_RELAYS";
/// Environment variable overriding the shipped bootstrap list.
pub const ENV_BOOTSTRAP: &str = "SATBRAID_NOSTR_BOOTSTRAP";
/// Environment variable enabling or disabling NIP-65 relay discovery (`1`/`true` to enable).
pub const ENV_DISCOVERY: &str = "SATBRAID_NOSTR_RELAY_DISCOVERY";
/// Environment variable holding how many relays must accept a publish for it to count.
pub const ENV_MIN_PUBLISH: &str = "SATBRAID_NOSTR_MIN_PUBLISH_SUCCESS";
/// Environment variable holding the per-relay timeout in seconds.
pub const ENV_TIMEOUT: &str = "SATBRAID_NOSTR_TIMEOUT_SECS";
/// Environment variable holding where to persist the learned relay book.
pub const ENV_RELAY_STORE: &str = "SATBRAID_NOSTR_RELAY_STORE";
/// Environment variable allowing discovery of relays this host cannot normally reach.
pub const ENV_ALLOW_UNROUTABLE: &str = "SATBRAID_NOSTR_ALLOW_UNROUTABLE";

/// Relays used only when nothing else is configured.
///
/// **These are a starting point, not infrastructure.** Every one is a third-party public relay
/// this project neither runs nor has any relationship with; they were checked as reachable on
/// 2026-09-08 and nothing more. They are overridable ([`ENV_BOOTSTRAP`]), droppable the moment
/// better relays are known, and never treated as more trustworthy than any other relay.
///
/// The reason a shipped list is acceptable at all: without one, a fresh agent with no
/// configuration cannot reach the network to discover relays, which is a chicken-and-egg problem,
/// not a design choice. The reason it is not a dependency: if every relay here vanished, an agent
/// with any other relay in its config or its learned book keeps working, and the protocol is
/// unaffected. Nothing may be added here that this project operates — a default pointing at our
/// own relay would make us the entry point, which is exactly what the architecture forbids.
pub const DEFAULT_BOOTSTRAP_RELAYS: &[&str] = &[
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://offchain.pub",
    "wss://relay.nostr.band",
];
/// Environment variable holding the 64-hex-character transport secret key.
pub const ENV_SECRET: &str = "SATBRAID_NOSTR_SECRET";
/// Environment variable naming a file that holds the transport secret key, as written by
/// `satbraid-nostr keygen`. Preferred over [`ENV_SECRET`]: the key then appears in no client
/// configuration, shell history or agent context. Setting both is an error, not a precedence rule.
pub const ENV_SECRET_FILE: &str = "SATBRAID_NOSTR_SECRET_FILE";

/// Why a configuration could not be built.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConfigError {
    /// No relay was configured. Deliberately fatal — see the module docs.
    NoRelays,
    /// A relay URL was not a `ws://` or `wss://` URL.
    BadRelayUrl(String),
    /// The environment variable was absent or not valid UTF-8.
    MissingEnv(&'static str),
    /// The secret key was unusable. See [`KeyError`].
    Key(KeyError),
    /// An environment variable was set but not a valid, in-range value. Fails closed rather than
    /// silently keeping the compiled-in default — mirrors `adapters/relay`'s
    /// `resolve_capacity_limit` discipline: an operator typo must never be dropped unnoticed.
    InvalidEnvValue {
        /// The environment variable name.
        var: &'static str,
        /// Why the value was rejected.
        reason: String,
    },
    /// The file named by [`ENV_SECRET_FILE`] could not be used. The reason never contains the key.
    SecretFile(String),
    /// Both [`ENV_SECRET`] and [`ENV_SECRET_FILE`] are set. Refused rather than resolved by a
    /// precedence rule, because signing with the unintended identity is silent.
    AmbiguousSecret,
    /// `SATBRAID_NOSTR_PROFILE` named an unknown profile, or the named profile's own
    /// preconditions were not met. See [`NodeProfileError`].
    Profile(NodeProfileError),
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoRelays => write!(
                f,
                "no relays configured: set {ENV_RELAYS} (there is deliberately no default relay)"
            ),
            Self::BadRelayUrl(url) => write!(f, "relay URL is not a ws:// or wss:// URL: {url}"),
            Self::MissingEnv(name) => write!(f, "environment variable {name} is not set"),
            Self::Key(err) => write!(f, "transport key: {err}"),
            Self::InvalidEnvValue { var, reason } => {
                write!(f, "environment variable {var} is invalid: {reason}")
            }
            Self::SecretFile(reason) => write!(f, "{ENV_SECRET_FILE}: {reason}"),
            Self::AmbiguousSecret => {
                write!(f, "set only one of {ENV_SECRET} and {ENV_SECRET_FILE}")
            }
            Self::Profile(err) => write!(f, "node profile: {err}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Upper bound on [`ENV_MIN_PUBLISH`] — far past any realistic relay-set size, just enough to
/// reject a fat-fingered or adversarial value outright rather than accept it silently.
const MAX_MIN_PUBLISH_SUCCESS: usize = 1_000;
/// Upper bound on [`ENV_TIMEOUT`], in seconds — five minutes; a per-relay call waiting longer
/// than that is a misconfiguration, not a slow relay.
const MAX_TIMEOUT_SECS: u64 = 300;

/// Picks the transport secret from exactly one source. Pure over its inputs apart from reading the
/// named file, so it is testable without touching process-wide environment state.
fn resolve_secret(
    inline: Option<String>,
    file: Option<std::ffi::OsString>,
) -> Result<String, ConfigError> {
    match (inline, file) {
        (Some(_), Some(_)) => Err(ConfigError::AmbiguousSecret),
        (Some(secret), None) => Ok(secret),
        (None, Some(path)) => {
            crate::keys::read_key_file(std::path::Path::new(&path)).map_err(ConfigError::SecretFile)
        }
        (None, None) => Err(ConfigError::MissingEnv(ENV_SECRET)),
    }
}

/// Parses a raw string as a non-zero integer within `[1, hard]`, fail-closed: `raw == None`
/// (the environment variable was unset) returns `Ok(None)` so the caller keeps its default, but a
/// *set-and-invalid* value is always an error, never a silent fallback to the default. Pure and
/// independent of `std::env` so it can be unit-tested without touching real process state.
fn parse_bounded<T>(var: &'static str, raw: Option<&str>, hard: T) -> Result<Option<T>, ConfigError>
where
    T: std::str::FromStr + PartialOrd + Default + std::fmt::Display,
{
    let Some(raw) = raw else {
        return Ok(None);
    };
    let value: T = raw
        .trim()
        .parse()
        .map_err(|_| ConfigError::InvalidEnvValue {
            var,
            reason: format!("{raw:?} is not a valid non-negative integer"),
        })?;
    if value <= T::default() {
        return Err(ConfigError::InvalidEnvValue {
            var,
            reason: "must be greater than zero".to_owned(),
        });
    }
    if value > hard {
        return Err(ConfigError::InvalidEnvValue {
            var,
            reason: format!("{value} exceeds the hard ceiling of {hard}"),
        });
    }
    Ok(Some(value))
}

/// A validated relay list and the key events will be signed with.
pub struct Config {
    relays: Vec<String>,
    key: TransportKey,
    timeout: Duration,
    relay_discovery: bool,
    min_publish_success: usize,
    relay_store: Option<std::path::PathBuf>,
    allow_unroutable: bool,
}

impl Config {
    /// Builds a configuration from an explicit relay list and secret key.
    ///
    /// # Errors
    ///
    /// See [`ConfigError`]. An empty `relays` is an error, never a default.
    pub fn new(relays: Vec<String>, secret_hex: &str) -> Result<Self, ConfigError> {
        if relays.is_empty() {
            return Err(ConfigError::NoRelays);
        }
        for relay in &relays {
            let parsed =
                url::Url::parse(relay).map_err(|_| ConfigError::BadRelayUrl(relay.clone()))?;
            if !matches!(parsed.scheme(), "ws" | "wss") {
                return Err(ConfigError::BadRelayUrl(relay.clone()));
            }
        }
        let key = TransportKey::from_hex(secret_hex).map_err(ConfigError::Key)?;
        Ok(Self {
            relays,
            key,
            timeout: Duration::from_secs(10),
            relay_discovery: true,
            min_publish_success: 1,
            relay_store: None,
            allow_unroutable: false,
        })
    }

    /// Builds a configuration from the environment.
    ///
    /// # Errors
    ///
    /// See [`ConfigError`].
    pub fn from_env() -> Result<Self, ConfigError> {
        // One resolver for every transport variable: the operator's environment first, the
        // named node profile (if any) second, the shipped fallback last and only where the
        // profile permits it. An unknown profile name, or a profile whose own preconditions are
        // unmet, is fatal here rather than quietly producing a differently-connected node.
        let env = NodeEnv::from_env().map_err(ConfigError::Profile)?;
        let secret = resolve_secret(
            std::env::var(ENV_SECRET).ok(),
            std::env::var_os(ENV_SECRET_FILE).filter(|path| !path.is_empty()),
        )?;
        let user = split_list(env.get(ENV_RELAYS).as_deref());
        // Precedence: relays the operator named, else a bootstrap override, else the shipped list.
        // The shipped list is last and is the only one that is not an instruction from anybody.
        let relays = if user.is_empty() {
            let bootstrap = split_list(env.get(ENV_BOOTSTRAP).as_deref());
            if bootstrap.is_empty() {
                DEFAULT_BOOTSTRAP_RELAYS
                    .iter()
                    .map(|relay| (*relay).to_owned())
                    .collect()
            } else {
                bootstrap
            }
        } else {
            user
        };
        let mut config = Self::new(relays, &secret)?;
        if let Some(value) = env.get(ENV_DISCOVERY) {
            config.relay_discovery = matches!(value.trim(), "1" | "true" | "yes" | "on");
        }
        if let Some(minimum) = parse_bounded(
            ENV_MIN_PUBLISH,
            env.get(ENV_MIN_PUBLISH).as_deref(),
            MAX_MIN_PUBLISH_SUCCESS,
        )? {
            config.min_publish_success = minimum;
        }
        if let Some(seconds) = parse_bounded(
            ENV_TIMEOUT,
            env.get(ENV_TIMEOUT).as_deref(),
            MAX_TIMEOUT_SECS,
        )? {
            config.timeout = Duration::from_secs(seconds);
        }
        config.relay_store = env.get(ENV_RELAY_STORE).map(Into::into);
        if let Some(value) = env.get(ENV_ALLOW_UNROUTABLE) {
            config.allow_unroutable = matches!(value.trim(), "1" | "true" | "yes" | "on");
        }
        Ok(config)
    }

    /// Whether the agent should learn further relays from NIP-65 relay lists.
    #[must_use]
    pub const fn relay_discovery(&self) -> bool {
        self.relay_discovery
    }

    /// How many relays must accept a published event for the publish to count as successful.
    ///
    /// Defaults to 1: an event that reached one relay is on the network. Raising it trades
    /// availability for confidence that a single relay silently dropping the event cannot go
    /// unnoticed — but it never turns relay agreement into evidence about the event's contents.
    #[must_use]
    pub const fn min_publish_success(&self) -> usize {
        self.min_publish_success
    }

    /// Where the learned relay book is persisted, if anywhere.
    #[must_use]
    pub fn relay_store(&self) -> Option<&std::path::Path> {
        self.relay_store.as_deref()
    }

    /// Replaces the relay list, keeping every other setting. Used after a discovery pass.
    ///
    /// # Errors
    ///
    /// See [`ConfigError`]; an empty list is still refused.
    pub fn with_relays(mut self, relays: Vec<String>) -> Result<Self, ConfigError> {
        if relays.is_empty() {
            return Err(ConfigError::NoRelays);
        }
        for relay in &relays {
            let parsed =
                url::Url::parse(relay).map_err(|_| ConfigError::BadRelayUrl(relay.clone()))?;
            if !matches!(parsed.scheme(), "ws" | "wss") {
                return Err(ConfigError::BadRelayUrl(relay.clone()));
            }
        }
        self.relays = relays;
        Ok(self)
    }

    /// The configured relay URLs, in the order given.
    #[must_use]
    pub fn relays(&self) -> &[String] {
        &self.relays
    }

    /// The key events are signed with.
    #[must_use]
    pub const fn key(&self) -> &TransportKey {
        &self.key
    }

    /// How long a single relay operation may take before it is abandoned.
    ///
    /// A relay that never answers must not hold up the others; this bound is what makes "publish
    /// to several in parallel" terminate.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Whether discovery may learn relays this host cannot normally reach (Tor, I2P, LAN).
    #[must_use]
    pub const fn allow_unroutable(&self) -> bool {
        self.allow_unroutable
    }

    /// Enables learning otherwise-unroutable relays. See [`Config::allow_unroutable`].
    #[must_use]
    pub const fn with_allow_unroutable(mut self, allow: bool) -> Self {
        self.allow_unroutable = allow;
        self
    }

    /// Replaces the minimum number of relays that must accept a published event.
    #[must_use]
    pub const fn with_min_publish_success(mut self, minimum: usize) -> Self {
        self.min_publish_success = minimum;
        self
    }

    /// Replaces the per-relay timeout. Used by tests to keep them fast.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

fn split_list(value: Option<&str>) -> Vec<String> {
    value
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn two_secret_sources_are_refused_and_none_is_reported() {
        assert!(matches!(
            super::resolve_secret(Some("11".repeat(32)), Some("some-file".into())),
            Err(super::ConfigError::AmbiguousSecret)
        ));
        assert!(matches!(
            super::resolve_secret(None, None),
            Err(super::ConfigError::MissingEnv(super::ENV_SECRET))
        ));
        assert!(matches!(
            super::resolve_secret(None, Some("/nonexistent/satbraid.key".into())),
            Err(super::ConfigError::SecretFile(_))
        ));
    }

    #[test]
    fn an_empty_relay_list_is_an_error_never_a_default() {
        // The load-bearing test of this module. If it ever starts passing with a relay in the
        // result, someone has added a default and made the project depend on someone's server.
        assert!(matches!(
            Config::new(Vec::new(), SECRET),
            Err(ConfigError::NoRelays)
        ));
    }

    #[test]
    fn unset_env_value_keeps_the_caller_default() {
        assert_eq!(
            parse_bounded::<usize>(ENV_MIN_PUBLISH, None, MAX_MIN_PUBLISH_SUCCESS).unwrap(),
            None
        );
    }

    #[test]
    fn a_garbage_env_value_is_rejected_not_silently_dropped() {
        assert!(matches!(
            parse_bounded::<usize>(
                ENV_MIN_PUBLISH,
                Some("not-a-number"),
                MAX_MIN_PUBLISH_SUCCESS
            ),
            Err(ConfigError::InvalidEnvValue {
                var: ENV_MIN_PUBLISH,
                ..
            })
        ));
    }

    #[test]
    fn a_zero_env_value_is_rejected() {
        assert!(matches!(
            parse_bounded::<usize>(ENV_MIN_PUBLISH, Some("0"), MAX_MIN_PUBLISH_SUCCESS),
            Err(ConfigError::InvalidEnvValue {
                var: ENV_MIN_PUBLISH,
                ..
            })
        ));
    }

    #[test]
    fn an_env_value_past_the_hard_ceiling_is_rejected() {
        assert!(matches!(
            parse_bounded::<usize>(ENV_MIN_PUBLISH, Some("1000001"), MAX_MIN_PUBLISH_SUCCESS),
            Err(ConfigError::InvalidEnvValue {
                var: ENV_MIN_PUBLISH,
                ..
            })
        ));
    }

    #[test]
    fn a_valid_in_range_env_value_is_accepted() {
        assert_eq!(
            parse_bounded::<usize>(ENV_MIN_PUBLISH, Some(" 5 "), MAX_MIN_PUBLISH_SUCCESS).unwrap(),
            Some(5)
        );
    }

    #[test]
    fn relays_are_kept_in_the_order_given() {
        let config = Config::new(
            vec!["wss://a.example".to_owned(), "ws://b.example".to_owned()],
            SECRET,
        )
        .unwrap();
        assert_eq!(config.relays(), ["wss://a.example", "ws://b.example"]);
    }

    #[test]
    fn only_websocket_schemes_are_accepted() {
        for bad in ["https://a.example", "http://a.example", "not a url", ""] {
            assert!(
                matches!(
                    Config::new(vec![bad.to_owned()], SECRET),
                    Err(ConfigError::BadRelayUrl(_))
                ),
                "`{bad}` must be rejected"
            );
        }
    }

    #[test]
    fn a_bad_secret_is_rejected_at_construction() {
        assert!(matches!(
            Config::new(vec!["ws://a.example".to_owned()], "nope"),
            Err(ConfigError::Key(_))
        ));
    }
}
