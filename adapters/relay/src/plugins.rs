//! A small library of ready-made relay plugins.
//!
//! [`crate::plugin`] is the framework: hooks, a registry, an audit log. This module is the part an
//! operator actually uses — the postures people keep hand-rolling, written once, with the reasons
//! and the limits attached.
//!
//! # The one rule these all obey
//!
//! **A plugin narrows; it never widens, and it never edits.** Every plugin here returns
//! [`HookResult::Continue`] or [`HookResult::Reject`], and none ever returns
//! [`HookResult::Modified`] — asserted by `no_builtin_plugin_ever_modifies_an_event`. That is not
//! stylistic. `on_event_pre_store` runs after the id and signature have been verified, so a plugin
//! that edits an event there is asking the relay to serve something its author did not sign;
//! `server.rs` re-checks and refuses, but the honest thing is not to try. Equally, nothing here
//! can *raise* a limit: the relay's own bounds are applied by `server.rs` and `store.rs` either
//! side of these hooks, so a plugin can only subtract.
//!
//! # What none of these establish
//!
//! A relay that accepted an event has checked that it is well-formed and signed. These plugins
//! narrow *which* well-formed signed events it will keep. Neither is a statement about whether
//! anything the event claims is true, and neither can be (I-10, I-11). [`PubkeyAllowlistPlugin`]
//! in particular restricts who may write to your relay; it does not make what they write
//! trustworthy, and a relay's allowlist must never be read by anything downstream as identity,
//! reputation or collateral. Assume Sybil: one key is not one actor.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

use crate::filter::Filter;
use crate::plugin::{HookResult, PluginContext, RelayPlugin};

/// Accepts only events whose `kind` is in an explicit set.
///
/// The posture behind it: a relay run for SatBraid discovery has no reason to carry long-form
/// articles or someone's photo album, and every kind it declines is storage and scan cost it never
/// pays. Kinds are numbers on the wire, so this is a cheap check made before anything expensive.
///
/// Empty is meaningful and refused at construction: a relay that accepts no kind at all is almost
/// certainly a configuration mistake, and it would present as "my events vanish" rather than as an
/// error.
pub struct KindAllowlistPlugin {
    allowed: BTreeSet<u64>,
    description: String,
    rejected: AtomicU64,
}

impl KindAllowlistPlugin {
    /// Builds an allowlist plugin.
    ///
    /// # Errors
    ///
    /// Returns `Err` when `kinds` is empty — see the type docs for why that is not allowed.
    pub fn new(kinds: impl IntoIterator<Item = u64>) -> Result<Self, &'static str> {
        let allowed: BTreeSet<u64> = kinds.into_iter().collect();
        if allowed.is_empty() {
            return Err("a kind allowlist with no kinds would reject every event ever published");
        }
        let listed: Vec<String> = allowed.iter().map(u64::to_string).collect();
        Ok(Self {
            description: format!("Accepts only event kinds: {}", listed.join(", ")),
            allowed,
            rejected: AtomicU64::new(0),
        })
    }

    /// How many events this plugin has turned away.
    #[must_use]
    pub fn rejected_count(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }
}

impl RelayPlugin for KindAllowlistPlugin {
    fn name(&self) -> &str {
        "kind-allowlist"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn on_event_pre_store(
        &self,
        _ctx: &PluginContext,
        event: &mut Value,
        _ip: &IpAddr,
    ) -> HookResult {
        let kind = event.get("kind").and_then(Value::as_u64);
        match kind {
            Some(kind) if self.allowed.contains(&kind) => HookResult::Continue,
            Some(kind) => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                HookResult::Reject(format!("kind {kind} is not carried by this relay"))
            }
            // Unreachable in the server path — structure validation already required a numeric
            // kind — but a plugin must not assume the order it is called in.
            None => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                HookResult::Reject("event has no numeric kind".to_owned())
            }
        }
    }
}

/// Accepts writes only from an explicit set of pubkeys.
///
/// For a relay an operator runs for their own agents, or for a known group. Reads are untouched:
/// this hook is on the write path only, so the relay stays readable by anyone who can reach it.
/// Making it unreadable is a network decision (bind address, firewall, TLS terminator), not a
/// plugin one, and conflating the two produces a relay that looks private and is not.
///
/// This is an access-control list, not an identity system. See the module docs.
pub struct PubkeyAllowlistPlugin {
    allowed: BTreeSet<String>,
    description: String,
    rejected: AtomicU64,
}

impl PubkeyAllowlistPlugin {
    /// Builds a pubkey allowlist. Keys are 64-character lowercase hex, as they appear on the wire.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the list is empty, or when an entry is not 64 hex characters — a typo'd
    /// key would silently lock out the agent it was meant to admit.
    pub fn new(pubkeys: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut allowed = BTreeSet::new();
        for key in pubkeys {
            let key = key.trim().to_lowercase();
            if key.len() != 64 || !key.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!(
                    "{key:?} is not a 64-character hex pubkey; refusing to build an allowlist \
                     that would silently exclude the key it was meant to admit"
                ));
            }
            allowed.insert(key);
        }
        if allowed.is_empty() {
            return Err("a pubkey allowlist with no keys would reject every write".to_owned());
        }
        Ok(Self {
            description: format!("Accepts writes from {} pubkey(s) only", allowed.len()),
            allowed,
            rejected: AtomicU64::new(0),
        })
    }

    /// How many writes this plugin has turned away.
    #[must_use]
    pub fn rejected_count(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }
}

impl RelayPlugin for PubkeyAllowlistPlugin {
    fn name(&self) -> &str {
        "pubkey-allowlist"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn on_event_pre_store(
        &self,
        _ctx: &PluginContext,
        event: &mut Value,
        _ip: &IpAddr,
    ) -> HookResult {
        let pubkey = event
            .get("pubkey")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase();
        if self.allowed.contains(&pubkey) {
            HookResult::Continue
        } else {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            // Deliberately does not echo the key back: the rejection reason is sent to whoever
            // tried, and telling a stranger which keys are on the list is free reconnaissance.
            HookResult::Reject("this relay does not accept writes from that key".to_owned())
        }
    }
}

/// Accepts only events whose `created_at` falls inside a window narrower than the relay's own.
///
/// `config::EVENT_MAX_PAST_SECS` is three years, which is right for a general relay and far wider
/// than a discovery relay needs: an offer from 2023 is not discovery, it is archaeology. Narrowing
/// the window keeps the store spent on events someone might actually act on.
///
/// This narrows only. The compiled bounds still apply first, so a window wider than the relay's
/// own changes nothing — which is why `max_future_secs` is clamped at construction rather than
/// trusted, and why there is no way to express "accept older than the relay would".
pub struct EventAgeWindowPlugin {
    max_age_secs: u64,
    max_future_secs: u64,
    description: String,
    rejected: AtomicU64,
}

impl EventAgeWindowPlugin {
    /// Builds an age-window plugin. `max_age_secs` must be non-zero.
    ///
    /// `max_future_secs` is clamped to the relay's own compiled allowance: a plugin exists to
    /// narrow, and one that accepted events further into the future than the relay does would be
    /// widening a bound it does not own.
    ///
    /// # Errors
    ///
    /// Returns `Err` when `max_age_secs` is zero, which would reject every event including one
    /// published this instant.
    pub fn new(max_age_secs: u64, max_future_secs: u64) -> Result<Self, &'static str> {
        if max_age_secs == 0 {
            return Err("a zero-second age window rejects every event, including a fresh one");
        }
        let max_future_secs = max_future_secs.min(crate::config::EVENT_MAX_FUTURE_SECS);
        Ok(Self {
            description: format!(
                "Accepts events created within the last {max_age_secs}s (and at most \
                 {max_future_secs}s ahead)"
            ),
            max_age_secs,
            max_future_secs,
            rejected: AtomicU64::new(0),
        })
    }

    /// The decision, as a pure function of the two timestamps. Separated so it is testable
    /// without a clock, which is the only way to test a boundary honestly.
    ///
    /// # Errors
    ///
    /// The reason the event falls outside the window, ready to send back to the client.
    pub fn verdict(&self, created_at: u64, now_secs: u64) -> Result<(), String> {
        if created_at > now_secs.saturating_add(self.max_future_secs) {
            return Err(format!(
                "created_at is more than {}s in the future",
                self.max_future_secs
            ));
        }
        if created_at < now_secs.saturating_sub(self.max_age_secs) {
            return Err(format!(
                "created_at is older than this relay's {}s retention window",
                self.max_age_secs
            ));
        }
        Ok(())
    }

    /// How many events this plugin has turned away.
    #[must_use]
    pub fn rejected_count(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }
}

impl RelayPlugin for EventAgeWindowPlugin {
    fn name(&self) -> &str {
        "event-age-window"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn on_event_pre_store(
        &self,
        ctx: &PluginContext,
        event: &mut Value,
        _ip: &IpAddr,
    ) -> HookResult {
        let created_at = event.get("created_at").and_then(Value::as_u64).unwrap_or(0);
        // `ctx.timestamp` is the relay's clock at the start of this hook. Using it rather than
        // reading the clock again keeps every plugin in one invocation agreeing about "now".
        match self.verdict(created_at, ctx.timestamp) {
            Ok(()) => HookResult::Continue,
            Err(reason) => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                HookResult::Reject(reason)
            }
        }
    }
}

/// Clamps how much work one subscription may ask for.
///
/// A `REQ` naming no ids and no authors is answered by scanning everything stored, and the per-IP
/// rate limit counts *messages*, not work — so the cheapest and the most expensive `REQ` cost a
/// client exactly the same (see `lib.rs`'s amplification measurement). This narrows the expensive
/// shape: every filter's `limit` is clamped, and a broad filter can additionally be refused
/// outright.
///
/// Refusing broad filters is off by default and should stay off on a discovery relay: "show me
/// recent offers" is a broad filter and is the entire point of the thing. Clamping the limit costs
/// such a client nothing it will notice.
pub struct QueryNarrowingPlugin {
    max_limit: usize,
    refuse_broad_filters: bool,
    description: String,
    narrowed: AtomicU64,
    rejected: AtomicU64,
}

impl QueryNarrowingPlugin {
    /// Builds a query-narrowing plugin. `max_limit` is clamped to the relay's own
    /// `MAX_QUERY_LIMIT`, so this can only ever ask for less than the relay already would.
    ///
    /// # Errors
    ///
    /// Returns `Err` when `max_limit` is zero — a subscription that may return nothing is a
    /// broken relay, not a narrow one.
    pub fn new(max_limit: usize, refuse_broad_filters: bool) -> Result<Self, &'static str> {
        if max_limit == 0 {
            return Err("a zero query limit returns nothing to every subscription");
        }
        let max_limit = max_limit.min(crate::config::MAX_QUERY_LIMIT);
        Ok(Self {
            description: format!(
                "Clamps every subscription filter to {max_limit} results{}",
                if refuse_broad_filters {
                    "; refuses filters naming neither ids nor authors"
                } else {
                    ""
                }
            ),
            max_limit,
            refuse_broad_filters,
            narrowed: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
        })
    }

    /// How many filters this plugin has clamped.
    #[must_use]
    pub fn narrowed_count(&self) -> u64 {
        self.narrowed.load(Ordering::Relaxed)
    }

    /// How many subscriptions this plugin has refused.
    #[must_use]
    pub fn rejected_count(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }
}

impl RelayPlugin for QueryNarrowingPlugin {
    fn name(&self) -> &str {
        "query-narrowing"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn on_query_pre_execute(
        &self,
        _ctx: &PluginContext,
        _subscription_id: &str,
        filters: &mut Vec<Filter>,
        _ip: &IpAddr,
    ) -> HookResult {
        if self.refuse_broad_filters && filters.iter().any(Filter::is_broad) {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return HookResult::Reject(
                "this relay requires a subscription to name ids or authors".to_owned(),
            );
        }
        for filter in filters.iter_mut() {
            if filter.clamp_limit(self.max_limit) {
                self.narrowed.fetch_add(1, Ordering::Relaxed);
            }
        }
        // Continue, not Modified: the filters were narrowed in place and that is what the relay
        // should now execute. `Modified` is reserved for the event path, where it means "re-check
        // me", and no plugin in this module ever returns it.
        HookResult::Continue
    }
}

/// Environment variable listing the plugins to enable, as a `;`-separated spec.
///
/// Each entry is `name=arg,arg,...`, or a bare `name` where every argument has a default:
///
/// ```text
/// SATBRAID_RELAY_PLUGINS="kind-allowlist=1,30078;query-narrowing=100;event-age-window=86400,900"
/// ```
///
/// Unset means no plugins, which is the previous behaviour exactly.
pub const ENV_PLUGINS: &str = "SATBRAID_RELAY_PLUGINS";

/// Why a plugin spec could not be turned into plugins. Every variant is fatal at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginSpecError {
    /// The entry named a plugin this build does not have.
    UnknownPlugin(String),
    /// An argument was not a number, or there were the wrong number of them.
    BadArguments {
        /// The plugin the entry named.
        plugin: String,
        /// What was wrong.
        reason: String,
    },
    /// The plugin's own constructor refused the arguments.
    Refused {
        /// The plugin the entry named.
        plugin: String,
        /// The constructor's reason.
        reason: String,
    },
}

impl core::fmt::Display for PluginSpecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownPlugin(name) => write!(
                f,
                "{ENV_PLUGINS} names the plugin {name:?}, which this build does not have. \
                 Available: kind-allowlist, pubkey-allowlist, event-age-window, query-narrowing."
            ),
            Self::BadArguments { plugin, reason } => {
                write!(f, "{ENV_PLUGINS}: plugin {plugin:?}: {reason}")
            }
            Self::Refused { plugin, reason } => {
                write!(
                    f,
                    "{ENV_PLUGINS}: plugin {plugin:?} refused its settings: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for PluginSpecError {}

fn numeric_args(plugin: &str, args: &[&str]) -> Result<Vec<u64>, PluginSpecError> {
    args.iter()
        .map(|arg| {
            arg.trim()
                .parse::<u64>()
                .map_err(|_| PluginSpecError::BadArguments {
                    plugin: plugin.to_owned(),
                    reason: format!("{arg:?} is not a non-negative integer"),
                })
        })
        .collect()
}

/// Builds the plugins named by a spec string.
///
/// Fail-closed throughout: an unknown plugin, an unparseable argument or a constructor that
/// refuses its settings is an error, never a silently skipped entry. A relay that started with
/// three of the four restrictions its operator asked for would be the worst possible outcome —
/// it looks like it worked.
///
/// # Errors
///
/// See [`PluginSpecError`].
pub fn from_spec(spec: &str) -> Result<Vec<std::sync::Arc<dyn RelayPlugin>>, PluginSpecError> {
    let mut built: Vec<std::sync::Arc<dyn RelayPlugin>> = Vec::new();
    for entry in spec.split(';') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (name, raw_args) = entry.split_once('=').unwrap_or((entry, ""));
        let name = name.trim();
        let args: Vec<&str> = if raw_args.trim().is_empty() {
            Vec::new()
        } else {
            raw_args.split(',').map(str::trim).collect()
        };
        let refused = |reason: String| PluginSpecError::Refused {
            plugin: name.to_owned(),
            reason,
        };
        match name {
            "kind-allowlist" => {
                let kinds = numeric_args(name, &args)?;
                built.push(std::sync::Arc::new(
                    KindAllowlistPlugin::new(kinds).map_err(|e| refused(e.to_owned()))?,
                ));
            }
            "pubkey-allowlist" => {
                let keys = args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
                built.push(std::sync::Arc::new(
                    PubkeyAllowlistPlugin::new(keys).map_err(refused)?,
                ));
            }
            "event-age-window" => {
                let nums = numeric_args(name, &args)?;
                let (max_age, max_future) = match nums.as_slice() {
                    [age] => (*age, 900),
                    [age, future] => (*age, *future),
                    _ => {
                        return Err(PluginSpecError::BadArguments {
                            plugin: name.to_owned(),
                            reason: "expects max_age_secs[,max_future_secs]".to_owned(),
                        })
                    }
                };
                built.push(std::sync::Arc::new(
                    EventAgeWindowPlugin::new(max_age, max_future)
                        .map_err(|e| refused(e.to_owned()))?,
                ));
            }
            "query-narrowing" => {
                let nums = numeric_args(name, &args)?;
                let (limit, refuse_broad) = match nums.as_slice() {
                    [limit] => (*limit, false),
                    [limit, refuse] => (*limit, *refuse != 0),
                    _ => {
                        return Err(PluginSpecError::BadArguments {
                            plugin: name.to_owned(),
                            reason: "expects max_limit[,refuse_broad_filters]".to_owned(),
                        })
                    }
                };
                let limit = usize::try_from(limit).map_err(|_| PluginSpecError::BadArguments {
                    plugin: name.to_owned(),
                    reason: "max_limit does not fit this platform's usize".to_owned(),
                })?;
                built.push(std::sync::Arc::new(
                    QueryNarrowingPlugin::new(limit, refuse_broad)
                        .map_err(|e| refused(e.to_owned()))?,
                ));
            }
            other => return Err(PluginSpecError::UnknownPlugin(other.to_owned())),
        }
    }
    Ok(built)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::config::{EVENT_MAX_FUTURE_SECS, MAX_QUERY_LIMIT};
    use serde_json::json;

    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    const KEY_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const KEY_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn ctx_at(timestamp: u64) -> PluginContext {
        PluginContext {
            timestamp,
            client_ip: IP.to_string(),
        }
    }

    fn event(kind: u64, pubkey: &str, created_at: u64) -> Value {
        json!({
            "id": "00",
            "pubkey": pubkey,
            "created_at": created_at,
            "kind": kind,
            "tags": [],
            "content": "",
            "sig": "00",
        })
    }

    // --- the property that holds across the whole module -------------------------------------

    #[test]
    fn no_builtin_plugin_ever_modifies_an_event() {
        let plugins: Vec<Box<dyn RelayPlugin>> = vec![
            Box::new(KindAllowlistPlugin::new([1, 30078]).unwrap()),
            Box::new(PubkeyAllowlistPlugin::new([KEY_A.to_owned()]).unwrap()),
            Box::new(EventAgeWindowPlugin::new(3600, 60).unwrap()),
            Box::new(QueryNarrowingPlugin::new(100, false).unwrap()),
        ];
        for plugin in &plugins {
            for (kind, key, created) in [
                (1, KEY_A, 1_000u64),
                (9999, KEY_B, 0),
                (30078, KEY_A, 1_000),
            ] {
                let mut ev = event(kind, key, created);
                let before = ev.clone();
                let result = plugin.on_event_pre_store(&ctx_at(1_000), &mut ev, &IP);
                assert_ne!(
                    result,
                    HookResult::Modified,
                    "{} returned Modified",
                    plugin.name()
                );
                assert_eq!(
                    ev,
                    before,
                    "{} edited the event it was shown",
                    plugin.name()
                );
            }
        }
    }

    // --- KindAllowlistPlugin ------------------------------------------------------------------

    #[test]
    fn an_empty_kind_allowlist_is_refused() {
        assert!(KindAllowlistPlugin::new([]).is_err());
    }

    #[test]
    fn a_listed_kind_passes_and_an_unlisted_one_does_not() {
        let plugin = KindAllowlistPlugin::new([1, 30078]).unwrap();
        let mut allowed = event(30078, KEY_A, 1_000);
        assert_eq!(
            plugin.on_event_pre_store(&ctx_at(1_000), &mut allowed, &IP),
            HookResult::Continue
        );
        let mut denied = event(9999, KEY_A, 1_000);
        assert!(matches!(
            plugin.on_event_pre_store(&ctx_at(1_000), &mut denied, &IP),
            HookResult::Reject(_)
        ));
        assert_eq!(plugin.rejected_count(), 1);
    }

    #[test]
    fn an_event_with_no_kind_is_rejected_rather_than_assumed() {
        let plugin = KindAllowlistPlugin::new([1]).unwrap();
        let mut ev = json!({"pubkey": KEY_A, "created_at": 1_000});
        assert!(matches!(
            plugin.on_event_pre_store(&ctx_at(1_000), &mut ev, &IP),
            HookResult::Reject(_)
        ));
    }

    #[test]
    fn a_duplicated_kind_in_the_list_is_harmless() {
        let plugin = KindAllowlistPlugin::new([1, 1, 1]).unwrap();
        let mut ev = event(1, KEY_A, 1_000);
        assert_eq!(
            plugin.on_event_pre_store(&ctx_at(1_000), &mut ev, &IP),
            HookResult::Continue
        );
    }

    // --- PubkeyAllowlistPlugin ----------------------------------------------------------------

    #[test]
    fn an_empty_pubkey_allowlist_is_refused() {
        assert!(PubkeyAllowlistPlugin::new([]).is_err());
    }

    #[test]
    fn a_malformed_pubkey_is_refused_at_construction() {
        assert!(PubkeyAllowlistPlugin::new(["not-a-key".to_owned()]).is_err());
        assert!(PubkeyAllowlistPlugin::new(["aa".repeat(31)]).is_err());
        assert!(PubkeyAllowlistPlugin::new(["zz".repeat(32)]).is_err());
    }

    #[test]
    fn a_listed_key_may_write_and_an_unlisted_one_may_not() {
        let plugin = PubkeyAllowlistPlugin::new([KEY_A.to_owned()]).unwrap();
        let mut mine = event(1, KEY_A, 1_000);
        assert_eq!(
            plugin.on_event_pre_store(&ctx_at(1_000), &mut mine, &IP),
            HookResult::Continue
        );
        let mut theirs = event(1, KEY_B, 1_000);
        assert!(matches!(
            plugin.on_event_pre_store(&ctx_at(1_000), &mut theirs, &IP),
            HookResult::Reject(_)
        ));
    }

    #[test]
    fn keys_are_matched_case_insensitively_on_both_sides() {
        let plugin = PubkeyAllowlistPlugin::new([KEY_A.to_uppercase()]).unwrap();
        let mut ev = event(1, &KEY_A.to_uppercase(), 1_000);
        assert_eq!(
            plugin.on_event_pre_store(&ctx_at(1_000), &mut ev, &IP),
            HookResult::Continue
        );
    }

    #[test]
    fn the_rejection_reason_does_not_leak_the_allowlist() {
        let plugin = PubkeyAllowlistPlugin::new([KEY_A.to_owned()]).unwrap();
        let mut ev = event(1, KEY_B, 1_000);
        let HookResult::Reject(reason) = plugin.on_event_pre_store(&ctx_at(1_000), &mut ev, &IP)
        else {
            panic!("expected a rejection");
        };
        assert!(!reason.contains(KEY_A), "reason leaked a listed key");
    }

    #[test]
    fn an_event_with_no_pubkey_is_rejected() {
        let plugin = PubkeyAllowlistPlugin::new([KEY_A.to_owned()]).unwrap();
        let mut ev = json!({"kind": 1, "created_at": 1_000});
        assert!(matches!(
            plugin.on_event_pre_store(&ctx_at(1_000), &mut ev, &IP),
            HookResult::Reject(_)
        ));
    }

    // --- EventAgeWindowPlugin -----------------------------------------------------------------

    #[test]
    fn a_zero_age_window_is_refused() {
        assert!(EventAgeWindowPlugin::new(0, 60).is_err());
    }

    #[test]
    fn the_future_allowance_cannot_exceed_the_relays_own() {
        let plugin = EventAgeWindowPlugin::new(3600, u64::MAX).unwrap();
        assert_eq!(plugin.max_future_secs, EVENT_MAX_FUTURE_SECS);
    }

    #[test]
    fn the_window_boundaries_are_inclusive() {
        let plugin = EventAgeWindowPlugin::new(100, 10).unwrap();
        assert_eq!(
            plugin.verdict(900, 1_000),
            Ok(()),
            "exactly at the age edge"
        );
        assert_eq!(
            plugin.verdict(1_010, 1_000),
            Ok(()),
            "exactly at the future edge"
        );
        assert!(plugin.verdict(899, 1_000).is_err());
        assert!(plugin.verdict(1_011, 1_000).is_err());
    }

    #[test]
    fn a_clock_near_zero_does_not_underflow() {
        let plugin = EventAgeWindowPlugin::new(3600, 60).unwrap();
        assert_eq!(plugin.verdict(0, 5), Ok(()));
    }

    #[test]
    fn an_event_far_in_the_future_does_not_overflow() {
        let plugin = EventAgeWindowPlugin::new(3600, 60).unwrap();
        assert!(plugin.verdict(u64::MAX, u64::MAX).is_ok());
        assert!(plugin.verdict(u64::MAX, 1_000).is_err());
    }

    #[test]
    fn the_hook_uses_the_context_clock() {
        let plugin = EventAgeWindowPlugin::new(100, 10).unwrap();
        let mut ev = event(1, KEY_A, 500);
        assert_eq!(
            plugin.on_event_pre_store(&ctx_at(550), &mut ev, &IP),
            HookResult::Continue
        );
        assert!(matches!(
            plugin.on_event_pre_store(&ctx_at(10_000), &mut ev, &IP),
            HookResult::Reject(_)
        ));
    }

    // --- QueryNarrowingPlugin -----------------------------------------------------------------

    #[test]
    fn a_zero_query_limit_is_refused() {
        assert!(QueryNarrowingPlugin::new(0, false).is_err());
    }

    #[test]
    fn the_query_limit_cannot_exceed_the_relays_own() {
        let plugin = QueryNarrowingPlugin::new(usize::MAX, false).unwrap();
        assert_eq!(plugin.max_limit, MAX_QUERY_LIMIT);
    }

    #[test]
    fn an_unbounded_filter_is_clamped() {
        let plugin = QueryNarrowingPlugin::new(10, false).unwrap();
        let mut filters = vec![Filter::from_json(&json!({"kinds": [1]}))];
        assert_eq!(
            plugin.on_query_pre_execute(&ctx_at(1_000), "sub", &mut filters, &IP),
            HookResult::Continue
        );
        assert_eq!(filters[0].limit(), Some(10));
        assert_eq!(plugin.narrowed_count(), 1);
    }

    #[test]
    fn a_filter_already_asking_for_less_is_left_alone() {
        let plugin = QueryNarrowingPlugin::new(10, false).unwrap();
        let mut filters = vec![Filter::from_json(&json!({"kinds": [1], "limit": 3}))];
        plugin.on_query_pre_execute(&ctx_at(1_000), "sub", &mut filters, &IP);
        assert_eq!(filters[0].limit(), Some(3));
        assert_eq!(
            plugin.narrowed_count(),
            0,
            "narrowing must only ever reduce"
        );
    }

    #[test]
    fn every_filter_in_a_req_is_clamped_not_just_the_first() {
        let plugin = QueryNarrowingPlugin::new(5, false).unwrap();
        let mut filters = vec![
            Filter::from_json(&json!({"kinds": [1], "limit": 400})),
            Filter::from_json(&json!({"kinds": [2], "limit": 400})),
        ];
        plugin.on_query_pre_execute(&ctx_at(1_000), "sub", &mut filters, &IP);
        assert!(filters.iter().all(|f| f.limit() == Some(5)));
        assert_eq!(plugin.narrowed_count(), 2);
    }

    #[test]
    fn broad_filters_pass_by_default() {
        let plugin = QueryNarrowingPlugin::new(10, false).unwrap();
        let mut filters = vec![Filter::from_json(&json!({"kinds": [30078]}))];
        assert_eq!(
            plugin.on_query_pre_execute(&ctx_at(1_000), "sub", &mut filters, &IP),
            HookResult::Continue,
            "a discovery relay exists to answer exactly this shape"
        );
    }

    #[test]
    fn broad_filters_can_be_refused_when_asked_for() {
        let plugin = QueryNarrowingPlugin::new(10, true).unwrap();
        let mut filters = vec![Filter::from_json(&json!({"kinds": [30078]}))];
        assert!(matches!(
            plugin.on_query_pre_execute(&ctx_at(1_000), "sub", &mut filters, &IP),
            HookResult::Reject(_)
        ));
        assert_eq!(plugin.rejected_count(), 1);
    }

    #[test]
    fn a_filter_naming_authors_is_not_broad() {
        let plugin = QueryNarrowingPlugin::new(10, true).unwrap();
        let mut filters = vec![Filter::from_json(&json!({"authors": [KEY_A]}))];
        assert_eq!(
            plugin.on_query_pre_execute(&ctx_at(1_000), "sub", &mut filters, &IP),
            HookResult::Continue
        );
    }

    #[test]
    fn one_broad_filter_refuses_the_whole_req() {
        // A REQ carries several filters and is answered as their union, so letting the narrow
        // ones through while dropping the broad one would answer a different question than the
        // client asked. Refuse the message, not part of it.
        let plugin = QueryNarrowingPlugin::new(10, true).unwrap();
        let mut filters = vec![
            Filter::from_json(&json!({"authors": [KEY_A]})),
            Filter::from_json(&json!({"kinds": [1]})),
        ];
        assert!(matches!(
            plugin.on_query_pre_execute(&ctx_at(1_000), "sub", &mut filters, &IP),
            HookResult::Reject(_)
        ));
    }

    #[test]
    fn plugin_metadata_is_present_and_descriptive() {
        let plugins: Vec<Box<dyn RelayPlugin>> = vec![
            Box::new(KindAllowlistPlugin::new([1]).unwrap()),
            Box::new(PubkeyAllowlistPlugin::new([KEY_A.to_owned()]).unwrap()),
            Box::new(EventAgeWindowPlugin::new(3600, 60).unwrap()),
            Box::new(QueryNarrowingPlugin::new(100, false).unwrap()),
        ];
        for plugin in &plugins {
            assert!(!plugin.name().is_empty());
            assert!(!plugin.version().is_empty());
            assert!(
                plugin.description().len() > 10,
                "{} has a useless description",
                plugin.name()
            );
        }
    }

    // --- from_spec ----------------------------------------------------------------------------

    /// `unwrap_err` needs the `Ok` side to be `Debug`, and a boxed trait object is not. This
    /// keeps the tests reading the way they would otherwise.
    fn spec_err(spec: &str) -> PluginSpecError {
        match from_spec(spec) {
            Err(err) => err,
            Ok(built) => panic!(
                "expected {spec:?} to be refused, got {} plugin(s)",
                built.len()
            ),
        }
    }

    #[test]
    fn an_empty_spec_builds_nothing() {
        assert!(from_spec("").unwrap().is_empty());
        assert!(from_spec("  ;; ").unwrap().is_empty());
    }

    #[test]
    fn a_spec_builds_each_named_plugin_in_order() {
        let built =
            from_spec("kind-allowlist=1,30078; query-narrowing=50 ;event-age-window=86400,60")
                .unwrap();
        let names: Vec<&str> = built.iter().map(|p| p.name()).collect();
        assert_eq!(
            names,
            vec!["kind-allowlist", "query-narrowing", "event-age-window"]
        );
    }

    #[test]
    fn an_unknown_plugin_is_an_error_not_a_skipped_entry() {
        assert_eq!(
            spec_err("kind-allowlist=1;spam-filter=9"),
            PluginSpecError::UnknownPlugin("spam-filter".to_owned())
        );
    }

    #[test]
    fn a_non_numeric_argument_is_an_error() {
        assert!(matches!(
            spec_err("kind-allowlist=one"),
            PluginSpecError::BadArguments { .. }
        ));
    }

    #[test]
    fn a_constructor_refusal_is_surfaced_not_swallowed() {
        assert!(matches!(
            spec_err("query-narrowing=0"),
            PluginSpecError::Refused { .. }
        ));
        assert!(matches!(
            spec_err("kind-allowlist"),
            PluginSpecError::Refused { .. }
        ));
    }

    #[test]
    fn event_age_window_defaults_its_future_allowance() {
        assert!(from_spec("event-age-window=86400").is_ok());
        assert!(matches!(
            spec_err("event-age-window=1,2,3"),
            PluginSpecError::BadArguments { .. }
        ));
    }

    #[test]
    fn query_narrowing_reads_its_second_argument_as_a_flag() {
        let strict = from_spec("query-narrowing=10,1").unwrap();
        assert!(strict[0].description().contains("refuses"));
        let lenient = from_spec("query-narrowing=10,0").unwrap();
        assert!(!lenient[0].description().contains("refuses"));
    }

    #[test]
    fn a_pubkey_allowlist_spec_validates_its_keys() {
        assert!(from_spec(&format!("pubkey-allowlist={KEY_A},{KEY_B}")).is_ok());
        assert!(matches!(
            spec_err("pubkey-allowlist=nope"),
            PluginSpecError::Refused { .. }
        ));
    }

    #[test]
    fn an_error_message_names_the_offending_plugin() {
        let msg = spec_err("query-narrowing=0").to_string();
        assert!(msg.contains("query-narrowing"), "{msg}");
        assert!(msg.contains(ENV_PLUGINS), "{msg}");
    }
}
