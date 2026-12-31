//! The relay set an agent actually uses: where each relay came from, how it has behaved, and
//! which ones to try next.
//!
//! # Four sources, one set
//!
//! Relays reach an agent by four different routes, and the difference matters because it decides
//! what may be dropped:
//!
//! | Source | Where it came from | May be dropped? |
//! | --- | --- | --- |
//! | [`RelaySource::User`] | explicitly configured by the operator | **Never.** An operator naming a relay is an instruction, not a hint |
//! | [`RelaySource::Bootstrap`] | the shipped starter list, or a bootstrap override | Yes, once better relays are known |
//! | [`RelaySource::Discovered`] | learned from a NIP-65 relay list published on Nostr | Yes |
//! | [`RelaySource::Marketplace`] | seen carrying marketplace events | Yes |
//!
//! They end up in one set. The source is kept so a failing bootstrap relay can be de-prioritised
//! while a failing user relay keeps being tried — the operator asked for it, and silently dropping
//! it would hide a configuration problem rather than surface it.
//!
//! # No trust is derived from any of this
//!
//! Health tracking answers "is this relay reachable and does it answer", never "is this relay
//! honest". Nothing here scores a relay's truthfulness, and nothing may: a relay that answers
//! quickly and accepts everything is exactly what a censoring relay looks like from the outside.
//! Several relays buy availability and censorship resistance, not confirmation — agreement between
//! relays proves nothing, because one actor can run all of them (I-11). Every event is
//! signature-checked locally regardless of which relay produced it.
//!
//! # Ordering is deliberately dull
//!
//! [`RelayBook::preferred`] sorts by *consecutive* failures ascending, then by most recent success.
//! That is enough to route around a relay that is down and to come back to it once it recovers. It
//! is not a reputation system and must not grow into one: a weighted score would invite the
//! inference that a well-behaved relay is a trustworthy one, which is precisely the reasoning this
//! project rejects everywhere else.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

/// Upper bound on how many [`RelaySource::Discovered`] or [`RelaySource::Marketplace`] entries
/// [`RelayBook::add`] will accept. Both sources are learned from Nostr events an adversarial
/// author fully controls (a `kind:10002` relay list, or an observed marketplace event) — without
/// a cap, one crafted event with many `r` tags grows the book, and the whole-file persisted store,
/// without bound. [`RelaySource::User`] and [`RelaySource::Bootstrap`] are never subject to this
/// cap: the former is an explicit operator instruction (never dropped, per the module docs), the
/// latter is the fixed shipped list, not adversarial input.
const MAX_LEARNED_RELAYS: usize = 500;

/// How a relay entered the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RelaySource {
    /// Explicitly configured by the operator. Never dropped automatically.
    User,
    /// From the shipped starter list or a bootstrap override.
    Bootstrap,
    /// Learned from a NIP-65 relay list.
    Discovered,
    /// Observed carrying marketplace events.
    Marketplace,
}

impl RelaySource {
    /// The stable string used in the persisted file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Bootstrap => "bootstrap",
            Self::Discovered => "discovered",
            Self::Marketplace => "marketplace",
        }
    }

    fn from_str(text: &str) -> Self {
        match text {
            "user" => Self::User,
            "discovered" => Self::Discovered,
            "marketplace" => Self::Marketplace,
            // An unknown source from a newer version degrades to Bootstrap rather than being
            // dropped: the URL is still a usable relay, and forgetting it would lose information.
            _ => Self::Bootstrap,
        }
    }
}

/// What has been observed about a relay. Reachability only — never honesty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayHealth {
    /// Unix seconds of the last successful exchange.
    pub last_success: Option<u64>,
    /// Unix seconds of the last failure.
    pub last_failure: Option<u64>,
    /// Failures since the last success. Reset to zero on any success, which is what lets a relay
    /// that recovers come straight back into use instead of being punished for its history.
    pub consecutive_failures: u32,
    /// Events this relay has accepted.
    pub publish_success: u64,
    /// Subscriptions this relay has answered.
    pub subscription_success: u64,
    /// Round-trip of the last successful exchange, in milliseconds.
    pub last_latency_ms: Option<u64>,
}

/// One relay: its URL, where it came from, and how it has behaved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEntry {
    /// The relay's WebSocket URL, normalised.
    pub url: String,
    /// Where this relay came from.
    pub source: RelaySource,
    /// Observed behaviour.
    pub health: RelayHealth,
}

/// Normalises a relay URL so the same relay written two ways is one entry.
///
/// Nostr relay URLs routinely appear with and without a trailing slash, and NIP-65 lists in the
/// wild contain both spellings of the same relay. Without normalisation an agent would open two
/// connections to one relay and count it twice towards `min_publish_success` — which would make a
/// publish look more widely distributed than it is.
#[must_use]
pub fn normalise_url(url: &str) -> String {
    let trimmed = url.trim();
    let without_slash = trimmed.strip_suffix('/').unwrap_or(trimmed);
    // Scheme and host are case-insensitive; the path is not, so only the prefix is lowered.
    match without_slash.find("://") {
        Some(index) => {
            let (scheme, rest) = without_slash.split_at(index);
            let rest = rest.strip_prefix("://").unwrap_or(rest);
            let (host, path) = match rest.find('/') {
                Some(slash) => rest.split_at(slash),
                None => (rest, ""),
            };
            format!(
                "{}://{}{}",
                scheme.to_lowercase(),
                host.to_lowercase(),
                path
            )
        }
        None => without_slash.to_owned(),
    }
}

/// Whether a host is reachable from an ordinary internet connection.
///
/// Real NIP-65 lists are full of relays that are perfectly valid for their owner and useless to
/// everyone else: `.onion` and `.i2p` addresses needing a proxy this adapter does not have,
/// `umbrel.local` and other mDNS names, loopback, and private LAN addresses. Learning them is
/// harmless; *trying* them is not, because the active-relay budget is small and every slot spent
/// on an unroutable host is a slot not spent on a relay that would have answered.
///
/// Observed directly: a first discovery pass against public relays learned 168 relays, and the
/// first seven the agent tried were two `.onion`, one `.i2p`, one `.local`, one loopback and one
/// private address — none reachable, all ahead of the relays that worked.
///
/// This is a routability judgement, never a trust one, and it applies only to relays an agent
/// *discovered*. A relay the operator configured is always tried, loopback included — that is how
/// the local test relay works.
#[must_use]
pub fn is_routable_host(url: &str) -> bool {
    let lowered = url.trim().to_lowercase();
    let without_scheme = lowered
        .split_once("://")
        .map_or(lowered.as_str(), |(_, rest)| rest);
    let host = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host = host.rsplit_once(':').map_or(host, |(name, _)| name);
    let host = host.trim_start_matches('[').trim_end_matches(']');

    if host.ends_with(".onion") || host.ends_with(".i2p") || host.ends_with(".local") {
        return false;
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return false;
    }
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return match address {
            std::net::IpAddr::V4(v4) => {
                !(v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified())
            }
            std::net::IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified()),
        };
    }
    // A name with no dot is not a public DNS name (`umbrel`, `raspberrypi`, container names).
    host.contains('.')
}

/// Whether a URL is a relay URL this adapter will talk to.
#[must_use]
pub fn is_relay_url(url: &str) -> bool {
    let lowered = url.trim().to_lowercase();
    lowered.starts_with("ws://") || lowered.starts_with("wss://")
}

/// The relay set, with persistence.
#[derive(Debug, Default)]
pub struct RelayBook {
    entries: BTreeMap<String, RelayEntry>,
    path: Option<PathBuf>,
    allow_unroutable: bool,
}

impl RelayBook {
    /// An empty book with no persistence.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A book backed by `path`, loading whatever is already there.
    ///
    /// A missing or empty file means "nothing learned yet" and is not an error. A corrupt one is:
    /// silently starting from scratch would look identical to a working agent that had simply
    /// never learned anything, and the operator would never find out.
    ///
    /// # Errors
    ///
    /// I/O failures, and a file that is not a JSON array.
    pub fn at(path: impl AsRef<Path>) -> Result<Self, io::Error> {
        let path = path.as_ref().to_path_buf();
        let mut book = Self {
            entries: BTreeMap::new(),
            path: Some(path.clone()),
            allow_unroutable: false,
        };
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(book),
            Err(err) => return Err(err),
        };
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(book);
        }
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let items = value.as_array().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "relay book is not an array")
        })?;
        for item in items {
            if let Some(entry) = entry_from_json(item) {
                book.entries.insert(entry.url.clone(), entry);
            }
        }
        Ok(book)
    }

    /// Learns relays this host cannot normally reach — `.onion`, `.i2p`, `.local`, loopback and
    /// private addresses.
    ///
    /// Off by default because such a relay wastes a connection slot on an ordinary internet
    /// connection. Turn it on when the agent genuinely can reach them: behind a Tor or I2P proxy,
    /// or on a LAN where the other agents are. Not a trust setting — it changes which relays are
    /// worth attempting, nothing about what is believed.
    #[must_use]
    pub const fn allowing_unroutable(mut self, allow: bool) -> Self {
        self.allow_unroutable = allow;
        self
    }

    /// Number of relays known.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no relay is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every entry, in URL order.
    #[must_use]
    pub fn entries(&self) -> Vec<&RelayEntry> {
        self.entries.values().collect()
    }

    /// Looks one relay up.
    #[must_use]
    pub fn get(&self, url: &str) -> Option<&RelayEntry> {
        self.entries.get(&normalise_url(url))
    }

    /// Adds a relay, or upgrades an existing entry's source.
    ///
    /// Upgrading only ever moves towards [`RelaySource::User`]: a relay the operator configured
    /// stays a user relay even if it is later also discovered on Nostr, so a discovery pass can
    /// never quietly downgrade an explicit instruction into something droppable. Health is kept
    /// across the change — the relay's behaviour did not change just because it was named twice.
    ///
    /// Returns `true` if this was a relay the book did not already have.
    pub fn add(&mut self, url: &str, source: RelaySource) -> bool {
        if !is_relay_url(url) {
            return false;
        }
        // Discovered relays must be reachable from here to be worth a connection slot; configured
        // ones are always kept, because the operator may well be pointing at a local relay.
        if source == RelaySource::Discovered && !self.allow_unroutable && !is_routable_host(url) {
            return false;
        }
        let url = normalise_url(url);
        match self.entries.get_mut(&url) {
            Some(entry) => {
                if source < entry.source {
                    entry.source = source;
                }
                false
            }
            None => {
                if matches!(source, RelaySource::Discovered | RelaySource::Marketplace)
                    && self.entries.len() >= MAX_LEARNED_RELAYS
                {
                    return false;
                }
                self.entries.insert(
                    url.clone(),
                    RelayEntry {
                        url,
                        source,
                        health: RelayHealth::default(),
                    },
                );
                true
            }
        }
    }

    /// Records that a relay answered, resetting its failure streak.
    pub fn record_success(&mut self, url: &str, now: u64, latency_ms: Option<u64>, kind: Success) {
        let url = normalise_url(url);
        let Some(entry) = self.entries.get_mut(&url) else {
            return;
        };
        entry.health.last_success = Some(now);
        entry.health.consecutive_failures = 0;
        entry.health.last_latency_ms = latency_ms;
        match kind {
            Success::Publish => {
                entry.health.publish_success = entry.health.publish_success.saturating_add(1);
            }
            Success::Subscription => {
                entry.health.subscription_success =
                    entry.health.subscription_success.saturating_add(1);
            }
        }
    }

    /// Records that a relay failed.
    pub fn record_failure(&mut self, url: &str, now: u64) {
        let url = normalise_url(url);
        let Some(entry) = self.entries.get_mut(&url) else {
            return;
        };
        entry.health.last_failure = Some(now);
        entry.health.consecutive_failures = entry.health.consecutive_failures.saturating_add(1);
    }

    /// The relays to try, best first, capped at `limit`.
    ///
    /// User relays are always included regardless of health — see the module docs. Everything else
    /// is ordered by fewest consecutive failures, then most recent success. Deliberately dull.
    #[must_use]
    pub fn preferred(&self, limit: usize) -> Vec<String> {
        let mut ordered: Vec<&RelayEntry> = self.entries.values().collect();
        ordered.sort_by(|a, b| {
            let user = |entry: &RelayEntry| u8::from(entry.source != RelaySource::User);
            // Among relays never tried, prefer TLS. Plain `ws://` in a public relay list is almost
            // always someone's local or proxied relay; without this, alphabetical order puts every
            // `ws://` ahead of every `wss://` and the connection budget goes to hosts that cannot
            // answer. Observed against the live network, not hypothesised.
            let insecure = |entry: &RelayEntry| u8::from(!entry.url.starts_with("wss://"));
            user(a)
                .cmp(&user(b))
                .then_with(|| {
                    a.health
                        .consecutive_failures
                        .cmp(&b.health.consecutive_failures)
                })
                .then_with(|| b.health.last_success.cmp(&a.health.last_success))
                .then_with(|| a.source.cmp(&b.source))
                .then_with(|| insecure(a).cmp(&insecure(b)))
                .then_with(|| a.url.cmp(&b.url))
        });
        ordered
            .into_iter()
            .take(limit)
            .map(|entry| entry.url.clone())
            .collect()
    }

    /// Writes the book back to its file, if it has one.
    ///
    /// # Errors
    ///
    /// Any I/O failure. An agent that cannot persist keeps working from memory; the caller decides
    /// whether that is worth reporting.
    ///
    /// Writes via a same-directory temp file plus an atomic rename, so a crash or a concurrent
    /// reader never observes a torn/partial file — matching `adapters/mcp::store::Store`'s
    /// discipline. Unlike `Store`, this does **not** take a cross-process advisory lock: two
    /// agent processes racing to persist the same relay-book path can still lose one process's
    /// update to last-writer-wins (the file is health/routing heuristics only, never settlement
    /// state, so that tradeoff is accepted rather than adding `Store`'s full locked
    /// read-modify-write machinery here).
    pub fn persist(&self) -> Result<(), io::Error> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let items: Vec<Value> = self.entries.values().map(entry_to_json).collect();
        let bytes = serde_json::to_vec_pretty(&items)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp_path = path.with_extension(format!("tmp-{pid}-{nanos}"));
        fs::write(&tmp_path, bytes)?;
        fs::rename(&tmp_path, path)
    }
}

/// Which kind of success is being recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Success {
    /// A relay accepted a published event.
    Publish,
    /// A relay answered a subscription.
    Subscription,
}

fn entry_to_json(entry: &RelayEntry) -> Value {
    json!({
        "url": entry.url,
        "source": entry.source.as_str(),
        "last_success": entry.health.last_success,
        "last_failure": entry.health.last_failure,
        "consecutive_failures": entry.health.consecutive_failures,
        "publish_success": entry.health.publish_success,
        "subscription_success": entry.health.subscription_success,
        "last_latency_ms": entry.health.last_latency_ms,
    })
}

fn entry_from_json(value: &Value) -> Option<RelayEntry> {
    let url = value.get("url").and_then(Value::as_str)?;
    if !is_relay_url(url) {
        return None;
    }
    let source = value
        .get("source")
        .and_then(Value::as_str)
        .map_or(RelaySource::Bootstrap, RelaySource::from_str);
    Some(RelayEntry {
        url: normalise_url(url),
        source,
        health: RelayHealth {
            last_success: value.get("last_success").and_then(Value::as_u64),
            last_failure: value.get("last_failure").and_then(Value::as_u64),
            consecutive_failures: value
                .get("consecutive_failures")
                .and_then(Value::as_u64)
                .and_then(|count| u32::try_from(count).ok())
                .unwrap_or(0),
            publish_success: value
                .get("publish_success")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            subscription_success: value
                .get("subscription_success")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            last_latency_ms: value.get("last_latency_ms").and_then(Value::as_u64),
        },
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_normalised_so_one_relay_is_one_entry() {
        // Both spellings appear in real NIP-65 lists. Two entries would mean two connections and
        // double-counting towards min_publish_success.
        assert_eq!(normalise_url("wss://Relay.Example/"), "wss://relay.example");
        assert_eq!(normalise_url("wss://relay.example"), "wss://relay.example");
        let mut book = RelayBook::new();
        assert!(book.add("wss://relay.example", RelaySource::Bootstrap));
        assert!(!book.add("wss://Relay.Example/", RelaySource::Bootstrap));
        assert_eq!(book.len(), 1);
    }

    #[test]
    fn non_websocket_urls_are_refused() {
        let mut book = RelayBook::new();
        assert!(!book.add("https://relay.example", RelaySource::Discovered));
        assert!(!book.add("not a url", RelaySource::Discovered));
        assert!(book.is_empty());
    }

    #[test]
    fn discovered_and_marketplace_relays_are_capped_but_user_relays_never_are() {
        let mut book = RelayBook::new();
        for i in 0..MAX_LEARNED_RELAYS {
            let url = format!("wss://discovered-{i}.example");
            assert!(book.add(&url, RelaySource::Discovered));
        }
        assert_eq!(book.len(), MAX_LEARNED_RELAYS);

        // One crafted `kind:10002` (or a flood of marketplace events) cannot grow the book past
        // the cap — a full book refuses further learned entries of either adversarial-fed source.
        assert!(!book.add("wss://one-more-discovered.example", RelaySource::Discovered));
        assert!(!book.add(
            "wss://one-more-marketplace.example",
            RelaySource::Marketplace
        ));
        assert_eq!(book.len(), MAX_LEARNED_RELAYS);

        // An operator's own instruction is never refused, even with a full book.
        assert!(book.add("wss://operator-chosen.example", RelaySource::User));
        assert_eq!(book.len(), MAX_LEARNED_RELAYS + 1);
    }

    #[test]
    fn a_discovered_relay_never_downgrades_a_user_relay() {
        let mut book = RelayBook::new();
        book.add("wss://a.example", RelaySource::User);
        book.add("wss://a.example", RelaySource::Discovered);
        assert_eq!(
            book.get("wss://a.example").unwrap().source,
            RelaySource::User
        );
    }

    #[test]
    fn a_bootstrap_relay_upgrades_when_the_operator_names_it() {
        let mut book = RelayBook::new();
        book.add("wss://a.example", RelaySource::Bootstrap);
        book.record_success("wss://a.example", 10, Some(5), Success::Publish);
        book.add("wss://a.example", RelaySource::User);
        let entry = book.get("wss://a.example").unwrap();
        assert_eq!(entry.source, RelaySource::User);
        // Health survives the upgrade: the relay's behaviour did not change.
        assert_eq!(entry.health.publish_success, 1);
    }

    #[test]
    fn a_success_clears_the_failure_streak() {
        let mut book = RelayBook::new();
        book.add("wss://a.example", RelaySource::Bootstrap);
        book.record_failure("wss://a.example", 1);
        book.record_failure("wss://a.example", 2);
        assert_eq!(
            book.get("wss://a.example")
                .unwrap()
                .health
                .consecutive_failures,
            2
        );
        book.record_success("wss://a.example", 3, Some(7), Success::Subscription);
        let health = &book.get("wss://a.example").unwrap().health;
        assert_eq!(health.consecutive_failures, 0);
        assert_eq!(health.subscription_success, 1);
        assert_eq!(health.last_latency_ms, Some(7));
    }

    #[test]
    fn preferred_puts_working_relays_before_failing_ones() {
        let mut book = RelayBook::new();
        book.add("wss://broken.example", RelaySource::Bootstrap);
        book.add("wss://working.example", RelaySource::Bootstrap);
        book.record_failure("wss://broken.example", 1);
        book.record_success("wss://working.example", 2, None, Success::Publish);
        assert_eq!(
            book.preferred(10),
            vec![
                "wss://working.example".to_owned(),
                "wss://broken.example".to_owned()
            ]
        );
    }

    #[test]
    fn a_user_relay_is_tried_even_while_failing() {
        // Dropping it would hide a configuration mistake rather than surface it.
        let mut book = RelayBook::new();
        book.add("wss://mine.example", RelaySource::User);
        book.add("wss://other.example", RelaySource::Bootstrap);
        for tick in 0..5 {
            book.record_failure("wss://mine.example", tick);
        }
        book.record_success("wss://other.example", 9, None, Success::Publish);
        assert_eq!(
            book.preferred(10).first().map(String::as_str),
            Some("wss://mine.example")
        );
    }

    #[test]
    fn unroutable_hosts_are_not_learned_but_may_be_configured() {
        let mut book = RelayBook::new();
        for url in [
            "wss://abc.onion",
            "ws://something.i2p",
            "ws://umbrel.local:4848",
            "ws://127.0.0.1:7777",
            "ws://192.168.1.2:4848",
            "ws://localhost:8080",
            "ws://umbrel:4848",
        ] {
            assert!(
                !book.add(url, RelaySource::Discovered),
                "{url} must not be learned"
            );
        }
        assert!(book.is_empty());
        // The operator may still name any of them — that is how the local test relay is used.
        assert!(book.add("ws://127.0.0.1:7777", RelaySource::User));
        assert_eq!(book.len(), 1);
    }

    #[test]
    fn routable_public_hosts_are_learned() {
        let mut book = RelayBook::new();
        assert!(book.add("wss://relay.example.com", RelaySource::Discovered));
        assert!(book.add("wss://1.2.3.4:443", RelaySource::Discovered));
        assert_eq!(book.len(), 2);
    }

    #[test]
    fn untried_relays_prefer_tls_over_plaintext() {
        // Alphabetical order puts every ws:// ahead of every wss://, which sent a real agent's
        // whole connection budget to unreachable hosts.
        let mut book = RelayBook::new();
        book.add("wss://zzz.example", RelaySource::Discovered);
        book.add("ws://aaa.example", RelaySource::Discovered);
        assert_eq!(book.preferred(1), vec!["wss://zzz.example".to_owned()]);
    }

    #[test]
    fn preferred_respects_its_limit() {
        let mut book = RelayBook::new();
        for index in 0..10 {
            book.add(&format!("wss://r{index}.example"), RelaySource::Bootstrap);
        }
        assert_eq!(book.preferred(3).len(), 3);
    }

    #[test]
    fn the_book_round_trips_through_its_file() {
        let dir = std::env::temp_dir().join("satbraid-nostr-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("book-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let mut book = RelayBook::at(&path).unwrap();
        book.add("wss://a.example", RelaySource::User);
        book.add("wss://b.example", RelaySource::Discovered);
        book.record_success("wss://a.example", 100, Some(42), Success::Publish);
        book.record_failure("wss://b.example", 101);
        book.persist().unwrap();

        let reloaded = RelayBook::at(&path).unwrap();
        assert_eq!(reloaded.len(), 2);
        let a = reloaded.get("wss://a.example").unwrap();
        assert_eq!(a.source, RelaySource::User);
        assert_eq!(a.health.publish_success, 1);
        assert_eq!(a.health.last_latency_ms, Some(42));
        let b = reloaded.get("wss://b.example").unwrap();
        assert_eq!(b.source, RelaySource::Discovered);
        assert_eq!(b.health.consecutive_failures, 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_missing_book_file_is_empty_not_an_error() {
        let path = std::env::temp_dir().join("satbraid-nostr-tests-definitely-absent.json");
        let _ = std::fs::remove_file(&path);
        assert!(RelayBook::at(&path).unwrap().is_empty());
    }

    #[test]
    fn a_corrupt_book_file_is_an_error_rather_than_a_silent_reset() {
        let dir = std::env::temp_dir().join("satbraid-nostr-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("corrupt-{}.json", std::process::id()));
        std::fs::write(&path, b"{ not an array }").unwrap();
        assert!(RelayBook::at(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
