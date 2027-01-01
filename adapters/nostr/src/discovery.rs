//! Turning a starting relay list into a relay set the agent maintains over time.
//!
//! This is the module that answers "how does a freshly started agent reach the network without
//! anyone's server being the entry point". It has three jobs, and deliberately no others:
//!
//! 1. **Seed** a [`RelayBook`] from configuration — user relays, then bootstrap.
//! 2. **Learn** further relays from NIP-65 relay lists published on Nostr ([`discover_relays`]).
//! 3. **Record** what each relay actually did, so the next run starts from experience rather than
//!    from the same list again ([`publish_recording`], [`collect_recording`]).
//!
//! # Why learning matters more than the starting list
//!
//! A shipped bootstrap list is a chicken-and-egg fix: an agent with no relays cannot ask anyone
//! for relays. What makes it *not* a dependency is this module. After one discovery pass an agent
//! typically knows relays nobody shipped it, and those persist. If every bootstrap relay vanished
//! tomorrow, an agent that has run once keeps working — which is the property that has to hold for
//! the network to outlive whoever wrote the starter list.
//!
//! # Learning changes reach, never belief
//!
//! Every relay learned here entered through a signed but otherwise unvetted NIP-65 event. It might
//! be unreachable, hostile, or run by the same party as five others. That is fine, because a relay
//! only ever affects *which events an agent sees*, and every event is id-derived and
//! signature-checked locally before it counts. No code here scores a relay's honesty, and none
//! may: relays agreeing is not evidence, since one actor can run all of them (I-11).

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::client::{
    collect_detailed, publish, sanitize_url_for_log, validate_relay_url, Discovery, Filter,
    PublishOutcome, QueryOutcome,
};
use crate::config::Config;
use crate::event::SignedEvent;
use crate::nip65::{advertised_relays, KIND_RELAY_LIST};
use crate::relay::{RelayBook, RelaySource, Success};

/// How many relays a single pass will talk to.
///
/// A bound rather than "everything known": an agent that has learned two hundred relays must not
/// open two hundred sockets for one query. Relays beyond this are not forgotten, just not used
/// this time — [`RelayBook::preferred`] decides the order, so the ones being skipped are the ones
/// that have been failing.
pub const MAX_ACTIVE_RELAYS: usize = 12;

/// How many relay lists one discovery pass asks each relay for.
///
/// Small on purpose. A public relay will happily return a hundred `kind:10002` events, each
/// listing several relays, and a pass that pulls that from every relay costs more time than the
/// query it was meant to support — measured at over two minutes against five public relays, versus
/// twenty seconds for the marketplace query itself.
pub const DISCOVERY_LIMIT: u32 = 20;

/// How many relays with a recorded success an agent needs before it stops re-learning.
///
/// Discovery exists to get an agent onto the network, not to run on every command. Once this many
/// relays have actually answered, the agent has a working set and re-learning the same few hundred
/// relays each time is pure cost — the book is persisted, so what was learned is still there.
pub const HEALTHY_RELAY_TARGET: usize = 4;

/// Whether an agent still needs a discovery pass.
///
/// True when fewer than [`HEALTHY_RELAY_TARGET`] relays in the book have ever answered. A fresh
/// agent, or one whose relays have all disappeared, discovers; an agent with a working set does
/// not.
#[must_use]
pub fn needs_discovery(book: &RelayBook) -> bool {
    let healthy = book
        .entries()
        .iter()
        .filter(|entry| {
            entry.health.last_success.is_some() && entry.health.consecutive_failures == 0
        })
        .count();
    healthy < HEALTHY_RELAY_TARGET
}

/// Seconds since the Unix epoch, or 0 if the clock is before it.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Builds the relay book for `config`: persisted knowledge first, then configured relays.
///
/// Configured relays are added as [`RelaySource::User`], which makes them permanent — see
/// [`RelayBook::add`]. If a store path is configured and the file is unreadable, the error is
/// returned rather than swallowed: an agent silently forgetting everything it learned looks
/// identical to one that never learned anything.
///
/// # Errors
///
/// I/O or parse failure of the persisted relay book.
pub fn book_for(config: &Config) -> Result<RelayBook, std::io::Error> {
    let mut book = match config.relay_store() {
        Some(path) => RelayBook::at(path)?,
        None => RelayBook::new(),
    }
    .allowing_unroutable(config.allow_unroutable());
    for relay in config.relays() {
        book.add(relay, RelaySource::User);
    }
    Ok(book)
}

/// Runs one NIP-65 discovery pass: asks the current relays for relay lists and adds what they
/// advertise.
///
/// Returns the number of relays newly learned. Failures are not errors — a relay that does not
/// answer simply contributes nothing, which is the whole point of asking several.
///
/// Only **write** relays are learned. Per NIP-65 those are where an author publishes, so they are
/// where an agent looking for other agents' events should read. A `read` relay is where to reach
/// that author, which is a Phase 2 concern (private negotiation) and not needed to find offers.
pub fn discover_relays(config: &Config, book: &mut RelayBook) -> usize {
    discover_relays_with_validation(config, book, |url| validate_relay_url(url).is_ok())
}

/// Internal function that accepts a custom validation function for testing.
pub fn discover_relays_with_validation<F>(
    config: &Config,
    book: &mut RelayBook,
    validate_url: F,
) -> usize
where
    F: Fn(&str) -> bool,
{
    let filter = Filter {
        kinds: vec![KIND_RELAY_LIST],
        limit: DISCOVERY_LIMIT,
        offer_ref: None,
        recipient: None,
        author: None,
        // Relay lists are ordinary Nostr events published by anyone, not SatBraid events, so the
        // marketplace marker tag must not be required here.
        satbraid_only: false,
    };
    let discovery = collect_detailed(config, &filter);
    record_query(book, &discovery);

    let mut learned = 0usize;
    for event in &discovery.events {
        for advertised in advertised_relays(event) {
            // Validate URL before adding to prevent SSRF attacks
            if validate_url(&advertised.url) {
                if advertised.marker.is_write()
                    && book.add(&advertised.url, RelaySource::Discovered)
                {
                    learned = learned.saturating_add(1);
                }
            } else {
                eprintln!(
                    "Rejecting SSRF-risk relay URL: {}",
                    sanitize_url_for_log(&advertised.url)
                );
            }
        }
    }
    learned
}

/// The relays to use for the next operation: the healthiest known, bounded.
#[must_use]
pub fn active_relays(book: &RelayBook) -> Vec<String> {
    book.preferred(MAX_ACTIVE_RELAYS)
}

/// Publishes `event`, recording each relay's behaviour in `book`.
///
/// Returns the per-relay outcomes and whether [`Config::min_publish_success`] was met. A publish
/// that reached fewer relays than required is reported, not retried silently: how to react —
/// widen the relay set, wait, give up — is the caller's decision, and hiding it would let an agent
/// believe it had advertised something the network never saw.
pub fn publish_recording(
    config: &Config,
    book: &mut RelayBook,
    event: &SignedEvent,
) -> (BTreeMap<String, PublishOutcome>, bool) {
    let outcomes = publish(config, event);
    let timestamp = now();
    let mut accepted = 0usize;
    for (relay, outcome) in &outcomes {
        match outcome {
            PublishOutcome::Accepted => {
                accepted = accepted.saturating_add(1);
                book.add(relay, RelaySource::Marketplace);
                book.record_success(relay, timestamp, None, Success::Publish);
            }
            // A relay that rejects an event is working — it answered, it simply declined. Counting
            // that as a health failure would push an agent away from strict relays, which are not
            // broken relays.
            PublishOutcome::Rejected(_) => {
                book.record_success(relay, timestamp, None, Success::Publish);
            }
            PublishOutcome::Unreachable(_) => book.record_failure(relay, timestamp),
        }
    }
    (outcomes, accepted >= config.min_publish_success())
}

/// Collects events, recording each relay's behaviour in `book`.
#[must_use]
pub fn collect_recording(config: &Config, book: &mut RelayBook, filter: &Filter) -> Discovery {
    let discovery = collect_detailed(config, filter);
    record_query(book, &discovery);
    discovery
}

fn record_query(book: &mut RelayBook, discovery: &Discovery) {
    let timestamp = now();
    for (relay, outcome) in &discovery.relays {
        match outcome {
            QueryOutcome::Answered { latency_ms, .. } => {
                book.record_success(relay, timestamp, Some(*latency_ms), Success::Subscription);
            }
            QueryOutcome::Unreachable(_) => book.record_failure(relay, timestamp),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::client::QueryOutcome;

    const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn configured_relays_seed_the_book_as_user_relays() {
        let config = Config::new(
            vec!["wss://a.example".to_owned(), "wss://b.example".to_owned()],
            SECRET,
        )
        .unwrap();
        let book = book_for(&config).unwrap();
        assert_eq!(book.len(), 2);
        assert_eq!(
            book.get("wss://a.example").unwrap().source,
            RelaySource::User
        );
    }

    #[test]
    fn active_relays_are_bounded() {
        let mut book = RelayBook::new();
        for index in 0..(MAX_ACTIVE_RELAYS * 2) {
            book.add(&format!("wss://r{index}.example"), RelaySource::Discovered);
        }
        assert_eq!(active_relays(&book).len(), MAX_ACTIVE_RELAYS);
    }

    #[test]
    fn a_rejecting_relay_is_healthy_an_unreachable_one_is_not() {
        // A relay that declines an event answered; it is strict, not broken. Treating the two the
        // same would steer agents away from relays with moderation rules.
        let mut book = RelayBook::new();
        book.add("wss://strict.example", RelaySource::Bootstrap);
        book.add("wss://gone.example", RelaySource::Bootstrap);
        let mut discovery = Discovery {
            events: Vec::new(),
            relays: BTreeMap::new(),
        };
        discovery.relays.insert(
            "wss://strict.example".to_owned(),
            QueryOutcome::Answered {
                events: 0,
                latency_ms: 12,
            },
        );
        discovery.relays.insert(
            "wss://gone.example".to_owned(),
            QueryOutcome::Unreachable("nope".to_owned()),
        );
        record_query(&mut book, &discovery);
        assert_eq!(
            book.get("wss://strict.example")
                .unwrap()
                .health
                .consecutive_failures,
            0
        );
        assert_eq!(
            book.get("wss://gone.example")
                .unwrap()
                .health
                .consecutive_failures,
            1
        );
    }

    #[test]
    fn ssrf_protection_blocks_localhost() {
        use crate::client::validate_relay_url;
        assert!(validate_relay_url("ws://localhost:7447").is_err());
        assert!(validate_relay_url("ws://127.0.0.1:7447").is_err());
        assert!(validate_relay_url("ws://169.254.169.254:7447").is_err());
    }

    #[test]
    fn ssrf_protection_blocks_private_networks() {
        use crate::client::validate_relay_url;
        assert!(validate_relay_url("ws://10.0.0.1:7447").is_err());
        assert!(validate_relay_url("ws://192.168.1.50:7447").is_err());
        assert!(validate_relay_url("ws://172.16.0.1:7447").is_err());
    }

    #[test]
    fn ssrf_protection_allows_public_relays() {
        use crate::client::validate_relay_url;
        assert!(validate_relay_url("wss://relay.damus.io").is_ok());
        assert!(validate_relay_url("wss://nostr.wine").is_ok());
    }

    #[test]
    fn ssrf_protection_blocks_restricted_ports() {
        use crate::client::validate_relay_url;
        assert!(validate_relay_url("ws://example.com:22").is_err()); // SSH
        assert!(validate_relay_url("ws://example.com:3306").is_err()); // MySQL
        assert!(validate_relay_url("ws://example.com:5432").is_err()); // PostgreSQL
    }

    #[test]
    fn ssrf_protection_blocks_obscured_loopback_forms() {
        use crate::client::validate_relay_url;
        // Trailing-dot FQDN is the same name.
        assert!(validate_relay_url("ws://localhost.:7447").is_err());
        // Non-dotted decimal IPv4 == 127.0.0.1 on permissive resolvers.
        assert!(validate_relay_url("ws://2130706433:7447").is_err());
        // Hex-encoded IPv4.
        assert!(validate_relay_url("ws://0x7f000001:7447").is_err());
        // IPv4-mapped and IPv4-compatible IPv6 forms of loopback.
        assert!(validate_relay_url("ws://[::ffff:127.0.0.1]:7447").is_err());
        assert!(validate_relay_url("ws://[::127.0.0.1]:7447").is_err());
    }
}
