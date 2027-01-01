//! The relay strategy under adversarial and degraded conditions.
//!
//! Every scenario here is one an agent will actually meet on the public network, and several were
//! only found by running against it: a relay that is slow rather than dead, a relay that hands
//! back events belonging to some other application, a partner whose relay set barely overlaps with
//! yours.
//!
//! The relays in this file are real NIP-01 relays — small, but nothing about the adapter is
//! stubbed. Events leave over a socket and come back parsed, id-derived and signature-checked.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use satbraid_nostr::client::{
    collect_detailed, validate_relay_url, Filter, PublishOutcome, QueryOutcome,
};
use satbraid_nostr::config::Config;
use satbraid_nostr::discovery::{
    active_relays, book_for, collect_recording, discover_relays, discover_relays_with_validation,
    publish_recording,
};
use satbraid_nostr::message::{offer_event, offer_from_event, KIND_CLASSIFIED_LISTING, KIND_OFFER};
use satbraid_nostr::nip65::{relay_list_event, AdvertisedRelay, Marker};
use satbraid_nostr::relay::{RelayBook, RelaySource};
use satbraid_protocol::encoding::derive_offer_id;
use satbraid_protocol::identity::AgentId;
use satbraid_protocol::money::Msat;
use satbraid_protocol::offer::Offer;

/// Test-only secret keys. Fixed, worthless, and clearly marked — they sign nothing but loopback
/// test events. Never put a real key in a file.
const SECRET_A: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const SECRET_B: &str = "0000000000000000000000000000000000000000000000000000000000000002";

/// How a test relay misbehaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    /// Answers correctly.
    Normal,
    /// Answers correctly, but only after a delay longer than the client's timeout.
    Slow,
    /// Returns every stored event twice.
    Duplicating,
    /// Returns a well-formed event whose signature does not match its author.
    Forging,
    /// Accepts the TCP connection and then says nothing at all.
    Silent,
}

struct TestRelay {
    url: String,
    stop: Arc<AtomicBool>,
    stored: Arc<Mutex<Vec<serde_json::Value>>>,
}

impl TestRelay {
    fn start(behaviour: Behaviour) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let stored: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));

        let accept_stop = Arc::clone(&stop);
        let accept_stored = Arc::clone(&stored);
        thread::spawn(move || {
            for incoming in listener.incoming() {
                if accept_stop.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(stream) = incoming else { continue };
                let stored = Arc::clone(&accept_stored);
                thread::spawn(move || serve(stream, &stored, behaviour));
            }
        });
        Self {
            url: format!("ws://127.0.0.1:{port}"),
            stop,
            stored,
        }
    }

    /// Puts an event into the relay's store without going through the wire, for arranging a state
    /// a client is then asked to read.
    fn preload(&self, event: serde_json::Value) {
        self.stored.lock().expect("store").push(event);
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// A port nothing is listening on: a relay that is down, as opposed to slow.
fn dead_relay_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    format!("ws://127.0.0.1:{port}")
}

fn serve(stream: TcpStream, stored: &Arc<Mutex<Vec<serde_json::Value>>>, behaviour: Behaviour) {
    if behaviour == Behaviour::Silent {
        // Hold the connection open, saying nothing. The client must give up on its own.
        let mut stream = stream;
        let _ = stream.flush();
        thread::sleep(Duration::from_secs(30));
        return;
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let Ok(mut socket) = tungstenite::accept(stream) else {
        return;
    };
    loop {
        let Ok(tungstenite::Message::Text(text)) = socket.read() else {
            return;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let Some(items) = value.as_array() else {
            continue;
        };
        match items.first().and_then(serde_json::Value::as_str) {
            Some("EVENT") => {
                let Some(event) = items.get(1) else { continue };
                let id = event
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                stored.lock().expect("store").push(event.clone());
                let reply = serde_json::json!(["OK", id, true, ""]).to_string();
                if socket.send(tungstenite::Message::Text(reply)).is_err() {
                    return;
                }
            }
            Some("REQ") => {
                if behaviour == Behaviour::Slow {
                    thread::sleep(Duration::from_secs(6));
                }
                let subscription = items
                    .get(1)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("s")
                    .to_owned();
                let filter = items.get(2).cloned().unwrap_or(serde_json::Value::Null);
                let events = stored.lock().expect("store").clone();
                let repeats = if behaviour == Behaviour::Duplicating {
                    2
                } else {
                    1
                };
                for _ in 0..repeats {
                    for event in events.iter().filter(|event| matches(&filter, event)) {
                        let event = if behaviour == Behaviour::Forging {
                            forge(event)
                        } else {
                            event.clone()
                        };
                        let reply = serde_json::json!(["EVENT", subscription, event]).to_string();
                        if socket.send(tungstenite::Message::Text(reply)).is_err() {
                            return;
                        }
                    }
                }
                let eose = serde_json::json!(["EOSE", subscription]).to_string();
                if socket.send(tungstenite::Message::Text(eose)).is_err() {
                    return;
                }
            }
            _ => continue,
        }
    }
}

/// Alters an event's content while leaving its id and signature untouched — the exact shape of a
/// relay tampering with what it stores.
fn forge(event: &serde_json::Value) -> serde_json::Value {
    let mut forged = event.clone();
    forged["content"] = serde_json::json!("00");
    forged
}

fn matches(filter: &serde_json::Value, event: &serde_json::Value) -> bool {
    if let Some(kinds) = filter.get("kinds").and_then(serde_json::Value::as_array) {
        let kind = event.get("kind").and_then(serde_json::Value::as_u64);
        if !kinds.iter().any(|w| w.as_u64() == kind && kind.is_some()) {
            return false;
        }
    }
    for key in ["#o", "#t"] {
        let Some(wanted) = filter.get(key).and_then(serde_json::Value::as_array) else {
            continue;
        };
        let name = key.trim_start_matches('#');
        let tags = event
            .get("tags")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        let present = tags.iter().any(|tag| {
            let Some(tag) = tag.as_array() else {
                return false;
            };
            tag.first().and_then(serde_json::Value::as_str) == Some(name)
                && wanted.contains(tag.get(1).unwrap_or(&serde_json::Value::Null))
        });
        if !present {
            return false;
        }
    }
    true
}

fn config(secret: &str, relays: Vec<String>) -> Config {
    Config::new(relays, secret)
        .expect("config")
        .with_timeout(Duration::from_secs(3))
        // These relays are on loopback, which discovery skips by default because an unroutable
        // relay wastes a connection slot. The same switch is what an agent behind Tor or on a LAN
        // uses in earnest.
        .with_allow_unroutable(true)
}

fn sample_offer(party: u8, description: &str, price: u64) -> Offer {
    let party = AgentId::from_bytes([party; 32]);
    let id = derive_offer_id(&party, description, price).expect("id");
    Offer::new(id, party, description.to_owned(), Msat::from_u64(price))
}

fn offer_filter() -> Filter {
    Filter {
        kinds: vec![KIND_CLASSIFIED_LISTING, KIND_OFFER],
        limit: 50,
        offer_ref: None,
        recipient: None,
        author: None,
        satbraid_only: true,
    }
}

// --- The scenarios -----------------------------------------------------------------------------

#[test]
fn agents_with_only_one_relay_in_common_still_find_each_other() {
    // The property the whole design rests on: two agents that were configured independently, with
    // different relay sets, only need to overlap somewhere.
    let shared = TestRelay::start(Behaviour::Normal);
    let only_a = TestRelay::start(Behaviour::Normal);
    let only_b = TestRelay::start(Behaviour::Normal);

    let agent_a = config(SECRET_A, vec![shared.url.clone(), only_a.url.clone()]);
    let agent_b = config(SECRET_B, vec![shared.url.clone(), only_b.url.clone()]);

    let offer = sample_offer(0x11, "one relay in common", 10);
    let event = offer_event(&offer, agent_a.key(), 1)
        .expect("build")
        .sign(agent_a.key())
        .expect("sign");
    let mut book_a = book_for(&agent_a).expect("book");
    let (_, met) = publish_recording(&agent_a, &mut book_a, &event);
    assert!(met, "min_publish_success should be met");

    let found = collect_detailed(&agent_b, &offer_filter());
    assert_eq!(found.events.len(), 1, "B finds it through the shared relay");
    assert_eq!(offer_from_event(&found.events[0]).expect("decode"), offer);
}

#[test]
fn duplicate_events_from_several_relays_are_merged_into_one() {
    // Both relays hold the event, and one of them returns it twice on top of that.
    let honest = TestRelay::start(Behaviour::Normal);
    let duplicating = TestRelay::start(Behaviour::Duplicating);
    let publisher = config(SECRET_A, vec![honest.url.clone(), duplicating.url.clone()]);

    let offer = sample_offer(0x22, "duplicated everywhere", 20);
    let event = offer_event(&offer, publisher.key(), 1)
        .expect("build")
        .sign(publisher.key())
        .expect("sign");
    let mut book = book_for(&publisher).expect("book");
    publish_recording(&publisher, &mut book, &event);

    let found = collect_detailed(&publisher, &offer_filter());
    assert_eq!(
        found.events.len(),
        1,
        "the same event from three deliveries is one event"
    );
}

#[test]
fn an_event_a_relay_tampered_with_is_dropped_while_the_honest_copy_survives() {
    let honest = TestRelay::start(Behaviour::Normal);
    let forging = TestRelay::start(Behaviour::Forging);
    let publisher = config(SECRET_A, vec![honest.url.clone(), forging.url.clone()]);

    let offer = sample_offer(0x33, "tampering test", 30);
    let event = offer_event(&offer, publisher.key(), 1)
        .expect("build")
        .sign(publisher.key())
        .expect("sign");
    let mut book = book_for(&publisher).expect("book");
    publish_recording(&publisher, &mut book, &event);

    let found = collect_detailed(&publisher, &offer_filter());
    assert_eq!(found.events.len(), 1);
    // The surviving copy is the honest one, unaltered — not the forgery, and not a merge of both.
    assert_eq!(offer_from_event(&found.events[0]).expect("decode"), offer);
}

#[test]
fn a_dead_relay_does_not_stop_a_live_one_and_is_reported() {
    let live = TestRelay::start(Behaviour::Normal);
    let dead = dead_relay_url();
    let publisher = config(SECRET_A, vec![live.url.clone(), dead.clone()]);

    let offer = sample_offer(0x44, "one relay down", 40);
    let event = offer_event(&offer, publisher.key(), 1)
        .expect("build")
        .sign(publisher.key())
        .expect("sign");
    let mut book = book_for(&publisher).expect("book");
    let (outcomes, met) = publish_recording(&publisher, &mut book, &event);

    assert!(met, "one live relay is enough for the default minimum");
    assert_eq!(outcomes.get(&live.url), Some(&PublishOutcome::Accepted));
    assert!(matches!(
        outcomes.get(&dead),
        Some(PublishOutcome::Unreachable(_))
    ));
    // The failure is recorded, so the next run prefers the relay that worked.
    assert_eq!(
        book.get(&dead).expect("entry").health.consecutive_failures,
        1
    );
    assert_eq!(
        book.get(&live.url)
            .expect("entry")
            .health
            .consecutive_failures,
        0
    );
}

#[test]
fn every_relay_down_is_reported_as_an_outage_not_an_empty_market() {
    // The distinction that matters most in practice: no events because nobody is offering
    // anything, versus no events because nothing answered. A real TLS misconfiguration once made
    // the second look exactly like the first.
    let first = dead_relay_url();
    let second = dead_relay_url();
    let agent = config(SECRET_A, vec![first.clone(), second.clone()]);

    let found = collect_detailed(&agent, &offer_filter());
    assert!(found.events.is_empty());
    assert_eq!(found.relays.len(), 2);
    assert!(found
        .relays
        .values()
        .all(|outcome| matches!(outcome, QueryOutcome::Unreachable(_))));
}

#[test]
fn a_slow_relay_is_bounded_by_the_timeout_and_does_not_hold_up_the_others() {
    let quick = TestRelay::start(Behaviour::Normal);
    let slow = TestRelay::start(Behaviour::Slow);
    let publisher = config(SECRET_A, vec![quick.url.clone(), slow.url.clone()]);

    let offer = sample_offer(0x55, "slow relay", 50);
    let event = offer_event(&offer, publisher.key(), 1)
        .expect("build")
        .sign(publisher.key())
        .expect("sign");
    let mut book = book_for(&publisher).expect("book");
    publish_recording(&publisher, &mut book, &event);

    let started = Instant::now();
    let found = collect_detailed(&publisher, &offer_filter());
    let elapsed = started.elapsed();

    assert_eq!(found.events.len(), 1, "the quick relay still delivered");
    assert!(
        elapsed < Duration::from_secs(6),
        "a relay sleeping 6s must not extend a 3s bound: took {elapsed:?}"
    );
}

#[test]
fn a_relay_that_accepts_and_then_says_nothing_is_bounded_too() {
    // Distinct from a dead relay: the TCP connection succeeds, so nothing fails fast.
    let silent = TestRelay::start(Behaviour::Silent);
    let agent = config(SECRET_A, vec![silent.url.clone()]);
    let started = Instant::now();
    let found = collect_detailed(&agent, &offer_filter());
    assert!(found.events.is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "a silent relay must not hang the query"
    );
}

#[test]
fn nip65_discovery_learns_a_relay_the_agent_was_never_configured_with() {
    // End to end for the bootstrap story: A is reachable only through a relay B has never heard
    // of, and B learns it from a published NIP-65 list.
    let bootstrap = TestRelay::start(Behaviour::Normal);
    let unknown = TestRelay::start(Behaviour::Normal);

    // Someone publishes a relay list naming the relay B does not know.
    let announcer = config(SECRET_A, vec![bootstrap.url.clone()]);
    let list = relay_list_event(
        &[AdvertisedRelay {
            url: unknown.url.clone(),
            marker: Marker::Write,
        }],
        announcer.key(),
        1,
    )
    .sign(announcer.key())
    .expect("sign");
    bootstrap.preload(list.to_json());

    // A's offer exists only on the relay B has never heard of.
    let offer = sample_offer(0x66, "only on an unknown relay", 60);
    let event = offer_event(&offer, announcer.key(), 2)
        .expect("build")
        .sign(announcer.key())
        .expect("sign");
    unknown.preload(event.to_json());

    // B starts knowing only the bootstrap relay, and cannot see the offer yet.
    let agent_b = config(SECRET_B, vec![bootstrap.url.clone()]);
    assert!(
        collect_detailed(&agent_b, &offer_filter())
            .events
            .is_empty(),
        "before discovery B cannot reach the offer"
    );

    // One discovery pass, then the same query.
    let mut book = book_for(&agent_b).expect("book");
    // Use relaxed validation for testing (allow localhost)
    let learned = discover_relays_with_validation(&agent_b, &mut book, |url| {
        url.contains("127.0.0.1") || url.contains("localhost") || validate_relay_url(url).is_ok()
    });
    assert_eq!(learned, 1, "exactly the one relay it did not know");
    assert_eq!(
        book.get(&unknown.url).expect("learned").source,
        RelaySource::Discovered
    );

    let widened = agent_b
        .with_relays(active_relays(&book))
        .expect("widened config");
    let found = collect_recording(&widened, &mut book, &offer_filter());
    assert_eq!(
        found.events.len(),
        1,
        "after discovery the offer is reachable"
    );
    assert_eq!(offer_from_event(&found.events[0]).expect("decode"), offer);
}

#[test]
fn strict_discovery_refuses_a_learned_localhost_relay() {
    // The production path (`discover_relays`, strict validation) must not learn a
    // localhost relay from an untrusted NIP-65 list, even though the same relay is
    // perfectly usable when explicitly configured. Local test relays need the
    // relaxed `discover_relays_with_validation`, never the default.
    let bootstrap = TestRelay::start(Behaviour::Normal);
    let unknown = TestRelay::start(Behaviour::Normal);

    let announcer = config(SECRET_A, vec![bootstrap.url.clone()]);
    let list = relay_list_event(
        &[AdvertisedRelay {
            url: unknown.url.clone(),
            marker: Marker::Write,
        }],
        announcer.key(),
        1,
    )
    .sign(announcer.key())
    .expect("sign");
    bootstrap.preload(list.to_json());

    let agent_b = config(SECRET_B, vec![bootstrap.url.clone()]);
    let mut book = book_for(&agent_b).expect("book");
    let learned = discover_relays(&agent_b, &mut book);
    assert_eq!(
        learned, 0,
        "strict discovery must not learn a localhost relay from an untrusted list"
    );
    assert!(
        book.get(&unknown.url).is_none(),
        "rejected relay must leave no book entry"
    );
}

#[test]
fn a_learned_relay_survives_a_restart() {
    // What makes the shipped bootstrap list a starting point rather than a dependency: after one
    // run, the agent's own knowledge is what it starts from.
    let dir = std::env::temp_dir().join("satbraid-nostr-strategy-tests");
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join(format!("book-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);

    let mut book = RelayBook::at(&path).expect("book");
    book.add("wss://learned.example", RelaySource::Discovered);
    book.record_success(
        "wss://learned.example",
        100,
        Some(12),
        satbraid_nostr::relay::Success::Subscription,
    );
    book.persist().expect("persist");

    let reloaded = RelayBook::at(&path).expect("reload");
    assert_eq!(
        reloaded.get("wss://learned.example").expect("entry").source,
        RelaySource::Discovered
    );
    assert!(active_relays(&reloaded).contains(&"wss://learned.example".to_owned()));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn min_publish_success_is_enforced_and_reported() {
    let live = TestRelay::start(Behaviour::Normal);
    let dead = dead_relay_url();
    // Demand two acceptances when only one relay can answer.
    let strict = Config::new(vec![live.url.clone(), dead], SECRET_A)
        .expect("config")
        .with_timeout(Duration::from_secs(3))
        .with_min_publish_success(2);

    let offer = sample_offer(0x77, "strict publishing", 70);
    let event = offer_event(&offer, strict.key(), 1)
        .expect("build")
        .sign(strict.key())
        .expect("sign");
    let mut book = book_for(&strict).expect("book");
    let (_, met) = publish_recording(&strict, &mut book, &event);
    assert!(
        !met,
        "one acceptance must not satisfy a minimum of two — silently accepting it would let an \
         agent believe it had advertised something the network never widely saw"
    );
}
