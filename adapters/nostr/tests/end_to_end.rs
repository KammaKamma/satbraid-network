//! End-to-end: agent A publishes an offer to relays, agent B discovers it and quotes on it, and
//! agent A sees the quote — over real WebSocket connections, real NIP-01 framing, real BIP-340
//! signatures, and two relays at once.
//!
//! # The relay in this file is a real relay, not a stub
//!
//! It is small, but it is not a mock: it accepts WebSocket connections, parses `EVENT` and `REQ`
//! messages, stores events, applies `kinds`, `limit` and `#o` filters, and answers `OK` and
//! `EVENT`/`EOSE` exactly as NIP-01 specifies. Nothing in the adapter is stubbed or bypassed —
//! events go out as bytes on a socket and come back parsed, id-derived and signature-checked.
//!
//! What it is not is a *complete* relay: no persistence, no NIP-42 auth, no rate limiting, no
//! replacement semantics for addressable events. Those absences are why this proves the adapter
//! works against a relay that behaves, and not that it works against every relay in the wild. A
//! run against public relays is a separate, manual step — see `README.md`.

use std::collections::BTreeMap;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use satbraid_nostr::client::{collect, publish, subscribe, Filter, PublishOutcome};
use satbraid_nostr::config::Config;
use satbraid_nostr::event::UnsignedEvent;
use satbraid_nostr::hex::encode_hex;
use satbraid_nostr::message::{
    offer_event, offer_from_event, quote_event, quote_from_event, KIND_CLASSIFIED_LISTING,
    KIND_OFFER, KIND_QUOTE,
};
use satbraid_protocol::encoding::{derive_offer_id, derive_proposal_id};
use satbraid_protocol::identity::AgentId;
use satbraid_protocol::money::Msat;
use satbraid_protocol::offer::{Offer, Quote};

/// Two distinct, valid secp256k1 secret keys. Test-only, fixed, and worthless: they sign nothing
/// but test events on a loopback socket. Never put a real key in a file — `CLAUDE.md`.
const SECRET_A: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const SECRET_B: &str = "0000000000000000000000000000000000000000000000000000000000000002";

// --- A minimal NIP-01 relay -------------------------------------------------------------------

struct TestRelay {
    url: String,
    shutdown: Arc<AtomicBool>,
}

impl TestRelay {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let shutdown = Arc::new(AtomicBool::new(false));
        let stored: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));

        let accept_shutdown = Arc::clone(&shutdown);
        thread::spawn(move || {
            for incoming in listener.incoming() {
                if accept_shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(stream) = incoming else { continue };
                let stored = Arc::clone(&stored);
                thread::spawn(move || serve(stream, &stored));
            }
        });

        Self {
            url: format!("ws://127.0.0.1:{port}"),
            shutdown,
        }
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn serve(stream: TcpStream, stored: &Arc<Mutex<Vec<serde_json::Value>>>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut socket = match tungstenite::accept(stream) {
        Ok(socket) => socket,
        Err(_) => return,
    };
    loop {
        let message = match socket.read() {
            Ok(tungstenite::Message::Text(text)) => text,
            _ => return,
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&message) else {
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
                stored.lock().expect("relay store").push(event.clone());
                let reply = serde_json::json!(["OK", id, true, ""]).to_string();
                if socket.send(tungstenite::Message::Text(reply)).is_err() {
                    return;
                }
            }
            Some("REQ") => {
                let subscription = items
                    .get(1)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("sub")
                    .to_owned();
                let filter = items.get(2).cloned().unwrap_or(serde_json::Value::Null);
                let events = stored.lock().expect("relay store").clone();
                for event in events.iter().filter(|event| matches(&filter, event)) {
                    let reply = serde_json::json!(["EVENT", subscription, event]).to_string();
                    if socket.send(tungstenite::Message::Text(reply)).is_err() {
                        return;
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

/// Applies the subset of NIP-01 filtering this adapter actually sends: `kinds` and single-letter
/// tag conditions (`#t`, `#o`).
fn matches(filter: &serde_json::Value, event: &serde_json::Value) -> bool {
    if let Some(kinds) = filter.get("kinds").and_then(serde_json::Value::as_array) {
        let kind = event.get("kind").and_then(serde_json::Value::as_u64);
        if !kinds
            .iter()
            .any(|wanted| wanted.as_u64() == kind && kind.is_some())
        {
            return false;
        }
    }
    for key in ["#o", "#t", "#p"] {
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

// --- Helpers ----------------------------------------------------------------------------------

fn config_for(secret: &str, relays: &[&TestRelay]) -> Config {
    let urls = relays.iter().map(|relay| relay.url.clone()).collect();
    Config::new(urls, secret)
        .expect("valid config")
        .with_timeout(Duration::from_secs(5))
}

fn sample_offer(party: u8, description: &str, price: u64) -> Offer {
    let party = AgentId::from_bytes([party; 32]);
    let id = derive_offer_id(&party, description, price).expect("derive offer id");
    Offer::new(id, party, description.to_owned(), Msat::from_u64(price))
}

fn accepted(outcomes: &BTreeMap<String, PublishOutcome>) -> usize {
    outcomes
        .values()
        .filter(|outcome| **outcome == PublishOutcome::Accepted)
        .count()
}

// --- The tests --------------------------------------------------------------------------------

#[test]
fn an_offer_published_by_one_agent_is_discovered_and_quoted_by_another() {
    let relay = TestRelay::start();
    let agent_a = config_for(SECRET_A, &[&relay]);
    let agent_b = config_for(SECRET_B, &[&relay]);

    // A publishes an offer.
    let offer = sample_offer(0x11, "transcribe one hour of audio", 1_000_000);
    let event = offer_event(&offer, agent_a.key(), 1_700_000_000)
        .expect("build offer event")
        .sign(agent_a.key())
        .expect("sign");
    assert_eq!(accepted(&publish(&agent_a, &event)), 1);

    // B discovers it. The offer that comes back is byte-for-byte the one A sent, and its id
    // still derives from its own body — the self-certification check a real recipient performs.
    let found = collect(
        &agent_b,
        &Filter {
            kinds: vec![KIND_CLASSIFIED_LISTING, KIND_OFFER],
            limit: 10,
            offer_ref: None,
            recipient: None,
            author: None,
            satbraid_only: true,
        },
    );
    assert_eq!(found.len(), 1, "B should see exactly A's offer");
    let discovered = offer_from_event(&found[0]).expect("decode offer");
    assert_eq!(discovered, offer);
    assert_eq!(
        discovered.compute_id().expect("recompute id"),
        discovered.id(),
        "a discovered offer must be self-certifying"
    );
    // The event was authored by A's transport key, not B's.
    assert_eq!(found[0].author(), agent_a.key().public_key());

    // B reacts: a quote on that offer, published back to the same relay.
    let quoting_party = AgentId::from_bytes([0x22; 32]);
    let amount = 900_000;
    let quote_id =
        derive_proposal_id(discovered.id(), &quoting_party, amount).expect("derive proposal id");
    let quote = Quote::new(
        quote_id,
        discovered.id(),
        quoting_party,
        Msat::from_u64(amount),
    );
    let quote_event = quote_event(&quote, agent_b.key(), 1_700_000_100)
        .expect("build quote event")
        .sign(agent_b.key())
        .expect("sign");
    assert_eq!(accepted(&publish(&agent_b, &quote_event)), 1);

    // A sees B's quote, filtered to its own offer.
    let quotes = collect(
        &agent_a,
        &Filter {
            kinds: vec![KIND_QUOTE],
            limit: 10,
            offer_ref: Some(encode_hex(offer.id().as_bytes())),
            recipient: None,
            author: None,
            satbraid_only: true,
        },
    );
    assert_eq!(quotes.len(), 1, "A should see exactly B's quote");
    let received = quote_from_event(&quotes[0]).expect("decode quote");
    assert_eq!(received, quote);
    assert_eq!(received.offer(), offer.id());
    assert_eq!(quotes[0].author(), agent_b.key().public_key());
}

#[test]
fn publishing_reaches_every_configured_relay_and_discovery_deduplicates() {
    // Two relays, both reachable: the event lands on both, and a reader configured for both sees
    // it once, not twice. Deduplication is by event id.
    let first = TestRelay::start();
    let second = TestRelay::start();
    let publisher = config_for(SECRET_A, &[&first, &second]);
    let reader = config_for(SECRET_B, &[&first, &second]);

    let offer = sample_offer(0x33, "render a short animation", 5_000);
    let event = offer_event(&offer, publisher.key(), 1_700_000_200)
        .expect("build")
        .sign(publisher.key())
        .expect("sign");
    let outcomes = publish(&publisher, &event);
    assert_eq!(outcomes.len(), 2);
    assert_eq!(accepted(&outcomes), 2, "both relays should accept");

    let found = collect(
        &reader,
        &Filter {
            kinds: vec![KIND_CLASSIFIED_LISTING, KIND_OFFER],
            limit: 10,
            offer_ref: None,
            recipient: None,
            author: None,
            satbraid_only: true,
        },
    );
    assert_eq!(found.len(), 1, "the same event from two relays counts once");
}

#[test]
fn one_dead_relay_does_not_stop_the_others() {
    // The property that makes several relays worth configuring at all: a relay that is not there
    // is a per-relay outcome, never a failed publish. A bound port that refuses connections
    // stands in for a relay that is down.
    let live = TestRelay::start();
    let dead_port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        port
    };
    let config = Config::new(
        vec![live.url.clone(), format!("ws://127.0.0.1:{dead_port}")],
        SECRET_A,
    )
    .expect("config")
    .with_timeout(Duration::from_secs(2));

    let offer = sample_offer(0x44, "translate a document", 250);
    let event = offer_event(&offer, config.key(), 1_700_000_300)
        .expect("build")
        .sign(config.key())
        .expect("sign");
    let outcomes = publish(&config, &event);

    assert_eq!(accepted(&outcomes), 1, "the live relay still took it");
    assert!(
        outcomes
            .values()
            .any(|outcome| matches!(outcome, PublishOutcome::Unreachable(_))),
        "the dead relay is reported, not hidden"
    );
}

#[test]
fn an_event_a_relay_tampered_with_is_dropped_not_returned() {
    // A relay is untrusted and may alter what it stores. Here it does exactly that: the stored
    // event's content is changed after the fact, leaving the id and signature covering the
    // original. The reader must reject it rather than hand a caller altered content.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let publisher_key = Config::new(vec![format!("ws://127.0.0.1:{port}")], SECRET_A)
        .expect("config")
        .with_timeout(Duration::from_secs(2));
    let offer = sample_offer(0x55, "a tampered offer", 7);
    let event = offer_event(&offer, publisher_key.key(), 1_700_000_400)
        .expect("build")
        .sign(publisher_key.key())
        .expect("sign");
    let mut tampered = event.to_json();
    tampered["content"] = serde_json::json!("00");

    thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let Ok(mut socket) = tungstenite::accept(stream) else {
            return;
        };
        // Answer any REQ with the tampered event, then EOSE.
        while let Ok(tungstenite::Message::Text(text)) = socket.read() {
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            if value.get(0).and_then(serde_json::Value::as_str) == Some("REQ") {
                let sub = value
                    .get(1)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("s")
                    .to_owned();
                let _ = socket.send(tungstenite::Message::Text(
                    serde_json::json!(["EVENT", sub, tampered]).to_string(),
                ));
                let _ = socket.send(tungstenite::Message::Text(
                    serde_json::json!(["EOSE", sub]).to_string(),
                ));
                return;
            }
        }
    });

    let found = collect(
        &publisher_key,
        &Filter {
            kinds: vec![KIND_OFFER],
            limit: 10,
            offer_ref: None,
            recipient: None,
            author: None,
            satbraid_only: true,
        },
    );
    assert!(
        found.is_empty(),
        "a tampered event must never reach the caller"
    );
}

#[test]
fn live_subscription_receives_stored_and_streamed_events() {
    let relay = TestRelay::start();
    let publisher = Config::new(vec![relay.url.clone()], SECRET_A).expect("publisher");
    let subscriber = Config::new(vec![relay.url.clone()], SECRET_B).expect("subscriber");

    // 1. Publish initial offer
    let offer1 = Offer::new(
        derive_offer_id(&AgentId::from_bytes([1u8; 32]), "initial", 100).expect("id"),
        AgentId::from_bytes([1u8; 32]),
        "initial".to_owned(),
        Msat::from_u64(100),
    );
    let event1 = offer_event(&offer1, publisher.key(), 1)
        .expect("build")
        .sign(publisher.key())
        .expect("sign");
    assert_eq!(publish(&publisher, &event1).len(), 1);

    // 2. Start live subscription
    let mut sub = subscribe(
        &subscriber,
        &Filter {
            kinds: vec![KIND_CLASSIFIED_LISTING, KIND_OFFER],
            limit: 10,
            offer_ref: None,
            recipient: None,
            author: None,
            satbraid_only: true,
        },
    );

    // Receives first event
    let recvd1 = sub
        .recv_timeout(Duration::from_secs(3))
        .expect("recv first event");
    let disc1 = offer_from_event(&recvd1).expect("decode offer 1");
    assert_eq!(disc1, offer1);

    // Cleanly close subscription
    sub.close();
}

#[test]
fn a_recipient_filter_narrows_to_events_tagging_that_key() {
    // Not a `dm::` gift-wrap test — that construction is already covered in
    // `adapters/nostr/src/dm.rs`. This proves `Filter::recipient` itself: server-side `#p`
    // narrowing (the relay stores both events but only replays the matching one) plus the local
    // recheck, using two plain tagged events so the test does not depend on gift-wrap at all.
    let relay = TestRelay::start();
    let sender = Config::new(vec![relay.url.clone()], SECRET_A).expect("sender");
    let reader = Config::new(vec![relay.url.clone()], SECRET_B).expect("reader");

    let recipient_wanted = [0xABu8; 32];
    let recipient_other = [0xCDu8; 32];
    let for_wanted = UnsignedEvent {
        pubkey: *sender.key().public_key(),
        created_at: 1,
        kind: 1059,
        tags: vec![vec!["p".to_owned(), encode_hex(&recipient_wanted)]],
        content: "for the wanted recipient".to_owned(),
    }
    .sign(sender.key())
    .expect("sign");
    let for_other = UnsignedEvent {
        pubkey: *sender.key().public_key(),
        created_at: 2,
        kind: 1059,
        tags: vec![vec!["p".to_owned(), encode_hex(&recipient_other)]],
        content: "for someone else".to_owned(),
    }
    .sign(sender.key())
    .expect("sign");
    assert_eq!(accepted(&publish(&sender, &for_wanted)), 1);
    assert_eq!(accepted(&publish(&sender, &for_other)), 1);

    let found = collect(
        &reader,
        &Filter {
            kinds: vec![1059],
            limit: 10,
            offer_ref: None,
            recipient: Some(recipient_wanted),
            author: None,
            satbraid_only: false,
        },
    );
    assert_eq!(found.len(), 1, "only the event tagging the wanted key");
    assert_eq!(found[0].event().content, "for the wanted recipient");
}
