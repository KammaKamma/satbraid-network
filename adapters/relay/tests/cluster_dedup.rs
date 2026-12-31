//! Regression test for the cluster inbound-dedup bypass.
//!
//! `server::handle` used to call `should_process_inbound` and discard a `false`
//! result in an empty `if` block, so a replicated event received again from a
//! client was re-stored and re-broadcast. The pre-marked event below is already
//! known to the replicator but is NOT in the store, which is exactly the case
//! the store-level duplicate check cannot catch (e.g. after store eviction):
//! the relay must answer `OK true duplicate:` without storing again.

use std::net::{IpAddr, TcpListener};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use satbraid_nostr::event::UnsignedEvent;
use satbraid_nostr::keys::TransportKey;
use satbraid_relay::cluster::{ClusterCoordinator, LoadBalanceStrategy};
use satbraid_relay::server::{handle, Relay};
use satbraid_relay::store::Store;
use serde_json::{json, Value};
use tungstenite::Message;

fn test_key() -> TransportKey {
    let secret = "2222222222222222222222222222222222222222222222222222222222222222";
    TransportKey::from_hex(secret).unwrap()
}

fn signed_event_json(kind: u32, content: &str) -> Value {
    let key = test_key();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let unsigned = UnsignedEvent {
        pubkey: *key.public_key(),
        created_at: now_secs,
        kind,
        tags: vec![],
        content: content.to_owned(),
    };
    unsigned.sign(&key).unwrap().to_json()
}

fn read_ok(
    socket: &mut tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<std::net::TcpStream>>,
) -> Value {
    loop {
        match socket.read() {
            Ok(Message::Text(text)) => {
                let value: Value = serde_json::from_str(&text).expect("OK is JSON");
                assert_eq!(value[0], json!("OK"));
                return value;
            }
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => continue,
            other => panic!("expected OK, got {other:?}"),
        }
    }
}

#[test]
fn cluster_seen_event_is_not_restored_from_a_client() {
    let store = Store::in_memory();
    let cluster = ClusterCoordinator::new(
        "node-a".to_string(),
        "127.0.0.1:1".to_string(),
        true,
        LoadBalanceStrategy::RoundRobin,
        30,
        10_000,
    );
    let relay = Arc::new(Relay::new_full(
        store,
        "test".to_string(),
        Some(cluster),
        None,
        None,
    ));

    // The event arrives via replication first: seen by the replicator, but the
    // store never held it.
    let replicated = signed_event_json(1, "learned via replication");
    let event_id = replicated["id"].as_str().unwrap().to_owned();
    {
        let coordinator = relay.cluster.as_ref().expect("cluster active");
        let mut repl = coordinator
            .replicator
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(
            repl.prepare_outbound(&replicated).is_some(),
            "first replication pass marks the event seen"
        );
    }

    // A second, genuinely new event must still take the normal store path.
    let fresh = signed_event_json(1, "genuinely new");
    let fresh_id = fresh["id"].as_str().unwrap().to_owned();

    let first_payload = json!(["EVENT", replicated]).to_string();
    let second_payload = json!(["EVENT", fresh]).to_string();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    listener.set_nonblocking(false).expect("blocking");

    let client = thread::spawn(move || {
        let (mut socket, _) =
            tungstenite::connect(format!("ws://{addr}/")).expect("client connect");
        if let tungstenite::stream::MaybeTlsStream::Plain(ref stream) = socket.get_ref() {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
        }
        socket
            .send(Message::Text(first_payload))
            .expect("send replicated");
        let first_ok = read_ok(&mut socket);
        socket
            .send(Message::Text(second_payload))
            .expect("send fresh");
        let second_ok = read_ok(&mut socket);
        (first_ok, second_ok)
    });

    let (stream, _) = listener.accept().expect("accept");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut server = tungstenite::accept(stream).expect("ws accept");
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let mut subscriptions = Vec::new();
    for _ in 0..2 {
        let text = match server.read().expect("read EVENT") {
            Message::Text(text) => text,
            other => panic!("expected text, got {other:?}"),
        };
        handle(&text, ip, &mut server, &relay, &mut subscriptions).expect("handle");
    }
    let (first_ok, second_ok) = client.join().expect("client");

    // The replicated event must NOT be stored again: OK-true with the NIP-01
    // duplicate marker, matching the store-path duplicate answer.
    assert_eq!(first_ok[1], json!(event_id));
    assert_eq!(first_ok[2], json!(true));
    assert_eq!(first_ok[3], json!("duplicate: already have this event"));
    assert_eq!(
        relay
            .metrics
            .duplicate_events_skipped
            .load(Ordering::Relaxed),
        1,
        "the early-return path must account the skip"
    );

    // The fresh event takes the normal path and is stored.
    assert_eq!(second_ok[1], json!(fresh_id));
    assert_eq!(second_ok[2], json!(true));
    assert_eq!(second_ok[3], json!(""));
}
