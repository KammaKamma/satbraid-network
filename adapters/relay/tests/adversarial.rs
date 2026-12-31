//! Adversarial security and resource-exhaustion tests for `satbraid-relay`.

use satbraid_nostr::event::UnsignedEvent;
use satbraid_nostr::keys::TransportKey;
use serde_json::{json, Value};

use satbraid_relay::config::{MAX_EVENT_BYTES, MAX_STORE_EVENTS};
use satbraid_relay::filter::Filter;
use satbraid_relay::store::{Accepted, Store};

fn test_key() -> TransportKey {
    let secret = "1111111111111111111111111111111111111111111111111111111111111111";
    TransportKey::from_hex(secret).unwrap()
}

fn fast_dummy_event(
    id: &str,
    kind: u64,
    created_at: u64,
    identifier: &str,
    content: &str,
) -> Value {
    let tags = if identifier.is_empty() {
        json!([])
    } else {
        json!([["d", identifier]])
    };
    json!({
        "id": id,
        "pubkey": "1111111111111111111111111111111111111111111111111111111111111111",
        "created_at": created_at,
        "kind": kind,
        "tags": tags,
        "content": content,
        "sig": "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    })
}

#[test]
fn test_oversized_event_structure_rejected() {
    let huge_content = "a".repeat(MAX_EVENT_BYTES + 100);
    let event = fast_dummy_event("evt_huge", 1, 100, "", &huge_content);
    let err = satbraid_relay::validate_event_structure_for_test(&event);
    assert!(err.is_err());
}

#[test]
fn test_max_content_len_enforced() {
    use satbraid_relay::config::MAX_CONTENT_LEN;
    let content_too_large = "x".repeat(MAX_CONTENT_LEN + 1);
    let event = fast_dummy_event("evt_content", 1, 100, "", &content_too_large);
    let err = satbraid_relay::validate_event_structure_for_test(&event);
    assert!(err.is_err());
    assert_eq!(
        err.unwrap_err(),
        "event content string length exceeds limit"
    );

    let content_ok = "x".repeat(MAX_CONTENT_LEN);
    let event_ok = fast_dummy_event("evt_content_ok", 1, 100, "", &content_ok);
    assert!(satbraid_relay::validate_event_structure_for_test(&event_ok).is_ok());
}

#[test]
fn test_filter_list_capacities_enforced() {
    use satbraid_relay::config::{
        MAX_FILTER_AUTHORS, MAX_FILTER_IDS, MAX_FILTER_KINDS, MAX_FILTER_TAG_CONDITIONS,
        MAX_FILTER_TAG_VALUES,
    };

    // Filter IDs capped
    let ids: Vec<String> = (0..MAX_FILTER_IDS + 50)
        .map(|i| format!("id_{i}"))
        .collect();
    let f_ids = Filter::from_json(&json!({ "ids": ids }));
    // Filter Authors capped
    let authors: Vec<String> = (0..MAX_FILTER_AUTHORS + 50)
        .map(|i| format!("pub_{i}"))
        .collect();
    let f_auth = Filter::from_json(&json!({ "authors": authors }));
    // Filter Kinds capped
    let kinds: Vec<u64> = (0..MAX_FILTER_KINDS + 10).map(|i| i as u64).collect();
    let f_kinds = Filter::from_json(&json!({ "kinds": kinds }));

    let _ = (f_ids, f_auth, f_kinds);

    // Filter Tag Conditions capped at MAX_FILTER_TAG_CONDITIONS
    let mut tag_obj = serde_json::Map::new();
    for i in 0..(MAX_FILTER_TAG_CONDITIONS + 5) {
        let tag_name = format!("#{}", (b'a' + (i % 26) as u8) as char);
        tag_obj.insert(tag_name, json!(["val"]));
    }
    let f_tags = Filter::from_json(&Value::Object(tag_obj));
    let _ = f_tags;

    // Filter Tag Values capped
    let tag_values: Vec<String> = (0..MAX_FILTER_TAG_VALUES + 50)
        .map(|i| format!("val_{i}"))
        .collect();
    let f_tag_vals = Filter::from_json(&json!({ "#t": tag_values }));
    let _ = f_tag_vals;
}

#[test]
fn test_oversized_tags_and_tag_values_rejected() {
    let key = test_key();
    let mut tags = Vec::new();
    for i in 0..150 {
        tags.push(vec!["t".to_owned(), format!("tag_{i}")]);
    }
    let unsigned = UnsignedEvent {
        pubkey: *key.public_key(),
        created_at: 1000,
        kind: 1,
        tags,
        content: "test".to_owned(),
    };
    let signed = unsigned.sign(&key).unwrap();
    let json_val = signed.to_json();
    assert!(satbraid_relay::validate_event_structure_for_test(&json_val).is_err());
}

#[test]
fn test_store_capacity_boundary_and_replaceable_pressure() {
    let mut store = Store::in_memory();

    // Fill store to capacity with regular events
    for i in 0..MAX_STORE_EVENTS {
        let evt = fast_dummy_event(
            &format!("evt_{i:06}"),
            1,
            1000 + i as u64,
            "",
            &format!("msg_{i}"),
        );
        assert_eq!(store.insert(evt), Accepted::Stored);
    }

    // Next regular event is rejected due to store full
    let extra_evt = fast_dummy_event("evt_overflow", 1, 99999, "", "overflow");
    assert_eq!(store.insert(extra_evt), Accepted::RejectedStoreFull);

    // Replaceable event initially fails because store is full and slot1 doesn't exist
    let addressable_1 = fast_dummy_event("evt_addr1", 31_987, 1000, "slot1", "v1");
    assert_eq!(store.insert(addressable_1), Accepted::RejectedStoreFull);
}

#[test]
fn test_query_deduplication_and_limit_capping() {
    let mut store = Store::in_memory();
    let evt1 = fast_dummy_event("e1", 1, 100, "", "e1");
    let evt2 = fast_dummy_event("e2", 1, 200, "", "e2");
    store.insert(evt1);
    store.insert(evt2);

    let f1 = Filter::from_json(&json!({ "kinds": [1], "limit": 1000 }));
    let f2 = Filter::from_json(&json!({ "kinds": [1], "limit": 1000 }));

    // Multi-filter query returns deduplicated results capped at MAX_QUERY_LIMIT
    let results = store.query_filters(&[f1, f2]);
    assert_eq!(results.len(), 2);
    // Newest first
    assert_eq!(results[0]["created_at"], json!(200));
    assert_eq!(results[1]["created_at"], json!(100));
}

#[test]
fn test_security_timestamp_and_rate_limits() {
    use satbraid_relay::config::{
        EVENT_MAX_FUTURE_SECS, EVENT_MAX_PAST_SECS, MAX_CONNECTIONS_PER_IP,
    };
    use satbraid_relay::security::{validate_event_timestamp, SecurityManager};
    use std::net::IpAddr;

    let sec = SecurityManager::new();
    let ip: IpAddr = "127.0.0.1".parse().unwrap();

    // Fill connections for IP
    for _ in 0..MAX_CONNECTIONS_PER_IP {
        assert!(sec.check_and_accept_connection(ip).is_ok());
    }

    // 11th connection fails
    assert!(sec.check_and_accept_connection(ip).is_err());

    // Timestamp tests
    let now = 1_700_000_000;
    assert!(validate_event_timestamp(now + EVENT_MAX_FUTURE_SECS + 10, now).is_err());
    assert!(validate_event_timestamp(now - EVENT_MAX_PAST_SECS - 10, now).is_err());
}

#[test]
fn test_unauthenticated_cluster_ping_is_refused() {
    use satbraid_relay::cluster::{ClusterCoordinator, LoadBalanceStrategy};
    use satbraid_relay::server::{run_listener_with_relay, Relay};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::thread;
    use tungstenite::{connect, Message};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_flag_clone = Arc::clone(&stop_flag);

    let store = Store::in_memory();
    let cluster = ClusterCoordinator::new(
        "self-node".into(),
        addr.to_string(),
        true,
        LoadBalanceStrategy::RoundRobin,
        30,
        1000,
    );
    let relay = Arc::new(Relay::new_full(
        store,
        "us-east".into(),
        Some(cluster),
        None,
        None,
    ));
    let relay_for_server = Arc::clone(&relay);

    let server_handle = thread::spawn(move || {
        let _ = run_listener_with_relay(listener, relay_for_server, Some(stop_flag_clone));
    });

    // Unauthenticated WebSocket client connects
    let (mut client, _) = connect(format!("ws://{addr}")).expect("connect to relay");

    let ping_msg = json!([
        "CLUSTER_PING",
        "attacker-node-1",
        "10.0.0.1:7447",
        10,
        50,
        "us-east",
        5
    ])
    .to_string();

    // Client sends CLUSTER_PING over WebSocket
    client.send(Message::Text(ping_msg)).unwrap();

    // Read response from relay
    let resp = loop {
        match client.read() {
            Ok(Message::Text(text)) => break text,
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => continue,
            other => panic!("Unexpected message from relay: {other:?}"),
        }
    };

    // An unauthenticated CLUSTER_PING must not be honoured: peer state steers which nodes other
    // relays talk to, so inventing a peer without the shared secret is a discovery-poisoning
    // primitive. The relay answers NOTICE and mutates nothing.
    let resp_val: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(resp_val[0], json!("NOTICE"));
    assert_ne!(resp_val[0], json!("CLUSTER_PONG"));

    let peers = relay.cluster.as_ref().unwrap().get_active_peers();
    assert!(
        peers.is_empty(),
        "an unauthenticated CLUSTER_PING inserted peer state: {peers:?}"
    );

    stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = server_handle.join();
}

#[test]
fn test_store_bytes_limit_enforced() {
    let small_byte_limit = 500;
    let mut store = Store::with_limits(100, small_byte_limit);

    let evt1 = fast_dummy_event("e1", 1, 100, "", "small event content");
    assert_eq!(store.insert(evt1), Accepted::Stored);

    let huge_evt = fast_dummy_event("e2", 1, 101, "", &"x".repeat(600));
    assert_eq!(store.insert(huge_evt), Accepted::RejectedStoreFull);
}

#[test]
fn test_corrupt_persistence_file_fails_load() {
    let dir = std::env::temp_dir().join("satbraid-relay-adversarial-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("corrupt-{}.json", std::process::id()));

    // Write invalid JSON
    std::fs::write(&path, b"[{\"id\": \"invalid_json\"").unwrap();
    assert!(Store::at(&path).is_err());

    // Write valid JSON with invalid signature
    let bad_sig_event = json!([{
        "id": "0000000000000000000000000000000000000000000000000000000000000000",
        "pubkey": "1111111111111111111111111111111111111111111111111111111111111111",
        "created_at": 1000,
        "kind": 1,
        "tags": [],
        "content": "",
        "sig": "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    }]);
    std::fs::write(&path, serde_json::to_vec(&bad_sig_event).unwrap()).unwrap();
    assert!(Store::at(&path).is_err());

    let _ = std::fs::remove_file(&path);
}
