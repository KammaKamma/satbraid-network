//! Load testing scenarios and performance benchmarks for `satbraid-relay`.

use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use satbraid_nostr::event::UnsignedEvent;
use satbraid_nostr::keys::TransportKey;
use satbraid_relay::filter::Filter;
use satbraid_relay::server::TestRelayServer;
use satbraid_relay::store::{Accepted, Store};
use serde_json::{json, Value};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{connect, Message, WebSocket};

fn generate_signed_event(key: &TransportKey, kind: u32, content: &str) -> Value {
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
    let signed = unsigned.sign(key).unwrap();
    signed.to_json()
}

fn fast_dummy_event(id: &str, kind: u64, created_at: u64, content: &str) -> Value {
    json!({
        "id": id,
        "pubkey": "1111111111111111111111111111111111111111111111111111111111111111",
        "created_at": created_at,
        "kind": kind,
        "tags": [],
        "content": content,
        "sig": "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    })
}

fn connect_test_client(url: &str) -> WebSocket<MaybeTlsStream<TcpStream>> {
    let (socket, _) = connect(url).expect("Failed to connect WebSocket");
    if let MaybeTlsStream::Plain(ref stream) = socket.get_ref() {
        stream
            .set_read_timeout(Some(Duration::from_millis(1000)))
            .unwrap();
    }
    socket
}

#[test]
fn test_in_memory_store_query_performance_under_load() {
    let mut store = Store::in_memory();
    let count = 1_000;

    let start_insert = Instant::now();
    for i in 0..count {
        let evt = fast_dummy_event(
            &format!("id_{i:06}"),
            1,
            1000 + i as u64,
            &format!("message_{i}"),
        );
        assert_eq!(store.insert(evt), Accepted::Stored);
    }
    let elapsed_insert = start_insert.elapsed();
    eprintln!(
        "Benchmark: Store inserted {count} events in {elapsed_insert:?} ({:.2} ops/sec)",
        count as f64 / elapsed_insert.as_secs_f64()
    );

    let filter = Filter::from_json(&json!({ "kinds": [1], "limit": 100 }));
    let queries = 200;
    let start_query = Instant::now();
    for _ in 0..queries {
        let results = store.query(&filter);
        assert_eq!(results.len(), 100);
    }
    let elapsed_query = start_query.elapsed();
    eprintln!(
        "Benchmark: Store performed {queries} queries over {count} events in {elapsed_query:?} ({:.2} qps)",
        queries as f64 / elapsed_query.as_secs_f64()
    );

    assert!(elapsed_query < Duration::from_secs(5));
}

#[test]
fn test_concurrent_websocket_publish_throughput() {
    let server = TestRelayServer::spawn_in_memory().unwrap();
    let thread_count = 5;
    let events_per_thread = 20;
    let total_events = thread_count * events_per_thread;

    let success_counter = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();

    let handles: Vec<_> = (0..thread_count)
        .map(|t_idx| {
            let url = server.url.clone();
            let counter = Arc::clone(&success_counter);
            thread::spawn(move || {
                let key = TransportKey::from_hex(&format!("{:064x}", t_idx + 1)).unwrap();
                let mut client = connect_test_client(&url);

                for i in 0..events_per_thread {
                    let evt = generate_signed_event(&key, 1, &format!("thread_{t_idx}_msg_{i}"));
                    let payload = json!(["EVENT", evt]).to_string();
                    client.send(Message::Text(payload)).unwrap();

                    loop {
                        match client.read() {
                            Ok(Message::Text(text)) => {
                                let v: Value = serde_json::from_str(&text).unwrap();
                                if v[0] == json!("OK") && v[2] == json!(true) {
                                    counter.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                            }
                            Ok(_) => continue,
                            Err(e) => panic!("Thread {t_idx} read error: {e}"),
                        }
                    }
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }

    let elapsed = start.elapsed();
    let total_success = success_counter.load(Ordering::Relaxed);
    assert_eq!(total_success, total_events);

    eprintln!(
        "Load test: Concurrently published {total_events} events across {thread_count} threads in {elapsed:?} ({:.2} msg/sec)",
        total_events as f64 / elapsed.as_secs_f64()
    );
}

#[test]
fn test_multi_subscriber_live_fanout_load() {
    let server = TestRelayServer::spawn_in_memory().unwrap();
    let subscriber_count = 10;
    let message_count = 15;

    let mut subscribers = Vec::new();
    for s in 0..subscriber_count {
        let mut sub_client = connect_test_client(&server.url);
        let sub_id = format!("sub_{s}");
        sub_client
            .send(Message::Text(
                json!(["REQ", sub_id, {"kinds": [1]}]).to_string(),
            ))
            .unwrap();

        loop {
            if let Ok(Message::Text(txt)) = sub_client.read() {
                let v: Value = serde_json::from_str(&txt).unwrap();
                if v[0] == json!("EOSE") {
                    break;
                }
            }
        }
        subscribers.push((sub_client, sub_id));
    }

    let key =
        TransportKey::from_hex("1111111111111111111111111111111111111111111111111111111111111111")
            .unwrap();
    let mut publisher = connect_test_client(&server.url);

    let start = Instant::now();
    for m in 0..message_count {
        let evt = generate_signed_event(&key, 1, &format!("fanout_msg_{m}"));
        publisher
            .send(Message::Text(json!(["EVENT", evt]).to_string()))
            .unwrap();
        loop {
            if let Ok(Message::Text(txt)) = publisher.read() {
                let v: Value = serde_json::from_str(&txt).unwrap();
                if v[0] == json!("OK") {
                    break;
                }
            }
        }
    }

    let total_expected_pushes = subscriber_count * message_count;
    let mut total_received_pushes = 0;

    for (mut sub_client, sub_id) in subscribers {
        let mut count_for_sub = 0;
        while count_for_sub < message_count {
            match sub_client.read() {
                Ok(Message::Text(txt)) => {
                    let v: Value = serde_json::from_str(&txt).unwrap();
                    if v[0] == json!("EVENT") && v[1] == json!(sub_id) {
                        count_for_sub += 1;
                    }
                }
                Ok(_) => continue,
                Err(err) => panic!("Subscriber {sub_id} read error: {err}"),
            }
        }
        total_received_pushes += count_for_sub;
    }

    let elapsed = start.elapsed();
    assert_eq!(total_received_pushes, total_expected_pushes);
    eprintln!(
        "Fanout load test: Delivered {total_received_pushes} live event pushes to {subscriber_count} subscribers in {elapsed:?} ({:.2} pushes/sec)",
        total_received_pushes as f64 / elapsed.as_secs_f64()
    );
}
