//! Container integration tests for `satbraid-relay`.
//!
//! These tests run against an actual running container when `SATBRAID_RELAY_CONTAINER_URL`
//! is set (e.g., via `adapters/relay/scripts/test-container.sh`). If the environment variable
//! is not set, the test is skipped gracefully so standard `cargo test` passes.

use std::env;
use std::net::TcpStream;
use std::time::Duration;

use satbraid_nostr::event::UnsignedEvent;
use satbraid_nostr::keys::TransportKey;
use serde_json::{json, Value};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{connect, Message, WebSocket};

fn test_key() -> TransportKey {
    let secret = "1111111111111111111111111111111111111111111111111111111111111111";
    TransportKey::from_hex(secret).unwrap()
}

fn create_signed_event(kind: u32, content: &str, tags: Vec<Vec<String>>) -> Value {
    let key = test_key();
    let unsigned = UnsignedEvent {
        pubkey: *key.public_key(),
        created_at: 1000,
        kind,
        tags,
        content: content.to_owned(),
    };
    let signed = unsigned.sign(&key).unwrap();
    signed.to_json()
}

fn read_json_message(socket: &mut WebSocket<MaybeTlsStream<TcpStream>>) -> Value {
    loop {
        match socket.read() {
            Ok(Message::Text(text)) => {
                return serde_json::from_str(&text).expect("Failed to parse message as JSON");
            }
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => continue,
            other => panic!("Unexpected message received from relay: {other:?}"),
        }
    }
}

#[test]
fn test_containerized_relay_full_lifecycle() {
    let container_url = match env::var("SATBRAID_RELAY_CONTAINER_URL") {
        Ok(url) => url,
        Err(_) => {
            eprintln!("SATBRAID_RELAY_CONTAINER_URL not set — skipping container integration test");
            return;
        }
    };

    eprintln!("Running container integration test against {container_url}...");

    let (mut client1, _) = connect(&container_url).expect("Failed to connect to container relay");
    if let MaybeTlsStream::Plain(ref stream) = client1.get_ref() {
        stream
            .set_read_timeout(Some(Duration::from_millis(1000)))
            .unwrap();
    }

    let event = create_signed_event(1, "container integration event", vec![]);
    let event_id = event["id"].as_str().unwrap().to_owned();

    client1
        .send(Message::Text(json!(["EVENT", event]).to_string()))
        .unwrap();

    let ok_resp = read_json_message(&mut client1);
    assert_eq!(ok_resp[0], json!("OK"));
    assert_eq!(ok_resp[1], json!(event_id));
    assert_eq!(ok_resp[2], json!(true));

    let (mut client2, _) = connect(&container_url).expect("Failed to connect client 2");
    if let MaybeTlsStream::Plain(ref stream) = client2.get_ref() {
        stream
            .set_read_timeout(Some(Duration::from_millis(1000)))
            .unwrap();
    }

    let sub_id = "container_sub_1";
    client2
        .send(Message::Text(
            json!(["REQ", sub_id, {"kinds": [1]}]).to_string(),
        ))
        .unwrap();

    let event_resp = read_json_message(&mut client2);
    assert_eq!(event_resp[0], json!("EVENT"));
    assert_eq!(event_resp[1], json!(sub_id));
    assert_eq!(event_resp[2]["id"], json!(event_id));

    let eose_resp = read_json_message(&mut client2);
    assert_eq!(eose_resp[0], json!("EOSE"));
    assert_eq!(eose_resp[1], json!(sub_id));
}
