//! End-to-end WebSocket integration tests for `satbraid-relay`.

use std::net::TcpStream;
use std::time::Duration;

use satbraid_nostr::event::UnsignedEvent;
use satbraid_nostr::keys::TransportKey;
use satbraid_relay::config::{MAX_CONNECTIONS, MAX_SUBS_PER_CONN};
use satbraid_relay::server::TestRelayServer;
use serde_json::{json, Value};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{connect, Message, WebSocket};

fn test_key() -> TransportKey {
    let secret = "1111111111111111111111111111111111111111111111111111111111111111";
    TransportKey::from_hex(secret).unwrap()
}

fn create_signed_event(kind: u32, content: &str, tags: Vec<Vec<String>>) -> Value {
    let key = test_key();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let unsigned = UnsignedEvent {
        pubkey: *key.public_key(),
        created_at: now_secs,
        kind,
        tags,
        content: content.to_owned(),
    };
    let signed = unsigned.sign(&key).unwrap();
    signed.to_json()
}

fn connect_client(server: &TestRelayServer) -> WebSocket<MaybeTlsStream<TcpStream>> {
    let (socket, _) = connect(&server.url).expect("Failed to connect to relay WebSocket");
    if let MaybeTlsStream::Plain(ref stream) = socket.get_ref() {
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
    }
    socket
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
fn test_ws_event_publish_and_ok_response() {
    let server = TestRelayServer::spawn_in_memory().unwrap();
    let mut client = connect_client(&server);

    let event = create_signed_event(1, "hello e2e websocket", vec![]);
    let event_id = event["id"].as_str().unwrap().to_owned();

    let req_payload = json!(["EVENT", event]).to_string();
    client.send(Message::Text(req_payload)).unwrap();

    let resp = read_json_message(&mut client);
    assert_eq!(resp[0], json!("OK"));
    assert_eq!(resp[1], json!(event_id));
    assert_eq!(resp[2], json!(true));
}

#[test]
fn test_ws_subscription_stored_events_and_eose() {
    let server = TestRelayServer::spawn_in_memory().unwrap();
    let mut client1 = connect_client(&server);

    let event1 = create_signed_event(1, "stored event 1", vec![]);
    let event1_id = event1["id"].as_str().unwrap().to_owned();
    client1
        .send(Message::Text(json!(["EVENT", event1]).to_string()))
        .unwrap();
    let ok1 = read_json_message(&mut client1);
    assert_eq!(ok1[2], json!(true));

    let mut client2 = connect_client(&server);
    let sub_id = "sub_test_1";
    client2
        .send(Message::Text(
            json!(["REQ", sub_id, {"kinds": [1]}]).to_string(),
        ))
        .unwrap();

    let event_resp = read_json_message(&mut client2);
    assert_eq!(event_resp[0], json!("EVENT"));
    assert_eq!(event_resp[1], json!(sub_id));
    assert_eq!(event_resp[2]["id"], json!(event1_id));

    let eose_resp = read_json_message(&mut client2);
    assert_eq!(eose_resp[0], json!("EOSE"));
    assert_eq!(eose_resp[1], json!(sub_id));
}

#[test]
fn test_ws_live_broadcast_to_subscribers() {
    let server = TestRelayServer::spawn_in_memory().unwrap();

    let mut sub_client = connect_client(&server);
    let sub_id = "live_sub";
    sub_client
        .send(Message::Text(
            json!(["REQ", sub_id, {"kinds": [1]}]).to_string(),
        ))
        .unwrap();

    let eose = read_json_message(&mut sub_client);
    assert_eq!(eose[0], json!("EOSE"));

    let mut pub_client = connect_client(&server);
    let event = create_signed_event(1, "live broadcast message", vec![]);
    let event_id = event["id"].as_str().unwrap().to_owned();

    pub_client
        .send(Message::Text(json!(["EVENT", event]).to_string()))
        .unwrap();
    let ok_resp = read_json_message(&mut pub_client);
    assert_eq!(ok_resp[2], json!(true));

    let pushed = read_json_message(&mut sub_client);
    assert_eq!(pushed[0], json!("EVENT"));
    assert_eq!(pushed[1], json!(sub_id));
    assert_eq!(pushed[2]["id"], json!(event_id));
}

#[test]
fn test_ws_ephemeral_event_broadcast_not_stored() {
    let server = TestRelayServer::spawn_in_memory().unwrap();

    let mut sub_client = connect_client(&server);
    let sub_id = "ephemeral_sub";
    sub_client
        .send(Message::Text(
            json!(["REQ", sub_id, {"kinds": [20000]}]).to_string(),
        ))
        .unwrap();
    let eose = read_json_message(&mut sub_client);
    assert_eq!(eose[0], json!("EOSE"));

    let mut pub_client = connect_client(&server);
    let ephemeral_event = create_signed_event(20000, "ephemeral msg", vec![]);
    let eph_id = ephemeral_event["id"].as_str().unwrap().to_owned();

    pub_client
        .send(Message::Text(json!(["EVENT", ephemeral_event]).to_string()))
        .unwrap();
    let ok_resp = read_json_message(&mut pub_client);
    assert_eq!(ok_resp[2], json!(true));

    let pushed = read_json_message(&mut sub_client);
    assert_eq!(pushed[0], json!("EVENT"));
    assert_eq!(pushed[1], json!(sub_id));
    assert_eq!(pushed[2]["id"], json!(eph_id));

    let mut query_client = connect_client(&server);
    let qsub = "qsub";
    query_client
        .send(Message::Text(
            json!(["REQ", qsub, {"kinds": [20000]}]).to_string(),
        ))
        .unwrap();
    let eose_query = read_json_message(&mut query_client);
    assert_eq!(eose_query[0], json!("EOSE"));
}

#[test]
fn test_ws_close_subscription() {
    let server = TestRelayServer::spawn_in_memory().unwrap();

    let mut client = connect_client(&server);
    let sub_id = "to_close";
    client
        .send(Message::Text(
            json!(["REQ", sub_id, {"kinds": [1]}]).to_string(),
        ))
        .unwrap();
    let eose = read_json_message(&mut client);
    assert_eq!(eose[0], json!("EOSE"));

    client
        .send(Message::Text(json!(["CLOSE", sub_id]).to_string()))
        .unwrap();

    let mut pub_client = connect_client(&server);
    let event = create_signed_event(1, "after close", vec![]);
    pub_client
        .send(Message::Text(json!(["EVENT", event]).to_string()))
        .unwrap();

    if let MaybeTlsStream::Plain(ref stream) = client.get_ref() {
        stream
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
    }
    assert!(client.read().is_err());
}

#[test]
fn test_ws_malformed_json_and_non_array_notice() {
    let server = TestRelayServer::spawn_in_memory().unwrap();
    let mut client = connect_client(&server);

    client
        .send(Message::Text("this is not json".to_owned()))
        .unwrap();
    let resp1 = read_json_message(&mut client);
    assert_eq!(resp1[0], json!("NOTICE"));
    assert_eq!(resp1[1], json!("invalid JSON"));

    client
        .send(Message::Text(json!({"not": "an array"}).to_string()))
        .unwrap();
    let resp2 = read_json_message(&mut client);
    assert_eq!(resp2[0], json!("NOTICE"));
    assert_eq!(resp2[1], json!("message is not an array"));
}

#[test]
fn test_ws_invalid_signature_rejected() {
    let server = TestRelayServer::spawn_in_memory().unwrap();
    let mut client = connect_client(&server);

    let mut event = create_signed_event(1, "invalid signature test", vec![]);
    event["sig"] = json!("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");

    client
        .send(Message::Text(json!(["EVENT", event]).to_string()))
        .unwrap();
    let resp = read_json_message(&mut client);
    assert_eq!(resp[0], json!("OK"));
    assert_eq!(resp[2], json!(false));
    assert!(resp[3].as_str().unwrap().contains("invalid"));
}

#[test]
fn test_ws_max_subscriptions_per_connection_closed() {
    let server = TestRelayServer::spawn_in_memory().unwrap();
    let mut client = connect_client(&server);

    for i in 0..MAX_SUBS_PER_CONN {
        let sub_id = format!("sub_{i}");
        client
            .send(Message::Text(
                json!(["REQ", sub_id, {"kinds": [1]}]).to_string(),
            ))
            .unwrap();
        let eose = read_json_message(&mut client);
        assert_eq!(eose[0], json!("EOSE"));
    }

    let extra_sub = format!("sub_{MAX_SUBS_PER_CONN}");
    client
        .send(Message::Text(
            json!(["REQ", extra_sub, {"kinds": [1]}]).to_string(),
        ))
        .unwrap();
    let closed_resp = read_json_message(&mut client);
    assert_eq!(closed_resp[0], json!("CLOSED"));
    assert_eq!(closed_resp[1], json!(extra_sub));
    assert!(closed_resp[2]
        .as_str()
        .unwrap()
        .contains("maximum active subscriptions reached"));
}

#[test]
fn test_ws_max_connections_limit() {
    let server = TestRelayServer::spawn_in_memory().unwrap();
    let mut clients = Vec::new();

    for _ in 0..MAX_CONNECTIONS {
        let client = connect_client(&server);
        clients.push(client);
    }

    let result = connect(&server.url);
    if let Ok((mut overflow_socket, _)) = result {
        if let MaybeTlsStream::Plain(ref stream) = overflow_socket.get_ref() {
            stream
                .set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
        }
        let read_res = overflow_socket.read();
        assert!(read_res.is_err());
    }
}

#[test]
fn test_ws_idle_connection_is_closed_and_frees_its_slot() {
    // A client that completes the handshake and then says nothing used to hold its connection
    // slot forever: the read loop only ever saw WouldBlock/TimedOut, slept, and looped again.
    // MAX_CONNECTIONS such sockets lock every legitimate client out at almost no attacker cost.
    //
    // NOTE on how this asserts. `connect_client` puts a 500ms read timeout on the CLIENT socket,
    // so a bare `read()` returns Err(WouldBlock/TimedOut) whether or not the server hung up —
    // treating any Err as "closed" makes this test pass against the unfixed code, which is
    // exactly the trap. Only a Close frame, or an I/O error that is NOT a read timeout, actually
    // demonstrates the far end went away.
    let server = TestRelayServer::spawn_with_idle_timeout(Duration::from_millis(400))
        .expect("failed to spawn relay");
    let mut idle = connect_client(&server);

    std::thread::sleep(Duration::from_millis(1_500));

    let mut closed = false;
    for _ in 0..10 {
        match idle.read() {
            Ok(Message::Close(_)) => {
                closed = true;
                break;
            }
            Ok(_) => {}
            Err(tungstenite::Error::Io(err))
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                // Our own client-side read timeout. Says nothing about the server.
            }
            Err(_) => {
                // ConnectionClosed / AlreadyClosed / reset / protocol end: the far end is gone.
                closed = true;
                break;
            }
        }
    }
    assert!(
        closed,
        "an idle connection was still open well past the idle deadline, so its slot was never freed"
    );
}

#[test]
fn test_ws_an_active_client_is_not_disconnected_by_the_idle_deadline() {
    // The deadline must cut only dead connections. A client that keeps talking stays connected,
    // otherwise the fix would break ordinary use.
    let server = TestRelayServer::spawn_with_idle_timeout(Duration::from_millis(400))
        .expect("failed to spawn relay");
    let mut client = connect_client(&server);

    // Keep going well past the deadline, staying active throughout.
    for _ in 0..6 {
        client
            .send(Message::Text(json!(["REQ", "sub-active", {}]).to_string()))
            .expect("send failed");
        let _ = client.read();
        std::thread::sleep(Duration::from_millis(150));
    }

    client
        .send(Message::Text(json!(["CLOSE", "sub-active"]).to_string()))
        .expect("an active client was disconnected by the idle deadline");
}

/// Reads the live relay's peer table.
fn peer_ids(relay: &std::sync::Arc<satbraid_relay::server::Relay>) -> Vec<String> {
    let cluster = relay.cluster.as_ref().expect("clustered relay");
    let disc = cluster.discovery.lock().unwrap_or_else(|p| p.into_inner());
    disc.all_peers().into_iter().map(|p| p.node_id).collect()
}

fn send_cluster_ping(
    client: &mut WebSocket<MaybeTlsStream<TcpStream>>,
    node_id: &str,
    secret: Option<&str>,
) {
    let mut frame = vec![
        json!("CLUSTER_PING"),
        json!(node_id),
        json!("127.0.0.1:9999"),
        json!(0),
        json!(0),
        json!("us-east"),
        json!(10),
    ];
    if let Some(secret) = secret {
        frame.push(json!(secret));
    }
    client
        .send(Message::Text(Value::Array(frame).to_string()))
        .expect("send failed");
    let _ = client.read();
}

#[test]
fn test_ws_unauthenticated_cluster_ping_cannot_insert_a_peer() {
    // Cluster gossip writes straight into PeerDiscovery, and the load balancer reads that state
    // to pick nodes. An unauthenticated CLUSTER_PING therefore let any client invent peers,
    // report attacker-chosen load figures to steer selection, and evict real peers by filling
    // the table. This executes that attack rather than asserting it is impossible.
    let (server, relay) =
        satbraid_relay::server::TestRelayServer::spawn_clustered(Some("correct-horse"))
            .expect("failed to spawn relay");
    let before = peer_ids(&relay).len();
    let mut attacker = connect_client(&server);

    send_cluster_ping(&mut attacker, "evil-node", None);
    send_cluster_ping(&mut attacker, "evil-node-2", Some("wrong-secret"));
    std::thread::sleep(Duration::from_millis(200));

    let after = peer_ids(&relay);
    assert_eq!(
        after.len(),
        before,
        "unauthenticated gossip inserted peers into the cluster table: {after:?}"
    );
    assert!(!after.iter().any(|id| id.starts_with("evil-node")));
}

#[test]
fn test_ws_authenticated_cluster_ping_still_records_the_peer() {
    // The gate must cut only where it should: a node presenting the configured secret is still
    // recorded, otherwise clustering would simply be broken rather than secured.
    let (server, relay) =
        satbraid_relay::server::TestRelayServer::spawn_clustered(Some("correct-horse"))
            .expect("failed to spawn relay");
    let mut peer = connect_client(&server);

    send_cluster_ping(&mut peer, "good-node", Some("correct-horse"));
    std::thread::sleep(Duration::from_millis(200));

    assert!(
        peer_ids(&relay).iter().any(|id| id == "good-node"),
        "an authenticated peer was not recorded, so the gate broke clustering"
    );
}

#[test]
fn test_ws_cluster_ping_refused_when_no_secret_is_configured() {
    // No configured secret means no authenticated cluster. Fail closed rather than trusting
    // gossip from anyone.
    let (server, relay) = satbraid_relay::server::TestRelayServer::spawn_clustered(None)
        .expect("failed to spawn relay");
    let mut attacker = connect_client(&server);

    send_cluster_ping(&mut attacker, "evil-node", Some("any-secret"));
    std::thread::sleep(Duration::from_millis(200));

    assert!(!peer_ids(&relay).iter().any(|id| id == "evil-node"));
}
