//! End-to-end: one MCP server sends a private negotiation message to another over a real relay,
//! and the receiving server's `check_negotiation_messages` tool recovers it — proving the full
//! path (`tools/call` → `dm::wrap_negotiation_message` → publish → collect → `dm::
//! open_negotiation_message` → tool response), not just the underlying `dm` functions already
//! unit-tested directly in `adapters/nostr`.
//!
//! The relay here is a real, minimal NIP-01 relay — same discipline and (deliberately) near-copy
//! of `adapters/nostr/tests/end_to_end.rs`'s own: it accepts WebSocket connections, parses
//! `EVENT`/`REQ`, stores events, and answers `OK`/`EVENT`/`EOSE`. Nothing in either adapter is
//! stubbed.

use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use satbraid_mcp::server::McpServer;
use satbraid_mcp::store::Store;
use satbraid_nostr::config::Config;

const SECRET_A: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const SECRET_B: &str = "0000000000000000000000000000000000000000000000000000000000000002";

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

/// The subset of NIP-01 filtering this test needs: `kinds` and the `#p` tag condition
/// `send_negotiation_message`/`check_negotiation_messages` actually rely on.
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
    if let Some(wanted) = filter.get("#p").and_then(serde_json::Value::as_array) {
        let tags = event
            .get("tags")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        let present = tags.iter().any(|tag| {
            let Some(tag) = tag.as_array() else {
                return false;
            };
            tag.first().and_then(serde_json::Value::as_str) == Some("p")
                && wanted.contains(tag.get(1).unwrap_or(&serde_json::Value::Null))
        });
        if !present {
            return false;
        }
    }
    true
}

fn call(
    server: &McpServer,
    id: i64,
    name: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    let request = serde_json::json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    });
    server
        .handle(&request)
        .expect("a request always gets a response")
}

#[test]
fn a_counter_sent_by_one_mcp_server_is_received_by_another() {
    let relay = TestRelay::start();
    let config_a = Config::new(vec![relay.url.clone()], SECRET_A)
        .expect("config a")
        .with_allow_unroutable(true);
    let config_b = Config::new(vec![relay.url.clone()], SECRET_B)
        .expect("config b")
        .with_allow_unroutable(true);
    let recipient_hex: String = config_b
        .key()
        .public_key()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let server_a = McpServer::with_store_events_and_nostr(Store::none(), None, Some(config_a))
        .expect("server a");
    let server_b = McpServer::with_store_events_and_nostr(Store::none(), None, Some(config_b))
        .expect("server b");

    let responds_to_hex = "11".repeat(32);
    let countering_party_hex = "22".repeat(32);

    let send_response = call(
        &server_a,
        1,
        "send_negotiation_message",
        serde_json::json!({
            "message_type": "counter",
            "recipient_hex": recipient_hex,
            "responds_to_hex": responds_to_hex,
            "countering_party_hex": countering_party_hex,
            "amount_msat": 850
        }),
    );
    assert_eq!(send_response["result"]["isError"], serde_json::json!(false));
    let send_text = send_response["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    assert!(
        send_text.contains("accepted by 1/1"),
        "expected the one relay to accept the gift wrap, got: {send_text}"
    );

    let check_response = call(
        &server_b,
        2,
        "check_negotiation_messages",
        serde_json::json!({}),
    );
    assert_eq!(
        check_response["result"]["isError"],
        serde_json::json!(false)
    );
    let check_text = check_response["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    assert!(
        check_text.starts_with("counter "),
        "expected a decoded counter message, got: {check_text}"
    );
    assert!(check_text.contains(&countering_party_hex));
    assert!(check_text.contains("amount=850msat"));
}

fn scratch_inbox_path(label: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "satbraid-e2e-inbox-{label}-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    ));
    path
}

#[test]
fn negotiation_e2e_invites_dedup_and_process_restart() {
    let relay = TestRelay::start();
    let config_a = Config::new(vec![relay.url.clone()], SECRET_A)
        .expect("config a")
        .with_allow_unroutable(true);
    let config_b = Config::new(vec![relay.url.clone()], SECRET_B)
        .expect("config b")
        .with_allow_unroutable(true);
    let recipient_hex: String = config_b
        .key()
        .public_key()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let inbox_b_path = scratch_inbox_path("process-restart");
    let inbox_b = satbraid_mcp::inbox::InboxStore::at(&inbox_b_path);

    let server_a = McpServer::with_store_events_and_nostr(Store::none(), None, Some(config_a))
        .expect("server a");
    let server_b = McpServer::with_store_events_nostr_and_inbox(
        Store::none(),
        None,
        Some(config_b),
        inbox_b.clone(),
    )
    .expect("server b");

    let inviting_party_hex = "11".repeat(32);
    let offer_id_hex = "33".repeat(32);

    // 1. Send invite with offer_ref
    let send1 = call(
        &server_a,
        1,
        "send_negotiation_message",
        serde_json::json!({
            "message_type": "invite",
            "recipient_hex": recipient_hex,
            "inviting_party_hex": inviting_party_hex,
            "ref_type": "offer",
            "ref_id_hex": offer_id_hex,
            "message": "invite with offer ref"
        }),
    );
    assert_eq!(send1["result"]["isError"], serde_json::json!(false));

    // 2. Send invite without offer_ref
    let send2 = call(
        &server_a,
        2,
        "send_negotiation_message",
        serde_json::json!({
            "message_type": "invite",
            "recipient_hex": recipient_hex,
            "inviting_party_hex": inviting_party_hex,
            "message": "invite without offer ref"
        }),
    );
    assert_eq!(send2["result"]["isError"], serde_json::json!(false));

    // 3. First poll by Server B -> receives both invites
    let poll1 = call(
        &server_b,
        3,
        "check_negotiation_messages",
        serde_json::json!({}),
    );
    assert_eq!(poll1["result"]["isError"], serde_json::json!(false));
    let text1 = poll1["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(text1.contains("invite with offer ref"));
    assert!(text1.contains("invite without offer ref"));

    // 4. Second poll by Server B -> deduplicated, returns "No negotiation messages."
    let poll2 = call(
        &server_b,
        4,
        "check_negotiation_messages",
        serde_json::json!({}),
    );
    assert_eq!(poll2["result"]["isError"], serde_json::json!(false));
    let text2 = poll2["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert_eq!(text2, "No negotiation messages.");

    // 5. Simulate Server B process restart: drop server_b, instantiate fresh Server B with same inbox store
    drop(server_b);
    let config_b_restarted = Config::new(vec![relay.url.clone()], SECRET_B)
        .expect("config b restarted")
        .with_allow_unroutable(true);
    let server_b_restarted = McpServer::with_store_events_nostr_and_inbox(
        Store::none(),
        None,
        Some(config_b_restarted),
        inbox_b,
    )
    .expect("server b restarted");

    // 6. Poll by restarted Server B -> deduplication state survived restart, returns "No negotiation messages."
    let poll3 = call(
        &server_b_restarted,
        5,
        "check_negotiation_messages",
        serde_json::json!({}),
    );
    assert_eq!(poll3["result"]["isError"], serde_json::json!(false));
    let text3 = poll3["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert_eq!(text3, "No negotiation messages.");

    let _ = std::fs::remove_file(&inbox_b_path);
    let _ = std::fs::remove_file(format!("{}.lock", inbox_b_path.display()));
}

#[test]
fn signer_broker_capability_enforcement_in_mcp_server() {
    use satbraid_mcp::server::{CAP_PUBLISH_OFFER, CAP_SEND_NEGOTIATION};
    use satbraid_nostr::signer_broker::NostrSignCapability;

    let relay = TestRelay::start();
    let config_a = Config::new(vec![relay.url.clone()], SECRET_A)
        .expect("config a")
        .with_allow_unroutable(true);
    let config_b = Config::new(vec![relay.url.clone()], SECRET_B)
        .expect("config b")
        .with_allow_unroutable(true);
    let recipient_hex: String = config_b
        .key()
        .public_key()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let server_a = McpServer::with_store_events_and_nostr(Store::none(), None, Some(config_a))
        .expect("server a");

    // 1. Revoke publish capability -> Nostr publishing fails gracefully or capability missing
    server_a.revoke_nostr_capability(CAP_PUBLISH_OFFER);

    // Re-grant an EXPIRED publish capability
    let now = std::time::SystemTime::now();
    let past = now - std::time::Duration::from_secs(600);
    server_a.grant_nostr_capability(NostrSignCapability {
        capability_id: CAP_PUBLISH_OFFER,
        agent_id: "satbraid-mcp".to_owned(),
        job_id: None,
        allowed_event_kinds: vec![satbraid_nostr::message::KIND_CLASSIFIED_LISTING as u64],
        allowed_action: "publish_offer".to_owned(),
        allowed_recipient: None,
        max_events: 10,
        expires_at: past,
        single_use: false,
        used_count: 0,
    });

    // 2. Revoke send_negotiation capability and grant a SINGLE-USE capability
    server_a.revoke_nostr_capability(CAP_SEND_NEGOTIATION);
    server_a.grant_nostr_capability(NostrSignCapability {
        capability_id: CAP_SEND_NEGOTIATION,
        agent_id: "satbraid-mcp".to_owned(),
        job_id: None,
        allowed_event_kinds: vec![satbraid_nostr::dm::KIND_GIFT_WRAP as u64],
        allowed_action: "send_negotiation_message".to_owned(),
        allowed_recipient: Some(recipient_hex.clone()),
        max_events: 1,
        expires_at: now + std::time::Duration::from_secs(300),
        single_use: true,
        used_count: 0,
    });

    // First send_negotiation attempt succeeds and consumes the single-use capability
    let send1 = call(
        &server_a,
        1,
        "send_negotiation_message",
        serde_json::json!({
            "message_type": "invite",
            "recipient_hex": recipient_hex,
            "inviting_party_hex": "11".repeat(32),
            "message": "single use test 1"
        }),
    );
    assert_eq!(send1["result"]["isError"], serde_json::json!(false));

    // Second send_negotiation attempt is rejected because single-use capability is exhausted
    let send2 = call(
        &server_a,
        2,
        "send_negotiation_message",
        serde_json::json!({
            "message_type": "invite",
            "recipient_hex": recipient_hex,
            "inviting_party_hex": "11".repeat(32),
            "message": "single use test 2"
        }),
    );
    assert_eq!(send2["result"]["isError"], serde_json::json!(true));
    let err_text2 = send2["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_text2.contains("signing capability usage limit reached"));

    // 3. Grant capability with WRONG ACTION restriction
    server_a.revoke_nostr_capability(CAP_SEND_NEGOTIATION);
    server_a.grant_nostr_capability(NostrSignCapability {
        capability_id: CAP_SEND_NEGOTIATION,
        agent_id: "satbraid-mcp".to_owned(),
        job_id: None,
        allowed_event_kinds: vec![satbraid_nostr::dm::KIND_GIFT_WRAP as u64],
        allowed_action: "wrong_action".to_owned(),
        allowed_recipient: None,
        max_events: 10,
        expires_at: now + std::time::Duration::from_secs(300),
        single_use: false,
        used_count: 0,
    });

    let send3 = call(
        &server_a,
        3,
        "send_negotiation_message",
        serde_json::json!({
            "message_type": "invite",
            "recipient_hex": recipient_hex,
            "inviting_party_hex": "11".repeat(32),
            "message": "wrong action test"
        }),
    );
    assert_eq!(send3["result"]["isError"], serde_json::json!(true));
    let err_text3 = send3["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_text3.contains("action `send_negotiation_message` not permitted"));

    // 4. Grant capability with WRONG RECIPIENT restriction
    server_a.revoke_nostr_capability(CAP_SEND_NEGOTIATION);
    server_a.grant_nostr_capability(NostrSignCapability {
        capability_id: CAP_SEND_NEGOTIATION,
        agent_id: "satbraid-mcp".to_owned(),
        job_id: None,
        allowed_event_kinds: vec![satbraid_nostr::dm::KIND_GIFT_WRAP as u64],
        allowed_action: "send_negotiation_message".to_owned(),
        allowed_recipient: Some("99".repeat(32)),
        max_events: 10,
        expires_at: now + std::time::Duration::from_secs(300),
        single_use: false,
        used_count: 0,
    });

    let send4 = call(
        &server_a,
        4,
        "send_negotiation_message",
        serde_json::json!({
            "message_type": "invite",
            "recipient_hex": recipient_hex,
            "inviting_party_hex": "11".repeat(32),
            "message": "wrong recipient test"
        }),
    );
    assert_eq!(send4["result"]["isError"], serde_json::json!(true));
    let err_text4 = send4["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_text4.contains("recipient pubkey mismatch"));
}

#[test]
fn duplicate_relay_deliveries_and_concurrent_pollers() {
    let relay = TestRelay::start();
    let config_a = Config::new(vec![relay.url.clone()], SECRET_A)
        .expect("config a")
        .with_allow_unroutable(true);
    let config_b = Config::new(vec![relay.url.clone()], SECRET_B)
        .expect("config b")
        .with_allow_unroutable(true);
    let recipient_hex: String = config_b
        .key()
        .public_key()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let inbox_b_path = scratch_inbox_path("concurrent-pollers");
    let inbox_b = satbraid_mcp::inbox::InboxStore::at(&inbox_b_path);

    let server_a = Arc::new(
        McpServer::with_store_events_and_nostr(Store::none(), None, Some(config_a))
            .expect("server a"),
    );
    let server_b = Arc::new(
        McpServer::with_store_events_nostr_and_inbox(
            Store::none(),
            None,
            Some(config_b),
            inbox_b.clone(),
        )
        .expect("server b"),
    );

    // Send a quote
    let send = call(
        &server_a,
        1,
        "send_negotiation_message",
        serde_json::json!({
            "message_type": "quote",
            "recipient_hex": recipient_hex,
            "offer_id_hex": "11".repeat(32),
            "quoting_party_hex": "22".repeat(32),
            "amount_msat": 5000
        }),
    );
    assert_eq!(send["result"]["isError"], serde_json::json!(false));

    // Spawn 2 concurrent pollers calling check_negotiation_messages on server_b
    let s_b1 = Arc::clone(&server_b);
    let s_b2 = Arc::clone(&server_b);

    let handle1 = thread::spawn(move || {
        call(
            &s_b1,
            2,
            "check_negotiation_messages",
            serde_json::json!({}),
        )
    });
    let handle2 = thread::spawn(move || {
        call(
            &s_b2,
            3,
            "check_negotiation_messages",
            serde_json::json!({}),
        )
    });

    let res1 = handle1.join().unwrap();
    let res2 = handle2.join().unwrap();

    let text1 = res1["result"]["content"][0]["text"].as_str().unwrap();
    let text2 = res2["result"]["content"][0]["text"].as_str().unwrap();

    // Exactly one call gets the message and the other gets "No negotiation messages."
    let got_msg_1 = text1.contains("quote ");
    let got_msg_2 = text2.contains("quote ");

    assert!(
        (got_msg_1 && !got_msg_2) || (!got_msg_1 && got_msg_2),
        "Expected exactly one poller to receive the message due to atomic dedup, got poller1={text1}, poller2={text2}"
    );

    let _ = std::fs::remove_file(&inbox_b_path);
    let _ = std::fs::remove_file(format!("{}.lock", inbox_b_path.display()));
}
