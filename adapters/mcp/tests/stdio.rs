//! Stdio-transport-level adversarial tests: hostile input fed to the real subprocess, not just
//! `McpServer::handle` directly. Complements `src/server.rs`'s unit tests, which cover message
//! shape but not the raw-line/process-lifetime layer `main.rs` owns (unparseable lines, very long
//! lines, stdout hygiene).
//!
//! Per CLAUDE.md's "treat all externally supplied data as adversarial": the server must never
//! panic, never exit non-zero because of bad input, and must never write anything to stdout that
//! isn't a valid MCP/JSON-RPC message.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

/// `SATBRAID_MCP_STORE` is deliberately pointed at a fresh temp path per test, never at
/// `adapters/mcp/satbraid-market.dev.json` — that file is left alone as the fixture for the open
/// cross-tool (Codex) check.
fn scratch_store_path(label: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "satbraid-mcp-stdio-test-{label}-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
    ));
    path
}

/// Spawns the real release/debug binary (via Cargo's `CARGO_BIN_EXE_<name>`), writes `input` to
/// its stdin, closes stdin, and returns (exit status, every line written to stdout).
fn run_with_input(
    input: &[u8],
    store_path: &std::path::Path,
) -> (std::process::ExitStatus, Vec<String>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_satbraid-mcp"))
        .env("SATBRAID_MCP_STORE", store_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn satbraid-mcp binary");

    child
        .stdin
        .take()
        .expect("child stdin was not piped")
        .write_all(input)
        .expect("failed to write to child stdin");
    // Dropping stdin (via take() above, now out of scope) closes it, so the child's
    // `stdin.lock().lines()` loop sees EOF and exits on its own.

    let output = child.wait_with_output().expect("failed to wait on child");
    let stdout_lines: Vec<String> = BufReader::new(output.stdout.as_slice())
        .lines()
        .map(|line| line.expect("stdout was not valid UTF-8"))
        .collect();
    (output.status, stdout_lines)
}

#[test]
fn a_line_that_is_not_valid_json_is_dropped_not_a_crash() {
    let store = scratch_store_path("invalid-json");
    let (status, stdout_lines) = run_with_input(b"this is not json at all\n", &store);

    assert!(status.success(), "process must exit cleanly, not crash");
    assert!(
        stdout_lines.is_empty(),
        "an unparseable line must produce no stdout output, got: {stdout_lines:?}"
    );
    let _ = std::fs::remove_file(&store);
}

#[test]
fn a_very_long_line_does_not_crash_the_process() {
    let store = scratch_store_path("long-line");
    // A 5 MB line that is valid JSON but not a valid MCP request (unknown method), so the
    // response path is exercised too, not just the parse path.
    let long_description = "a".repeat(5 * 1024 * 1024);
    let request = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"publish_offer","arguments":{{"offering_party_hex":"{}","description":"{long_description}","price_msat":1}}}}}}"#,
        "11".repeat(32)
    );
    let mut input = request.into_bytes();
    input.push(b'\n');

    let (status, stdout_lines) = run_with_input(&input, &store);

    assert!(status.success(), "process must exit cleanly, not crash");
    assert_eq!(stdout_lines.len(), 1, "exactly one response expected");
    let response: serde_json::Value =
        serde_json::from_str(&stdout_lines[0]).expect("stdout line was not valid JSON");
    assert_eq!(response["jsonrpc"], "2.0");
    // The 5 MB description exceeds crates/protocol's MAX_STRING_LEN (2^20 bytes), so this is
    // rejected as a normal tool error, not a protocol crash.
    assert_eq!(response["result"]["isError"], true);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn a_valid_request_still_gets_exactly_one_well_formed_response_line() {
    let store = scratch_store_path("sanity");
    let (status, stdout_lines) =
        run_with_input(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, &store);

    assert!(status.success());
    assert_eq!(stdout_lines.len(), 1);
    let response: serde_json::Value =
        serde_json::from_str(&stdout_lines[0]).expect("stdout line was not valid JSON");
    assert_eq!(response["result"], serde_json::json!({}));
    let _ = std::fs::remove_file(&store);
}

const SECRET_A: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const SECRET_B: &str = "0000000000000000000000000000000000000000000000000000000000000002";

struct TestRelay {
    url: String,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl TestRelay {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stored: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

        let accept_shutdown = std::sync::Arc::clone(&shutdown);
        std::thread::spawn(move || {
            for incoming in listener.incoming() {
                if accept_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                let Ok(stream) = incoming else { continue };
                let stored = std::sync::Arc::clone(&stored);
                std::thread::spawn(move || serve(stream, &stored));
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
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

fn serve(
    stream: std::net::TcpStream,
    stored: &std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
) {
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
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
                for event in events
                    .iter()
                    .filter(|event| matches_relay_filter(&filter, event))
                {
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

fn matches_relay_filter(filter: &serde_json::Value, event: &serde_json::Value) -> bool {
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

fn recipient_hex_for_secret(secret_hex: &str) -> String {
    let key = satbraid_nostr::keys::TransportKey::from_hex(secret_hex).unwrap();
    key.public_key()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn subprocess_e2e_negotiation_messages_with_dedup_and_restart() {
    let relay = TestRelay::start();
    let recipient_b_hex = recipient_hex_for_secret(SECRET_B);
    let inbox_b_path = scratch_store_path("subprocess-inbox-b");

    // 1. Subprocess A sends an Invite message
    let send_cmd = serde_json::json!({
        "jsonrpc": "2.0", "id": 101, "method": "tools/call",
        "params": {
            "name": "send_negotiation_message",
            "arguments": {
                "message_type": "invite",
                "recipient_hex": recipient_b_hex,
                "inviting_party_hex": "11".repeat(32),
                "message": "hello from subprocess A"
            }
        }
    })
    .to_string();

    let mut child_a = Command::new(env!("CARGO_BIN_EXE_satbraid-mcp"))
        .env("SATBRAID_NOSTR_RELAYS", &relay.url)
        .env("SATBRAID_NOSTR_SECRET", SECRET_A)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child A");

    child_a
        .stdin
        .as_mut()
        .unwrap()
        .write_all(send_cmd.as_bytes())
        .unwrap();
    child_a.stdin.as_mut().unwrap().write_all(b"\n").unwrap();

    let mut stdout_a = BufReader::new(child_a.stdout.take().unwrap());
    let mut resp_line_a = String::new();
    stdout_a.read_line(&mut resp_line_a).unwrap();

    let resp_a: serde_json::Value = serde_json::from_str(&resp_line_a).unwrap();
    assert_eq!(resp_a["result"]["isError"], false);
    assert!(resp_a["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("accepted by 1/1"));

    drop(child_a);

    // 2. Subprocess B1 checks negotiation messages (first poll)
    let check_cmd = serde_json::json!({
        "jsonrpc": "2.0", "id": 201, "method": "tools/call",
        "params": { "name": "check_negotiation_messages", "arguments": {} }
    })
    .to_string();

    let mut child_b1 = Command::new(env!("CARGO_BIN_EXE_satbraid-mcp"))
        .env("SATBRAID_NOSTR_RELAYS", &relay.url)
        .env("SATBRAID_NOSTR_SECRET", SECRET_B)
        .env("SATBRAID_MCP_INBOX", &inbox_b_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child B1");

    child_b1
        .stdin
        .as_mut()
        .unwrap()
        .write_all(check_cmd.as_bytes())
        .unwrap();
    child_b1.stdin.as_mut().unwrap().write_all(b"\n").unwrap();

    let mut stdout_b1 = BufReader::new(child_b1.stdout.take().unwrap());
    let mut resp_line_b1 = String::new();
    stdout_b1.read_line(&mut resp_line_b1).unwrap();

    let resp_b1: serde_json::Value = serde_json::from_str(&resp_line_b1).unwrap();
    assert_eq!(resp_b1["result"]["isError"], false);
    let text_b1 = resp_b1["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text_b1.contains("hello from subprocess A"));

    // Poll B1 second time in same process -> returns "No negotiation messages."
    child_b1
        .stdin
        .as_mut()
        .unwrap()
        .write_all(check_cmd.as_bytes())
        .unwrap();
    child_b1.stdin.as_mut().unwrap().write_all(b"\n").unwrap();

    let mut resp_line_b1_2 = String::new();
    stdout_b1.read_line(&mut resp_line_b1_2).unwrap();
    let resp_b1_2: serde_json::Value = serde_json::from_str(&resp_line_b1_2).unwrap();
    assert_eq!(
        resp_b1_2["result"]["content"][0]["text"].as_str().unwrap(),
        "No negotiation messages."
    );

    drop(child_b1);

    // 3. Subprocess B2 starts (process restart with same inbox store) and checks messages
    let mut child_b2 = Command::new(env!("CARGO_BIN_EXE_satbraid-mcp"))
        .env("SATBRAID_NOSTR_RELAYS", &relay.url)
        .env("SATBRAID_NOSTR_SECRET", SECRET_B)
        .env("SATBRAID_MCP_INBOX", &inbox_b_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child B2");

    child_b2
        .stdin
        .as_mut()
        .unwrap()
        .write_all(check_cmd.as_bytes())
        .unwrap();
    child_b2.stdin.as_mut().unwrap().write_all(b"\n").unwrap();

    let mut stdout_b2 = BufReader::new(child_b2.stdout.take().unwrap());
    let mut resp_line_b2 = String::new();
    stdout_b2.read_line(&mut resp_line_b2).unwrap();

    let resp_b2: serde_json::Value = serde_json::from_str(&resp_line_b2).unwrap();
    assert_eq!(resp_b2["result"]["isError"], false);
    let text_b2 = resp_b2["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(text_b2, "No negotiation messages.");

    drop(child_b2);

    let _ = std::fs::remove_file(&inbox_b_path);
    let _ = std::fs::remove_file(format!("{}.lock", inbox_b_path.display()));
}
