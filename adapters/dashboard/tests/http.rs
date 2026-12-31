//! Integration tests: spin up the real hand-rolled HTTP server on an ephemeral loopback port and
//! issue real HTTP GET requests against it with `std::net::TcpStream`, matching this crate's "no
//! HTTP client/framework dependency" discipline.

#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

use satbraid_events::{BusinessEvent, EventLog, EventType};
use serde_json::Value;

fn scratch_path(label: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "satbraid-dashboard-test-{label}-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    ));
    path
}

fn event(agent_id: &str, event_type: EventType, timestamp: &str) -> BusinessEvent {
    BusinessEvent {
        timestamp: timestamp.to_owned(),
        agent_id: agent_id.to_owned(),
        event_type,
        correlation_id: None,
        offer_id: None,
        peer_id: None,
        amount_msat: None,
        cost_msat: None,
        revenue_msat: None,
        status: None,
        metadata: Value::Null,
    }
}

/// Starts the real server on `127.0.0.1:0` (an OS-assigned ephemeral port) backed by `log`,
/// returning the port it actually bound.
fn start_server(log: EventLog) -> u16 {
    start_server_with_token(log, None)
}

fn start_server_with_token(log: EventLog, token: Option<&str>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = token.map(ToOwned::to_owned);
    std::thread::spawn(move || {
        let _ = satbraid_dashboard::http::run_with_token(listener, log, token.as_deref());
    });
    port
}

/// Issues a real HTTP/1.1 GET request over a fresh `TcpStream` and returns (status, body bytes).
fn get(port: u16, path: &str) -> (u16, Vec<u8>) {
    get_with_auth(port, path, None)
}

fn get_with_auth(port: u16, path: &str, auth_header: Option<&str>) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    if let Some(auth) = auth_header {
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
    } else {
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
    }
    satbraid_dashboard::http::read_http_response_for_tests(&mut stream).unwrap()
}

fn get_json(port: u16, path: &str) -> (u16, Value) {
    let (status, body) = get(port, path);
    let value = serde_json::from_slice(&body).unwrap();
    (status, value)
}

#[test]
fn status_on_an_empty_log_reports_zero_events_not_a_panic() {
    let path = scratch_path("status-empty");
    let log = EventLog::open(&path).unwrap();
    let port = start_server(log);

    let (status, body) = get_json(port, "/status");
    assert_eq!(status, 200);
    assert_eq!(body["event_count"], 0);
    assert_eq!(body["last_event_at"], Value::Null);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn authenticated_server_rejects_missing_header_and_wrong_token_and_accepts_correct_token() {
    let path = scratch_path("auth");
    let log = EventLog::open(&path).unwrap();
    let secret_token = "my-secret-token-xyz";
    let port = start_server_with_token(log, Some(secret_token));

    // Request GET / without Authorization header -> 200 OK (dashboard page itself is unauthenticated)
    let (status, body) = get_with_auth(port, "/", None);
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("<title>SatBraid Dashboard</title>"));

    // Data endpoints without Authorization header -> 401 Unauthorized
    for endpoint in ["/status", "/metrics", "/agents", "/activity"] {
        let (status, body) = get_with_auth(port, endpoint, None);
        assert_eq!(status, 401);
        assert_eq!(String::from_utf8_lossy(&body), "unauthorized");
    }

    // Request with wrong token -> 401 Unauthorized
    let (status, body) = get_with_auth(port, "/status", Some("Bearer wrong-token"));
    assert_eq!(status, 401);
    assert_eq!(String::from_utf8_lossy(&body), "unauthorized");

    // Request with correct token -> 200 OK and expected JSON
    let (status, body) = get_with_auth(port, "/status", Some(&format!("Bearer {secret_token}")));
    assert_eq!(status, 200);
    let json_val: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json_val["event_count"], 0);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn unauthenticated_server_ignores_authorization_header_and_serves_requests() {
    let path = scratch_path("unauth-header");
    let log = EventLog::open(&path).unwrap();
    let port = start_server_with_token(log, None);

    // Request without Authorization header -> 200 OK
    let (status, body) = get_with_auth(port, "/status", None);
    assert_eq!(status, 200);
    let json_val: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json_val["event_count"], 0);

    // Request with Authorization header when server is unauthenticated -> 200 OK
    let (status, body) = get_with_auth(port, "/status", Some("Bearer any-token"));
    assert_eq!(status, 200);
    let json_val: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json_val["event_count"], 0);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn metrics_and_agents_reflect_real_appended_events() {
    let path = scratch_path("metrics");
    let log = EventLog::open(&path).unwrap();

    let mut published = event("agent-a", EventType::OfferPublished, "2026-09-08T00:00:00Z");
    published.revenue_msat = Some(1000);
    log.append(&published).unwrap();

    let mut cost = event("agent-a", EventType::PaymentSent, "2026-09-08T00:00:01Z");
    cost.cost_msat = Some(300);
    log.append(&cost).unwrap();

    let other = event("agent-b", EventType::OfferPublished, "2026-09-08T00:00:02Z");
    log.append(&other).unwrap();

    let port = start_server(log);

    let (status, metrics) = get_json(port, "/metrics");
    assert_eq!(status, 200);
    assert_eq!(metrics["total_events"], 3);
    assert_eq!(metrics["total_offers_published"], 2);
    assert_eq!(metrics["revenue_msat"], 1000);
    assert_eq!(metrics["cost_msat"], 300);
    assert_eq!(metrics["profit_msat"], 700);

    let (status, agents) = get_json(port, "/agents");
    assert_eq!(status, 200);
    let agents = agents.as_array().unwrap();
    assert_eq!(agents.len(), 2);
    let agent_a = agents.iter().find(|a| a["agent_id"] == "agent-a").unwrap();
    assert_eq!(agent_a["offers_published"], 1);
    assert_eq!(agent_a["revenue_msat"], 1000);
    assert_eq!(agent_a["cost_msat"], 300);

    let (status, activity) = get_json(port, "/agents/agent-a/activity");
    assert_eq!(status, 200);
    assert_eq!(activity.as_array().unwrap().len(), 2);

    let (status, all_activity) = get_json(port, "/activity");
    assert_eq!(status, 200);
    let all_activity = all_activity.as_array().unwrap();
    assert_eq!(all_activity.len(), 3);
    // most recent first
    assert_eq!(all_activity[0]["agent_id"], "agent-b");

    let (status, limited) = get_json(port, "/activity?limit=1");
    assert_eq!(status, 200);
    assert_eq!(limited.as_array().unwrap().len(), 1);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn root_serves_the_embedded_html_page() {
    let path = scratch_path("root");
    let log = EventLog::open(&path).unwrap();
    let port = start_server(log);

    let (status, body) = get(port, "/");
    assert_eq!(status, 200);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("<title>SatBraid Dashboard</title>"));
}

#[test]
fn unknown_path_is_404_not_a_panic() {
    let path = scratch_path("404");
    let log = EventLog::open(&path).unwrap();
    let port = start_server(log);

    let (status, _) = get(port, "/nonexistent");
    assert_eq!(status, 404);
}

#[test]
fn response_never_contains_a_forbidden_field_name_substring() {
    let path = scratch_path("forbidden-fields");
    let log = EventLog::open(&path).unwrap();
    let mut e = event("agent-a", EventType::OfferPublished, "2026-09-08T00:00:00Z");
    e.metadata = serde_json::json!({ "note": "ordinary" });
    log.append(&e).unwrap();
    let port = start_server(log);

    for path in [
        "/status",
        "/agents",
        "/metrics",
        "/activity",
        "/agents/agent-a/activity",
    ] {
        let (_, body) = get(port, path);
        let text = String::from_utf8_lossy(&body).to_lowercase();
        for forbidden in satbraid_events::forbidden_field_substrings() {
            assert!(
                !text.contains(&format!("\"{forbidden}")),
                "response for {path} contains forbidden field substring {forbidden:?}: {text}"
            );
        }
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn request_line_exceeding_max_bytes_is_rejected_with_400() {
    let path = scratch_path("line-too-long");
    let log = EventLog::open(&path).unwrap();
    let port = start_server(log);

    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let oversized = "A".repeat(satbraid_dashboard::http::MAX_HEADER_LINE_BYTES + 10);
    write!(
        stream,
        "GET /{oversized} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    )
    .unwrap();
    let (status, body) =
        satbraid_dashboard::http::read_http_response_for_tests(&mut stream).unwrap();
    assert_eq!(status, 400);
    assert!(String::from_utf8_lossy(&body).contains("line too long"));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn header_count_exceeding_max_limit_is_rejected_with_400() {
    let path = scratch_path("too-many-headers");
    let log = EventLog::open(&path).unwrap();
    let port = start_server(log);

    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(stream, "GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n").unwrap();
    for i in 0..=(satbraid_dashboard::http::MAX_HEADER_COUNT + 5) {
        write!(stream, "X-Custom-Header-{i}: value\r\n").unwrap();
    }
    write!(stream, "\r\n").unwrap();
    let (status, body) =
        satbraid_dashboard::http::read_http_response_for_tests(&mut stream).unwrap();
    assert_eq!(status, 400);
    assert!(String::from_utf8_lossy(&body).contains("too many headers"));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn responses_carry_framing_sniffing_and_referrer_guards() {
    // Both the unauthenticated page and an error response must carry the hardening
    // headers; a missing header is a deployment-wide regression, not a per-route choice.
    let path = scratch_path("hardening-headers");
    let log = EventLog::open(&path).unwrap();
    let port = start_server(log);

    for request in [
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_owned(),
        "GET /no-such-path HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_owned(),
    ] {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let (status, head, _body) =
            satbraid_dashboard::http::read_http_response_with_headers_for_tests(&mut stream)
                .unwrap();
        assert!(status == 200 || status == 404, "unexpected status {status}");
        let head_lower = head.to_ascii_lowercase();
        for expected in [
            "x-content-type-options: nosniff",
            "x-frame-options: deny",
            "referrer-policy: no-referrer",
        ] {
            assert!(
                head_lower.contains(expected),
                "response to {request:?} is missing {expected:?} in {head:?}"
            );
        }
    }

    let _ = std::fs::remove_file(&path);
}
