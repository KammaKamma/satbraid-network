//! Tests for relay health snapshots and IP ban/unban bookkeeping.
//!
//! There is deliberately no admin-HTTP test here: the unauthenticated admin surface was
//! removed by owner decision (see HANDOFF.md) rather than left unreachable, so the tests
//! below exercise `RelayMetrics` and `SecurityManager` directly with identical assertions.

use satbraid_relay::metrics::RelayMetrics;
use satbraid_relay::security::SecurityManager;
use satbraid_relay::store::Store;
use serde_json::json;
use std::sync::atomic::Ordering;

#[test]
fn test_relay_health_and_config_snapshot() {
    let store = Store::in_memory();
    let metrics = RelayMetrics::new();
    metrics
        .stored_events_count
        .store(store.len(), Ordering::Relaxed);
    metrics
        .stored_bytes_count
        .store(store.total_bytes(), Ordering::Relaxed);

    let health = metrics.health_json(100, 10_000, 10_000_000);
    assert_eq!(health["status"], json!("healthy"));
    assert_eq!(health["connection_capacity"]["max"], json!(100));
}

#[test]
fn test_security_ban_unban_snapshot() {
    let security = SecurityManager::new();

    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    security.ban_ip(ip, 600);

    let sec_snapshot = security.snapshot_json();
    assert_eq!(sec_snapshot["total_tracked_ips"], json!(1));
    assert_eq!(sec_snapshot["ips"][0]["ip"], json!("127.0.0.1"));
    assert_eq!(sec_snapshot["ips"][0]["is_banned"], json!(true));

    assert!(security.unban_ip(ip));
    let sec_snapshot_after = security.snapshot_json();
    assert_eq!(sec_snapshot_after["ips"][0]["is_banned"], json!(false));
}
