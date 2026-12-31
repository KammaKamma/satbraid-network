//! Integration and performance testing for satbraid-relay metrics & performance profiling.

use satbraid_relay::metrics::RelayMetrics;
use satbraid_relay::store::{Accepted, Store};
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;

#[test]
fn test_metrics_concurrent_recording() {
    let metrics = Arc::new(RelayMetrics::new());
    let mut handles = vec![];

    for _ in 0..10 {
        let m = Arc::clone(&metrics);
        handles.push(thread::spawn(move || {
            for _ in 0..100 {
                m.active_connections.fetch_add(1, Ordering::Relaxed);
                m.total_connections_accepted.fetch_add(1, Ordering::Relaxed);
                m.messages_received.fetch_add(1, Ordering::Relaxed);
                m.events_received.fetch_add(1, Ordering::Relaxed);
                m.record_event_processing(15);
                m.record_query_processing(25);
                m.active_connections.fetch_sub(1, Ordering::Relaxed);
            }
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 0);
    assert_eq!(
        metrics.total_connections_accepted.load(Ordering::Relaxed),
        1000
    );
    assert_eq!(metrics.messages_received.load(Ordering::Relaxed), 1000);
    assert_eq!(metrics.events_received.load(Ordering::Relaxed), 1000);
    assert_eq!(metrics.avg_event_processing_micros(), 15.0);
    assert_eq!(metrics.avg_query_processing_micros(), 25.0);

    let snapshot = metrics.snapshot_json();
    assert_eq!(snapshot["messages"]["received"], json!(1000));
    assert_eq!(
        snapshot["performance_avg_micros"]["event_processing"],
        json!(15.0)
    );

    let report = metrics.summary_report();
    assert!(report.contains("1000 accepted"));
    assert!(report.contains("15.00 µs"));
}

#[test]
fn test_store_total_bytes_tracking() {
    let mut store = Store::in_memory();
    let evt1 = json!({
        "id": "e1",
        "pubkey": "p1",
        "kind": 1,
        "created_at": 100,
        "tags": [],
        "content": "hello"
    });
    let evt1_len = evt1.to_string().len();

    let accepted = store.insert(evt1);
    assert_eq!(accepted, Accepted::Stored);
    assert_eq!(store.total_bytes(), evt1_len);

    let evt2 = json!({
        "id": "e2",
        "pubkey": "p1",
        "kind": 1,
        "created_at": 101,
        "tags": [],
        "content": "world!"
    });
    let evt2_len = evt2.to_string().len();
    store.insert(evt2);

    assert_eq!(store.total_bytes(), evt1_len + evt2_len);
}
