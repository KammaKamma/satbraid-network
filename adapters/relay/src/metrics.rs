//! Metrics collection, latency profiling, and statistics reporting for `satbraid-relay`.
//!
//! Provides lock-free atomic counters for connection lifecycle, protocol message throughput,
//! event processing stages, subscription activity, store state, and performance latency profiling.

use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

/// Comprehensive metrics collector for the relay.
#[derive(Debug)]
pub struct RelayMetrics {
    /// Start time of the relay metrics collection.
    start_time: Instant,

    // Connection Metrics
    pub active_connections: AtomicUsize,
    pub total_connections_accepted: AtomicU64,
    pub total_connections_closed: AtomicU64,
    pub total_connections_rejected: AtomicU64,

    // Message Metrics
    pub messages_received: AtomicU64,
    pub messages_sent: AtomicU64,

    // Event Lifecycle Metrics
    pub events_received: AtomicU64,
    pub events_valid: AtomicU64,
    pub events_invalid_structure: AtomicU64,
    pub events_invalid_signature: AtomicU64,
    pub events_stored: AtomicU64,
    pub events_ephemeral: AtomicU64,
    pub events_duplicate: AtomicU64,
    pub events_outdated: AtomicU64,
    pub events_rejected_store_full: AtomicU64,
    pub duplicate_events_skipped: AtomicU64,

    // Subscription & Broadcast Metrics
    pub req_received: AtomicU64,
    pub close_received: AtomicU64,
    pub active_subscriptions: AtomicUsize,
    pub broadcast_events_pushed: AtomicU64,
    pub broadcast_drops: AtomicU64,

    // Performance Profiling (Microseconds)
    pub event_processing_micros_total: AtomicU64,
    pub event_processing_count: AtomicU64,
    pub query_processing_micros_total: AtomicU64,
    pub query_processing_count: AtomicU64,
    pub persistence_micros_total: AtomicU64,
    pub persistence_count: AtomicU64,
    pub persistence_errors: AtomicU64,

    // Store State Gauge (mirrored for lock-free reporting)
    pub stored_events_count: AtomicUsize,
    pub stored_bytes_count: AtomicUsize,
}

impl Default for RelayMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayMetrics {
    /// Creates a new metrics collector initialized at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
            active_connections: AtomicUsize::new(0),
            total_connections_accepted: AtomicU64::new(0),
            total_connections_closed: AtomicU64::new(0),
            total_connections_rejected: AtomicU64::new(0),
            messages_received: AtomicU64::new(0),
            messages_sent: AtomicU64::new(0),
            events_received: AtomicU64::new(0),
            events_valid: AtomicU64::new(0),
            events_invalid_structure: AtomicU64::new(0),
            events_invalid_signature: AtomicU64::new(0),
            events_stored: AtomicU64::new(0),
            events_ephemeral: AtomicU64::new(0),
            events_duplicate: AtomicU64::new(0),
            events_outdated: AtomicU64::new(0),
            events_rejected_store_full: AtomicU64::new(0),
            duplicate_events_skipped: AtomicU64::new(0),
            req_received: AtomicU64::new(0),
            close_received: AtomicU64::new(0),
            active_subscriptions: AtomicUsize::new(0),
            broadcast_events_pushed: AtomicU64::new(0),
            broadcast_drops: AtomicU64::new(0),
            event_processing_micros_total: AtomicU64::new(0),
            event_processing_count: AtomicU64::new(0),
            query_processing_micros_total: AtomicU64::new(0),
            query_processing_count: AtomicU64::new(0),
            persistence_micros_total: AtomicU64::new(0),
            persistence_count: AtomicU64::new(0),
            persistence_errors: AtomicU64::new(0),
            stored_events_count: AtomicUsize::new(0),
            stored_bytes_count: AtomicUsize::new(0),
        }
    }

    /// Records event processing latency in microseconds.
    pub fn record_event_processing(&self, duration_micros: u64) {
        self.event_processing_micros_total
            .fetch_add(duration_micros, Ordering::Relaxed);
        self.event_processing_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Records query processing latency in microseconds.
    pub fn record_query_processing(&self, duration_micros: u64) {
        self.query_processing_micros_total
            .fetch_add(duration_micros, Ordering::Relaxed);
        self.query_processing_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Records persistence duration in microseconds.
    pub fn record_persistence(&self, duration_micros: u64, success: bool) {
        self.persistence_micros_total
            .fetch_add(duration_micros, Ordering::Relaxed);
        self.persistence_count.fetch_add(1, Ordering::Relaxed);
        if !success {
            self.persistence_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns elapsed runtime in seconds.
    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }

    /// Returns average event processing duration in microseconds, or 0.0 if count is zero.
    #[must_use]
    pub fn avg_event_processing_micros(&self) -> f64 {
        let count = self.event_processing_count.load(Ordering::Relaxed);
        if count == 0 {
            0.0
        } else {
            self.event_processing_micros_total.load(Ordering::Relaxed) as f64 / count as f64
        }
    }

    /// Returns average query processing duration in microseconds, or 0.0 if count is zero.
    #[must_use]
    pub fn avg_query_processing_micros(&self) -> f64 {
        let count = self.query_processing_count.load(Ordering::Relaxed);
        if count == 0 {
            0.0
        } else {
            self.query_processing_micros_total.load(Ordering::Relaxed) as f64 / count as f64
        }
    }

    /// Returns average persistence duration in microseconds, or 0.0 if count is zero.
    #[must_use]
    pub fn avg_persistence_micros(&self) -> f64 {
        let count = self.persistence_count.load(Ordering::Relaxed);
        if count == 0 {
            0.0
        } else {
            self.persistence_micros_total.load(Ordering::Relaxed) as f64 / count as f64
        }
    }

    /// Generates a structured JSON snapshot of all current relay statistics and performance metrics.
    #[must_use]
    #[allow(dead_code)]
    pub fn snapshot_json(&self) -> Value {
        json!({
            "uptime_secs": self.uptime_secs(),
            "connections": {
                "active": self.active_connections.load(Ordering::Relaxed),
                "total_accepted": self.total_connections_accepted.load(Ordering::Relaxed),
                "total_closed": self.total_connections_closed.load(Ordering::Relaxed),
                "total_rejected": self.total_connections_rejected.load(Ordering::Relaxed),
            },
            "messages": {
                "received": self.messages_received.load(Ordering::Relaxed),
                "sent": self.messages_sent.load(Ordering::Relaxed),
            },
            "events": {
                "received": self.events_received.load(Ordering::Relaxed),
                "valid": self.events_valid.load(Ordering::Relaxed),
                "invalid_structure": self.events_invalid_structure.load(Ordering::Relaxed),
                "invalid_signature": self.events_invalid_signature.load(Ordering::Relaxed),
                "stored": self.events_stored.load(Ordering::Relaxed),
                "ephemeral": self.events_ephemeral.load(Ordering::Relaxed),
                "duplicate": self.events_duplicate.load(Ordering::Relaxed),
                "outdated": self.events_outdated.load(Ordering::Relaxed),
                "rejected_store_full": self.events_rejected_store_full.load(Ordering::Relaxed),
                "duplicate_skipped": self.duplicate_events_skipped.load(Ordering::Relaxed),
            },
            "subscriptions": {
                "active_subs": self.active_subscriptions.load(Ordering::Relaxed),
                "req_received": self.req_received.load(Ordering::Relaxed),
                "close_received": self.close_received.load(Ordering::Relaxed),
                "broadcast_pushed": self.broadcast_events_pushed.load(Ordering::Relaxed),
                "broadcast_drops": self.broadcast_drops.load(Ordering::Relaxed),
            },
            "store": {
                "count": self.stored_events_count.load(Ordering::Relaxed),
                "bytes": self.stored_bytes_count.load(Ordering::Relaxed),
                "persistence_saves": self.persistence_count.load(Ordering::Relaxed),
                "persistence_errors": self.persistence_errors.load(Ordering::Relaxed),
            },
            "performance_avg_micros": {
                "event_processing": self.avg_event_processing_micros(),
                "query_processing": self.avg_query_processing_micros(),
                "persistence": self.avg_persistence_micros(),
            }
        })
    }

    /// Evaluates overall relay health and returns usage percentages and status rating.
    #[must_use]
    pub fn health_json(
        &self,
        max_connections: usize,
        max_store_events: usize,
        max_store_bytes: usize,
    ) -> Value {
        let active_conn = self.active_connections.load(Ordering::Relaxed);
        let stored_events = self.stored_events_count.load(Ordering::Relaxed);
        let stored_bytes = self.stored_bytes_count.load(Ordering::Relaxed);
        let persist_errs = self.persistence_errors.load(Ordering::Relaxed);
        let broadcast_drops = self.broadcast_drops.load(Ordering::Relaxed);

        let conn_pct = if max_connections > 0 {
            (active_conn as f64 / max_connections as f64 * 100.0).min(100.0)
        } else {
            0.0
        };

        let store_events_pct = if max_store_events > 0 {
            (stored_events as f64 / max_store_events as f64 * 100.0).min(100.0)
        } else {
            0.0
        };

        let store_bytes_pct = if max_store_bytes > 0 {
            (stored_bytes as f64 / max_store_bytes as f64 * 100.0).min(100.0)
        } else {
            0.0
        };

        let status = if persist_errs > 0
            || conn_pct >= 95.0
            || store_events_pct >= 95.0
            || store_bytes_pct >= 95.0
        {
            "degraded"
        } else if broadcast_drops > 0
            || conn_pct >= 80.0
            || store_events_pct >= 80.0
            || store_bytes_pct >= 80.0
        {
            "warning"
        } else {
            "healthy"
        };

        json!({
            "status": status,
            "uptime_secs": self.uptime_secs(),
            "connection_capacity": {
                "active": active_conn,
                "max": max_connections,
                "pct": (conn_pct * 100.0).round() / 100.0,
            },
            "store_capacity_events": {
                "current": stored_events,
                "max": max_store_events,
                "pct": (store_events_pct * 100.0).round() / 100.0,
            },
            "store_capacity_bytes": {
                "current": stored_bytes,
                "max": max_store_bytes,
                "pct": (store_bytes_pct * 100.0).round() / 100.0,
            },
            "persistence_errors": persist_errs,
            "broadcast_drops": broadcast_drops,
        })
    }

    /// Produces a human-readable multi-line formatted statistics report.
    #[must_use]
    pub fn summary_report(&self) -> String {
        format!(
            "--- Relay Statistics & Performance Summary ---\n\
             Uptime: {}s\n\
             Connections: {} active | {} accepted | {} closed | {} rejected\n\
             Messages: {} received | {} sent\n\
             Events: {} received | {} stored | {} ephemeral | {} dup | {} outdated | {} rejected | {} cluster-dup-skipped\n\
             Validation Rejections: {} structural | {} signature\n\
             Subscriptions: {} active | {} REQ | {} CLOSE | {} pushed | {} drops\n\
             Store State: {} events | {} bytes | {} persist saves ({} errs)\n\
             Avg Profiling Latencies: event {:.2} µs | query {:.2} µs | persist {:.2} µs\n\
             ----------------------------------------------",
            self.uptime_secs(),
            self.active_connections.load(Ordering::Relaxed),
            self.total_connections_accepted.load(Ordering::Relaxed),
            self.total_connections_closed.load(Ordering::Relaxed),
            self.total_connections_rejected.load(Ordering::Relaxed),
            self.messages_received.load(Ordering::Relaxed),
            self.messages_sent.load(Ordering::Relaxed),
            self.events_received.load(Ordering::Relaxed),
            self.events_stored.load(Ordering::Relaxed),
            self.events_ephemeral.load(Ordering::Relaxed),
            self.events_duplicate.load(Ordering::Relaxed),
            self.events_outdated.load(Ordering::Relaxed),
            self.events_rejected_store_full.load(Ordering::Relaxed),
            self.duplicate_events_skipped.load(Ordering::Relaxed),
            self.events_invalid_structure.load(Ordering::Relaxed),
            self.events_invalid_signature.load(Ordering::Relaxed),
            self.active_subscriptions.load(Ordering::Relaxed),
            self.req_received.load(Ordering::Relaxed),
            self.close_received.load(Ordering::Relaxed),
            self.broadcast_events_pushed.load(Ordering::Relaxed),
            self.broadcast_drops.load(Ordering::Relaxed),
            self.stored_events_count.load(Ordering::Relaxed),
            self.stored_bytes_count.load(Ordering::Relaxed),
            self.persistence_count.load(Ordering::Relaxed),
            self.persistence_errors.load(Ordering::Relaxed),
            self.avg_event_processing_micros(),
            self.avg_query_processing_micros(),
            self.avg_persistence_micros(),
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_initialization_and_increments() {
        let metrics = RelayMetrics::new();
        assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 0);
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        metrics
            .total_connections_accepted
            .fetch_add(1, Ordering::Relaxed);
        metrics.events_received.fetch_add(10, Ordering::Relaxed);

        let snapshot = metrics.snapshot_json();
        assert_eq!(snapshot["connections"]["active"], json!(1));
        assert_eq!(snapshot["connections"]["total_accepted"], json!(1));
        assert_eq!(snapshot["events"]["received"], json!(10));
    }

    #[test]
    fn test_performance_latency_averages() {
        let metrics = RelayMetrics::new();
        assert_eq!(metrics.avg_event_processing_micros(), 0.0);

        metrics.record_event_processing(100);
        metrics.record_event_processing(200);
        assert_eq!(metrics.avg_event_processing_micros(), 150.0);

        metrics.record_query_processing(50);
        assert_eq!(metrics.avg_query_processing_micros(), 50.0);

        metrics.record_persistence(300, true);
        metrics.record_persistence(500, false);
        assert_eq!(metrics.avg_persistence_micros(), 400.0);
        assert_eq!(metrics.persistence_errors.load(Ordering::Relaxed), 1);

        let report = metrics.summary_report();
        assert!(report.contains("Relay Statistics & Performance Summary"));
        assert!(report.contains("150.00 µs"));
    }

    #[test]
    fn test_health_json_evaluation() {
        let metrics = RelayMetrics::new();
        let h1 = metrics.health_json(100, 10_000, 10_000_000);
        assert_eq!(h1["status"], json!("healthy"));
        assert_eq!(h1["connection_capacity"]["pct"], json!(0.0));

        metrics.active_connections.store(85, Ordering::Relaxed);
        let h2 = metrics.health_json(100, 10_000, 10_000_000);
        assert_eq!(h2["status"], json!("warning"));

        metrics.active_connections.store(96, Ordering::Relaxed);
        let h3 = metrics.health_json(100, 10_000, 10_000_000);
        assert_eq!(h3["status"], json!("degraded"));
    }
}
