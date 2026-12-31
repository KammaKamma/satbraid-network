//! An optional, self-hostable Nostr relay.
//!
//! # Lint hardening
//!
//! This crate is the most network-exposed code in the repository and was, until 2026-09-19, the
//! only one with no lint hardening at all. The denies below match every other crate's. Enabling
//! them surfaced 38 sites; most were benign counters, and two were real defects in `billing.rs`
//! of a bug class that file had already fixed three times elsewhere — see the comments at each
//! fix site.
//!
//! `missing_docs` is deliberately **not** denied here, unlike in `adapters/nostr`: this crate has
//! a large public surface written before that convention, and turning it on is a documentation
//! task, not a safety one. Do not treat its absence as permission to leave new public items
//! undocumented.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]

pub mod backup;
pub mod billing;
pub mod cdn;
pub mod cluster;
pub mod config;
pub mod failover;
pub mod filter;
pub mod geo;
pub mod metrics;
pub mod migration;
pub mod plugin;
pub mod plugins;
pub mod profile;
pub mod recovery;
pub mod security;
pub mod server;
pub mod store;

use serde_json::Value;

/// Shared test helper: the structural event check, re-exported so integration tests do not
/// reach into `server` internals. (There is no admin surface: an unauthenticated HTTP admin
/// API was removed by owner decision — see HANDOFF.md — rather than left unreachable.)
pub fn validate_event_structure_for_test(event: &Value) -> Result<(), &'static str> {
    server::validate_event_structure(event)
}

/// Measurement harness for the REQ cost-amplification finding, kept after the fix.
///
/// The finding: `query_filters` scanned every stored event and sorted the whole matched set, while
/// the per-IP rate limit (`MAX_MSG_PER_WINDOW`) counts *messages*, not *work* — so a maximally
/// expensive REQ and a trivial one consumed exactly the same budget. Measured at **64x
/// amplification, ~328 ms CPU per second per rate-limit-compliant IP**.
///
/// After the fix (id/author indexes, an ordered walk with early termination, and a work budget in
/// `Filter::match_cost` units), the same worst case measures **~0.03 ms per REQ, 0.3 ms CPU per
/// second per IP** — roughly a thousandfold reduction in absolute cost. The *ratio* between the
/// cheapest and most expensive query stays around 20x and that is fine: what matters is the
/// absolute ceiling, since a ratio can be improved by making cheap queries slower.
///
/// It measures two shapes now. The second is the worst case *after* the fix: a filter that cannot
/// be answered from any index, so it falls through to the budgeted walk.
///
/// Ignored by default: it is a timing benchmark, not a pass/fail invariant, and wall-clock
/// assertions are flaky in CI. Run it deliberately:
///
/// ```text
/// cargo test --release --lib measure_worst_case -- --ignored --nocapture
/// ```
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod amplification_measurement {
    use crate::filter::Filter;
    use crate::store::Store;
    use serde_json::json;

    fn hex64(n: usize) -> String {
        format!("{n:064x}")
    }

    #[test]
    #[ignore = "timing benchmark; run explicitly with --ignored --nocapture"]
    fn measure_worst_case_req_cost_versus_trivial_req() {
        let mut store = Store::in_memory();
        for i in 0..10_000usize {
            let ev = json!({
                "id": hex64(i),
                "pubkey": hex64(i % 50),
                "created_at": 1_700_000_000u64 + i as u64,
                "kind": 1,
                "tags": [["t", format!("v{}", i % 100)]],
                "content": "x",
                "sig": hex64(i),
            });
            store.insert(ev);
        }

        let trivial = vec![Filter::from_json(&json!({"ids": [hex64(1)]}))];
        let t0 = std::time::Instant::now();
        for _ in 0..10 {
            let _ = store.query_filters(&trivial);
        }
        let trivial_ns = t0.elapsed().as_nanos() / 10;

        // Worst case, with every value still inside the configured caps.
        let ids: Vec<String> = (20_000..20_100).map(hex64).collect();
        let authors: Vec<String> = (30_000..30_100).map(hex64).collect();
        let tagvals: Vec<String> = (0..100).map(|i| format!("zz{i}")).collect();
        let mut obj = serde_json::Map::new();
        obj.insert("ids".into(), json!(ids));
        obj.insert("authors".into(), json!(authors));
        for c in 0..10u8 {
            obj.insert(format!("#{}", (b'a' + c) as char), json!(tagvals));
        }
        let one = Filter::from_json(&serde_json::Value::Object(obj));
        let worst: Vec<Filter> = std::iter::repeat_with(|| one.clone()).take(10).collect();

        let t1 = std::time::Instant::now();
        for _ in 0..10 {
            let _ = store.query_filters(&worst);
        }
        let worst_ns = t1.elapsed().as_nanos() / 10;

        // The post-fix worst shape: broad (no ids, no authors, so no index can serve it) and
        // expensive per event, bounded only by the work budget.
        let values: Vec<String> = (0..100).map(|i| format!("zz{i}")).collect();
        let mut broad_obj = serde_json::Map::new();
        broad_obj.insert("kinds".into(), json!([9_999]));
        for c in 0..10u8 {
            broad_obj.insert(format!("#{}", (b'a' + c) as char), json!(values));
        }
        let broad_one = Filter::from_json(&serde_json::Value::Object(broad_obj));
        let broad: Vec<Filter> = std::iter::repeat_with(|| broad_one.clone())
            .take(10)
            .collect();

        let t2 = std::time::Instant::now();
        for _ in 0..10 {
            let _ = store.query_filters(&broad);
        }
        let broad_ns = t2.elapsed().as_nanos() / 10;

        let ratio = worst_ns as f64 / trivial_ns.max(1) as f64;
        println!("trivial REQ      : {trivial_ns:>12} ns");
        println!("worst  REQ       : {worst_ns:>12} ns");
        println!("broad+expensive  : {broad_ns:>12} ns  (budget-bounded, no index can serve it)");
        println!("amplification ratio: {ratio:.1}x");
        let dearest = worst_ns.max(broad_ns);
        println!(
            "at MAX_MSG_PER_WINDOW=100/10s => {:.2} ms CPU per second, per IP",
            (dearest as f64 * 10.0) / 1e6
        );
    }
}
