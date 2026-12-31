//! Pure aggregation over a slice of [`BusinessEvent`]s. No I/O, no HTTP — kept separate from
//! `http.rs` so the aggregation logic is directly unit-testable without a real socket.

use satbraid_events::{BusinessEvent, EventType};
use serde::Serialize;

/// Per-agent aggregation, as returned by `GET /agents`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AgentSummary {
    /// The agent this summary is about.
    pub agent_id: String,
    /// Count of `OfferPublished` events for this agent.
    pub offers_published: u64,
    /// Count of `OfferWithdrawn` events for this agent.
    pub offers_withdrawn: u64,
    /// Sum of `revenue_msat` across this agent's events where present.
    pub revenue_msat: u64,
    /// Sum of `cost_msat` across this agent's events where present.
    pub cost_msat: u64,
    /// Timestamp (RFC 3339) of this agent's most recent event.
    pub last_activity: String,
}

/// Global aggregation, as returned by `GET /metrics`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GlobalMetrics {
    /// Total number of events in the log.
    pub total_events: u64,
    /// Total `OfferPublished` events across all agents.
    pub total_offers_published: u64,
    /// Total `OfferWithdrawn` events across all agents.
    pub total_offers_withdrawn: u64,
    /// Total `TaskFailed` events across all agents.
    pub total_task_failed: u64,
    /// Sum of `revenue_msat` across every event where present.
    pub revenue_msat: u64,
    /// Sum of `cost_msat` across every event where present.
    pub cost_msat: u64,
    /// `revenue_msat - cost_msat`, signed since cost can exceed revenue.
    pub profit_msat: i128,
}

/// Status summary, as returned by `GET /status`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StatusSummary {
    /// The path of the event log this dashboard is reading.
    pub events_log_path: String,
    /// Total number of events currently in the log.
    pub event_count: u64,
    /// Timestamp (RFC 3339) of the most recent event, if any.
    pub last_event_at: Option<String>,
}

/// Builds one [`AgentSummary`] per distinct `agent_id` seen in `events`, sorted by `agent_id` for
/// a deterministic response.
#[must_use]
pub fn aggregate_by_agent(events: &[BusinessEvent]) -> Vec<AgentSummary> {
    let mut agent_ids: Vec<&str> = events.iter().map(|event| event.agent_id.as_str()).collect();
    agent_ids.sort_unstable();
    agent_ids.dedup();

    agent_ids
        .into_iter()
        .map(|agent_id| {
            let mut offers_published: u64 = 0;
            let mut offers_withdrawn: u64 = 0;
            let mut revenue_msat: u64 = 0;
            let mut cost_msat: u64 = 0;
            let mut last_activity = String::new();

            for event in events.iter().filter(|event| event.agent_id == agent_id) {
                match event.event_type {
                    EventType::OfferPublished => {
                        offers_published = offers_published.saturating_add(1);
                    }
                    EventType::OfferWithdrawn => {
                        offers_withdrawn = offers_withdrawn.saturating_add(1);
                    }
                    _ => {}
                }
                if let Some(revenue) = event.revenue_msat {
                    revenue_msat = revenue_msat.saturating_add(revenue);
                }
                if let Some(cost) = event.cost_msat {
                    cost_msat = cost_msat.saturating_add(cost);
                }
                // RFC 3339 UTC timestamps of the same fixed-width form compare correctly as
                // plain strings, so the lexicographically greatest one is the most recent.
                if event.timestamp > last_activity {
                    last_activity = event.timestamp.clone();
                }
            }

            AgentSummary {
                agent_id: agent_id.to_owned(),
                offers_published,
                offers_withdrawn,
                revenue_msat,
                cost_msat,
                last_activity,
            }
        })
        .collect()
}

/// Global aggregation across every event, regardless of agent.
#[must_use]
pub fn aggregate_global(events: &[BusinessEvent]) -> GlobalMetrics {
    let mut total_offers_published: u64 = 0;
    let mut total_offers_withdrawn: u64 = 0;
    let mut total_task_failed: u64 = 0;
    let mut revenue_msat: u64 = 0;
    let mut cost_msat: u64 = 0;

    for event in events {
        match event.event_type {
            EventType::OfferPublished => {
                total_offers_published = total_offers_published.saturating_add(1)
            }
            EventType::OfferWithdrawn => {
                total_offers_withdrawn = total_offers_withdrawn.saturating_add(1)
            }
            EventType::TaskFailed => total_task_failed = total_task_failed.saturating_add(1),
            _ => {}
        }
        if let Some(revenue) = event.revenue_msat {
            revenue_msat = revenue_msat.saturating_add(revenue);
        }
        if let Some(cost) = event.cost_msat {
            cost_msat = cost_msat.saturating_add(cost);
        }
    }

    let profit_msat = i128::from(revenue_msat).saturating_sub(i128::from(cost_msat));

    GlobalMetrics {
        total_events: events.len() as u64,
        total_offers_published,
        total_offers_withdrawn,
        total_task_failed,
        revenue_msat,
        cost_msat,
        profit_msat,
    }
}

/// A [`StatusSummary`] for `events` read from `events_log_path`.
#[must_use]
pub fn status_summary(events_log_path: &str, events: &[BusinessEvent]) -> StatusSummary {
    let last_event_at = events
        .iter()
        .map(|event| event.timestamp.as_str())
        .max()
        .map(str::to_owned);
    StatusSummary {
        events_log_path: events_log_path.to_owned(),
        event_count: events.len() as u64,
        last_event_at,
    }
}

/// Every event for one agent, in file order (oldest first) — "chronological", per `GET
/// /agents/:id/activity`.
#[must_use]
pub fn activity_for_agent<'a>(
    events: &'a [BusinessEvent],
    agent_id: &str,
) -> Vec<&'a BusinessEvent> {
    events
        .iter()
        .filter(|event| event.agent_id == agent_id)
        .collect()
}

/// The full event list, most recent first, optionally capped at `limit` entries — per `GET
/// /activity`.
#[must_use]
pub fn activity_most_recent_first(
    events: &[BusinessEvent],
    limit: Option<usize>,
) -> Vec<&BusinessEvent> {
    let mut reversed: Vec<&BusinessEvent> = events.iter().rev().collect();
    if let Some(limit) = limit {
        reversed.truncate(limit);
    }
    reversed
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::Value;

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

    #[test]
    fn empty_log_produces_empty_aggregates_not_a_panic() {
        let events: Vec<BusinessEvent> = Vec::new();
        assert!(aggregate_by_agent(&events).is_empty());
        let global = aggregate_global(&events);
        assert_eq!(global.total_events, 0);
        assert_eq!(global.profit_msat, 0);
        let status = status_summary("does-not-matter.jsonl", &events);
        assert_eq!(status.event_count, 0);
        assert_eq!(status.last_event_at, None);
    }

    #[test]
    fn agent_with_zero_events_is_simply_absent_not_a_panic() {
        let events = vec![event(
            "a1",
            EventType::OfferPublished,
            "2026-09-08T00:00:00Z",
        )];
        let summaries = aggregate_by_agent(&events);
        assert_eq!(summaries.len(), 1);
        assert!(activity_for_agent(&events, "unknown-agent").is_empty());
    }

    #[test]
    fn two_agents_do_not_bleed_into_each_others_aggregates() {
        let mut e1 = event("a1", EventType::OfferPublished, "2026-09-08T00:00:00Z");
        e1.revenue_msat = Some(100);
        let mut e2 = event("a2", EventType::OfferPublished, "2026-09-08T00:00:01Z");
        e2.revenue_msat = Some(9000);
        let mut e3 = event("a1", EventType::OfferWithdrawn, "2026-09-08T00:00:02Z");
        e3.cost_msat = Some(5);
        let events = vec![e1, e2, e3];

        let summaries = aggregate_by_agent(&events);
        assert_eq!(summaries.len(), 2);
        let a1 = summaries.iter().find(|s| s.agent_id == "a1").unwrap();
        let a2 = summaries.iter().find(|s| s.agent_id == "a2").unwrap();

        assert_eq!(a1.offers_published, 1);
        assert_eq!(a1.offers_withdrawn, 1);
        assert_eq!(a1.revenue_msat, 100);
        assert_eq!(a1.cost_msat, 5);

        assert_eq!(a2.offers_published, 1);
        assert_eq!(a2.offers_withdrawn, 0);
        assert_eq!(a2.revenue_msat, 9000);
        assert_eq!(a2.cost_msat, 0);
    }

    #[test]
    fn revenue_minus_cost_equals_profit() {
        let mut e1 = event("a1", EventType::PaymentReceived, "2026-09-08T00:00:00Z");
        e1.revenue_msat = Some(1000);
        let mut e2 = event("a1", EventType::PaymentSent, "2026-09-08T00:00:01Z");
        e2.cost_msat = Some(400);
        let events = vec![e1, e2];

        let global = aggregate_global(&events);
        assert_eq!(global.revenue_msat, 1000);
        assert_eq!(global.cost_msat, 400);
        assert_eq!(global.profit_msat, 600);
    }

    #[test]
    fn cost_exceeding_revenue_produces_a_negative_profit_not_a_panic() {
        let mut e1 = event("a1", EventType::PaymentSent, "2026-09-08T00:00:00Z");
        e1.cost_msat = Some(500);
        let events = vec![e1];
        let global = aggregate_global(&events);
        assert_eq!(global.profit_msat, -500);
    }

    #[test]
    fn a_failing_job_is_counted_and_does_not_corrupt_other_aggregates() {
        let mut e1 = event("a1", EventType::TaskStarted, "2026-09-08T00:00:00Z");
        e1.cost_msat = Some(10);
        let e2 = event("a1", EventType::TaskFailed, "2026-09-08T00:00:01Z");
        let mut e3 = event("a2", EventType::TaskCompleted, "2026-09-08T00:00:02Z");
        e3.revenue_msat = Some(50);
        let events = vec![e1, e2, e3];

        let global = aggregate_global(&events);
        assert_eq!(global.total_task_failed, 1);
        assert_eq!(global.total_events, 3);
        assert_eq!(global.cost_msat, 10);
        assert_eq!(global.revenue_msat, 50);

        let summaries = aggregate_by_agent(&events);
        let a1 = summaries.iter().find(|s| s.agent_id == "a1").unwrap();
        assert_eq!(a1.offers_published, 0);
        assert_eq!(a1.cost_msat, 10);
    }

    #[test]
    fn last_activity_is_the_lexicographically_greatest_timestamp() {
        let events = vec![
            event("a1", EventType::AgentStarted, "2026-09-08T00:00:05Z"),
            event("a1", EventType::AgentStarted, "2026-09-08T00:00:01Z"),
            event("a1", EventType::AgentStarted, "2026-09-08T00:00:09Z"),
        ];
        let summaries = aggregate_by_agent(&events);
        assert_eq!(summaries[0].last_activity, "2026-09-08T00:00:09Z");
    }

    #[test]
    fn most_recent_first_reverses_file_order_and_respects_limit() {
        let events = vec![
            event("a1", EventType::AgentStarted, "2026-09-08T00:00:00Z"),
            event("a1", EventType::AgentStarted, "2026-09-08T00:00:01Z"),
            event("a1", EventType::AgentStarted, "2026-09-08T00:00:02Z"),
        ];
        let all = activity_most_recent_first(&events, None);
        assert_eq!(all[0].timestamp, "2026-09-08T00:00:02Z");
        assert_eq!(all[2].timestamp, "2026-09-08T00:00:00Z");

        let limited = activity_most_recent_first(&events, Some(2));
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].timestamp, "2026-09-08T00:00:02Z");
    }

    #[test]
    fn activity_for_agent_preserves_chronological_file_order() {
        let events = vec![
            event("a1", EventType::AgentStarted, "2026-09-08T00:00:00Z"),
            event("a2", EventType::AgentStarted, "2026-09-08T00:00:01Z"),
            event("a1", EventType::OfferPublished, "2026-09-08T00:00:02Z"),
        ];
        let activity = activity_for_agent(&events, "a1");
        assert_eq!(activity.len(), 2);
        assert_eq!(activity[0].timestamp, "2026-09-08T00:00:00Z");
        assert_eq!(activity[1].timestamp, "2026-09-08T00:00:02Z");
    }
}
