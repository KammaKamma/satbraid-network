//! Security, rate limiting, and abuse detection for `satbraid-relay`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::config::{
    ABUSE_BAN_DURATION_SECS, ABUSE_FAILURE_THRESHOLD, CONN_RATE_WINDOW_SECS, EVENT_MAX_FUTURE_SECS,
    EVENT_MAX_PAST_SECS, MAX_CONNECTIONS_PER_IP, MAX_CONN_PER_WINDOW, MAX_MSG_PER_WINDOW,
    MAX_TRACKED_IPS, MSG_RATE_WINDOW_SECS,
};

#[derive(Debug)]
pub struct IpState {
    pub active_connections: usize,
    pub conn_timestamps: Vec<Instant>,
    pub msg_timestamps: Vec<Instant>,
    pub failure_count: u32,
    pub banned_until: Option<Instant>,
    pub last_seen: Instant,
}

impl Default for IpState {
    fn default() -> Self {
        Self {
            active_connections: 0,
            conn_timestamps: Vec::new(),
            msg_timestamps: Vec::new(),
            failure_count: 0,
            banned_until: None,
            last_seen: Instant::now(),
        }
    }
}

/// IP-based rate limiter and abuse detector.
#[derive(Debug, Default)]
pub struct SecurityManager {
    ips: Mutex<HashMap<IpAddr, IpState>>,
}

impl SecurityManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks if an IP is currently banned or over connection limits.
    /// If permitted, increments active connections and records connection timestamp.
    pub fn check_and_accept_connection(&self, ip: IpAddr) -> Result<(), &'static str> {
        let mut ips = match self.ips.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        let now = Instant::now();

        let state = get_or_insert_ip(&mut ips, ip, now)?;

        if let Some(until) = state.banned_until {
            if now < until {
                return Err("IP is temporarily banned due to excessive violations");
            }
            state.banned_until = None;
            state.failure_count = 0;
        }

        if state.active_connections >= MAX_CONNECTIONS_PER_IP {
            return Err("max connections per IP reached");
        }

        let conn_window = Duration::from_secs(CONN_RATE_WINDOW_SECS);
        state
            .conn_timestamps
            .retain(|ts| now.duration_since(*ts) < conn_window);

        if state.conn_timestamps.len() >= MAX_CONN_PER_WINDOW {
            return Err("connection rate limit exceeded for IP");
        }

        state.conn_timestamps.push(now);
        state.active_connections = state.active_connections.saturating_add(1);
        Ok(())
    }

    /// Decrements active connection count for an IP.
    pub fn release_connection(&self, ip: IpAddr) {
        let mut ips = match self.ips.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(state) = ips.get_mut(&ip) {
            state.active_connections = state.active_connections.saturating_sub(1);
            state.last_seen = Instant::now();
        }
    }

    /// Checks message rate limits for an IP.
    pub fn check_message_rate(&self, ip: IpAddr) -> Result<(), &'static str> {
        let mut ips = match self.ips.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        let state = get_or_insert_ip(&mut ips, ip, now)?;

        if let Some(until) = state.banned_until {
            if now < until {
                return Err("IP is temporarily banned");
            }
            state.banned_until = None;
        }

        let msg_window = Duration::from_secs(MSG_RATE_WINDOW_SECS);
        state
            .msg_timestamps
            .retain(|ts| now.duration_since(*ts) < msg_window);

        if state.msg_timestamps.len() >= MAX_MSG_PER_WINDOW {
            return Err("message rate limit exceeded");
        }

        state.msg_timestamps.push(now);
        Ok(())
    }

    /// Records an abuse violation (e.g. malformed JSON, bad signature, oversized payload).
    /// If failure threshold is reached, bans the IP temporarily.
    pub fn record_violation(&self, ip: IpAddr) -> bool {
        let mut ips = match self.ips.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        let Ok(state) = get_or_insert_ip(&mut ips, ip, now) else {
            return false;
        };
        state.failure_count = state.failure_count.saturating_add(1);

        if state.failure_count >= ABUSE_FAILURE_THRESHOLD {
            state.banned_until = ban_deadline(now, ABUSE_BAN_DURATION_SECS);
            true
        } else {
            false
        }
    }

    /// Manually bans an IP address for `duration_secs` seconds.
    pub fn ban_ip(&self, ip: IpAddr, duration_secs: u64) {
        let mut ips = match self.ips.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        let Ok(state) = get_or_insert_ip(&mut ips, ip, now) else {
            return;
        };
        state.banned_until = ban_deadline(now, duration_secs);
    }

    /// Manually unbans an IP address and resets its failure count.
    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        let mut ips = match self.ips.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(state) = ips.get_mut(&ip) {
            state.banned_until = None;
            state.failure_count = 0;
            true
        } else {
            false
        }
    }

    /// Generates a JSON snapshot of all currently tracked IP security states.
    #[must_use]
    pub fn snapshot_json(&self) -> Value {
        let ips = match self.ips.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();

        let tracked: Vec<Value> = ips
            .iter()
            .map(|(ip, state)| {
                let is_banned = state.banned_until.is_some_and(|until| until > now);
                let banned_remaining_secs = state
                    .banned_until
                    .and_then(|until| until.checked_duration_since(now))
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let last_seen_ago_secs = now.saturating_duration_since(state.last_seen).as_secs();

                json!({
                    "ip": ip.to_string(),
                    "active_connections": state.active_connections,
                    "failure_count": state.failure_count,
                    "is_banned": is_banned,
                    "banned_remaining_secs": banned_remaining_secs,
                    "last_seen_ago_secs": last_seen_ago_secs,
                })
            })
            .collect();

        json!({
            "total_tracked_ips": ips.len(),
            "ips": tracked,
        })
    }
}

/// The instant a ban of `duration_secs` starting at `now` expires.
///
/// `Instant + Duration` **panics** on overflow, and [`SecurityManager::ban_ip`] takes its duration
/// straight from the caller — so `ban_ip(addr, u64::MAX)` was a reachable panic.
///
/// An unrepresentable deadline is clamped to a century rather than dropped. `banned_until: None`
/// is read as *not banned* everywhere in this module, so returning `None` here would turn the
/// longest possible ban request into no ban at all — fail-open, in the one function whose entire
/// job is to shut an address out. A century is indistinguishable from permanent for a process
/// whose `Instant` base resets on restart anyway.
fn ban_deadline(now: Instant, duration_secs: u64) -> Option<Instant> {
    const CENTURY_SECS: u64 = 100 * 365 * 24 * 3600;
    now.checked_add(Duration::from_secs(duration_secs))
        .or_else(|| now.checked_add(Duration::from_secs(CENTURY_SECS)))
}

fn get_or_insert_ip(
    ips: &mut HashMap<IpAddr, IpState>,
    ip: IpAddr,
    now: Instant,
) -> Result<&mut IpState, &'static str> {
    if !ips.contains_key(&ip) && ips.len() >= MAX_TRACKED_IPS {
        ips.retain(|_, state| {
            state.active_connections > 0
                || state.banned_until.is_some_and(|until| until > now)
                || now.duration_since(state.last_seen) < Duration::from_secs(300)
        });
        if ips.len() >= MAX_TRACKED_IPS {
            if let Some(oldest_ip) = ips
                .iter()
                .filter(|(_, s)| {
                    s.active_connections == 0 && s.banned_until.map_or(true, |u| u <= now)
                })
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(k, _)| *k)
            {
                ips.remove(&oldest_ip);
            } else {
                return Err("tracked IP capacity reached");
            }
        }
    }
    let state = ips.entry(ip).or_default();
    state.last_seen = now;
    Ok(state)
}

/// Validates event creation timestamp to prevent future-dated or ancient events.
pub fn validate_event_timestamp(created_at: u64, now_secs: u64) -> Result<(), &'static str> {
    if created_at > now_secs.saturating_add(EVENT_MAX_FUTURE_SECS) {
        return Err("event created_at is too far in the future");
    }
    if created_at < now_secs.saturating_sub(EVENT_MAX_PAST_SECS) {
        return Err("event created_at is too far in the past");
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn test_ip_connection_rate_limit_and_release() {
        let sec = SecurityManager::new();
        let ip: IpAddr = "192.168.1.50".parse().unwrap();

        for _ in 0..MAX_CONNECTIONS_PER_IP {
            assert!(sec.check_and_accept_connection(ip).is_ok());
        }

        // Exceed max connections per IP
        assert!(sec.check_and_accept_connection(ip).is_err());

        // Release one connection
        sec.release_connection(ip);
        assert!(sec.check_and_accept_connection(ip).is_ok());
    }

    #[test]
    fn test_abuse_ban_trigger() {
        let sec = SecurityManager::new();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();

        for _ in 0..ABUSE_FAILURE_THRESHOLD - 1 {
            assert!(!sec.record_violation(ip));
        }

        // Banned on reaching threshold
        assert!(sec.record_violation(ip));

        // Connection should now be rejected due to ban
        let res = sec.check_and_accept_connection(ip);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("banned"));
    }

    #[test]
    fn test_admin_ban_and_unban_ip() {
        let sec = SecurityManager::new();
        let ip: IpAddr = "10.0.0.2".parse().unwrap();

        sec.ban_ip(ip, 60);
        let res = sec.check_and_accept_connection(ip);
        assert!(res.is_err());

        let snapshot = sec.snapshot_json();
        assert_eq!(snapshot["total_tracked_ips"], json!(1));
        assert_eq!(snapshot["ips"][0]["ip"], json!("10.0.0.2"));
        assert_eq!(snapshot["ips"][0]["is_banned"], json!(true));

        assert!(sec.unban_ip(ip));
        assert!(sec.check_and_accept_connection(ip).is_ok());
    }

    #[test]
    fn test_timestamp_validation() {
        let now = 1_700_000_000;
        assert!(validate_event_timestamp(now, now).is_ok());
        assert!(validate_event_timestamp(now + 100, now).is_ok());

        // Far future
        assert!(validate_event_timestamp(now + EVENT_MAX_FUTURE_SECS + 1, now).is_err());

        // Far past
        assert!(validate_event_timestamp(now - EVENT_MAX_PAST_SECS - 1, now).is_err());
    }

    #[test]
    fn test_security_manager_tracked_ip_capacity_bounding() {
        let sec = SecurityManager::new();
        // Insert active connections up to MAX_TRACKED_IPS
        for i in 0..MAX_TRACKED_IPS {
            let ip: IpAddr = format!("10.1.{}.{}", (i / 256) % 256, i % 256)
                .parse()
                .unwrap();
            let _ = sec.check_and_accept_connection(ip);
        }
        let snapshot = sec.snapshot_json();
        assert_eq!(snapshot["total_tracked_ips"], json!(MAX_TRACKED_IPS));

        // Excess IP check should be rejected when capacity is full of active connections
        let excess_ip: IpAddr = "172.16.0.1".parse().unwrap();
        assert!(sec.check_and_accept_connection(excess_ip).is_err());
    }
}
