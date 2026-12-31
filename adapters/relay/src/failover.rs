//! Relay failover mechanism and high-availability coordination.
//!
//! Provides primary failure detection, heartbeat tracking, automatic promotion
//! of replica to primary node, and role-state synchronization.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Role of a node in a high-availability failover pair or cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeRole {
    /// Active primary relay handling read and write traffic.
    Primary,
    /// Hot replica mirroring events and ready for promotion.
    Replica,
    /// Standby node available if primary and primary replica fail.
    Standby,
}

/// Configuration options for relay failover management.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverConfig {
    pub self_node_id: String,
    pub primary_node_id: String,
    pub heartbeat_interval_secs: u64,
    pub heartbeat_timeout_secs: u64,
    pub auto_failover_enabled: bool,
    pub initial_role: NodeRole,
}

impl Default for FailoverConfig {
    fn default() -> Self {
        Self {
            self_node_id: "node-1".to_owned(),
            primary_node_id: "node-1".to_owned(),
            heartbeat_interval_secs: 5,
            heartbeat_timeout_secs: 15,
            auto_failover_enabled: true,
            initial_role: NodeRole::Primary,
        }
    }
}

/// Heartbeat record received from the primary node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrimaryHeartbeat {
    pub primary_node_id: String,
    pub timestamp_secs: u64,
    pub active_connections: usize,
    pub stored_events_count: usize,
}

/// Status of the failover manager.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverStatus {
    pub self_node_id: String,
    pub primary_node_id: String,
    pub current_role: NodeRole,
    pub primary_alive: bool,
    pub last_heartbeat_secs: u64,
    pub failover_count: u64,
}

/// Manages failover state, primary heartbeats, and role promotion/demotion.
#[derive(Debug)]
pub struct FailoverManager {
    config: FailoverConfig,
    current_role: Mutex<NodeRole>,
    current_primary_id: Mutex<String>,
    last_heartbeat_secs: AtomicU64,
    failover_count: AtomicU64,
    is_promoted: AtomicBool,
}

impl FailoverManager {
    /// Creates a new `FailoverManager` with given configuration.
    pub fn new(config: FailoverConfig) -> Self {
        let initial_role = config.initial_role;
        let primary_id = config.primary_node_id.clone();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Self {
            config,
            current_role: Mutex::new(initial_role),
            current_primary_id: Mutex::new(primary_id),
            last_heartbeat_secs: AtomicU64::new(now),
            failover_count: AtomicU64::new(0),
            is_promoted: AtomicBool::new(initial_role == NodeRole::Primary),
        }
    }

    /// Current role of this node.
    pub fn role(&self) -> NodeRole {
        let guard = self.current_role.lock().unwrap_or_else(|p| p.into_inner());
        *guard
    }

    /// Whether this node is currently acting as the active primary.
    pub fn is_primary(&self) -> bool {
        self.role() == NodeRole::Primary
    }

    /// Current primary node ID.
    pub fn primary_node_id(&self) -> String {
        let guard = self
            .current_primary_id
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.clone()
    }

    /// Records a heartbeat from the active primary node.
    pub fn record_primary_heartbeat(&self, heartbeat: PrimaryHeartbeat) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.last_heartbeat_secs.store(now, Ordering::Relaxed);

        let mut primary_guard = self
            .current_primary_id
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *primary_guard = heartbeat.primary_node_id;
    }

    /// Evaluates primary health and triggers failover promotion if primary timed out.
    /// Returns `true` if a failover promotion was triggered.
    pub fn check_and_evaluate_failover(&self) -> bool {
        if !self.config.auto_failover_enabled || self.is_primary() {
            return false;
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let last_hb = self.last_heartbeat_secs.load(Ordering::Relaxed);
        let elapsed = now.saturating_sub(last_hb);

        if elapsed > self.config.heartbeat_timeout_secs {
            self.promote_to_primary("Primary node heartbeat timed out")
        } else {
            false
        }
    }

    /// Explicitly promotes this node to Primary role.
    pub fn promote_to_primary(&self, reason: &str) -> bool {
        let mut role_guard = self.current_role.lock().unwrap_or_else(|p| p.into_inner());
        if *role_guard == NodeRole::Primary {
            return false;
        }

        *role_guard = NodeRole::Primary;
        let mut primary_guard = self
            .current_primary_id
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *primary_guard = self.config.self_node_id.clone();

        self.is_promoted.store(true, Ordering::Relaxed);
        self.failover_count.fetch_add(1, Ordering::Relaxed);

        eprintln!(
            "satbraid-relay: FAILOVER PROMOTION triggered for node '{}' (Reason: {})",
            self.config.self_node_id, reason
        );
        true
    }

    /// Demotes this node to Replica or Standby role.
    pub fn demote(&self, new_role: NodeRole, new_primary_id: String) {
        let mut role_guard = self.current_role.lock().unwrap_or_else(|p| p.into_inner());
        *role_guard = new_role;

        let mut primary_guard = self
            .current_primary_id
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *primary_guard = new_primary_id;

        self.is_promoted.store(false, Ordering::Relaxed);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.last_heartbeat_secs.store(now, Ordering::Relaxed);
    }

    /// Returns status summary of the failover manager.
    pub fn status(&self) -> FailoverStatus {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let last_hb = self.last_heartbeat_secs.load(Ordering::Relaxed);
        let elapsed = now.saturating_sub(last_hb);

        FailoverStatus {
            self_node_id: self.config.self_node_id.clone(),
            primary_node_id: self.primary_node_id(),
            current_role: self.role(),
            primary_alive: elapsed <= self.config.heartbeat_timeout_secs,
            last_heartbeat_secs: last_hb,
            failover_count: self.failover_count.load(Ordering::Relaxed),
        }
    }

    pub fn config(&self) -> &FailoverConfig {
        &self.config
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn test_initial_state_and_heartbeat_recording() {
        let config = FailoverConfig {
            self_node_id: "replica-1".to_owned(),
            primary_node_id: "primary-1".to_owned(),
            heartbeat_interval_secs: 2,
            heartbeat_timeout_secs: 5,
            auto_failover_enabled: true,
            initial_role: NodeRole::Replica,
        };

        let manager = FailoverManager::new(config);
        assert!(!manager.is_primary());
        assert_eq!(manager.primary_node_id(), "primary-1");

        let hb = PrimaryHeartbeat {
            primary_node_id: "primary-1".to_owned(),
            timestamp_secs: 100,
            active_connections: 5,
            stored_events_count: 50,
        };
        manager.record_primary_heartbeat(hb);
        assert!(manager.status().primary_alive);
    }

    #[test]
    fn test_failover_promotion_on_timeout() {
        let config = FailoverConfig {
            self_node_id: "replica-1".to_owned(),
            primary_node_id: "primary-1".to_owned(),
            heartbeat_interval_secs: 1,
            heartbeat_timeout_secs: 1,
            auto_failover_enabled: true,
            initial_role: NodeRole::Replica,
        };

        let manager = FailoverManager::new(config);
        manager.last_heartbeat_secs.store(0, Ordering::Relaxed);

        assert!(manager.check_and_evaluate_failover());
        assert!(manager.is_primary());
        assert_eq!(manager.primary_node_id(), "replica-1");
        assert_eq!(manager.status().failover_count, 1);
    }

    #[test]
    fn test_manual_demotion_and_promotion() {
        let config = FailoverConfig {
            self_node_id: "node-1".to_owned(),
            primary_node_id: "node-1".to_owned(),
            initial_role: NodeRole::Primary,
            ..Default::default()
        };

        let manager = FailoverManager::new(config);
        assert!(manager.is_primary());

        manager.demote(NodeRole::Replica, "node-2".to_owned());
        assert!(!manager.is_primary());
        assert_eq!(manager.primary_node_id(), "node-2");

        assert!(manager.promote_to_primary("Manual intervention test"));
        assert!(manager.is_primary());
        assert_eq!(manager.primary_node_id(), "node-1");
    }
}
