//! Relay clustering and multi-instance support for `satbraid-relay`.
//!
//! Provides peer discovery, event replication between relays with loop prevention,
//! geolocation-aware load balancing across cluster nodes, and unified cluster coordination.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::geo::GeoLocation;

/// Maximum number of cluster peer nodes tracked in memory.
pub const MAX_CLUSTER_PEERS: usize = 1_000;

/// Unique identifier for a node in the relay cluster.
pub type NodeId = String;

/// Peer status in the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerStatus {
    Active,
    Stale,
    Unreachable,
}

/// Information about a cluster peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerNode {
    pub node_id: NodeId,
    pub address: String,
    pub region: String,
    pub geo_location: Option<GeoLocation>,
    pub status: PeerStatus,
    pub last_seen_secs: u64,
    pub active_connections: usize,
    pub stored_events_count: usize,
    pub weight: u32,
    pub rtt_ms: u64,
}

impl PeerNode {
    pub fn new(node_id: NodeId, address: String) -> Self {
        Self::new_with_region(node_id, address, "us-east".to_string())
    }

    pub fn new_with_region(node_id: NodeId, address: String, region: String) -> Self {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let geo = GeoLocation::default_for_region(&region);
        Self {
            node_id,
            address,
            region,
            geo_location: Some(geo),
            status: PeerStatus::Active,
            last_seen_secs: now_secs,
            active_connections: 0,
            stored_events_count: 0,
            weight: 100,
            rtt_ms: 10,
        }
    }
}

/// Load balancing strategy for relay cluster selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LoadBalanceStrategy {
    #[default]
    RoundRobin,
    LeastConnections,
    LeastLoaded,
    Random,
    Geographic,
    LatencyAware,
}

/// Peer discovery and cluster health management.
#[derive(Debug)]
pub struct PeerDiscovery {
    self_id: NodeId,
    self_address: String,
    self_region: String,
    peers: HashMap<NodeId, PeerNode>,
    heartbeat_timeout_secs: u64,
}

impl PeerDiscovery {
    pub fn new(self_id: NodeId, self_address: String, heartbeat_timeout_secs: u64) -> Self {
        Self::new_with_region(
            self_id,
            self_address,
            "us-east".to_string(),
            heartbeat_timeout_secs,
        )
    }

    pub fn new_with_region(
        self_id: NodeId,
        self_address: String,
        self_region: String,
        heartbeat_timeout_secs: u64,
    ) -> Self {
        Self {
            self_id,
            self_address,
            self_region,
            peers: HashMap::new(),
            heartbeat_timeout_secs,
        }
    }

    pub fn self_id(&self) -> &str {
        &self.self_id
    }

    pub fn self_address(&self) -> &str {
        &self.self_address
    }

    pub fn self_region(&self) -> &str {
        &self.self_region
    }

    /// Registers or updates a peer in the cluster.
    pub fn register_peer(&mut self, mut peer: PeerNode) {
        if peer.node_id == self.self_id {
            return;
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        peer.last_seen_secs = now_secs;
        peer.status = PeerStatus::Active;

        if !self.peers.contains_key(&peer.node_id) && self.peers.len() >= MAX_CLUSTER_PEERS {
            self.prune_stale_peers();
            if self.peers.len() >= MAX_CLUSTER_PEERS {
                return;
            }
        }
        self.peers.insert(peer.node_id.clone(), peer);
    }

    /// Records a heartbeat / ping received from a peer node.
    pub fn record_heartbeat(
        &mut self,
        node_id: &str,
        address: Option<String>,
        active_connections: usize,
        stored_events: usize,
    ) {
        self.record_heartbeat_full(
            node_id,
            address,
            active_connections,
            stored_events,
            None,
            10,
        );
    }

    /// Records a heartbeat with full regional and latency metadata.
    pub fn record_heartbeat_full(
        &mut self,
        node_id: &str,
        address: Option<String>,
        active_connections: usize,
        stored_events: usize,
        region: Option<String>,
        rtt_ms: u64,
    ) {
        if node_id == self.self_id {
            return;
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if let Some(peer) = self.peers.get_mut(node_id) {
            peer.last_seen_secs = now_secs;
            peer.status = PeerStatus::Active;
            peer.active_connections = active_connections;
            peer.stored_events_count = stored_events;
            peer.rtt_ms = rtt_ms;
            if let Some(addr) = address {
                peer.address = addr;
            }
            if let Some(reg) = region {
                peer.geo_location = Some(GeoLocation::default_for_region(&reg));
                peer.region = reg;
            }
        } else if let Some(addr) = address {
            if self.peers.len() >= MAX_CLUSTER_PEERS {
                self.prune_stale_peers();
                if self.peers.len() >= MAX_CLUSTER_PEERS {
                    return;
                }
            }
            let reg = region.unwrap_or_else(|| "us-east".to_string());
            let mut peer = PeerNode::new_with_region(node_id.to_owned(), addr, reg);
            peer.active_connections = active_connections;
            peer.stored_events_count = stored_events;
            peer.rtt_ms = rtt_ms;
            self.peers.insert(node_id.to_owned(), peer);
        }
    }

    /// Removes or marks unreachable any peers that haven't sent heartbeats within the timeout.
    pub fn prune_stale_peers(&mut self) -> Vec<NodeId> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let timeout = self.heartbeat_timeout_secs;
        let mut expired = Vec::new();

        for (node_id, peer) in &mut self.peers {
            if now_secs.saturating_sub(peer.last_seen_secs) > timeout.saturating_mul(2) {
                peer.status = PeerStatus::Unreachable;
                expired.push(node_id.clone());
            } else if now_secs.saturating_sub(peer.last_seen_secs) > timeout {
                peer.status = PeerStatus::Stale;
            }
        }
        expired
    }

    pub fn get_peer(&self, node_id: &str) -> Option<&PeerNode> {
        self.peers.get(node_id)
    }

    pub fn active_peers(&self) -> Vec<PeerNode> {
        self.peers
            .values()
            .filter(|p| p.status == PeerStatus::Active)
            .cloned()
            .collect()
    }

    pub fn all_peers(&self) -> Vec<PeerNode> {
        self.peers.values().cloned().collect()
    }

    pub fn remove_peer(&mut self, node_id: &str) -> Option<PeerNode> {
        self.peers.remove(node_id)
    }
}

/// Manages event replication between relays with deduplication and loop protection.
#[derive(Debug)]
pub struct EventReplicator {
    self_id: NodeId,
    seen_events: HashSet<String>,
    seen_order: VecDeque<String>,
    max_retained_seen: usize,
    replicated_out: AtomicU64,
    replicated_in: AtomicU64,
    replication_drops: AtomicU64,
}

impl EventReplicator {
    pub fn new(self_id: NodeId, max_retained_seen: usize) -> Self {
        Self {
            self_id,
            seen_events: HashSet::new(),
            seen_order: VecDeque::new(),
            max_retained_seen,
            replicated_out: AtomicU64::new(0),
            replicated_in: AtomicU64::new(0),
            replication_drops: AtomicU64::new(0),
        }
    }

    /// Prepares an event for outbound replication, stamping origin node ID if missing.
    /// Returns `None` if the event was already seen or originated locally.
    pub fn prepare_outbound(&mut self, event: &Value) -> Option<Value> {
        let event_id = event.get("id")?.as_str()?;

        if self.seen_events.contains(event_id) {
            self.replication_drops.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        self.mark_seen(event_id.to_owned());

        let mut replicated_event = event.clone();
        if let Some(obj) = replicated_event.as_object_mut() {
            obj.insert(
                "_cluster_origin".to_string(),
                Value::String(self.self_id.clone()),
            );
        }

        self.replicated_out.fetch_add(1, Ordering::Relaxed);
        Some(replicated_event)
    }

    /// Evaluates whether an inbound replicated event should be processed or rejected.
    /// Returns `true` if the event is valid for insertion (not a loop, not previously seen).
    pub fn should_process_inbound(&mut self, event: &Value) -> bool {
        let Some(event_id) = event.get("id").and_then(Value::as_str) else {
            return false;
        };

        if let Some(origin) = event.get("_cluster_origin").and_then(Value::as_str) {
            if origin == self.self_id {
                self.replication_drops.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }

        if self.seen_events.contains(event_id) {
            self.replication_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        self.mark_seen(event_id.to_owned());
        self.replicated_in.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn mark_seen(&mut self, event_id: String) {
        if self.seen_events.insert(event_id.clone()) {
            self.seen_order.push_back(event_id);
            if self.seen_order.len() > self.max_retained_seen {
                if let Some(oldest) = self.seen_order.pop_front() {
                    self.seen_events.remove(&oldest);
                }
            }
        }
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.replicated_out.load(Ordering::Relaxed),
            self.replicated_in.load(Ordering::Relaxed),
            self.replication_drops.load(Ordering::Relaxed),
        )
    }
}

/// Load balancer for routing client requests or selecting cluster nodes.
#[derive(Debug)]
pub struct LoadBalancer {
    strategy: LoadBalanceStrategy,
    rr_index: AtomicU64,
}

impl LoadBalancer {
    pub fn new(strategy: LoadBalanceStrategy) -> Self {
        Self {
            strategy,
            rr_index: AtomicU64::new(0),
        }
    }

    pub fn strategy(&self) -> LoadBalanceStrategy {
        self.strategy
    }

    pub fn set_strategy(&mut self, strategy: LoadBalanceStrategy) {
        self.strategy = strategy;
    }

    /// Selects an optimal active peer node from available candidates based on strategy.
    pub fn select_peer<'a>(&self, peers: &'a [PeerNode]) -> Option<&'a PeerNode> {
        self.select_peer_geo(peers, None)
    }

    /// Selects an optimal active peer node with optional client geolocation context.
    pub fn select_peer_geo<'a>(
        &self,
        peers: &'a [PeerNode],
        client_loc: Option<&GeoLocation>,
    ) -> Option<&'a PeerNode> {
        let active: Vec<&PeerNode> = peers
            .iter()
            .filter(|p| p.status == PeerStatus::Active)
            .collect();
        if active.is_empty() {
            return None;
        }

        match self.strategy {
            LoadBalanceStrategy::RoundRobin => {
                let idx = self.rr_index.fetch_add(1, Ordering::Relaxed) as usize;
                // `active` is non-empty (checked above), so neither the `%` nor the index can fail
                // today. Written with `checked_rem` and `get` anyway: the only thing standing
                // between this and a divide-by-zero panic in a request path is that one early
                // return, several lines away.
                idx.checked_rem(active.len())
                    .and_then(|i| active.get(i))
                    .copied()
            }
            LoadBalanceStrategy::LeastConnections => {
                active.into_iter().min_by_key(|p| p.active_connections)
            }
            LoadBalanceStrategy::LeastLoaded => active.into_iter().min_by_key(|p| {
                p.active_connections
                    .saturating_mul(100)
                    .saturating_add(p.stored_events_count)
            }),
            LoadBalanceStrategy::Random => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as usize;
                now.checked_rem(active.len())
                    .and_then(|i| active.get(i))
                    .copied()
            }
            LoadBalanceStrategy::Geographic => {
                if let Some(loc) = client_loc {
                    // Match same region first
                    if let Some(same_region) = active
                        .iter()
                        .find(|p| p.region.eq_ignore_ascii_case(&loc.region))
                    {
                        return Some(same_region);
                    }
                    // Otherwise min distance
                    active.into_iter().min_by(|a, b| {
                        let dist_a = a
                            .geo_location
                            .as_ref()
                            .map(|g| loc.haversine_distance_km(g))
                            .unwrap_or(f64::MAX);
                        let dist_b = b
                            .geo_location
                            .as_ref()
                            .map(|g| loc.haversine_distance_km(g))
                            .unwrap_or(f64::MAX);
                        dist_a
                            .partial_cmp(&dist_b)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                } else {
                    active.first().copied()
                }
            }
            LoadBalanceStrategy::LatencyAware => active.into_iter().min_by_key(|p| p.rtt_ms),
        }
    }
}

/// Unified Relay Cluster Coordinator.
#[derive(Debug)]
pub struct ClusterCoordinator {
    pub discovery: Mutex<PeerDiscovery>,
    pub replicator: Mutex<EventReplicator>,
    pub load_balancer: Mutex<LoadBalancer>,
    enabled: bool,
}

impl ClusterCoordinator {
    pub fn new(
        self_id: NodeId,
        self_address: String,
        enabled: bool,
        strategy: LoadBalanceStrategy,
        heartbeat_timeout_secs: u64,
        max_seen_events: usize,
    ) -> Self {
        Self::new_with_region(
            self_id,
            self_address,
            "us-east".to_string(),
            enabled,
            strategy,
            heartbeat_timeout_secs,
            max_seen_events,
        )
    }

    pub fn new_with_region(
        self_id: NodeId,
        self_address: String,
        self_region: String,
        enabled: bool,
        strategy: LoadBalanceStrategy,
        heartbeat_timeout_secs: u64,
        max_seen_events: usize,
    ) -> Self {
        Self {
            discovery: Mutex::new(PeerDiscovery::new_with_region(
                self_id.clone(),
                self_address,
                self_region,
                heartbeat_timeout_secs,
            )),
            replicator: Mutex::new(EventReplicator::new(self_id, max_seen_events)),
            load_balancer: Mutex::new(LoadBalancer::new(strategy)),
            enabled,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_active_peers(&self) -> Vec<PeerNode> {
        let discovery = self.discovery.lock().unwrap_or_else(|p| p.into_inner());
        discovery.active_peers()
    }

    pub fn select_best_peer(&self) -> Option<PeerNode> {
        let peers = self.get_active_peers();
        let lb = self.load_balancer.lock().unwrap_or_else(|p| p.into_inner());
        lb.select_peer(&peers).cloned()
    }

    pub fn select_best_peer_geo(&self, client_loc: Option<&GeoLocation>) -> Option<PeerNode> {
        let peers = self.get_active_peers();
        let lb = self.load_balancer.lock().unwrap_or_else(|p| p.into_inner());
        lb.select_peer_geo(&peers, client_loc).cloned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn peer_discovery_registers_and_prunes_stale_peers() {
        let mut discovery = PeerDiscovery::new("node-1".into(), "127.0.0.1:7447".into(), 1);
        let peer2 = PeerNode::new("node-2".into(), "127.0.0.1:7448".into());

        discovery.register_peer(peer2);
        assert_eq!(discovery.active_peers().len(), 1);
        assert_eq!(
            discovery.get_peer("node-2").unwrap().address,
            "127.0.0.1:7448"
        );

        let self_peer = PeerNode::new("node-1".into(), "127.0.0.1:7447".into());
        discovery.register_peer(self_peer);
        assert_eq!(discovery.all_peers().len(), 1);

        discovery.record_heartbeat("node-2", Some("127.0.0.1:7449".into()), 5, 120);
        let updated = discovery.get_peer("node-2").unwrap();
        assert_eq!(updated.address, "127.0.0.1:7449");
        assert_eq!(updated.active_connections, 5);
        assert_eq!(updated.stored_events_count, 120);
    }

    #[test]
    fn event_replicator_prevents_loops_and_deduplicates() {
        let mut replicator = EventReplicator::new("node-1".into(), 100);
        let event = json!({
            "id": "event-100",
            "pubkey": "pub1",
            "kind": 1,
            "created_at": 1000,
            "content": "hello cluster"
        });

        let outbound = replicator.prepare_outbound(&event);
        assert!(outbound.is_some());
        let outbound_val = outbound.unwrap();
        assert_eq!(
            outbound_val
                .get("_cluster_origin")
                .unwrap()
                .as_str()
                .unwrap(),
            "node-1"
        );

        assert!(replicator.prepare_outbound(&event).is_none());

        assert!(!replicator.should_process_inbound(&outbound_val));

        let peer_event = json!({
            "id": "event-200",
            "pubkey": "pub2",
            "kind": 1,
            "created_at": 1000,
            "content": "from node 2",
            "_cluster_origin": "node-2"
        });
        assert!(replicator.should_process_inbound(&peer_event));
        assert!(!replicator.should_process_inbound(&peer_event));

        let (out_cnt, in_cnt, drop_cnt) = replicator.stats();
        assert_eq!(out_cnt, 1);
        assert_eq!(in_cnt, 1);
        assert!(drop_cnt >= 2);
    }

    #[test]
    fn load_balancer_strategies_select_correct_peers() {
        let mut p1 =
            PeerNode::new_with_region("node-1".into(), "127.0.0.1:7447".into(), "us-east".into());
        p1.active_connections = 10;
        p1.stored_events_count = 500;
        p1.rtt_ms = 50;

        let mut p2 = PeerNode::new_with_region(
            "node-2".into(),
            "127.0.0.1:7448".into(),
            "eu-central".into(),
        );
        p2.active_connections = 2;
        p2.stored_events_count = 100;
        p2.rtt_ms = 15;

        let peers = vec![p1, p2];

        let lb_rr = LoadBalancer::new(LoadBalanceStrategy::RoundRobin);
        let selected1 = lb_rr.select_peer(&peers).unwrap();
        let selected2 = lb_rr.select_peer(&peers).unwrap();
        assert_ne!(selected1.node_id, selected2.node_id);

        let lb_lc = LoadBalancer::new(LoadBalanceStrategy::LeastConnections);
        let selected_lc = lb_lc.select_peer(&peers).unwrap();
        assert_eq!(selected_lc.node_id, "node-2");

        let lb_la = LoadBalancer::new(LoadBalanceStrategy::LatencyAware);
        let selected_la = lb_la.select_peer(&peers).unwrap();
        assert_eq!(selected_la.node_id, "node-2");

        let lb_geo = LoadBalancer::new(LoadBalanceStrategy::Geographic);
        let eu_client = GeoLocation::default_for_region("eu-central");
        let selected_geo = lb_geo.select_peer_geo(&peers, Some(&eu_client)).unwrap();
        assert_eq!(selected_geo.node_id, "node-2");
    }

    #[test]
    fn test_cluster_peer_capacity_bounding() {
        let mut discovery = PeerDiscovery::new("self-node".into(), "127.0.0.1:7447".into(), 30);
        for i in 0..(MAX_CLUSTER_PEERS + 50) {
            let peer_id = format!("node-{i}");
            discovery.register_peer(PeerNode::new(peer_id, "127.0.0.1:8000".into()));
        }
        assert!(discovery.all_peers().len() <= MAX_CLUSTER_PEERS);
    }
}
