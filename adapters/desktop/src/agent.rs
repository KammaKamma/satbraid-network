//! The agent registry: `ARCHITECTURE.md` §12's "agent identity ≠ model identity" — an
//! [`AgentRecord`] is a stable identity that can rebind to a different [`EngineBinding`] (model,
//! provider, params) without becoming a different economic actor. This matters directly for
//! `docs/security/SECURITY_INVARIANTS.md`'s I-10/I-11: switching models must never be usable as a
//! way to manufacture a "new" counterparty identity or reset history that a limit depends on — so
//! this module makes rebinding an explicit operation on an unchanged [`crate::capability::AgentId`]
//! rather than something that could be modeled as delete-and-recreate.
//!
//! # Memory Bounds & Registration Policy
//!
//! To prevent unbounded memory growth in long-running desktop daemon processes where agents
//! recruit other agents (e.g. via `Invite` messages), [`AgentRegistry`] bounds the maximum number
//! of registered agent records to [`MAX_REGISTERED_AGENTS`] (1,000 entries).
//!
//! ## Eviction vs. Rejection Strategy
//!
//! An [`AgentRecord`] represents a registered identity and may hold attached permission leases
//! ([`LeaseId`]). Evicting an agent that currently holds live attached leases would silently
//! orphan that lease's bookkeeping in the registry, causing subsequent operations (lookups,
//! rebinds, or lease detaches) for an active economic actor to fail unexpectedly.
//!
//! Therefore, [`AgentRegistry`] enforces a deterministic unleased-first FIFO eviction policy when
//! capacity is reached:
//! 1. When registering a new agent at capacity ([`MAX_REGISTERED_AGENTS`]), the registry searches
//!    for the oldest registered agent with zero attached leases (`leases.is_empty()`).
//! 2. If an unleased agent is found, it is evicted to make room for the new agent registration.
//! 3. If **all** registered agents currently hold active leases, no agent can be safely evicted,
//!    and registration fails closed with [`AgentError::CapacityReached`].
//!
//! # What this deliberately does not do
//!
//! No model/provider invocation happens here — [`EngineBinding`] is a plain record of *which*
//! provider/model/params an agent currently uses, not a client for calling one. Building the
//! actual `AgentEngine` trait and its implementations (`ARCHITECTURE.md` §12) is future work; this
//! module only settles the identity/binding split so that future work has a stable place to attach
//! to. [`AgentRegistry::snapshot`]/[`AgentRegistry::restore`] exist for the same reason
//! [`crate::policy::PolicyEngine`]'s do (see [`crate::persistence`]), but unlike the policy
//! engine, [`crate::daemon::Daemon`] does not hold an `AgentRegistry` at all yet, so nothing
//! actually calls them outside this module's own tests — a real daemon would back it with the
//! same daemon-local SQLite store `ARCHITECTURE.md` §23 describes, or the same JSON-file approach
//! `crate::persistence` already uses for leases, once agent records are wired into the daemon.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::capability::{AgentId, LeaseId};

/// Maximum number of registered agent records retained in [`AgentRegistry`].
///
/// 1,000 records accommodates extensive agent recruitment workflows over long daemon process
/// lifetimes while enforcing strict memory bounds against resource exhaustion DoS attacks.
pub const MAX_REGISTERED_AGENTS: usize = 1_000;

/// Which model/provider an agent is currently bound to, and with what parameters. Deliberately a
/// plain data record — no client, no network call, no cost estimation. `provider` and `model` are
/// free-form strings rather than an enum because the set of providers is not yet closed (see
/// `ARCHITECTURE.md` §12's `AgentEngine` trait and §32's integration hierarchy) — this record only
/// needs to be comparable and displayable, not exhaustively typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineBinding {
    /// A stable identifier for the provider (e.g. `"anthropic"`, `"ollama"`, `"claude-code-cli"`).
    pub provider: String,
    /// The specific model or engine within that provider (e.g. `"claude-sonnet-5"`).
    pub model: String,
    /// Free-form parameters, kept as an opaque JSON object rather than a typed struct since
    /// providers have incompatible parameter shapes and this record does not interpret them.
    pub params: serde_json::Value,
}

/// A registered agent: a stable [`AgentId`] plus its current [`EngineBinding`] and the set of
/// leases it currently holds. `role` is a short human-readable description (e.g. `"repo assistant"`,
/// `"marketplace bidder"`) — free text, not a permission; permissions live entirely in the
/// [`crate::capability`]/[`crate::policy`] model, referenced here only by [`LeaseId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecord {
    /// This agent's stable identity. Never changes for the lifetime of the record — rebinding the
    /// engine ([`AgentRegistry::rebind_engine`]) does not touch this field.
    pub id: AgentId,
    /// Short human-readable description of what this agent is for.
    pub role: String,
    /// The model/provider this agent currently uses.
    pub engine: EngineBinding,
    /// Leases currently attached to this agent. This is a display/bookkeeping convenience —
    /// [`crate::policy::PolicyEngine`] remains the actual authority on whether a given
    /// [`LeaseId`] is still valid; a lease listed here that the policy engine has since revoked or
    /// expired is stale until [`AgentRegistry::detach_lease`] or a re-sync removes it.
    pub leases: Vec<LeaseId>,
}

/// What went wrong performing an operation on the registry. Every variant is deny-by-default in
/// the sense that an unknown agent id never silently creates a record — see
/// [`crate::policy::PolicyEngine`]'s module docs for why this crate treats "unknown" as a hard
/// error throughout rather than an implicit default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// No agent with that id is registered.
    Unknown,
    /// [`AgentRegistry::register`] was called with an [`AgentId`] that is already registered —
    /// registration is not upsert, to avoid silently discarding an existing agent's engine binding
    /// or lease list.
    AlreadyRegistered,
    /// [`AgentRegistry::register`] was called when the registry reached [`MAX_REGISTERED_AGENTS`]
    /// capacity and all registered agents currently hold active attached leases, preventing safe
    /// eviction of an unleased agent.
    CapacityReached,
}

/// An in-memory registry of [`AgentRecord`]s. Mirrors
/// [`crate::policy::PolicyEngine`]'s shape deliberately: no persistence yet, deny-by-default on
/// every lookup, one responsibility only. Bounded by [`MAX_REGISTERED_AGENTS`] with deterministic
/// unleased-first FIFO eviction.
#[derive(Debug, Default, Clone)]
pub struct AgentRegistry {
    agents: HashMap<AgentId, AgentRecord>,
    registration_order: VecDeque<AgentId>,
}

impl AgentRegistry {
    /// A fresh registry with no agents.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new agent with the given id, role, and initial engine binding. No leases are
    /// attached yet — a caller grants those separately via [`crate::policy::PolicyEngine`] and
    /// records them here with [`AgentRegistry::attach_lease`].
    ///
    /// If capacity ([`MAX_REGISTERED_AGENTS`]) is reached, the registry deterministically evicts
    /// the oldest registered agent with zero attached leases (`leases.is_empty()`). If all
    /// registered agents hold attached leases, registration fails with
    /// [`AgentError::CapacityReached`].
    ///
    /// # Errors
    ///
    /// - [`AgentError::AlreadyRegistered`] if `id` is already registered.
    /// - [`AgentError::CapacityReached`] if capacity is full and no unleased agent can be evicted.
    pub fn register(
        &mut self,
        id: AgentId,
        role: String,
        engine: EngineBinding,
    ) -> Result<(), AgentError> {
        if self.agents.contains_key(&id) {
            return Err(AgentError::AlreadyRegistered);
        }

        if self.agents.len() >= MAX_REGISTERED_AGENTS {
            // Find the oldest registered agent with zero attached leases.
            let candidate = self
                .registration_order
                .iter()
                .find(|candidate_id| {
                    self.agents
                        .get(*candidate_id)
                        .is_some_and(|record| record.leases.is_empty())
                })
                .cloned();

            if let Some(evict_id) = candidate {
                self.agents.remove(&evict_id);
                self.registration_order.retain(|item| item != &evict_id);
            } else {
                return Err(AgentError::CapacityReached);
            }
        }

        self.agents.insert(
            id.clone(),
            AgentRecord {
                id: id.clone(),
                role,
                engine,
                leases: Vec::new(),
            },
        );
        self.registration_order.push_back(id);
        Ok(())
    }

    /// Looks up a registered agent by id.
    #[must_use]
    pub fn get(&self, id: &AgentId) -> Option<&AgentRecord> {
        self.agents.get(id)
    }

    /// Lists every registered agent, in no particular order.
    pub fn list(&self) -> impl Iterator<Item = &AgentRecord> {
        self.agents.values()
    }

    /// Rebinds an existing agent to a different [`EngineBinding`], preserving its [`AgentId`] and
    /// its attached leases unchanged. This is the operation `ARCHITECTURE.md` §12 requires exist
    /// as a first-class, identity-preserving action — never delete-and-recreate, which would read
    /// (to anything keying off `AgentId`, including a future risk/reputation view) as a new
    /// economic actor rather than the same one using a different model.
    ///
    /// # Errors
    ///
    /// [`AgentError::Unknown`] if `id` is not registered.
    pub fn rebind_engine(&mut self, id: &AgentId, engine: EngineBinding) -> Result<(), AgentError> {
        let record = self.agents.get_mut(id).ok_or(AgentError::Unknown)?;
        record.engine = engine;
        Ok(())
    }

    /// Records that `lease_id` is attached to `agent_id`. Idempotent: attaching the same lease
    /// twice does not duplicate it in [`AgentRecord::leases`].
    ///
    /// # Errors
    ///
    /// [`AgentError::Unknown`] if `agent_id` is not registered.
    pub fn attach_lease(
        &mut self,
        agent_id: &AgentId,
        lease_id: LeaseId,
    ) -> Result<(), AgentError> {
        let record = self.agents.get_mut(agent_id).ok_or(AgentError::Unknown)?;
        if !record.leases.contains(&lease_id) {
            record.leases.push(lease_id);
        }
        Ok(())
    }

    /// Removes a lease from an agent's recorded set, e.g. after
    /// [`crate::policy::PolicyEngine::revoke`]. Idempotent: detaching an unattached lease, or an
    /// unknown lease id, is not an error.
    ///
    /// # Errors
    ///
    /// [`AgentError::Unknown`] if `agent_id` is not registered.
    pub fn detach_lease(
        &mut self,
        agent_id: &AgentId,
        lease_id: LeaseId,
    ) -> Result<(), AgentError> {
        let record = self.agents.get_mut(agent_id).ok_or(AgentError::Unknown)?;
        record.leases.retain(|&existing| existing != lease_id);
        Ok(())
    }

    /// A complete, serializable copy of every registered agent, for [`crate::persistence`] to
    /// write to disk, preserved in registration order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<AgentRecord> {
        let mut records = Vec::with_capacity(self.agents.len());
        for id in &self.registration_order {
            if let Some(record) = self.agents.get(id) {
                records.push(record.clone());
            }
        }
        records
    }

    /// Rebuilds a registry from a previously taken [`Self::snapshot`] — e.g. one
    /// [`crate::persistence`] just loaded from disk. Restored records keep their exact original
    /// `id`/`role`/`engine`/`leases`; nothing is re-validated against [`crate::policy::PolicyEngine`]
    /// by this call — a caller reconciling both stores is responsible for dropping any restored
    /// lease id the policy engine no longer honors.
    #[must_use]
    pub fn restore(records: Vec<AgentRecord>) -> Self {
        let mut agents = HashMap::with_capacity(records.len());
        let mut registration_order = VecDeque::with_capacity(records.len());
        for record in records {
            registration_order.push_back(record.id.clone());
            agents.insert(record.id.clone(), record);
        }
        Self {
            agents,
            registration_order,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn agent_id(n: usize) -> AgentId {
        AgentId(format!("{n:064x}"))
    }

    fn binding(provider: &str, model: &str) -> EngineBinding {
        EngineBinding {
            provider: provider.to_owned(),
            model: model.to_owned(),
            params: serde_json::json!({}),
        }
    }

    #[test]
    fn snapshot_then_restore_round_trips_every_field() {
        let mut registry = AgentRegistry::new();
        let id = agent_id(1);
        registry
            .register(id.clone(), "repo assistant".to_owned(), binding("a", "m"))
            .unwrap();
        registry.attach_lease(&id, LeaseId::from_u64(5)).unwrap();

        let snapshot = registry.snapshot();
        let restored = AgentRegistry::restore(snapshot);

        let record = restored.get(&id).expect("restored agent must be found");
        assert_eq!(record.role, "repo assistant");
        assert_eq!(record.engine.model, "m");
        assert_eq!(record.leases, vec![LeaseId::from_u64(5)]);
    }

    #[test]
    fn register_then_get() {
        let mut registry = AgentRegistry::new();
        let id = agent_id(1);
        registry
            .register(
                id.clone(),
                "repo assistant".to_owned(),
                binding("anthropic", "sonnet"),
            )
            .expect("first registration must succeed");
        let record = registry.get(&id).expect("agent must be found");
        assert_eq!(record.role, "repo assistant");
        assert_eq!(record.engine.model, "sonnet");
        assert!(record.leases.is_empty());
    }

    #[test]
    fn double_registration_is_rejected() {
        let mut registry = AgentRegistry::new();
        let id = agent_id(1);
        registry
            .register(id.clone(), "a".to_owned(), binding("p", "m"))
            .expect("first registration must succeed");
        let result = registry.register(id, "b".to_owned(), binding("p", "m"));
        assert_eq!(result, Err(AgentError::AlreadyRegistered));
    }

    #[test]
    fn get_unknown_agent_returns_none() {
        let registry = AgentRegistry::new();
        assert!(registry.get(&agent_id(99)).is_none());
    }

    #[test]
    fn rebind_engine_preserves_identity_and_leases() {
        let mut registry = AgentRegistry::new();
        let id = agent_id(1);
        registry
            .register(
                id.clone(),
                "repo assistant".to_owned(),
                binding("anthropic", "sonnet"),
            )
            .expect("registration must succeed");
        registry
            .attach_lease(&id, LeaseId(0))
            .expect("attach must succeed for a known agent");

        registry
            .rebind_engine(&id, binding("ollama", "llama3"))
            .expect("rebind must succeed for a known agent");

        let record = registry
            .get(&id)
            .expect("agent must still be found under the same id");
        assert_eq!(record.id, id);
        assert_eq!(record.engine.provider, "ollama");
        assert_eq!(record.engine.model, "llama3");
        assert_eq!(record.leases, vec![LeaseId(0)]);
    }

    #[test]
    fn rebind_unknown_agent_fails() {
        let mut registry = AgentRegistry::new();
        let result = registry.rebind_engine(&agent_id(1), binding("p", "m"));
        assert_eq!(result, Err(AgentError::Unknown));
    }

    #[test]
    fn attach_lease_is_idempotent() {
        let mut registry = AgentRegistry::new();
        let id = agent_id(1);
        registry
            .register(id.clone(), "a".to_owned(), binding("p", "m"))
            .expect("registration must succeed");
        registry
            .attach_lease(&id, LeaseId(5))
            .expect("attach must succeed");
        registry
            .attach_lease(&id, LeaseId(5))
            .expect("attach must succeed");
        assert_eq!(
            registry.get(&id).expect("agent found").leases,
            vec![LeaseId(5)]
        );
    }

    #[test]
    fn attach_lease_unknown_agent_fails() {
        let mut registry = AgentRegistry::new();
        let result = registry.attach_lease(&agent_id(1), LeaseId(0));
        assert_eq!(result, Err(AgentError::Unknown));
    }

    #[test]
    fn detach_lease_removes_it_and_is_idempotent() {
        let mut registry = AgentRegistry::new();
        let id = agent_id(1);
        registry
            .register(id.clone(), "a".to_owned(), binding("p", "m"))
            .expect("registration must succeed");
        registry
            .attach_lease(&id, LeaseId(1))
            .expect("attach must succeed");
        registry
            .attach_lease(&id, LeaseId(2))
            .expect("attach must succeed");

        registry
            .detach_lease(&id, LeaseId(1))
            .expect("detach must succeed");
        assert_eq!(
            registry.get(&id).expect("agent found").leases,
            vec![LeaseId(2)]
        );

        // Detaching again, or an id never attached, must not error.
        registry
            .detach_lease(&id, LeaseId(1))
            .expect("re-detach must not error");
        registry
            .detach_lease(&id, LeaseId(999))
            .expect("detach of unattached id must not error");
    }

    #[test]
    fn detach_lease_unknown_agent_fails() {
        let mut registry = AgentRegistry::new();
        let result = registry.detach_lease(&agent_id(1), LeaseId(0));
        assert_eq!(result, Err(AgentError::Unknown));
    }

    #[test]
    fn list_returns_every_registered_agent() {
        let mut registry = AgentRegistry::new();
        registry
            .register(agent_id(1), "a".to_owned(), binding("p", "m"))
            .expect("registration must succeed");
        registry
            .register(agent_id(2), "b".to_owned(), binding("p", "m"))
            .expect("registration must succeed");
        let mut ids: Vec<AgentId> = registry.list().map(|record| record.id.clone()).collect();
        ids.sort();
        assert_eq!(ids, vec![agent_id(1), agent_id(2)]);
    }

    #[test]
    fn register_past_capacity_evicts_oldest_unleased_agent() {
        let mut registry = AgentRegistry::new();
        for i in 0..MAX_REGISTERED_AGENTS {
            registry
                .register(agent_id(i), format!("role-{i}"), binding("p", "m"))
                .expect("register within capacity must succeed");
        }
        assert_eq!(registry.list().count(), MAX_REGISTERED_AGENTS);

        // Registering one more past capacity evicts the oldest unleased agent (agent_id(0)).
        let new_id = agent_id(MAX_REGISTERED_AGENTS);
        registry
            .register(new_id.clone(), "new-role".to_owned(), binding("p", "m"))
            .expect("registering at capacity with unleased agents available must succeed");

        assert_eq!(registry.list().count(), MAX_REGISTERED_AGENTS);
        assert!(
            registry.get(&agent_id(0)).is_none(),
            "oldest unleased agent (agent_id(0)) must be evicted"
        );
        assert!(
            registry.get(&new_id).is_some(),
            "newly registered agent must be present"
        );
    }

    #[test]
    fn register_past_capacity_never_evicts_agent_with_attached_lease() {
        let mut registry = AgentRegistry::new();
        for i in 0..MAX_REGISTERED_AGENTS {
            registry
                .register(agent_id(i), format!("role-{i}"), binding("p", "m"))
                .expect("register within capacity must succeed");
        }

        // Attach a lease to agent_id(0) (the oldest agent).
        registry
            .attach_lease(&agent_id(0), LeaseId(100))
            .expect("attach lease must succeed");

        // Register one more past capacity.
        let new_id = agent_id(MAX_REGISTERED_AGENTS);
        registry
            .register(new_id.clone(), "new-role".to_owned(), binding("p", "m"))
            .expect("registering at capacity with unleased agents available must succeed");

        assert_eq!(registry.list().count(), MAX_REGISTERED_AGENTS);
        assert!(
            registry.get(&agent_id(0)).is_some(),
            "leased agent (agent_id(0)) must NOT be evicted"
        );
        assert!(
            registry.get(&agent_id(1)).is_none(),
            "oldest UNLEASED agent (agent_id(1)) must be evicted instead"
        );
        assert!(registry.get(&new_id).is_some());
    }

    #[test]
    fn register_past_capacity_when_all_agents_have_leases_is_rejected() {
        let mut registry = AgentRegistry::new();
        for i in 0..MAX_REGISTERED_AGENTS {
            let id = agent_id(i);
            registry
                .register(id.clone(), format!("role-{i}"), binding("p", "m"))
                .expect("register within capacity must succeed");
            registry
                .attach_lease(&id, LeaseId::from_u64(i as u64))
                .expect("attach lease must succeed");
        }

        // Every agent 0..MAX_REGISTERED_AGENTS has an attached lease.
        let new_id = agent_id(MAX_REGISTERED_AGENTS);
        let result = registry.register(new_id.clone(), "new-role".to_owned(), binding("p", "m"));
        assert_eq!(result, Err(AgentError::CapacityReached));
        assert_eq!(registry.list().count(), MAX_REGISTERED_AGENTS);
        assert!(registry.get(&new_id).is_none());
    }

    #[test]
    fn detaching_lease_makes_agent_eligible_for_eviction_again() {
        let mut registry = AgentRegistry::new();
        for i in 0..MAX_REGISTERED_AGENTS {
            let id = agent_id(i);
            registry
                .register(id.clone(), format!("role-{i}"), binding("p", "m"))
                .expect("register within capacity must succeed");
        }

        // Attach then detach a lease from agent_id(0)
        registry.attach_lease(&agent_id(0), LeaseId(1)).unwrap();
        registry.detach_lease(&agent_id(0), LeaseId(1)).unwrap();

        // Register a new agent
        let new_id = agent_id(MAX_REGISTERED_AGENTS);
        registry
            .register(new_id, "new-role".to_owned(), binding("p", "m"))
            .expect("registration must succeed");

        assert!(
            registry.get(&agent_id(0)).is_none(),
            "agent_id(0) should be evicted since its lease was detached"
        );
    }
}
