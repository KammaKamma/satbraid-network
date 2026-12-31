//! The policy decision point: issues, evaluates and revokes [`Lease`]s.
//!
//! This is the "highest-risk component" the architecture plan's §30 risk list names first
//! ("capability engine bugs that fail open") — every decision here is **deny-by-default**: an
//! unknown lease id, an expired lease, a revoked lease, or a delegation that would exceed its
//! parent's scope or remaining TTL all resolve to a denial, never a silent allow.
//!
//! Nothing here talks to `crates/risk` or `crates/wallet-policy` — see `lib.rs`'s module docs for
//! why this crate has no dependency on the kernel at all yet.

use std::collections::HashMap;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::capability::{AgentId, Approval, Lease, LeaseId, PrincipalId, ResourceKind, Ttl};

/// Maximum number of [`PendingApproval`] records [`PolicyEngine::pending`] retains at once.
///
/// Unlike [`crate::agent::AgentRegistry`]'s leased/unleased distinction, a pending approval holds
/// no attached resource of its own — it is only a queued request waiting on the owner — so once
/// [`PolicyEngine::request_grant`] is at capacity, the single oldest entry (lowest id, and ids are
/// assigned monotonically by [`PolicyEngine::request_grant`] itself, so lowest id is also oldest)
/// is evicted unconditionally to make room, the same FIFO discipline `satbraid_market::OfferIndex`
/// uses for its own network-fed index. Without this, an untrusted agent calling `request_capability`
/// (this crate's MCP tool) in a loop grows `pending` without bound — a memory-exhaustion DoS on the
/// daemon/MCP process reachable purely from the untrusted side of the owner-approval boundary.
pub const MAX_PENDING_APPROVALS: usize = 1_000;

/// A pending request awaiting owner approval before a [`Lease`] can be issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    /// Unique identifier for this pending request.
    pub id: u64,
    /// The agent requesting the lease.
    pub subject: AgentId,
    /// The resource and scope requested.
    pub resource: ResourceKind,
    /// The approval mode requested.
    pub approval: Approval,
    /// The requested TTL.
    pub ttl: Ttl,
    /// When the request was registered.
    pub requested_at: SystemTime,
}

/// A request to grant a fresh, owner-originated lease (see [`PolicyEngine::grant`]).
#[derive(Debug, Clone)]
pub struct GrantRequest {
    /// The agent the lease would be granted to.
    pub subject: AgentId,
    /// The resource and scope the lease would cover.
    pub resource: ResourceKind,
    /// The approval mode to issue it under.
    pub approval: Approval,
    /// How long it should remain valid.
    pub ttl: Ttl,
}

/// A request to have an existing lease delegate a narrower sub-lease (see
/// [`PolicyEngine::delegate`]).
#[derive(Debug, Clone)]
pub struct DelegateRequest {
    /// The lease doing the delegating.
    pub parent: LeaseId,
    /// The agent the new, narrower lease would be granted to.
    pub subject: AgentId,
    /// The resource and scope the new lease would cover — checked against `parent`'s own scope.
    pub resource: ResourceKind,
    /// The approval mode to issue the new lease under.
    pub approval: Approval,
    /// How long the new lease should remain valid — checked against `parent`'s remaining TTL.
    pub ttl: Ttl,
}

/// The result of [`PolicyEngine::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The lease is valid at the evaluated time: not revoked, not expired.
    Allow,
    /// The lease does not authorize the action, with the reason.
    Deny(DenyReason),
}

/// Why [`PolicyEngine::evaluate`] denied a request. Every variant is deny-by-default, never an
/// inferred allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// No lease with that id was ever issued by this engine.
    Unknown,
    /// [`PolicyEngine::revoke`] or [`PolicyEngine::revoke_all`] already ended this lease.
    Revoked,
    /// The evaluated time is outside the lease's validity window (including before issuance).
    Expired,
}

/// Why [`PolicyEngine::delegate`] refused to issue a sub-lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// The named parent lease does not exist, is revoked, or has expired — a dead or unknown
    /// lease can delegate nothing.
    ParentNotUsable(DenyReason),
    /// The parent lease covers a different [`ResourceKind`] variant than the child requested — a
    /// delegation must narrow within one resource class, never switch to a different one.
    ResourceKindMismatch,
    /// The child's requested scope is not fully contained within the parent's scope (§8 / §19 of
    /// the architecture plan: "a delegated agent must never acquire more authority than the chain
    /// was permitted to grant").
    ScopeExceedsParent,
    /// The child's requested TTL would outlive the parent's remaining validity.
    TtlExceedsParent,
}

/// The policy decision point: an in-process registry of issued leases, in memory by construction
/// ([`Self::new`]) but durably restorable via [`Self::snapshot`]/[`Self::restore`] — see
/// [`crate::persistence`] and [`crate::daemon::Daemon::with_persistence`] for the JSON-file-backed
/// caller that uses them. The architecture plan's §23 local SQLite registry remains the eventual
/// larger design; this is the narrower slice that already closes "a restart loses every lease."
#[derive(Debug, Default)]
pub struct PolicyEngine {
    leases: HashMap<LeaseId, Lease>,
    pending: HashMap<u64, PendingApproval>,
    next_id: u64,
    next_pending_id: u64,
}

impl PolicyEngine {
    /// A fresh engine with no leases issued yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn allocate_id(&mut self) -> LeaseId {
        let id = LeaseId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    /// Registers a grant request awaiting owner approval. Returns a unique numeric pending ID.
    pub fn request_grant(&mut self, request: GrantRequest, requested_at: SystemTime) -> u64 {
        if self.pending.len() >= MAX_PENDING_APPROVALS {
            if let Some(&oldest_id) = self.pending.keys().min() {
                self.pending.remove(&oldest_id);
            }
        }
        let pending_id = self.next_pending_id;
        self.next_pending_id = self.next_pending_id.wrapping_add(1);
        let pending = PendingApproval {
            id: pending_id,
            subject: request.subject,
            resource: request.resource,
            approval: request.approval,
            ttl: request.ttl,
            requested_at,
        };
        self.pending.insert(pending_id, pending);
        pending_id
    }

    /// Returns a list of all currently pending approval requests, sorted by request ID.
    #[must_use]
    pub fn list_pending(&self) -> Vec<PendingApproval> {
        let mut list: Vec<_> = self.pending.values().cloned().collect();
        list.sort_by_key(|p| p.id);
        list
    }

    /// Approves a pending request by ID, issuing a real lease in the engine.
    ///
    /// # Errors
    ///
    /// Returns [`DenyReason::Unknown`] if `pending_id` is not found, or [`DenyReason::Expired`]
    /// if the request's TTL has already elapsed at `approved_at`.
    pub fn approve_pending(
        &mut self,
        pending_id: u64,
        approved_at: SystemTime,
    ) -> Result<LeaseId, DenyReason> {
        let Some(pending) = self.pending.remove(&pending_id) else {
            return Err(DenyReason::Unknown);
        };

        if approved_at.duration_since(pending.requested_at).is_err() {
            return Err(DenyReason::Expired);
        }

        if let Ttl::Expires(dur) = pending.ttl {
            if let Ok(elapsed) = approved_at.duration_since(pending.requested_at) {
                if elapsed > dur {
                    return Err(DenyReason::Expired);
                }
            }
        }

        let grant_req = GrantRequest {
            subject: pending.subject,
            resource: pending.resource,
            approval: pending.approval,
            ttl: pending.ttl,
        };
        Ok(self.grant(grant_req, approved_at))
    }

    /// Denies a pending request by ID, removing it without issuing a lease.
    ///
    /// # Errors
    ///
    /// Returns [`DenyReason::Unknown`] if `pending_id` is not found.
    pub fn deny_pending(&mut self, pending_id: u64) -> Result<(), DenyReason> {
        self.pending
            .remove(&pending_id)
            .map(|_| ())
            .ok_or(DenyReason::Unknown)
    }

    /// Issues a fresh, owner-originated lease. Always succeeds — an owner grant has no parent
    /// scope to be checked against; the owner is the ultimate authority this engine models (the
    /// kernel remains the ultimate authority for anything economic, per this crate's module docs).
    pub fn grant(&mut self, request: GrantRequest, granted_at: SystemTime) -> LeaseId {
        let id = self.allocate_id();
        let lease = Lease {
            id,
            subject: request.subject,
            resource: request.resource,
            approval: request.approval,
            ttl: request.ttl,
            granted_by: PrincipalId::Owner,
            granted_at,
            revoked: false,
        };
        self.leases.insert(id, lease);
        id
    }

    /// Issues a narrower sub-lease delegated from an existing, still-usable lease. Enforces the
    /// delegation ceiling: the child's resource kind and scope must be contained within the
    /// parent's, and the child's TTL must not outlive the parent's remaining validity. This is the
    /// structural enforcement the architecture plan's §8/§19 describe — a bug here is the
    /// "delegation ceiling off-by-one" risk named in §30, so every rejection path has its own test
    /// below.
    ///
    /// # Errors
    ///
    /// See [`PolicyError`]'s variants.
    pub fn delegate(
        &mut self,
        request: DelegateRequest,
        at: SystemTime,
    ) -> Result<LeaseId, PolicyError> {
        if let Decision::Deny(reason) = self.evaluate(request.parent, at) {
            return Err(PolicyError::ParentNotUsable(reason));
        }
        let parent = self
            .leases
            .get(&request.parent)
            .ok_or(PolicyError::ParentNotUsable(DenyReason::Unknown))?;
        if parent.revoked {
            return Err(PolicyError::ParentNotUsable(DenyReason::Revoked));
        }
        if !parent.covers(at) {
            return Err(PolicyError::ParentNotUsable(DenyReason::Expired));
        }

        if !resource_is_subset(&request.resource, &parent.resource) {
            return match same_resource_kind(&request.resource, &parent.resource) {
                true => Err(PolicyError::ScopeExceedsParent),
                false => Err(PolicyError::ResourceKindMismatch),
            };
        }

        match (request.ttl, parent.remaining_at(at)) {
            (Ttl::UntilRevoked, Some(_)) => return Err(PolicyError::TtlExceedsParent),
            (Ttl::Expires(child), Some(remaining)) if child > remaining => {
                return Err(PolicyError::TtlExceedsParent);
            }
            _ => {}
        }

        let id = self.allocate_id();
        let lease = Lease {
            id,
            subject: request.subject,
            resource: request.resource,
            approval: request.approval,
            ttl: request.ttl,
            granted_by: PrincipalId::DelegatingLease(request.parent),
            granted_at: at,
            revoked: false,
        };
        self.leases.insert(id, lease);
        Ok(id)
    }

    /// Whether `lease_id` currently authorizes an action, at time `at`. Deny-by-default: an
    /// unknown id is [`DenyReason::Unknown`], not treated as "not yet checked".
    #[must_use]
    pub fn evaluate(&self, lease_id: LeaseId, at: SystemTime) -> Decision {
        let mut current = lease_id;
        // Iterative and bounded: malformed/missing ancestry never grants authority or recurses.
        for _ in 0..self.leases.len() {
            let Some(lease) = self.leases.get(&current) else {
                return Decision::Deny(DenyReason::Unknown);
            };
            if lease.revoked {
                return Decision::Deny(DenyReason::Revoked);
            }
            if !lease.covers(at) {
                return Decision::Deny(DenyReason::Expired);
            }
            match lease.granted_by {
                PrincipalId::Owner => return Decision::Allow,
                PrincipalId::DelegatingLease(parent) => current = parent,
            }
        }
        Decision::Deny(DenyReason::Unknown)
    }

    /// Whether a known lease belongs to `root`'s delegation tree, including root itself.
    /// This checks ancestry, not validity: revoked/expired descendants still need termination.
    #[must_use]
    pub fn is_within_lease_tree(&self, lease_id: LeaseId, root: LeaseId) -> bool {
        let mut current = lease_id;
        for _ in 0..self.leases.len() {
            let Some(lease) = self.leases.get(&current) else {
                return false;
            };
            if current == root {
                return true;
            }
            match lease.granted_by {
                PrincipalId::Owner => return false,
                PrincipalId::DelegatingLease(parent) => current = parent,
            }
        }
        false
    }

    /// Revokes one lease.
    ///
    /// # Errors
    ///
    /// Returns [`DenyReason::Unknown`] if no lease with `lease_id` exists in this engine, or
    /// [`DenyReason::Revoked`] if `lease_id` was already revoked.
    pub fn revoke(&mut self, lease_id: LeaseId) -> Result<(), DenyReason> {
        let Some(lease) = self.leases.get_mut(&lease_id) else {
            return Err(DenyReason::Unknown);
        };
        if lease.revoked {
            return Err(DenyReason::Revoked);
        }
        lease.revoked = true;
        Ok(())
    }

    /// Revokes every currently-issued lease. The "revoke all active leases" emergency control
    /// (§22 of the architecture plan).
    pub fn revoke_all(&mut self) {
        for lease in self.leases.values_mut() {
            lease.revoked = true;
        }
    }

    /// Looks up a lease by id, for display purposes (e.g. a future UI's lease list). Returns
    /// `None` for an unknown id rather than panicking.
    #[must_use]
    pub fn get(&self, lease_id: LeaseId) -> Option<&Lease> {
        self.leases.get(&lease_id)
    }

    /// A complete, serializable copy of this engine's state, for [`crate::persistence`] to write
    /// to disk. Deliberately a plain data snapshot rather than exposing the internal `HashMap`s —
    /// a caller can inspect or persist it but cannot mutate the engine through it.
    #[must_use]
    pub fn snapshot(&self) -> PolicySnapshot {
        PolicySnapshot {
            leases: self.leases.values().cloned().collect(),
            pending: self.pending.values().cloned().collect(),
            next_lease_id: self.next_id,
            next_pending_id: self.next_pending_id,
        }
    }

    /// Rebuilds an engine from a previously taken [`PolicySnapshot`] — e.g. one
    /// [`crate::persistence`] just loaded from disk. Restored leases and pending requests keep
    /// their exact original ids and `revoked` state; nothing is re-evaluated or re-authorized by
    /// this call itself (an already-expired restored lease still evaluates as expired the next
    /// time [`Self::evaluate`] is called, exactly as if the process had never restarted).
    #[must_use]
    pub fn restore(snapshot: PolicySnapshot) -> Self {
        Self {
            leases: snapshot
                .leases
                .into_iter()
                .map(|lease| (lease.id, lease))
                .collect(),
            pending: snapshot
                .pending
                .into_iter()
                .map(|pending| (pending.id, pending))
                .collect(),
            next_id: snapshot.next_lease_id,
            next_pending_id: snapshot.next_pending_id,
        }
    }
}

/// A complete, serializable snapshot of a [`PolicyEngine`]'s state — see [`PolicyEngine::snapshot`]
/// and [`PolicyEngine::restore`]. Plain data, no behavior: this type does not itself enforce
/// anything, so a caller must go through [`PolicyEngine::restore`] to get back a usable engine.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicySnapshot {
    /// Every lease ever issued by the snapshotted engine, including revoked and expired ones —
    /// deliberately not filtered, since a durable audit trail (`ARCHITECTURE.md` §23) needs the
    /// full history, not just what is currently valid.
    pub leases: Vec<Lease>,
    /// Every pending approval request not yet approved or denied.
    pub pending: Vec<PendingApproval>,
    /// The next lease id the restored engine will allocate — preserved exactly so restored and
    /// freshly-granted leases can never collide.
    pub next_lease_id: u64,
    /// The next pending-approval id the restored engine will allocate.
    pub next_pending_id: u64,
}

fn same_resource_kind(a: &ResourceKind, b: &ResourceKind) -> bool {
    matches!(
        (a, b),
        (ResourceKind::Filesystem(_), ResourceKind::Filesystem(_))
            | (
                ResourceKind::NetworkEgress(_),
                ResourceKind::NetworkEgress(_)
            )
            | (ResourceKind::ShellExecute(_), ResourceKind::ShellExecute(_))
            | (ResourceKind::NostrPublish, ResourceKind::NostrPublish)
    )
}

fn resource_is_subset(child: &ResourceKind, parent: &ResourceKind) -> bool {
    match (child, parent) {
        (ResourceKind::Filesystem(child_scope), ResourceKind::Filesystem(parent_scope)) => {
            child_scope.is_subset_of(parent_scope)
        }
        (ResourceKind::NetworkEgress(child_scope), ResourceKind::NetworkEgress(parent_scope)) => {
            child_scope.is_subset_of(parent_scope)
        }
        (ResourceKind::ShellExecute(child_scope), ResourceKind::ShellExecute(parent_scope)) => {
            child_scope.is_subset_of(parent_scope)
        }
        (ResourceKind::NostrPublish, ResourceKind::NostrPublish) => true,
        _ => false,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use crate::capability::FsScope;
    use std::time::Duration;

    fn agent(n: u8) -> AgentId {
        AgentId(format!("{n:02x}").repeat(32))
    }

    /// An unrestricted `FsScope` for tests that grant a `ShellExecute` lease but aren't testing
    /// `cwd` scoping itself — matches any path, since `""` is a prefix of every string.
    fn unrestricted() -> FsScope {
        FsScope {
            allowed_prefixes: vec![String::new()],
        }
    }

    #[test]
    fn snapshot_then_restore_preserves_leases_pending_and_id_counters() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let lease = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            now,
        );
        let pending_id = engine.request_grant(
            GrantRequest {
                subject: agent(2),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AskOnce,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            now,
        );

        let snapshot = engine.snapshot();
        let restored = PolicyEngine::restore(snapshot);

        assert_eq!(restored.evaluate(lease, now), Decision::Allow);
        assert_eq!(restored.list_pending().len(), 1);
        assert_eq!(restored.list_pending()[0].id, pending_id);

        // Id counters must be preserved so a freshly granted lease/pending id after restore can
        // never collide with one issued before the snapshot was taken.
        let mut restored = restored;
        let new_lease = restored.grant(
            GrantRequest {
                subject: agent(3),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            now,
        );
        assert_ne!(new_lease, lease);
    }

    #[test]
    fn pending_approvals_are_bounded_and_evict_the_oldest() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let request = || GrantRequest {
            subject: agent(1),
            resource: ResourceKind::ShellExecute(unrestricted()),
            approval: Approval::AskOnce,
            ttl: Ttl::Expires(Duration::from_secs(60)),
        };

        let first_id = engine.request_grant(request(), now);
        for _ in 1..MAX_PENDING_APPROVALS {
            engine.request_grant(request(), now);
        }
        assert_eq!(engine.list_pending().len(), MAX_PENDING_APPROVALS);
        assert!(engine.list_pending().iter().any(|p| p.id == first_id));

        // One more request at capacity evicts the single oldest entry rather than growing the
        // registry further or being refused outright.
        let newest_id = engine.request_grant(request(), now);
        assert_eq!(engine.list_pending().len(), MAX_PENDING_APPROVALS);
        assert!(!engine.list_pending().iter().any(|p| p.id == first_id));
        assert!(engine.list_pending().iter().any(|p| p.id == newest_id));
    }

    #[test]
    fn grant_then_evaluate_allows_within_ttl() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let id = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            now,
        );
        assert_eq!(engine.evaluate(id, now), Decision::Allow);
        assert_eq!(
            engine.evaluate(id, now + Duration::from_secs(61)),
            Decision::Deny(DenyReason::Expired)
        );
    }

    #[test]
    fn evaluate_unknown_lease_denies() {
        let engine = PolicyEngine::new();
        assert_eq!(
            engine.evaluate(LeaseId(999), SystemTime::now()),
            Decision::Deny(DenyReason::Unknown)
        );
    }

    #[test]
    fn revoke_is_synchronous_and_idempotent() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let id = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        assert_eq!(engine.revoke(id), Ok(()));
        assert_eq!(
            engine.evaluate(id, now),
            Decision::Deny(DenyReason::Revoked)
        );
        // Revoking an already-revoked lease returns DenyReason::Revoked; unknown returns DenyReason::Unknown.
        assert_eq!(engine.revoke(id), Err(DenyReason::Revoked));
        assert_eq!(engine.revoke(LeaseId(12345)), Err(DenyReason::Unknown));
    }

    #[test]
    fn revoke_all_is_the_emergency_control() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let a = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        let b = engine.grant(
            GrantRequest {
                subject: agent(2),
                resource: ResourceKind::NostrPublish,
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        engine.revoke_all();
        assert_eq!(engine.evaluate(a, now), Decision::Deny(DenyReason::Revoked));
        assert_eq!(engine.evaluate(b, now), Decision::Deny(DenyReason::Revoked));
    }

    #[test]
    fn delegate_narrower_scope_succeeds() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let parent = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::Filesystem(FsScope {
                    allowed_prefixes: vec!["/repo".to_owned()],
                }),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(3600)),
            },
            now,
        );
        let child = engine
            .delegate(
                DelegateRequest {
                    parent,
                    subject: agent(2),
                    resource: ResourceKind::Filesystem(FsScope {
                        allowed_prefixes: vec!["/repo/src".to_owned()],
                    }),
                    approval: Approval::AllowedUnderPolicy,
                    ttl: Ttl::Expires(Duration::from_secs(1800)),
                },
                now,
            )
            .expect("narrower fs scope and shorter ttl must be allowed");
        assert_eq!(engine.evaluate(child, now), Decision::Allow);
    }

    #[test]
    fn delegate_rejects_scope_escape() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let parent = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::Filesystem(FsScope {
                    allowed_prefixes: vec!["/repo".to_owned()],
                }),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        let result = engine.delegate(
            DelegateRequest {
                parent,
                subject: agent(2),
                resource: ResourceKind::Filesystem(FsScope {
                    allowed_prefixes: vec!["/etc".to_owned()],
                }),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        assert_eq!(result, Err(PolicyError::ScopeExceedsParent));
    }

    #[test]
    fn delegate_rejects_ttl_outliving_parent() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let parent = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            now,
        );
        let result = engine.delegate(
            DelegateRequest {
                parent,
                subject: agent(2),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(120)),
            },
            now,
        );
        assert_eq!(result, Err(PolicyError::TtlExceedsParent));
    }

    #[test]
    fn delegate_rejects_resource_kind_switch() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let parent = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        let result = engine.delegate(
            DelegateRequest {
                parent,
                subject: agent(2),
                resource: ResourceKind::NostrPublish,
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        assert_eq!(result, Err(PolicyError::ResourceKindMismatch));
    }

    #[test]
    fn delegate_from_revoked_parent_fails() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let parent = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        let _ = engine.revoke(parent);
        let result = engine.delegate(
            DelegateRequest {
                parent,
                subject: agent(2),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        assert_eq!(
            result,
            Err(PolicyError::ParentNotUsable(DenyReason::Revoked))
        );
    }

    #[test]
    fn delegate_from_expired_parent_fails() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let parent = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(10)),
            },
            now,
        );
        let later = now + Duration::from_secs(11);
        let result = engine.delegate(
            DelegateRequest {
                parent,
                subject: agent(2),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(1)),
            },
            later,
        );
        assert_eq!(
            result,
            Err(PolicyError::ParentNotUsable(DenyReason::Expired))
        );
    }

    #[test]
    fn delegate_from_unknown_parent_fails() {
        let mut engine = PolicyEngine::new();
        let result = engine.delegate(
            DelegateRequest {
                parent: LeaseId(42),
                subject: agent(2),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            SystemTime::now(),
        );
        assert_eq!(
            result,
            Err(PolicyError::ParentNotUsable(DenyReason::Unknown))
        );
    }

    #[test]
    fn double_delegation_cannot_widen_scope_back_out() {
        // A -> B (narrower) -> C attempting to widen back toward A's original scope must still
        // fail, because C's parent is B, not A — this is the "recursive ceiling" the architecture
        // plan's §19 requires: each hop narrows relative to its own immediate parent.
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();
        let a = engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::Filesystem(FsScope {
                    allowed_prefixes: vec!["/repo".to_owned()],
                }),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        let b = engine
            .delegate(
                DelegateRequest {
                    parent: a,
                    subject: agent(2),
                    resource: ResourceKind::Filesystem(FsScope {
                        allowed_prefixes: vec!["/repo/src".to_owned()],
                    }),
                    approval: Approval::AllowedUnderPolicy,
                    ttl: Ttl::UntilRevoked,
                },
                now,
            )
            .expect("A -> B narrows correctly");
        let attempt_widen = engine.delegate(
            DelegateRequest {
                parent: b,
                subject: agent(3),
                resource: ResourceKind::Filesystem(FsScope {
                    allowed_prefixes: vec!["/repo".to_owned()],
                }),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::UntilRevoked,
            },
            now,
        );
        assert_eq!(attempt_widen, Err(PolicyError::ScopeExceedsParent));
    }

    #[test]
    fn pending_approval_flow_request_approve_deny() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();

        let req1 = GrantRequest {
            subject: agent(1),
            resource: ResourceKind::ShellExecute(unrestricted()),
            approval: Approval::AskOnce,
            ttl: Ttl::Expires(Duration::from_secs(300)),
        };
        let req2 = GrantRequest {
            subject: agent(2),
            resource: ResourceKind::NostrPublish,
            approval: Approval::AskOnce,
            ttl: Ttl::Expires(Duration::from_secs(300)),
        };

        let pending_1 = engine.request_grant(req1, now);
        let pending_2 = engine.request_grant(req2, now);

        let list = engine.list_pending();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, pending_1);
        assert_eq!(list[1].id, pending_2);

        // Approving pending_1 creates a valid lease
        let lease_id = engine
            .approve_pending(pending_1, now)
            .expect("approval succeeds");
        assert_eq!(engine.evaluate(lease_id, now), Decision::Allow);

        // Denying pending_2 removes it
        engine.deny_pending(pending_2).expect("deny succeeds");

        assert_eq!(engine.list_pending().len(), 0);
    }

    #[test]
    fn pending_approval_expired_request_cannot_be_approved() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();

        let req = GrantRequest {
            subject: agent(1),
            resource: ResourceKind::ShellExecute(unrestricted()),
            approval: Approval::AskOnce,
            ttl: Ttl::Expires(Duration::from_secs(10)),
        };

        let pending_id = engine.request_grant(req, now);

        let later = now + Duration::from_secs(11);
        assert_eq!(
            engine.approve_pending(pending_id, later),
            Err(DenyReason::Expired)
        );
        assert_eq!(engine.list_pending().len(), 0);
    }

    #[test]
    fn pending_approval_unknown_id_fails() {
        let mut engine = PolicyEngine::new();
        let now = SystemTime::now();

        assert_eq!(engine.approve_pending(999, now), Err(DenyReason::Unknown));
        assert_eq!(engine.deny_pending(999), Err(DenyReason::Unknown));
    }

    fn root_lease(engine: &mut PolicyEngine, now: SystemTime, ttl: Ttl) -> LeaseId {
        engine.grant(
            GrantRequest {
                subject: agent(1),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl,
            },
            now,
        )
    }

    fn child_request(parent: LeaseId, ttl: Ttl) -> DelegateRequest {
        DelegateRequest {
            parent,
            subject: agent(2),
            resource: ResourceKind::ShellExecute(unrestricted()),
            approval: Approval::AllowedUnderPolicy,
            ttl,
        }
    }

    #[test]
    fn finite_parent_cannot_delegate_an_indefinite_child() {
        let mut engine = PolicyEngine::new();
        let at = SystemTime::now();
        let parent = root_lease(&mut engine, at, Ttl::Expires(Duration::from_secs(60)));
        assert_eq!(
            engine.delegate(child_request(parent, Ttl::UntilRevoked), at),
            Err(PolicyError::TtlExceedsParent)
        );
        assert!(engine
            .delegate(
                child_request(parent, Ttl::Expires(Duration::from_secs(60))),
                at
            )
            .is_ok());
    }

    #[test]
    fn parent_revocation_invalidates_descendants_and_further_delegation() {
        let mut engine = PolicyEngine::new();
        let at = SystemTime::now();
        let root = root_lease(&mut engine, at, Ttl::UntilRevoked);
        let child = engine
            .delegate(child_request(root, Ttl::UntilRevoked), at)
            .unwrap();
        let grandchild = engine
            .delegate(child_request(child, Ttl::UntilRevoked), at)
            .unwrap();
        let sibling_root = root_lease(&mut engine, at, Ttl::UntilRevoked);
        engine.revoke(root).unwrap();
        for id in [root, child, grandchild] {
            assert_eq!(engine.evaluate(id, at), Decision::Deny(DenyReason::Revoked));
            assert_eq!(
                engine.delegate(child_request(id, Ttl::UntilRevoked), at),
                Err(PolicyError::ParentNotUsable(DenyReason::Revoked))
            );
        }
        assert_eq!(engine.evaluate(sibling_root, at), Decision::Allow);
        assert!(engine.is_within_lease_tree(grandchild, root));
        assert!(!engine.is_within_lease_tree(sibling_root, root));
    }

    #[test]
    fn revoking_a_branch_keeps_parent_and_siblings_usable() {
        let mut engine = PolicyEngine::new();
        let at = SystemTime::now();
        let root = root_lease(&mut engine, at, Ttl::UntilRevoked);
        let child = engine
            .delegate(child_request(root, Ttl::UntilRevoked), at)
            .unwrap();
        let sibling = engine
            .delegate(child_request(root, Ttl::UntilRevoked), at)
            .unwrap();
        engine.revoke(child).unwrap();
        assert_eq!(engine.evaluate(root, at), Decision::Allow);
        assert_eq!(engine.evaluate(sibling, at), Decision::Allow);
        assert_eq!(
            engine.evaluate(child, at),
            Decision::Deny(DenyReason::Revoked)
        );
    }

    #[test]
    fn expired_ancestor_invalidates_even_a_legacy_indefinite_child() {
        let mut engine = PolicyEngine::new();
        let at = SystemTime::now();
        let root = root_lease(&mut engine, at, Ttl::Expires(Duration::from_secs(1)));
        let child = engine
            .delegate(
                child_request(root, Ttl::Expires(Duration::from_secs(1))),
                at,
            )
            .unwrap();
        // Simulates an in-memory record produced by the old lifetime-widening bug.
        engine.leases.get_mut(&child).unwrap().ttl = Ttl::UntilRevoked;
        assert_eq!(
            engine.evaluate(child, at + Duration::from_secs(2)),
            Decision::Deny(DenyReason::Expired)
        );
    }

    #[test]
    fn malformed_ancestry_fails_closed_without_recursion() {
        let mut engine = PolicyEngine::new();
        let at = SystemTime::now();
        let root = root_lease(&mut engine, at, Ttl::UntilRevoked);
        engine.leases.get_mut(&root).unwrap().granted_by = PrincipalId::DelegatingLease(root);
        assert_eq!(
            engine.evaluate(root, at),
            Decision::Deny(DenyReason::Unknown)
        );
        assert!(!engine.is_within_lease_tree(root, LeaseId(999)));
        engine.leases.get_mut(&root).unwrap().granted_by =
            PrincipalId::DelegatingLease(LeaseId(999));
        assert_eq!(
            engine.evaluate(root, at),
            Decision::Deny(DenyReason::Unknown)
        );
    }

    #[test]
    fn pre_grant_and_pre_request_times_do_not_create_authority() {
        let mut engine = PolicyEngine::new();
        let at = SystemTime::now();
        let before = at - Duration::from_secs(1);
        for ttl in [Ttl::UntilRevoked, Ttl::Expires(Duration::from_secs(60))] {
            let root = root_lease(&mut engine, at, ttl);
            assert_eq!(
                engine.evaluate(root, before),
                Decision::Deny(DenyReason::Expired)
            );
            assert_eq!(
                engine.delegate(child_request(root, ttl), before),
                Err(PolicyError::ParentNotUsable(DenyReason::Expired))
            );
            let pending = engine.request_grant(
                GrantRequest {
                    subject: agent(1),
                    resource: ResourceKind::ShellExecute(unrestricted()),
                    approval: Approval::AskOnce,
                    ttl,
                },
                at,
            );
            assert_eq!(
                engine.approve_pending(pending, before),
                Err(DenyReason::Expired)
            );
        }
    }
}
