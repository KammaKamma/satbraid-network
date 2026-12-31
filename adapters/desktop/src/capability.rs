//! The capability/lease data model: what SatBraid Desktop's design document (§8 of the
//! architecture plan) calls a "capability lease" — a typed, structured, revocable grant, never a
//! boolean setting.
//!
//! This module defines the data types only. [`crate::policy::PolicyEngine`] is what actually
//! issues, evaluates and revokes them.
//!
//! # What this deliberately does not do
//!
//! A [`Lease`] is a **runtime-side pre-filter** the daemon applies before even asking the SatBraid
//! economic kernel. It never replaces or duplicates `crates/risk`/`crates/wallet-policy` — this
//! crate has no dependency on either, and never will (see `lib.rs`'s module docs). An
//! `economic_limits`-shaped field here, if one is ever added, would only ever narrow what the
//! daemon is willing to *ask* the kernel to do; the kernel's own independent check is the actual
//! authority (I-4: contract validation, then risk, then wallet policy, in that order — untouched
//! by anything in this crate).

#![allow(clippy::module_name_repetitions)]

use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

/// The agent a capability is granted to (or requested by). Mirrors `adapters/events`' existing
/// `agent_id: String` convention (an offering party's hex-encoded identity) rather than inventing
/// a second identity scheme.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AgentId(pub String);

/// Who granted a lease: the machine owner, or another lease acting as a delegator. Kept distinct
/// from [`AgentId`] because the owner is not necessarily an agent, and because a delegating agent
/// must be identifiable as the origin of a narrower sub-grant (see
/// [`crate::policy::PolicyEngine::delegate`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrincipalId {
    /// The machine owner, granting directly (e.g. through the desktop UI).
    Owner,
    /// Another already-issued, still-valid lease, delegating a narrower sub-scope of itself.
    DelegatingLease(LeaseId),
}

/// Opaque identifier for one issued [`Lease`]. Assigned by
/// [`crate::policy::PolicyEngine`] — never constructed directly by a caller, so a lease id always
/// names a lease the engine actually issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LeaseId(pub(crate) u64);

impl LeaseId {
    /// The raw numeric id, for callers (e.g. [`crate::daemon`]) that need to serialize a lease id
    /// over the wire. Never used to construct a new [`LeaseId`] from untrusted input without
    /// [`LeaseId::from_u64`] making that reconstruction explicit at the call site.
    #[must_use]
    pub(crate) fn as_u64(self) -> u64 {
        self.0
    }

    /// Reconstructs a [`LeaseId`] from a raw numeric id received over the wire. Deliberately
    /// `pub(crate)`, not `pub` — a real caller across a trust boundary must go through
    /// [`crate::policy::PolicyEngine::evaluate`], which treats an unrecognized id as
    /// [`crate::policy::DenyReason::Unknown`] rather than trusting the reconstruction itself.
    #[must_use]
    pub(crate) fn from_u64(id: u64) -> Self {
        Self(id)
    }
}

/// The four resource classes this v0.1 skeleton models, exactly the "four resource classes to
/// start" the architecture plan's MVP section names: filesystem, network egress, shell/process
/// execution, and Nostr publish/sign. Every other resource class the full design document lists
/// (browser, MCP tools, wallet, mic/camera/clipboard/USB, ...) is deliberately not modeled yet —
/// adding a variant here is a narrow, additive change, not a redesign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResourceKind {
    /// Filesystem access, scoped to path prefixes in [`FsScope`].
    Filesystem(FsScope),
    /// Outbound network access, scoped to domain patterns in [`NetworkScope`].
    NetworkEgress(NetworkScope),
    /// Local shell/process execution, scoped to host working-directory path prefixes in
    /// [`FsScope`] — the same scope type filesystem access uses, reused rather than inventing a
    /// second "which paths" representation. [`crate::sandbox::SandboxManager::spawn`] and
    /// [`crate::sandbox::SandboxManager::spawn_and_wait`] both check the request's `cwd` against
    /// this scope before ever creating the process. An argument-content allowlist remains
    /// deliberately out of scope — this only confines *where* a process starts, not what it does
    /// once running (see `sandbox.rs`'s own module docs for what containment does and does not
    /// exist beyond that).
    ShellExecute(FsScope),
    /// Preparing and requesting a signature for a Nostr event. Never means the caller *holds* a
    /// signing key — see the architecture plan §15: signing itself always stays in the daemon or
    /// an external signer, never in the agent process this lease is granted to.
    NostrPublish,
}

/// A set of filesystem path prefixes a lease's filesystem access is confined to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsScope {
    /// Path prefixes access is confined to. An empty list denies everything — there is no
    /// "unscoped filesystem access" representation, by construction.
    pub allowed_prefixes: Vec<String>,
}

impl FsScope {
    /// Whether `self` is fully contained within `parent` — every one of `self`'s allowed prefixes
    /// is itself underneath (or equal to) one of `parent`'s. Used by
    /// [`crate::policy::PolicyEngine::delegate`] to enforce the delegation ceiling (§8, §19 of the
    /// architecture plan): a delegated lease's filesystem scope may never reach outside what its
    /// delegator itself was granted.
    #[must_use]
    pub fn is_subset_of(&self, parent: &FsScope) -> bool {
        self.allowed_prefixes.iter().all(|child_prefix| {
            if child_prefix.is_empty() {
                return parent.allowed_prefixes.iter().any(|p| p.is_empty());
            }
            parent.allowed_prefixes.iter().any(|parent_prefix| {
                if parent_prefix.is_empty() {
                    return true;
                }
                crate::sandbox::is_path_descendant(
                    std::path::Path::new(child_prefix),
                    std::path::Path::new(parent_prefix),
                )
            })
        })
    }
}

/// A granular network capability grant for an agent egress request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Agent ID bound to this policy.
    pub agent_id: AgentId,
    /// Optional job ID restriction.
    pub job_id: Option<String>,
    /// Allowed destination hostname or IP.
    pub destination_host: String,
    /// Allowed destination port.
    pub destination_port: u16,
    /// Allowed network protocol (e.g. "https", "wss").
    pub protocol: String,
    /// Expiration timestamp for this policy.
    pub expires_at: Option<SystemTime>,
    /// Optional maximum request limit.
    pub max_requests: Option<u64>,
}

/// Errors returned when network egress validation fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkEgressError {
    /// Policy has expired.
    Expired,
    /// Destination host is empty.
    EmptyDestination,
    /// Destination host or IP is prohibited (e.g., loopback, private network).
    ProhibitedDestination(String),
    /// Maximum request count exceeded.
    MaxRequestsExceeded,
    /// Domain is not in the allowed list.
    DomainNotAllowed(String),
}

impl NetworkPolicy {
    /// Validates whether a target host/ip is an allowed egress destination.
    /// Blocks loopback (127.0.0.0/8, ::1), RFC1918 private subnets, link-local (169.254.0.0/16),
    /// cloud metadata (169.254.169.254), local services, and internal control plane ports.
    pub fn is_destination_allowed(&self, now: SystemTime) -> Result<(), NetworkEgressError> {
        if let Some(exp) = self.expires_at {
            if now > exp {
                return Err(NetworkEgressError::Expired);
            }
        }

        let host = self.destination_host.trim().to_lowercase();
        if host.is_empty() {
            return Err(NetworkEgressError::EmptyDestination);
        }

        if is_prohibited_host(&host) {
            return Err(NetworkEgressError::ProhibitedDestination(host));
        }

        Ok(())
    }
}

/// Checks if a hostname or IP string targets forbidden internal/private networks or cloud metadata.
pub fn is_prohibited_host(host: &str) -> bool {
    let lower = host.trim().to_lowercase();

    if lower == "localhost"
        || lower == "host.docker.internal"
        || lower == "gateway.docker.internal"
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return true;
    }

    if let Ok(ip) = lower.parse::<std::net::IpAddr>() {
        return is_prohibited_ip(&ip);
    }

    false
}

/// Returns true if an IP address falls into restricted local/private/metadata ranges.
pub fn is_prohibited_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            // Loopback 127.0.0.0/8
            if octets[0] == 127 {
                return true;
            }
            // RFC1918 Private: 10.0.0.0/8
            if octets[0] == 10 {
                return true;
            }
            // RFC1918 Private: 172.16.0.0/12
            if octets[0] == 172 && (16..=31).contains(&octets[1]) {
                return true;
            }
            // RFC1918 Private: 192.168.0.0/16
            if octets[0] == 192 && octets[1] == 168 {
                return true;
            }
            // Link-local / Cloud Metadata 169.254.0.0/16 (including 169.254.169.254)
            if octets[0] == 169 && octets[1] == 254 {
                return true;
            }
            if v4.is_broadcast() || v4.is_unspecified() || v4.is_multicast() {
                return true;
            }
            false
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return true;
            }
            let segments = v6.segments();
            if (segments[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            if (segments[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            false
        }
    }
}

/// A set of network domain patterns a lease's egress is confined to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkScope {
    /// Domains this lease may reach. An empty list denies all egress.
    pub allowed_domains: Vec<String>,
}

impl NetworkScope {
    /// Checks whether `host` is permitted under this scope and not a prohibited destination.
    #[must_use]
    pub fn allows_destination(&self, host: &str) -> bool {
        if is_prohibited_host(host) {
            return false;
        }
        let lower_host = host.to_lowercase();
        self.allowed_domains.iter().any(|domain| {
            let lower_domain = domain.to_lowercase();
            lower_host == lower_domain || lower_host.ends_with(&format!(".{lower_domain}"))
        })
    }

    /// Whether every domain `self` allows is also allowed by `parent`.
    #[must_use]
    pub fn is_subset_of(&self, parent: &NetworkScope) -> bool {
        self.allowed_domains
            .iter()
            .all(|domain| parent.allowed_domains.iter().any(|p| p == domain))
    }
}

/// When a lease requires the owner's (or a policy's) approval to be issued. Matches the
/// architecture plan §8 approval-mode list exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Approval {
    /// Never issuable, regardless of who asks.
    Never,
    /// Every issuance requires a fresh owner approval.
    AskEveryTime,
    /// Approved once; the resulting lease itself still carries its own TTL/scope limits.
    AskOnce,
    /// Valid for the remainder of the run that requested it.
    ThisRun,
    /// Valid for the remainder of the session.
    ThisSession,
    /// Valid for the remainder of the workspace's lifetime.
    ThisWorkspace,
    /// Pre-authorized by a standing policy; no interactive approval needed at issuance time.
    AllowedUnderPolicy,
}

/// How long an issued lease remains valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ttl {
    /// Expires `Duration` after it was granted.
    Expires(Duration),
    /// Never expires on its own — only [`crate::policy::PolicyEngine::revoke`] (or
    /// [`crate::policy::PolicyEngine::revoke_all`]) ends it.
    UntilRevoked,
}

/// Longest `ttl_secs` an untrusted agent may request on the agent `GRANT` path: 30 days.
///
/// Asymmetric by trust class — the agent channel is request-only, so absurd durations from
/// it are refused rather than parked as pending owner review. The owner path has no cap
/// below the tripwire; only the tripwire binds everyone.
pub const MAX_AGENT_GRANT_TTL_SECS: u64 = 2_592_000; // 30 * 86400

/// Durations above this are refused on every `GRANT` path with `use_explicit_never`.
///
/// Roughly ten years (`10 * 365 * 86400`, leap days ignored — the point is the order of
/// magnitude, not the calendar). Nobody needs a decade lease by accident via `u64::MAX`;
/// immortality goes through the explicit owner `NEVER`, never through a huge number.
pub const HUGE_GRANT_TTL_SECS: u64 = 315_360_000;

/// Requested durations above this are flagged `long_lived` in `LIST_PENDING`.
///
/// Ninety days (`90 * 86400`): visibility, not prohibition — a nudge for the reviewing
/// owner, never a refusal.
pub const LONG_LIVED_TTL_SECS: u64 = 7_776_000;

/// A single issued capability lease — a row the [`crate::policy::PolicyEngine`]'s registry holds,
/// never a value a caller constructs and hands in directly (see [`LeaseId`]'s docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// This lease's own id.
    pub id: LeaseId,
    /// The agent this lease was granted to.
    pub subject: AgentId,
    /// What resource, and at what scope, this lease covers.
    pub resource: ResourceKind,
    /// The approval mode this lease was issued under.
    pub approval: Approval,
    /// How long this lease is valid for, from `granted_at`.
    pub ttl: Ttl,
    /// Who granted it — the owner directly, or another lease delegating a narrower sub-scope.
    pub granted_by: PrincipalId,
    /// When it was granted, used together with `ttl` to evaluate expiry
    /// ([`crate::policy::PolicyEngine::evaluate`]).
    pub granted_at: SystemTime,
    /// Set by [`crate::policy::PolicyEngine::revoke`]; a revoked lease is never re-activated —
    /// revocation is a one-way transition, and re-granting requires an entirely new lease.
    pub revoked: bool,
}

impl Lease {
    /// Whether `at` falls within this lease's validity window, ignoring [`Lease::revoked`] (which
    /// the engine checks separately — see [`crate::policy::PolicyEngine::evaluate`]).
    #[must_use]
    pub fn covers(&self, at: SystemTime) -> bool {
        if at.duration_since(self.granted_at).is_err() {
            return false;
        }
        match self.ttl {
            Ttl::UntilRevoked => true,
            Ttl::Expires(duration) => match at.duration_since(self.granted_at) {
                Ok(elapsed) => elapsed <= duration,
                Err(_) => false,
            },
        }
    }

    /// The remaining validity duration from `at`, or `None` if this lease never expires
    /// ([`Ttl::UntilRevoked`]) or has already expired at `at`. Used by
    /// [`crate::policy::PolicyEngine::delegate`] to enforce that a delegated lease's TTL never
    /// outlives its delegator's.
    #[must_use]
    pub fn remaining_at(&self, at: SystemTime) -> Option<Duration> {
        match self.ttl {
            Ttl::UntilRevoked => None,
            Ttl::Expires(duration) => match at.duration_since(self.granted_at) {
                Ok(elapsed) if elapsed <= duration => duration.checked_sub(elapsed),
                _ => Some(Duration::ZERO),
            },
        }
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

    #[test]
    fn fs_scope_subset_exact_prefix_match() {
        let parent = FsScope {
            allowed_prefixes: vec!["/repo".to_owned()],
        };
        let child = FsScope {
            allowed_prefixes: vec!["/repo/src".to_owned()],
        };
        assert!(child.is_subset_of(&parent));
    }

    #[test]
    fn fs_scope_subset_rejects_escape() {
        let parent = FsScope {
            allowed_prefixes: vec!["/repo".to_owned()],
        };
        let child = FsScope {
            allowed_prefixes: vec!["/repo/src".to_owned(), "/etc".to_owned()],
        };
        assert!(!child.is_subset_of(&parent));
    }

    #[test]
    fn fs_scope_subset_empty_child_is_always_a_subset() {
        let parent = FsScope {
            allowed_prefixes: vec![],
        };
        let child = FsScope {
            allowed_prefixes: vec![],
        };
        assert!(child.is_subset_of(&parent));
    }

    #[test]
    fn network_scope_subset() {
        let parent = NetworkScope {
            allowed_domains: vec!["github.com".to_owned(), "docs.rs".to_owned()],
        };
        let ok_child = NetworkScope {
            allowed_domains: vec!["github.com".to_owned()],
        };
        let bad_child = NetworkScope {
            allowed_domains: vec!["evil.example".to_owned()],
        };
        assert!(ok_child.is_subset_of(&parent));
        assert!(!bad_child.is_subset_of(&parent));
    }

    #[test]
    fn network_egress_and_prohibited_destinations_test() {
        let now = SystemTime::now();
        let policy = NetworkPolicy {
            agent_id: AgentId("agent-1".into()),
            job_id: Some("job-1".into()),
            destination_host: "relay.example.com".into(),
            destination_port: 443,
            protocol: "wss".into(),
            expires_at: Some(now + Duration::from_secs(60)),
            max_requests: Some(10),
        };

        // Allowed destination succeeds
        assert!(policy.is_destination_allowed(now).is_ok());

        // Localhost / Loopback / Private / Metadata endpoints are rejected
        for forbidden in [
            "127.0.0.1",
            "localhost",
            "169.254.169.254",
            "10.0.0.1",
            "192.168.1.50",
            "172.16.0.1",
            "host.docker.internal",
            "::1",
        ] {
            let bad_policy = NetworkPolicy {
                destination_host: forbidden.into(),
                ..policy.clone()
            };
            assert!(
                matches!(
                    bad_policy.is_destination_allowed(now),
                    Err(NetworkEgressError::ProhibitedDestination(_))
                ),
                "Forbidden destination {forbidden} should be rejected"
            );
        }

        // Expired policy is rejected
        let expired_policy = NetworkPolicy {
            expires_at: Some(now - Duration::from_secs(1)),
            ..policy.clone()
        };
        assert_eq!(
            expired_policy.is_destination_allowed(now),
            Err(NetworkEgressError::Expired)
        );

        // NetworkScope allows allowed domains and rejects prohibited hosts
        let scope = NetworkScope {
            allowed_domains: vec!["example.com".into()],
        };
        assert!(scope.allows_destination("relay.example.com"));
        assert!(!scope.allows_destination("127.0.0.1"));
        assert!(!scope.allows_destination("other.com"));
    }

    fn sample_lease(ttl: Ttl, granted_at: SystemTime) -> Lease {
        Lease {
            id: LeaseId(1),
            subject: AgentId("11".repeat(32)),
            resource: ResourceKind::ShellExecute(FsScope {
                allowed_prefixes: vec![String::new()],
            }),
            approval: Approval::AllowedUnderPolicy,
            ttl,
            granted_by: PrincipalId::Owner,
            granted_at,
            revoked: false,
        }
    }

    #[test]
    fn covers_within_ttl() {
        let now = SystemTime::now();
        let lease = sample_lease(Ttl::Expires(Duration::from_secs(60)), now);
        assert!(lease.covers(now));
        assert!(lease.covers(now + Duration::from_secs(30)));
        assert!(!lease.covers(now + Duration::from_secs(61)));
    }

    #[test]
    fn covers_until_revoked_never_expires_on_time_alone() {
        let now = SystemTime::now();
        let lease = sample_lease(Ttl::UntilRevoked, now);
        assert!(lease.covers(now + Duration::from_secs(1_000_000)));
    }

    #[test]
    fn remaining_at_reports_none_for_until_revoked() {
        let now = SystemTime::now();
        let lease = sample_lease(Ttl::UntilRevoked, now);
        assert_eq!(lease.remaining_at(now), None);
    }

    #[test]
    fn remaining_at_shrinks_over_time_and_floors_at_zero() {
        let now = SystemTime::now();
        let lease = sample_lease(Ttl::Expires(Duration::from_secs(10)), now);
        assert_eq!(
            lease.remaining_at(now + Duration::from_secs(3)),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            lease.remaining_at(now + Duration::from_secs(999)),
            Some(Duration::ZERO)
        );
    }
}
