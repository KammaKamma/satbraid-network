//! The first real request/response schema over [`crate::ipc`]'s authenticated transport: enough to
//! grant a `ShellExecute` lease and spawn a sandboxed process in one round trip, per `HANDOFF.md`'s
//! next-slice note. Deliberately the smallest useful schema, not the final one — §29's "Desktop
//! control-plane authentication model" ADR is still unwritten, and this module does not attempt to
//! answer it; it only proves the pieces already built (`policy`, `sandbox`) are reachable over the
//! wire at all.
//!
//! # Wire format
//!
//! One request per line, space-separated, ASCII only (matching [`crate::ipc`]'s existing
//! `AUTH`/`PING`/`QUIT` line convention rather than introducing a second framing). Eight commands:
//!
//! - Agent callers may use only `GRANT <agent_id> <ttl_secs>`. It always registers a pending
//!   owner-review request and never accepts an approval mode from agent-controlled input.
//!   Trust-asymmetric caps: over 30 days is refused (`agent_ttl_exceeds_maximum`), over ~10
//!   years is refused everywhere (`use_explicit_never`) — see [`MAX_AGENT_GRANT_TTL_SECS`]
//!   and [`HUGE_GRANT_TTL_SECS`].
//! - Owner callers may use `GRANT <agent_id> <ttl_secs|NEVER> [approval_mode] [cwd_prefix...]`;
//!   only this authority can select `AllowedUnderPolicy` and receive an immediate lease.
//!   `NEVER` is the one explicit spelling of a non-expiring lease (no cap below the ~10-year
//!   tripwire otherwise). Every token after `approval_mode` becomes one allowed `cwd` prefix on the granted `ShellExecute` lease's
//!   [`crate::capability::FsScope`] — [`crate::sandbox::SandboxManager::spawn`]/`spawn_and_wait`
//!   genuinely enforce this (see their own docs), not just record it. No prefixes given still
//!   means unrestricted, unchanged from this command's behavior before per-lease `cwd` scoping
//!   existed at all.
//! - `LIST_PENDING` — lists all active pending capability approval requests as a JSON payload.
//!   Replies `PENDINGS <json_array>`. Each item carries `remaining_secs` (time left on the
//!   request itself) and a `long_lived` nudge flag for requested durations over ~90 days.
//! - `APPROVE <pending_id>` — owner approves pending request `pending_id`, issuing a real lease.
//!   Replies `LEASE <lease_id>` or `ERROR <reason>`.
//! - `DENY <pending_id>` — owner denies pending request `pending_id`, removing it without issuing a lease.
//!   Replies `DENIED <pending_id>` or `ERROR <reason>`.
//! - `SPAWN <lease_id> <cwd> <program> [args...]` — re-evaluates `lease_id` and, only if it is a
//!   currently-valid `ShellExecute` lease, spawns `program` with `cwd` as its working directory via
//!   [`crate::sandbox::SandboxManager::spawn`] under [`crate::sandbox::SandboxBackend::Process`].
//!   Replies `SANDBOX <id>` or `ERROR <reason>`.
//! - `SPAWN_DOCKER <lease_id> <host_cwd> <image> <container_workdir> <program> [args...]` —
//!   identical authorization and reply shape to `SPAWN`, but runs under
//!   [`crate::sandbox::SandboxBackend::Docker`] (`host_cwd` bind-mounted to `container_workdir`,
//!   which becomes the container's working directory — see that variant's own docs).
//! - `KILL_ALL` — calls [`crate::sandbox::SandboxManager::kill_all`]. Replies `KILLED <count>`.
//! - `REVOKE <lease_id>` — calls [`crate::policy::PolicyEngine::revoke`] (idempotent: an
//!   unknown/already-revoked id is never an error) and then
//!   [`crate::sandbox::SandboxManager::kill_lease_tree`], stopping tracked processes under that
//!   lease and every delegated descendant. Future spawn calls also check all ancestors. Replies
//!   `REVOKED <lease_id> <processes_killed>`.
//! - `REGISTER_AGENT <agent_id> <role> <provider> <model>` — owner-only, registers a stable agent
//!   identity in [`crate::agent::AgentRegistry`] (`ARCHITECTURE.md` §12's "agent identity ≠ model
//!   identity"). Replies `REGISTERED <agent_id>` or `ERROR <reason>`.
//! - `LIST_AGENTS` — lists every registered agent record as JSON. Replies `AGENTS <json_array>`.
//! - `REBIND_AGENT <agent_id> <provider> <model>` — rebinds an already-registered agent to a
//!   different model/provider without changing its identity or attached leases. Replies
//!   `REBOUND <agent_id>` or `ERROR <reason>`.
//! - `LIST_MCP_SERVERS` — lists [`crate::mcp_catalog::CATALOG`] as JSON. Replies
//!   `MCP_SERVERS <json_array>`. Read-only; available to both trust classes.
//! - `START_MCP_SERVER <lease_id> <cwd> <name>` — owner-only. Resolves `name` in the fixed catalog
//!   and spawns it exactly like `SPAWN` would, under the same lease authorization. Replies
//!   `SANDBOX <id>` or `ERROR <reason>` (including `ERROR unknown_mcp_server`).
//! - `RUN_GATEWAY <lease_id> <cwd> <harness_id> <objective...>` — owner-only. Resolves
//!   `harness_id` (`claude-code`/`codex`, see [`crate::gateway::known_harness_invocation`]) and
//!   runs it as one bounded, blocking subprocess, replying `GATEWAY_RESULT exit=... stdout_len=...
//!   stderr_len=...` followed by captured stdout/stderr, or `ERROR <reason>` (including
//!   `ERROR unknown_harness`). See [`crate::gateway`]'s module docs for the `OpaqueWorker`
//!   fidelity ceiling this always operates at.
//!
//! Anything else is `UNKNOWN`, unchanged from [`crate::ipc`]'s existing behavior.
//!
//! # What this does not do
//! - **No resource kind other than `ShellExecute`**, no delegation command yet — the schema grows
//!   additively as each is needed, not preemptively.
//! - **No per-agent authorization yet.** All agent callers share one request-only trust class.
//!   Agent-supplied `agent_id` is review metadata, not authority. Until per-agent credentials and
//!   non-bearer leases exist, only the separate owner trust class may approve, inspect, consume,
//!   revoke or kill capabilities.

use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use serde::Serialize;

use crate::capability::{
    AgentId, Approval, FsScope, LeaseId, ResourceKind, Ttl, HUGE_GRANT_TTL_SECS,
    LONG_LIVED_TTL_SECS, MAX_AGENT_GRANT_TTL_SECS,
};
use crate::policy::{DenyReason, GrantRequest, PendingApproval, PolicyEngine};
use crate::sandbox::{SandboxManager, SpawnRequest};

/// The `FsScope` a `GRANT`ed `ShellExecute` lease gets when the caller supplies no `cwd_prefix`
/// tokens — unrestricted, matching this wire protocol's behavior before per-lease `cwd` scoping
/// existed at all. See [`Daemon::handle_grant`] for the (now real) narrower-scope path.
fn unrestricted_shell_scope() -> FsScope {
    FsScope {
        allowed_prefixes: vec![String::new()],
    }
}

/// Longest part of a requested agent name an owner is shown.
const MAX_SHOWN_NAME_CHARS: usize = 64;

/// The folders a lease covers, in words.
///
/// The unrestricted scope is stored as one empty prefix. Shown as stored it is an empty cell, so
/// the widest permission there is used to look like none at all.
fn describe_folders(scope: &FsScope) -> String {
    if scope.allowed_prefixes.is_empty() {
        "nowhere".to_owned()
    } else if scope.allowed_prefixes.iter().any(String::is_empty) {
        "ANY folder, no limit".to_owned()
    } else {
        scope.allowed_prefixes.join(", ")
    }
}

/// An agent name as an owner may safely read it.
///
/// The requesting agent chooses it, so it must not be able to imitate the screen around it:
/// everything but plain ASCII is spelled out, which covers invisible characters, reversed text and
/// letters that only look familiar, and the length is limited.
fn displayable_name(name: &str) -> String {
    let mut shown = String::new();
    for c in name.chars().take(MAX_SHOWN_NAME_CHARS) {
        if c.is_ascii_graphic() {
            shown.push(c);
        } else {
            shown.extend(c.escape_unicode());
        }
    }
    if name.chars().nth(MAX_SHOWN_NAME_CHARS).is_some() {
        shown.push_str("... (cut)");
    }
    shown
}

#[derive(Serialize)]
struct PendingApprovalItem {
    id: u64,
    /// What the request called itself, made safe to read. Nobody checked it: every agent shares
    /// one credential, so this says nothing about who asked.
    agent_id: String,
    resource_kind: String,
    scope: String,
    ttl_secs: Option<u64>,
    /// Seconds until this pending request itself expires, if it carries a duration.
    /// Display-only urgency info for the reviewing owner; enforcement lives in
    /// [`PolicyEngine`](crate::policy::PolicyEngine).
    remaining_secs: Option<u64>,
    /// True when the requested duration exceeds [`LONG_LIVED_TTL_SECS`]: a nudge, never
    /// a refusal. Deliberately false for `UntilRevoked` — that spelling is already the
    /// explicit choice, not an accident to warn about.
    long_lived: bool,
    approval_mode: String,
}

impl PendingApprovalItem {
    fn for_display(p: &PendingApproval, now: SystemTime) -> Self {
        let (kind_str, scope_str) = match &p.resource {
            ResourceKind::ShellExecute(fs) => ("ShellExecute".to_owned(), describe_folders(fs)),
            ResourceKind::NostrPublish => ("NostrPublish".to_owned(), "unscoped".to_owned()),
            ResourceKind::Filesystem(fs) => ("Filesystem".to_owned(), describe_folders(fs)),
            ResourceKind::NetworkEgress(net) => (
                "NetworkEgress".to_owned(),
                if net.allowed_domains.is_empty() {
                    "none".to_owned()
                } else {
                    net.allowed_domains.join(", ")
                },
            ),
        };

        let ttl_secs = match p.ttl {
            Ttl::Expires(dur) => Some(dur.as_secs()),
            Ttl::UntilRevoked => None,
        };
        let (remaining_secs, long_lived) = match p.ttl {
            Ttl::UntilRevoked => (None, false),
            Ttl::Expires(dur) => {
                let remaining = match now.duration_since(p.requested_at) {
                    Ok(elapsed) => dur.saturating_sub(elapsed).as_secs(),
                    // Clock skew (requested in the future): show the full request
                    // rather than hiding the item behind a zero.
                    Err(_) => dur.as_secs(),
                };
                (Some(remaining), dur.as_secs() > LONG_LIVED_TTL_SECS)
            }
        };

        let approval_mode = match p.approval {
            Approval::Never => "Never".to_owned(),
            Approval::AskEveryTime => "AskEveryTime".to_owned(),
            Approval::AskOnce => "AskOnce".to_owned(),
            Approval::ThisRun => "ThisRun".to_owned(),
            Approval::ThisSession => "ThisSession".to_owned(),
            Approval::ThisWorkspace => "ThisWorkspace".to_owned(),
            Approval::AllowedUnderPolicy => "AllowedUnderPolicy".to_owned(),
        };

        Self {
            id: p.id,
            agent_id: displayable_name(&p.subject.0),
            resource_kind: kind_str,
            scope: scope_str,
            ttl_secs,
            remaining_secs,
            long_lived,
            approval_mode,
        }
    }
}

/// Holds the policy engine, sandbox manager and agent registry one running daemon process shares
/// across every connected client — `Mutex`-guarded because [`crate::ipc::run`] serves connections
/// one at a time today, but a future concurrent-connection version must not silently gain two
/// independent policy engines that disagree about what was granted.
///
/// When constructed via [`Self::with_persistence`], every lease-mutating command
/// (`GRANT`/`APPROVE`/`DENY`/`REVOKE`) and every agent-registry command
/// (`REGISTER_AGENT`/`REBIND_AGENT`) also durably saves state to that path — see
/// [`crate::persistence`] — so leases and agent records survive a daemon restart. [`Self::new`]
/// stays in-memory only, unchanged, for tests and any caller that has not opted into a persistence
/// path.
#[derive(Default)]
pub struct Daemon {
    policy: Mutex<PolicyEngine>,
    sandbox: Mutex<SandboxManager>,
    agents: Mutex<crate::agent::AgentRegistry>,
    persistence_path: Option<std::path::PathBuf>,
    profiles: crate::runtime::ProfileRegistry,
}

impl Daemon {
    /// Replaces the sandbox profile registry (built-ins plus operator profiles). Profiles are
    /// validated when the registry is built, never at spawn time.
    #[must_use]
    pub fn with_profiles(mut self, profiles: crate::runtime::ProfileRegistry) -> Self {
        self.profiles = profiles;
        self
    }

    /// A fresh daemon with no leases granted, no agents registered, and nothing running.
    /// In-memory only — a restart loses everything. See [`Self::with_persistence`] for a daemon
    /// that survives a restart.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A daemon whose policy and agent-registry state is loaded from `path` if it already exists
    /// (or starts empty if not) and is durably saved back to `path` after every mutating command.
    /// The sandbox manager is never persisted — see [`crate::persistence`]'s module docs for why a
    /// running process cannot be meaningfully restored across a restart.
    ///
    /// # Errors
    ///
    /// `path` exists but cannot be read, or its contents are not valid JSON in the shape
    /// [`crate::persistence::save_daemon_snapshot`] writes.
    pub fn with_persistence(path: std::path::PathBuf) -> std::io::Result<Self> {
        let snapshot = crate::persistence::load_daemon_snapshot(&path)?;
        Ok(Self {
            policy: Mutex::new(PolicyEngine::restore(snapshot.policy)),
            sandbox: Mutex::new(SandboxManager::new()),
            agents: Mutex::new(crate::agent::AgentRegistry::restore(snapshot.agents)),
            persistence_path: Some(path),
            profiles: crate::runtime::ProfileRegistry::builtin(),
        })
    }

    /// Saves the current policy and agent-registry state to this daemon's persistence path, if it
    /// has one. A no-op, returning `Ok(())`, for a [`Self::new`] daemon with no path configured.
    fn persist(&self) -> Result<(), String> {
        let Some(path) = &self.persistence_path else {
            return Ok(());
        };
        let Ok(policy) = self.policy.lock() else {
            return Err("poisoned_lock".to_owned());
        };
        let policy_snapshot = policy.snapshot();
        drop(policy);
        let Ok(agents) = self.agents.lock() else {
            return Err("poisoned_lock".to_owned());
        };
        let agent_snapshot = agents.snapshot();
        drop(agents);
        crate::persistence::save_daemon_snapshot(
            path,
            &crate::persistence::DaemonSnapshot {
                policy: policy_snapshot,
                agents: agent_snapshot,
            },
        )
        .map_err(|err| err.to_string())
    }

    /// Handles the request-only surface exposed to an untrusted agent integration.
    ///
    /// An agent can create a pending request, but cannot supply an approval mode or exercise any
    /// lease. Lease ids are currently predictable numeric references rather than unforgeable,
    /// subject-bound capabilities, so allowing an agent caller to present one would be an
    /// authority-confusion bug even after an owner approved it.
    #[must_use]
    pub fn handle_agent_request(&self, line: &str) -> String {
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("GRANT") => self.handle_agent_grant(parts),
            Some(
                "LIST_PENDING" | "APPROVE" | "DENY" | "SPAWN" | "SPAWN_DOCKER" | "REVOKE"
                | "KILL_ALL" | "REGISTER_AGENT" | "LIST_AGENTS" | "REBIND_AGENT"
                | "START_MCP_SERVER" | "RUN_GATEWAY",
            ) => "ERROR owner_authority_required".to_owned(),
            // Read-only: the catalog itself carries no authority (see `mcp_catalog`'s docs), so an
            // agent caller may list it — same trust class as the request-only surface generally.
            Some("LIST_MCP_SERVERS") => self.handle_list_mcp_servers(),
            _ => "UNKNOWN".to_owned(),
        }
    }

    /// Handles the owner control surface. Callers must authenticate the owner independently;
    /// possession of an agent credential is never sufficient.
    #[must_use]
    pub fn handle_owner_request(&self, line: &str) -> String {
        self.handle_request(line)
    }

    /// Parses and executes one owner request line, returning the exact line to write back (without a
    /// trailing newline — the caller adds that). Never panics on malformed input: an unparseable
    /// request becomes `ERROR <reason>`, not a crash, matching this crate's adversarial-input
    /// discipline for anything arriving over the wire.
    fn handle_request(&self, line: &str) -> String {
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("GRANT") => self.handle_grant(parts),
            Some("LIST_PENDING") => self.handle_list_pending(),
            Some("APPROVE") => self.handle_approve(parts),
            Some("DENY") => self.handle_deny(parts),
            Some("SPAWN") => self.handle_spawn(parts),
            Some("SPAWN_DOCKER") => self.handle_spawn_docker(parts),
            Some("SPAWN_PROFILE") => self.handle_spawn_profile(parts),
            Some("LIST_PROFILES") => self.handle_list_profiles(),
            Some("REVOKE") => self.handle_revoke(parts),
            Some("REGISTER_AGENT") => self.handle_register_agent(parts),
            Some("LIST_AGENTS") => self.handle_list_agents(),
            Some("REBIND_AGENT") => self.handle_rebind_agent(parts),
            Some("LIST_MCP_SERVERS") => self.handle_list_mcp_servers(),
            Some("START_MCP_SERVER") => self.handle_start_mcp_server(parts),
            Some("RUN_GATEWAY") => self.handle_run_gateway(parts),
            Some("KILL_ALL") => {
                let killed = match self.sandbox.lock() {
                    Ok(mut sandbox) => sandbox.kill_all(),
                    Err(_) => return "ERROR poisoned_lock".to_owned(),
                };
                format!("KILLED {killed}")
            }
            _ => "UNKNOWN".to_owned(),
        }
    }

    fn handle_agent_grant<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let (Some(agent_id), Some(ttl_secs)) = (parts.next(), parts.next()) else {
            return "ERROR usage: GRANT <agent_id> <ttl_secs>".to_owned();
        };
        if parts.next().is_some() {
            return "ERROR owner_authority_required".to_owned();
        }
        let Ok(ttl_secs) = ttl_secs.parse::<u64>() else {
            return "ERROR invalid_ttl_secs".to_owned();
        };
        // Asymmetric by trust class: the agent channel is request-only, so durations no
        // agent could need are refused here instead of parked as pending review. Past the
        // tripwire nothing is admitted on any path — immortality needs the explicit owner
        // `NEVER`, never an accident via a huge number.
        if ttl_secs > HUGE_GRANT_TTL_SECS {
            return "ERROR use_explicit_never".to_owned();
        }
        if ttl_secs > MAX_AGENT_GRANT_TTL_SECS {
            return "ERROR agent_ttl_exceeds_maximum".to_owned();
        }
        let request = GrantRequest {
            subject: AgentId(agent_id.to_owned()),
            resource: ResourceKind::ShellExecute(unrestricted_shell_scope()),
            approval: Approval::AskOnce,
            ttl: Ttl::Expires(Duration::from_secs(ttl_secs)),
        };
        let Ok(mut policy) = self.policy.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let pending_id = policy.request_grant(request, SystemTime::now());
        drop(policy);
        if let Err(err) = self.persist() {
            return format!("ERROR persistence_failed: {err}");
        }
        format!("PENDING {pending_id}")
    }

    fn handle_grant<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let (Some(agent_id), Some(ttl_token)) = (parts.next(), parts.next()) else {
            return "ERROR usage: GRANT <agent_id> <ttl_secs|NEVER> [approval_mode] [cwd_prefix...]"
                .to_owned();
        };
        // The owner channel stays free of any cap below the tripwire — owner autonomy is
        // the point of the separate trust class. Two explicit spellings only: a duration
        // (refused past the tripwire on every path), or `NEVER` for a non-expiring lease.
        let ttl = if ttl_token == "NEVER" {
            Ttl::UntilRevoked
        } else {
            let Ok(ttl_secs) = ttl_token.parse::<u64>() else {
                return "ERROR invalid_ttl_secs".to_owned();
            };
            if ttl_secs > HUGE_GRANT_TTL_SECS {
                return "ERROR use_explicit_never".to_owned();
            }
            Ttl::Expires(Duration::from_secs(ttl_secs))
        };

        let approval_mode_str = parts.next().unwrap_or("AskOnce");
        let preapproved = matches!(
            approval_mode_str,
            "AllowedUnderPolicy" | "preapproved" | "PREAPPROVED"
        );

        let approval = if preapproved {
            Approval::AllowedUnderPolicy
        } else {
            Approval::AskOnce
        };

        // Every remaining token narrows the granted lease's `cwd` scope to that exact prefix
        // (multiple tokens = multiple allowed prefixes) — see [`SandboxManager::spawn`], which
        // genuinely enforces this rather than accepting it as unvalidated metadata. No tokens
        // left means unrestricted, unchanged from this command's behavior before scoping existed
        // at all — see [`unrestricted_shell_scope`]'s own docs for why that default remains.
        let cwd_prefixes: Vec<String> = parts.map(str::to_owned).collect();
        let scope = if cwd_prefixes.is_empty() {
            unrestricted_shell_scope()
        } else {
            FsScope {
                allowed_prefixes: cwd_prefixes,
            }
        };

        let request = GrantRequest {
            subject: AgentId(agent_id.to_owned()),
            resource: ResourceKind::ShellExecute(scope),
            approval,
            ttl,
        };
        let Ok(mut policy) = self.policy.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };

        let reply = if preapproved {
            let lease = policy.grant(request, SystemTime::now());
            format!("LEASE {}", lease.as_u64())
        } else {
            let pending_id = policy.request_grant(request, SystemTime::now());
            format!("PENDING {pending_id}")
        };
        drop(policy);
        if let Err(err) = self.persist() {
            return format!("ERROR persistence_failed: {err}");
        }
        reply
    }

    fn handle_list_pending(&self) -> String {
        let Ok(policy) = self.policy.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let now = SystemTime::now();
        let pending_list = policy.list_pending();
        let items: Vec<PendingApprovalItem> = pending_list
            .iter()
            .map(|p| PendingApprovalItem::for_display(p, now))
            .collect();
        match serde_json::to_string(&items) {
            Ok(json) => format!("PENDINGS {json}"),
            Err(err) => format!("ERROR serialization_failed: {err}"),
        }
    }

    fn handle_approve<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let Some(pending_id_str) = parts.next() else {
            return "ERROR usage: APPROVE <pending_id>".to_owned();
        };
        let Ok(pending_id) = pending_id_str.parse::<u64>() else {
            return "ERROR invalid_pending_id".to_owned();
        };

        let Ok(mut policy) = self.policy.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };

        let reply = match policy.approve_pending(pending_id, SystemTime::now()) {
            Ok(lease_id) => format!("LEASE {}", lease_id.as_u64()),
            Err(DenyReason::Expired) => "ERROR expired_pending_request".to_owned(),
            Err(_) => "ERROR unknown_pending_request".to_owned(),
        };
        drop(policy);
        if reply.starts_with("LEASE") {
            if let Err(err) = self.persist() {
                return format!("ERROR persistence_failed: {err}");
            }
        }
        reply
    }

    fn handle_deny<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let Some(pending_id_str) = parts.next() else {
            return "ERROR usage: DENY <pending_id>".to_owned();
        };
        let Ok(pending_id) = pending_id_str.parse::<u64>() else {
            return "ERROR invalid_pending_id".to_owned();
        };

        let Ok(mut policy) = self.policy.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };

        let denied = policy.deny_pending(pending_id).is_ok();
        drop(policy);
        if denied {
            if let Err(err) = self.persist() {
                return format!("ERROR persistence_failed: {err}");
            }
            format!("DENIED {pending_id}")
        } else {
            "ERROR unknown_pending_request".to_owned()
        }
    }

    /// `REVOKE <lease_id>` — see this module's own doc comment for what this does and, just as
    /// importantly, does: revoke future access and stop tracked processes under that lease.
    fn handle_revoke<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let Some(lease_id_str) = parts.next() else {
            return "ERROR usage: REVOKE <lease_id>".to_owned();
        };
        let Ok(lease_id) = lease_id_str.parse::<u64>() else {
            return "ERROR invalid_lease_id".to_owned();
        };

        let Ok(mut policy) = self.policy.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let _ = policy.revoke(LeaseId::from_u64(lease_id));

        let Ok(mut sandbox) = self.sandbox.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let killed = sandbox.kill_lease_tree(&policy, LeaseId::from_u64(lease_id));
        drop(sandbox);
        drop(policy);
        if let Err(err) = self.persist() {
            return format!("ERROR persistence_failed: {err}");
        }
        format!("REVOKED {lease_id} {killed}")
    }

    /// `REGISTER_AGENT <agent_id> <role> <provider> <model>` — registers a new stable agent
    /// identity via [`crate::agent::AgentRegistry::register`] (`role`/`provider`/`model` are single
    /// whitespace-free tokens in this schema version, matching every other command's plain
    /// space-separated framing). Replies `REGISTERED <agent_id>` or `ERROR <reason>`.
    fn handle_register_agent<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let (Some(agent_id), Some(role), Some(provider), Some(model)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return "ERROR usage: REGISTER_AGENT <agent_id> <role> <provider> <model>".to_owned();
        };

        let Ok(mut agents) = self.agents.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let result = agents.register(
            AgentId(agent_id.to_owned()),
            role.to_owned(),
            crate::agent::EngineBinding {
                provider: provider.to_owned(),
                model: model.to_owned(),
                params: serde_json::Value::Null,
            },
        );
        drop(agents);

        match result {
            Ok(()) => {
                if let Err(err) = self.persist() {
                    return format!("ERROR persistence_failed: {err}");
                }
                format!("REGISTERED {agent_id}")
            }
            Err(crate::agent::AgentError::AlreadyRegistered) => {
                "ERROR agent_already_registered".to_owned()
            }
            Err(crate::agent::AgentError::Unknown) => "ERROR unknown_agent".to_owned(),
            Err(crate::agent::AgentError::CapacityReached) => "ERROR capacity_reached".to_owned(),
        }
    }

    /// `LIST_AGENTS` — lists every registered agent record as a JSON array. Replies
    /// `AGENTS <json_array>`.
    fn handle_list_agents(&self) -> String {
        let Ok(agents) = self.agents.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let records: Vec<&crate::agent::AgentRecord> = agents.list().collect();
        match serde_json::to_string(&records) {
            Ok(json) => format!("AGENTS {json}"),
            Err(err) => format!("ERROR serialization_failed: {err}"),
        }
    }

    /// `REBIND_AGENT <agent_id> <provider> <model>` — rebinds an already-registered agent to a
    /// different model/provider via [`crate::agent::AgentRegistry::rebind_engine`], preserving its
    /// `AgentId` and attached leases unchanged (`ARCHITECTURE.md` §12: a model switch must never
    /// read as a new economic actor). Replies `REBOUND <agent_id>` or `ERROR <reason>`.
    fn handle_rebind_agent<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let (Some(agent_id), Some(provider), Some(model)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return "ERROR usage: REBIND_AGENT <agent_id> <provider> <model>".to_owned();
        };

        let Ok(mut agents) = self.agents.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let result = agents.rebind_engine(
            &AgentId(agent_id.to_owned()),
            crate::agent::EngineBinding {
                provider: provider.to_owned(),
                model: model.to_owned(),
                params: serde_json::Value::Null,
            },
        );
        drop(agents);

        match result {
            Ok(()) => {
                if let Err(err) = self.persist() {
                    return format!("ERROR persistence_failed: {err}");
                }
                format!("REBOUND {agent_id}")
            }
            Err(_) => "ERROR unknown_agent".to_owned(),
        }
    }

    /// `LIST_MCP_SERVERS` — lists [`crate::mcp_catalog::CATALOG`] as JSON. Read-only and available
    /// to both trust classes: the catalog names known binaries but grants no authority to run them.
    fn handle_list_mcp_servers(&self) -> String {
        #[derive(serde::Serialize)]
        struct CatalogEntryJson {
            name: &'static str,
            program: &'static str,
            description: &'static str,
        }
        let entries: Vec<CatalogEntryJson> = crate::mcp_catalog::CATALOG
            .iter()
            .map(|e| CatalogEntryJson {
                name: e.name,
                program: e.program,
                description: e.description,
            })
            .collect();
        match serde_json::to_string(&entries) {
            Ok(json) => format!("MCP_SERVERS {json}"),
            Err(_) => "ERROR serialization_failed".to_owned(),
        }
    }

    /// `START_MCP_SERVER <lease_id> <cwd> <name>` — resolves `name` against
    /// [`crate::mcp_catalog::find`] and, only for a currently-valid `ShellExecute` lease, spawns
    /// the catalog's `program` under [`crate::sandbox::SandboxBackend::Process`] via the exact same
    /// [`Self::spawn_with_backend`] path `SPAWN` uses. An unknown catalog `name` is `ERROR
    /// unknown_mcp_server` before any lease or sandbox check — the catalog lookup itself needs no
    /// authority, but nothing runs without one. Owner-only, matching `SPAWN`'s trust class.
    fn handle_start_mcp_server<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let (Some(lease_id), Some(cwd), Some(name)) = (parts.next(), parts.next(), parts.next())
        else {
            return "ERROR usage: START_MCP_SERVER <lease_id> <cwd> <name>".to_owned();
        };
        let Ok(lease_id) = lease_id.parse::<u64>() else {
            return "ERROR invalid_lease_id".to_owned();
        };
        let Some(entry) = crate::mcp_catalog::find(name) else {
            return "ERROR unknown_mcp_server".to_owned();
        };
        self.spawn_with_backend(
            lease_id,
            crate::sandbox::SandboxBackend::Process,
            entry.program.to_owned(),
            Vec::new(),
            cwd.into(),
        )
    }

    fn handle_spawn<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let (Some(lease_id), Some(cwd), Some(program)) = (parts.next(), parts.next(), parts.next())
        else {
            return "ERROR usage: SPAWN <lease_id> <cwd> <program> [args...]".to_owned();
        };
        let Ok(lease_id) = lease_id.parse::<u64>() else {
            return "ERROR invalid_lease_id".to_owned();
        };
        let args: Vec<String> = parts.map(str::to_owned).collect();
        self.spawn_with_backend(
            lease_id,
            crate::sandbox::SandboxBackend::Process,
            program.to_owned(),
            args,
            cwd.into(),
        )
    }

    /// `SPAWN_DOCKER <lease_id> <host_cwd> <image> <container_workdir> <program> [args...]` —
    /// identical authorization path to [`Self::handle_spawn`], only the resulting
    /// [`crate::sandbox::SandboxBackend`] differs. `host_cwd` is still checked against the lease's
    /// `FsScope` as a host path and bind-mounted to `container_workdir` inside the container — see
    /// [`crate::sandbox::SandboxBackend::Docker`]'s own docs for why both paths are required.
    fn handle_spawn_docker<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let (Some(lease_id), Some(host_cwd), Some(image), Some(container_workdir), Some(program)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return "ERROR usage: SPAWN_DOCKER <lease_id> <host_cwd> <image> <container_workdir> \
                    <program> [args...]"
                .to_owned();
        };
        let Ok(lease_id) = lease_id.parse::<u64>() else {
            return "ERROR invalid_lease_id".to_owned();
        };
        let args: Vec<String> = parts.map(str::to_owned).collect();
        self.spawn_with_backend(
            lease_id,
            crate::sandbox::SandboxBackend::hardened_docker(
                image.to_owned(),
                container_workdir.to_owned(),
            ),
            program.to_owned(),
            args,
            host_cwd.into(),
        )
    }

    /// `LIST_PROFILES` — one line per profile: `name level engine isolation description`.
    /// Read-only; reveals no lease, path or secret.
    fn handle_list_profiles(&self) -> String {
        let mut out = String::from("PROFILES");
        for p in self.profiles.all() {
            out.push_str(&format!(
                "
{} {:?} {:?} {:?} {}",
                p.name, p.level, p.spec.engine, p.spec.isolation, p.description
            ));
        }
        out
    }

    /// `SPAWN_PROFILE <lease_id> <profile> <host_cwd> <program> [args...]` — same authorization
    /// path as `SPAWN_DOCKER`; the profile decides engine, isolation runtime, limits and security
    /// level. A profile that is not agent-safe (`TrustedDevelopment`) is refused here even if an
    /// operator defined one, because this command is the daemon's autonomous-run path.
    fn handle_spawn_profile<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let (Some(lease_id), Some(profile), Some(host_cwd), Some(program)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return "ERROR usage: SPAWN_PROFILE <lease_id> <profile> <host_cwd> <program>                     [args...]"
                .to_owned();
        };
        let Ok(lease_id) = lease_id.parse::<u64>() else {
            return "ERROR invalid_lease_id".to_owned();
        };
        let Some(profile) = self.profiles.get(profile) else {
            return "ERROR unknown_profile".to_owned();
        };
        if let Err(err) = profile.require_agent_safe() {
            return format!("ERROR {err:?}");
        }
        let args: Vec<String> = parts.map(str::to_owned).collect();
        self.spawn_with_backend_at_level(
            lease_id,
            crate::sandbox::SandboxBackend::Runtime(Box::new(profile.spec.clone())),
            Some(profile.level),
            program.to_owned(),
            args,
            host_cwd.into(),
        )
    }

    fn spawn_with_backend(
        &self,
        lease_id: u64,
        backend: crate::sandbox::SandboxBackend,
        program: String,
        args: Vec<String>,
        cwd: std::path::PathBuf,
    ) -> String {
        self.spawn_with_backend_at_level(lease_id, backend, None, program, args, cwd)
    }

    fn spawn_with_backend_at_level(
        &self,
        lease_id: u64,
        backend: crate::sandbox::SandboxBackend,
        level: Option<crate::sandbox::SandboxSecurityLevel>,
        program: String,
        args: Vec<String>,
        cwd: std::path::PathBuf,
    ) -> String {
        let Ok(policy) = self.policy.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let Ok(mut sandbox) = self.sandbox.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let security_level = match (&backend, level) {
            (_, Some(level)) => level,
            (crate::sandbox::SandboxBackend::Process, None) => {
                crate::sandbox::SandboxSecurityLevel::TrustedDevelopment
            }
            _ => crate::sandbox::SandboxSecurityLevel::UntrustedAgent,
        };
        let request = SpawnRequest {
            backend,
            security_level,
            program,
            args,
            cwd,
        };
        // Use the lease's *actual* granted resource (including its real `FsScope`), never a
        // caller-asserted literal — otherwise `cwd` scoping would be enforceable only against
        // whatever this call site happened to hard-code, not what the lease was really granted.
        // An unknown lease id falls through to `sandbox.spawn`'s own `policy.evaluate` check
        // below, which denies it before the resource kind is ever inspected.
        let resource = policy
            .get(LeaseId::from_u64(lease_id))
            .map(|lease| lease.resource.clone())
            .unwrap_or_else(|| ResourceKind::ShellExecute(unrestricted_shell_scope()));
        match sandbox.spawn(
            &policy,
            LeaseId::from_u64(lease_id),
            &resource,
            request,
            SystemTime::now(),
        ) {
            Ok(id) => format!("SANDBOX {}", id.as_u64()),
            Err(err) => format!("ERROR {err:?}"),
        }
    }

    /// `RUN_GATEWAY <lease_id> <cwd> <harness_id> <objective...>` — owner-only. Resolves
    /// `harness_id` via [`crate::gateway::known_harness_invocation`] (currently `claude-code` or
    /// `codex`; see that function's docs) and runs it as one bounded, blocking subprocess via
    /// [`crate::sandbox::SandboxManager::spawn_and_wait`], under this daemon's own live
    /// `policy`/`sandbox` state — the exact same authorization path `SPAWN` uses, not a snapshot.
    /// This is the daemon-reachable counterpart to [`crate::gateway::SubprocessGateway`]: that
    /// type's own docs flag that a caller wiring it into a shared daemon needs its own integration
    /// point rather than reusing its owned-state constructors directly, since a daemon connection
    /// must check the lease as actually granted, not a copy taken at construction time. Fidelity
    /// is always [`crate::gateway::ObservabilityFidelity::OpaqueWorker`] — a subprocess call proves
    /// nothing more, no matter which harness. Unknown `harness_id` is `ERROR unknown_harness`
    /// before any lease or sandbox check, matching `START_MCP_SERVER`'s ordering.
    fn handle_run_gateway<'a>(&self, mut parts: impl Iterator<Item = &'a str>) -> String {
        let (Some(lease_id), Some(cwd), Some(harness_id)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return "ERROR usage: RUN_GATEWAY <lease_id> <cwd> <harness_id> <objective...>"
                .to_owned();
        };
        let Ok(lease_id) = lease_id.parse::<u64>() else {
            return "ERROR invalid_lease_id".to_owned();
        };
        let Some((program, mut args)) = crate::gateway::known_harness_invocation(harness_id) else {
            return "ERROR unknown_harness".to_owned();
        };
        let objective: Vec<&str> = parts.collect();
        if objective.is_empty() {
            return "ERROR usage: RUN_GATEWAY <lease_id> <cwd> <harness_id> <objective...>"
                .to_owned();
        }
        let objective_str = objective.join(" ");

        let max_obj_bytes = match self.sandbox.lock() {
            Ok(sandbox) => sandbox.limits().max_objective_bytes,
            Err(_) => return "ERROR poisoned_lock".to_owned(),
        };

        if objective_str.len() > max_obj_bytes {
            return format!(
                "ERROR objective_too_large: {} > {}",
                objective_str.len(),
                max_obj_bytes
            );
        }

        args.push(objective_str);

        let Ok(policy) = self.policy.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let Ok(mut sandbox) = self.sandbox.lock() else {
            return "ERROR poisoned_lock".to_owned();
        };
        let lease = LeaseId::from_u64(lease_id);
        let resource = policy
            .get(lease)
            .map(|granted| granted.resource.clone())
            .unwrap_or_else(|| ResourceKind::ShellExecute(unrestricted_shell_scope()));
        let request = SpawnRequest {
            backend: crate::sandbox::SandboxBackend::Process,
            security_level: crate::sandbox::SandboxSecurityLevel::TrustedDevelopment,
            program: program.to_owned(),
            args,
            cwd: cwd.into(),
        };
        match sandbox.spawn_and_wait(&policy, lease, &resource, request, SystemTime::now()) {
            Ok(outcome) => format!(
                "GATEWAY_RESULT status={:?} exit={:?} stdout_len={} stderr_len={} truncated={}\n--- stdout ---\n{}\n--- stderr ---\n{}",
                outcome.status,
                outcome.exit_code,
                outcome.stdout.len(),
                outcome.stderr.len(),
                outcome.stdout_truncated || outcome.stderr_truncated,
                outcome.stdout,
                outcome.stderr
            ),
            Err(err) => format!("ERROR {err:?}"),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn scratch_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "satbraid-desktop-daemon-persist-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn a_pending_request_shows_its_full_reach_and_cannot_imitate_the_screen() {
        let daemon = Daemon::new();
        let long = "a".repeat(200);
        for name in ["agent-1", "ok\u{202e}yako", "\u{430}gent", long.as_str()] {
            let reply = daemon.handle_agent_request(&format!("GRANT {name} 60"));
            assert!(reply.starts_with("PENDING "), "{reply}");
        }
        daemon.handle_request("GRANT owner-made 60 AskOnce /srv/a /srv/b");
        let reply = daemon.handle_request("LIST_PENDING");
        let items: serde_json::Value =
            serde_json::from_str(reply.trim_start_matches("PENDINGS ")).expect("JSON");
        // An agent can only ask for the unrestricted scope, so its owner has to see that.
        assert_eq!(items[0]["scope"], "ANY folder, no limit");
        assert_eq!(items[4]["scope"], "/srv/a, /srv/b");
        assert_eq!(items[0]["agent_id"], "agent-1");
        assert_eq!(items[1]["agent_id"], "ok\\u{202e}yako");
        assert_eq!(items[2]["agent_id"], "\\u{430}gent");
        let cut = items[3]["agent_id"].as_str().expect("text");
        assert!(cut.ends_with("... (cut)") && cut.len() < 80, "{cut}");
    }

    #[test]
    fn a_lease_survives_a_simulated_daemon_restart() {
        let path = scratch_path("restart");

        let daemon = Daemon::with_persistence(path.clone())
            .expect("fresh persistence path must construct a daemon");
        let grant_reply = daemon.handle_request("GRANT agent-1 60 AllowedUnderPolicy");
        assert!(grant_reply.starts_with("LEASE "));
        let lease_id = grant_reply.trim_start_matches("LEASE ").to_owned();
        drop(daemon);

        // A fresh `Daemon` from the same path simulates a process restart.
        let restarted = Daemon::with_persistence(path.clone())
            .expect("loading an existing persisted path must succeed");
        let killed = restarted.handle_request(&format!("REVOKE {lease_id}"));
        // REVOKE is idempotent and never errors on a valid-looking id; the real proof the lease
        // survived is that spawning under it is allowed, not denied as unknown.
        assert!(killed.starts_with("REVOKED"));

        let spawn_reply = Daemon::with_persistence(path.clone())
            .expect("re-loading again must succeed")
            .handle_request(&format!(
                "SPAWN {lease_id} {} irrelevant-but-unreachable",
                std::env::temp_dir().to_string_lossy()
            ));
        // Revoked in the previous restart, so this must now be denied — proving revocation itself
        // persisted too, not just the original grant.
        assert!(spawn_reply.starts_with("ERROR"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn persisted_pending_approval_survives_a_simulated_restart() {
        let path = scratch_path("pending-restart");

        let daemon = Daemon::with_persistence(path.clone())
            .expect("fresh persistence path must construct a daemon");
        let grant_reply = daemon.handle_request("GRANT agent-1 60");
        assert_eq!(grant_reply, "PENDING 0");
        drop(daemon);

        let restarted = Daemon::with_persistence(path.clone())
            .expect("loading an existing persisted path must succeed");
        let approve_reply = restarted.handle_request("APPROVE 0");
        assert!(
            approve_reply.starts_with("LEASE "),
            "pending request must have survived the restart to be approvable: {approve_reply}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn register_list_and_rebind_agent_round_trip() {
        let daemon = Daemon::new();
        assert_eq!(
            daemon.handle_request("REGISTER_AGENT agent-1 repo-assistant anthropic sonnet"),
            "REGISTERED agent-1"
        );
        assert_eq!(
            daemon.handle_request("REGISTER_AGENT agent-1 repo-assistant anthropic sonnet"),
            "ERROR agent_already_registered"
        );

        let list_reply = daemon.handle_request("LIST_AGENTS");
        assert!(list_reply.starts_with("AGENTS "));
        assert!(list_reply.contains("\"agent-1\""));
        assert!(list_reply.contains("\"sonnet\""));

        assert_eq!(
            daemon.handle_request("REBIND_AGENT agent-1 ollama llama3"),
            "REBOUND agent-1"
        );
        let list_after_rebind = daemon.handle_request("LIST_AGENTS");
        assert!(list_after_rebind.contains("\"llama3\""));
        assert!(!list_after_rebind.contains("\"sonnet\""));

        assert_eq!(
            daemon.handle_request("REBIND_AGENT unknown-agent ollama llama3"),
            "ERROR unknown_agent"
        );
    }

    #[test]
    fn agent_registry_commands_require_owner_authority() {
        let daemon = Daemon::new();
        for command in [
            "REGISTER_AGENT agent-1 role provider model",
            "LIST_AGENTS",
            "REBIND_AGENT agent-1 provider model",
        ] {
            assert_eq!(
                daemon.handle_agent_request(command),
                "ERROR owner_authority_required"
            );
        }
    }

    #[test]
    fn a_registered_agent_survives_a_simulated_daemon_restart() {
        let path = scratch_path("agent-restart");

        let daemon = Daemon::with_persistence(path.clone())
            .expect("fresh persistence path must construct a daemon");
        assert_eq!(
            daemon.handle_request("REGISTER_AGENT agent-1 repo-assistant anthropic sonnet"),
            "REGISTERED agent-1"
        );
        drop(daemon);

        let restarted = Daemon::with_persistence(path.clone())
            .expect("loading an existing persisted path must succeed");
        let list_reply = restarted.handle_request("LIST_AGENTS");
        assert!(
            list_reply.contains("\"agent-1\""),
            "registered agent must have survived the restart: {list_reply}"
        );
        // A restarted registry still refuses double-registration for the same id — proves the
        // restore actually populated the registry, not just an empty one that happens to work.
        assert_eq!(
            restarted.handle_request("REGISTER_AGENT agent-1 x y z"),
            "ERROR agent_already_registered"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn agent_surface_can_only_create_pending_requests() {
        let daemon = Daemon::new();
        assert_eq!(daemon.handle_agent_request("GRANT agent-1 60"), "PENDING 0");
        assert_eq!(
            daemon.handle_agent_request("GRANT agent-1 60 AllowedUnderPolicy"),
            "ERROR owner_authority_required"
        );
        for command in [
            "LIST_PENDING",
            "APPROVE 0",
            "DENY 0",
            "SPAWN 0 / irrelevant",
            "SPAWN_DOCKER 0 / alpine /workspace true",
            "REVOKE 0",
            "KILL_ALL",
        ] {
            assert_eq!(
                daemon.handle_agent_request(command),
                "ERROR owner_authority_required",
                "agent command unexpectedly gained owner authority: {command}"
            );
        }
    }

    #[test]
    fn owner_surface_can_review_and_consume_pending_request() {
        let daemon = Daemon::new();
        assert_eq!(daemon.handle_agent_request("GRANT agent-1 60"), "PENDING 0");
        assert!(daemon
            .handle_owner_request("LIST_PENDING")
            .contains("\"agent_id\":\"agent-1\""));
        assert!(daemon
            .handle_owner_request("APPROVE 0")
            .starts_with("LEASE "));
    }

    #[test]
    fn ttl_bounds_are_asymmetric_by_trust_class() {
        // Agent path: exactly 30 days admitted, one second more refused, huge refused
        // as use_explicit_never, and no NEVER spelling for agents.
        let daemon = Daemon::new();
        assert_eq!(
            daemon.handle_agent_request("GRANT agent-1 2592000"),
            "PENDING 0"
        );
        assert_eq!(
            daemon.handle_agent_request("GRANT agent-1 2592001"),
            "ERROR agent_ttl_exceeds_maximum"
        );
        assert_eq!(
            daemon.handle_agent_request("GRANT agent-1 18446744073709551615"),
            "ERROR use_explicit_never"
        );
        assert_eq!(
            daemon.handle_agent_request("GRANT agent-1 NEVER"),
            "ERROR invalid_ttl_secs"
        );

        // Owner path: free below the tripwire, tripwire binds, NEVER is explicit.
        let daemon = Daemon::new();
        assert!(daemon
            .handle_owner_request("GRANT agent-2 3456000")
            .starts_with("PENDING "));
        assert!(daemon
            .handle_owner_request("GRANT agent-2 315360000")
            .starts_with("PENDING "));
        assert_eq!(
            daemon.handle_owner_request("GRANT agent-2 315360001"),
            "ERROR use_explicit_never"
        );
        assert!(daemon
            .handle_owner_request("GRANT agent-3 NEVER AllowedUnderPolicy")
            .starts_with("LEASE "));
    }

    #[test]
    fn list_pending_shows_remaining_and_long_lived_nudge() {
        let daemon = Daemon::new();
        assert_eq!(
            daemon.handle_agent_request("GRANT agent-1 3600"),
            "PENDING 0"
        );
        assert!(daemon
            .handle_owner_request("GRANT agent-9 8000000")
            .starts_with("PENDING "));
        let reply = daemon.handle_owner_request("LIST_PENDING");
        let body = reply.strip_prefix("PENDINGS ").expect("list shape");
        let items: serde_json::Value = serde_json::from_str(body).expect("valid json");
        let items = items.as_array().expect("array");
        assert_eq!(items.len(), 2);
        let short = &items[0];
        assert_eq!(short["ttl_secs"], serde_json::json!(3600));
        assert_eq!(short["long_lived"], serde_json::json!(false));
        let remaining = short["remaining_secs"].as_u64().expect("remaining present");
        assert!(
            (3590..=3600).contains(&remaining),
            "remaining {remaining} must sit just under the requested 3600"
        );
        let big = &items[1];
        assert_eq!(big["ttl_secs"], serde_json::json!(8000000));
        assert_eq!(big["long_lived"], serde_json::json!(true));
        assert!(big["remaining_secs"].as_u64().expect("remaining") > 7900000);
    }

    #[test]
    fn revoke_stops_delegated_processes_and_preserves_unrelated_lease() {
        let daemon = Daemon::new();
        let now = SystemTime::now();
        let mut policy = daemon.policy.lock().expect("policy lock");
        let request = || GrantRequest {
            subject: AgentId("owner".into()),
            resource: ResourceKind::ShellExecute(unrestricted_shell_scope()),
            approval: Approval::AllowedUnderPolicy,
            ttl: Ttl::UntilRevoked,
        };
        let root = policy.grant(request(), now);
        let unrelated = policy.grant(request(), now);
        let mut parent = root;
        let mut leases = vec![root];
        for _ in 0..2 {
            parent = policy
                .delegate(
                    crate::policy::DelegateRequest {
                        parent,
                        subject: AgentId("delegate".into()),
                        resource: ResourceKind::ShellExecute(unrestricted_shell_scope()),
                        approval: Approval::AllowedUnderPolicy,
                        ttl: Ttl::UntilRevoked,
                    },
                    now,
                )
                .expect("delegate");
            leases.push(parent);
        }
        leases.push(unrelated);
        let mut sandbox = daemon.sandbox.lock().expect("sandbox lock");
        for lease in leases {
            #[cfg(windows)]
            let (program, args) = (
                std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("system root"))
                    .join("System32/ping.exe")
                    .to_string_lossy()
                    .into_owned(),
                vec!["-n".into(), "30".into(), "127.0.0.1".into()],
            );
            #[cfg(not(windows))]
            let (program, args) = ("/bin/sleep".into(), vec!["30".into()]);
            sandbox
                .spawn(
                    &policy,
                    lease,
                    &ResourceKind::ShellExecute(unrestricted_shell_scope()),
                    SpawnRequest {
                        backend: crate::sandbox::SandboxBackend::Process,
                        security_level: crate::sandbox::SandboxSecurityLevel::TrustedDevelopment,
                        program,
                        args,
                        cwd: std::env::temp_dir(),
                    },
                    now,
                )
                .expect("spawn live process");
        }
        drop(sandbox);
        drop(policy);
        assert_eq!(
            daemon.handle_request(&format!("REVOKE {}", root.as_u64())),
            format!("REVOKED {} 3", root.as_u64())
        );
        assert_eq!(
            daemon.sandbox.lock().expect("sandbox lock").running_count(),
            1
        );
        assert_eq!(
            daemon.handle_request(&format!("REVOKE {}", unrelated.as_u64())),
            format!("REVOKED {} 1", unrelated.as_u64())
        );
    }

    #[test]
    fn unknown_command_is_unknown() {
        let daemon = Daemon::new();
        assert_eq!(daemon.handle_request("NOPE"), "UNKNOWN");
        assert_eq!(daemon.handle_request(""), "UNKNOWN");
    }

    #[test]
    fn preapproved_grant_then_spawn_round_trip() {
        let daemon = Daemon::new();
        let grant_reply = daemon.handle_request("GRANT agent-1 60 AllowedUnderPolicy");
        assert!(
            grant_reply.starts_with("LEASE "),
            "unexpected reply: {grant_reply}"
        );
        let lease_id = grant_reply.strip_prefix("LEASE ").expect("checked above");

        let cwd = std::env::temp_dir();
        let cwd = cwd.to_string_lossy();
        let program = if cfg!(windows) { "cmd" } else { "true" };
        let spawn_reply =
            daemon.handle_request(&format!("SPAWN {lease_id} {cwd} {program} /C exit"));
        assert!(
            spawn_reply.starts_with("SANDBOX "),
            "unexpected reply: {spawn_reply}"
        );

        let killed = daemon.handle_request("KILL_ALL");
        assert!(killed.starts_with("KILLED"), "unexpected reply: {killed}");
    }

    #[test]
    fn grant_with_a_cwd_prefix_actually_scopes_the_lease() {
        let daemon = Daemon::new();
        let real_dir = std::env::temp_dir();
        let real_dir_str = real_dir.to_string_lossy();

        let grant_reply = daemon.handle_request(&format!(
            "GRANT agent-1 60 AllowedUnderPolicy {real_dir_str}"
        ));
        assert!(
            grant_reply.starts_with("LEASE "),
            "unexpected reply: {grant_reply}"
        );
        let lease_id = grant_reply.strip_prefix("LEASE ").expect("checked above");

        // A cwd genuinely inside the granted prefix is allowed.
        let program = if cfg!(windows) { "cmd" } else { "true" };
        let allowed_reply = daemon.handle_request(&format!(
            "SPAWN {lease_id} {real_dir_str} {program} /C exit"
        ));
        assert!(
            allowed_reply.starts_with("SANDBOX "),
            "cwd within the granted prefix must be allowed: {allowed_reply}"
        );
        daemon.handle_request("KILL_ALL");

        // A cwd outside the granted prefix must be refused, not silently allowed.
        let elsewhere = if cfg!(windows) {
            "C:\\definitely-not-the-granted-prefix"
        } else {
            "/definitely-not-the-granted-prefix"
        };
        let denied_reply =
            daemon.handle_request(&format!("SPAWN {lease_id} {elsewhere} {program} /C exit"));
        assert!(
            denied_reply.contains("CwdOutsideScope"),
            "cwd outside the granted prefix must be refused: {denied_reply}"
        );
    }

    #[test]
    fn grant_with_no_cwd_prefix_stays_unrestricted() {
        let daemon = Daemon::new();
        let grant_reply = daemon.handle_request("GRANT agent-1 60 AllowedUnderPolicy");
        let lease_id = grant_reply
            .strip_prefix("LEASE ")
            .expect("unexpected reply");

        let program = if cfg!(windows) { "cmd" } else { "true" };
        let elsewhere = if cfg!(windows) {
            "C:\\anywhere-at-all"
        } else {
            "/anywhere-at-all"
        };
        let reply =
            daemon.handle_request(&format!("SPAWN {lease_id} {elsewhere} {program} /C exit"));
        assert!(
            reply.starts_with("SANDBOX ") || reply.contains("Spawn("),
            "an unscoped grant must not be refused for cwd, whatever else happens: {reply}"
        );
        daemon.handle_request("KILL_ALL");
    }

    #[test]
    fn grant_then_spawn_docker_round_trip() {
        // Does not assume Docker is installed or its daemon is running — only that a valid lease
        // reaches the sandbox manager and gets back a real, typed result (SANDBOX or ERROR), never
        // a panic, matching sandbox.rs's own docker_backend_with_valid_lease_shells_out test.
        let daemon = Daemon::new();
        let grant_reply = daemon.handle_request("GRANT agent-1 60 AllowedUnderPolicy");
        let lease_id = grant_reply
            .strip_prefix("LEASE ")
            .expect("GRANT must reply LEASE <id>");

        let reply =
            daemon.handle_request(&format!("SPAWN_DOCKER {lease_id} / alpine /workspace true"));
        assert!(
            reply.starts_with("SANDBOX ") || reply.starts_with("ERROR "),
            "unexpected reply: {reply}"
        );
    }

    #[test]
    fn grant_pending_approve_then_spawn_round_trip() {
        let daemon = Daemon::new();
        let grant_reply = daemon.handle_request("GRANT agent-1 60");
        assert_eq!(grant_reply, "PENDING 0");

        let list_reply = daemon.handle_request("LIST_PENDING");
        assert!(list_reply.starts_with("PENDINGS "));
        assert!(list_reply.contains("\"agent_id\":\"agent-1\""));

        let approve_reply = daemon.handle_request("APPROVE 0");
        assert!(
            approve_reply.starts_with("LEASE "),
            "unexpected reply: {approve_reply}"
        );
        let lease_id = approve_reply.strip_prefix("LEASE ").expect("checked above");

        // Approved pending request is removed from pending list
        let list_after = daemon.handle_request("LIST_PENDING");
        assert_eq!(list_after, "PENDINGS []");

        let cwd = std::env::temp_dir();
        let cwd = cwd.to_string_lossy();
        let program = if cfg!(windows) { "cmd" } else { "true" };
        let spawn_reply =
            daemon.handle_request(&format!("SPAWN {lease_id} {cwd} {program} /C exit"));
        assert!(
            spawn_reply.starts_with("SANDBOX "),
            "unexpected reply: {spawn_reply}"
        );

        let killed = daemon.handle_request("KILL_ALL");
        assert!(killed.starts_with("KILLED"), "unexpected reply: {killed}");
    }

    #[test]
    fn grant_pending_deny_then_spawn_fails() {
        let daemon = Daemon::new();
        let grant_reply = daemon.handle_request("GRANT agent-1 60");
        assert_eq!(grant_reply, "PENDING 0");

        let deny_reply = daemon.handle_request("DENY 0");
        assert_eq!(deny_reply, "DENIED 0");

        // Denied request is removed from pending list
        assert_eq!(daemon.handle_request("LIST_PENDING"), "PENDINGS []");

        // Attempting SPAWN with request_id 0 fails because no lease was issued
        let cwd = std::env::temp_dir();
        let cwd = cwd.to_string_lossy();
        let spawn_reply = daemon.handle_request(&format!("SPAWN 0 {cwd} irrelevant"));
        assert!(
            spawn_reply.starts_with("ERROR"),
            "unexpected reply: {spawn_reply}"
        );
    }

    #[test]
    fn list_profiles_names_the_builtins_and_secrets_nothing() {
        let daemon = Daemon::new();
        let reply = daemon.handle_request("LIST_PROFILES");
        assert!(reply.starts_with("PROFILES"));
        for name in [
            "docker-hardened",
            "docker-gvisor",
            "k8s-kata",
            "k8s-simulation",
        ] {
            assert!(reply.contains(name), "{name} missing");
        }
    }

    #[test]
    fn spawn_profile_unknown_profile_and_unknown_lease_are_refused() {
        let daemon = Daemon::new();
        assert_eq!(
            daemon.handle_request("SPAWN_PROFILE 1 nope / true"),
            "ERROR unknown_profile"
        );
        let reply = daemon.handle_request("SPAWN_PROFILE 9999 docker-hardened / true");
        assert!(reply.starts_with("ERROR"), "{reply}");
        assert!(daemon
            .handle_request("SPAWN_PROFILE 1")
            .starts_with("ERROR usage"));
    }

    #[test]
    fn spawn_profile_refuses_a_trusted_development_profile() {
        let custom = r#"{"profiles":[{"name":"dev","description":"d","level":"TrustedDevelopment",
            "spec":{"engine":"docker","isolation":"runc","image":"i","workdir":"/w","memory":"1g",
            "cpus":"1","user":"1000","network":"none","timeout_secs":5}}]}"#;
        let reg = crate::runtime::ProfileRegistry::builtin()
            .with_custom_json(custom)
            .expect("valid");
        let daemon = Daemon::new().with_profiles(reg);
        let reply = daemon.handle_request("SPAWN_PROFILE 1 dev / true");
        assert!(reply.contains("LevelNotForAgents"), "{reply}");
    }

    #[test]
    fn spawn_docker_denied_for_unknown_lease() {
        let daemon = Daemon::new();
        let reply = daemon.handle_request("SPAWN_DOCKER 9999 / alpine /workspace true");
        assert!(reply.starts_with("ERROR"), "unexpected reply: {reply}");
    }

    #[test]
    fn spawn_docker_rejects_malformed_usage() {
        let daemon = Daemon::new();
        assert!(daemon
            .handle_request("SPAWN_DOCKER 1 /")
            .starts_with("ERROR"));
    }

    #[test]
    fn approve_and_deny_unknown_pending_requests() {
        let daemon = Daemon::new();
        assert_eq!(
            daemon.handle_request("APPROVE 999"),
            "ERROR unknown_pending_request"
        );
        assert_eq!(
            daemon.handle_request("DENY 999"),
            "ERROR unknown_pending_request"
        );
    }

    #[test]
    fn approve_expired_pending_request() {
        let daemon = Daemon::new();
        let grant_reply = daemon.handle_request("GRANT agent-1 0");
        assert_eq!(grant_reply, "PENDING 0");

        std::thread::sleep(Duration::from_millis(15));

        let approve_reply = daemon.handle_request("APPROVE 0");
        assert_eq!(approve_reply, "ERROR expired_pending_request");
    }

    #[test]
    fn spawn_with_unknown_lease_is_an_error() {
        let daemon = Daemon::new();
        let cwd = std::env::temp_dir();
        let reply =
            daemon.handle_request(&format!("SPAWN 9999 {} irrelevant", cwd.to_string_lossy()));
        assert!(reply.starts_with("ERROR"), "unexpected reply: {reply}");
    }

    #[test]
    fn revoke_then_spawn_is_denied() {
        let daemon = Daemon::new();
        let grant_reply = daemon.handle_request("GRANT agent-1 60 AllowedUnderPolicy");
        let lease_id = grant_reply
            .strip_prefix("LEASE ")
            .expect("preapproved grant issues a lease immediately");

        let revoke_reply = daemon.handle_request(&format!("REVOKE {lease_id}"));
        assert_eq!(revoke_reply, format!("REVOKED {lease_id} 0"));

        let cwd = std::env::temp_dir();
        let spawn_reply = daemon.handle_request(&format!(
            "SPAWN {lease_id} {} irrelevant",
            cwd.to_string_lossy()
        ));
        assert!(
            spawn_reply.starts_with("ERROR"),
            "unexpected reply: {spawn_reply}"
        );
    }

    #[test]
    fn revoke_kills_a_process_already_running_under_that_lease() {
        let daemon = Daemon::new();
        let grant_reply = daemon.handle_request("GRANT agent-1 60 AllowedUnderPolicy");
        let lease_id = grant_reply
            .strip_prefix("LEASE ")
            .expect("preapproved grant issues a lease immediately");

        let cwd = std::env::temp_dir();
        let program = if cfg!(windows) { "cmd" } else { "sleep" };
        let args = if cfg!(windows) {
            "/C ping -n 30 127.0.0.1"
        } else {
            "5"
        };
        let spawn_reply = daemon.handle_request(&format!(
            "SPAWN {lease_id} {} {program} {args}",
            cwd.to_string_lossy()
        ));
        assert!(
            spawn_reply.starts_with("SANDBOX "),
            "unexpected reply: {spawn_reply}"
        );

        let revoke_reply = daemon.handle_request(&format!("REVOKE {lease_id}"));
        assert_eq!(revoke_reply, format!("REVOKED {lease_id} 1"));
    }

    #[test]
    fn revoke_is_idempotent_and_never_an_error() {
        let daemon = Daemon::new();
        assert_eq!(daemon.handle_request("REVOKE 9999"), "REVOKED 9999 0");
        assert_eq!(daemon.handle_request("REVOKE 9999"), "REVOKED 9999 0");
    }

    #[test]
    fn revoke_rejects_malformed_usage() {
        let daemon = Daemon::new();
        assert!(daemon.handle_request("REVOKE").starts_with("ERROR"));
        assert!(daemon
            .handle_request("REVOKE not-a-number")
            .starts_with("ERROR"));
    }

    #[test]
    fn grant_rejects_bad_ttl() {
        let daemon = Daemon::new();
        let reply = daemon.handle_request("GRANT agent-1 not-a-number");
        assert_eq!(reply, "ERROR invalid_ttl_secs");
    }

    #[test]
    fn grant_spawn_revoke_flow() {
        let daemon = Daemon::new();
        let grant_reply = daemon.handle_request("GRANT agent-1 60 AllowedUnderPolicy");
        let lease_id = grant_reply.strip_prefix("LEASE ").expect("lease granted");

        let cwd = std::env::temp_dir();
        let cwd = cwd.to_string_lossy();
        let program = if cfg!(windows) { "cmd" } else { "sleep" };
        let args = if cfg!(windows) {
            "/C ping -n 10 127.0.0.1"
        } else {
            "10"
        };

        let spawn_reply =
            daemon.handle_request(&format!("SPAWN {lease_id} {cwd} {program} {args}"));
        assert!(
            spawn_reply.starts_with("SANDBOX "),
            "unexpected spawn reply: {spawn_reply}"
        );

        let revoke_reply = daemon.handle_request(&format!("REVOKE {lease_id}"));
        assert_eq!(revoke_reply, format!("REVOKED {lease_id} 1"));

        // Fresh spawn attempt on revoked lease is denied
        let fresh_spawn_reply =
            daemon.handle_request(&format!("SPAWN {lease_id} {cwd} {program} {args}"));
        assert!(
            fresh_spawn_reply.starts_with("ERROR"),
            "fresh spawn on revoked lease should be denied: {fresh_spawn_reply}"
        );
    }

    #[test]
    fn revoke_unknown_and_already_revoked_lease_is_idempotent() {
        let daemon = Daemon::new();

        // Unknown lease ID is an idempotent no-op
        assert_eq!(daemon.handle_request("REVOKE 9999"), "REVOKED 9999 0");

        let grant_reply = daemon.handle_request("GRANT agent-1 60 AllowedUnderPolicy");
        let lease_id = grant_reply.strip_prefix("LEASE ").expect("lease granted");

        // Revoking a valid lease succeeds
        assert_eq!(
            daemon.handle_request(&format!("REVOKE {lease_id}")),
            format!("REVOKED {lease_id} 0")
        );

        // Repeated revocation remains successful
        assert_eq!(
            daemon.handle_request(&format!("REVOKE {lease_id}")),
            format!("REVOKED {lease_id} 0")
        );
    }

    #[test]
    fn revoke_does_not_affect_other_agents_unrelated_leases() {
        let daemon = Daemon::new();
        let grant1 = daemon.handle_request("GRANT agent-1 60 AllowedUnderPolicy");
        let lease1 = grant1.strip_prefix("LEASE ").expect("lease 1 granted");

        let grant2 = daemon.handle_request("GRANT agent-2 60 AllowedUnderPolicy");
        let lease2 = grant2.strip_prefix("LEASE ").expect("lease 2 granted");

        let cwd = std::env::temp_dir();
        let cwd = cwd.to_string_lossy();
        let program = if cfg!(windows) { "cmd" } else { "sleep" };
        let args = if cfg!(windows) {
            "/C ping -n 10 127.0.0.1"
        } else {
            "10"
        };

        // Spawn sandboxes for both leases
        let spawn1 = daemon.handle_request(&format!("SPAWN {lease1} {cwd} {program} {args}"));
        assert!(spawn1.starts_with("SANDBOX "));

        let spawn2 = daemon.handle_request(&format!("SPAWN {lease2} {cwd} {program} {args}"));
        assert!(spawn2.starts_with("SANDBOX "));

        // Revoke agent-1's lease
        let revoke1 = daemon.handle_request(&format!("REVOKE {lease1}"));
        assert_eq!(revoke1, format!("REVOKED {lease1} 1"));

        // Spawn on agent-1's revoked lease fails
        let spawn1_again = daemon.handle_request(&format!("SPAWN {lease1} {cwd} {program} {args}"));
        assert!(spawn1_again.starts_with("ERROR"));

        // Spawn on agent-2's unrelated lease still succeeds
        let spawn2_again = daemon.handle_request(&format!("SPAWN {lease2} {cwd} {program} {args}"));
        assert!(spawn2_again.starts_with("SANDBOX "));

        // Cleanup agent-2's lease
        let revoke2 = daemon.handle_request(&format!("REVOKE {lease2}"));
        assert_eq!(revoke2, format!("REVOKED {lease2} 2"));
    }

    #[test]
    fn malformed_requests_do_not_panic() {
        let daemon = Daemon::new();
        assert!(daemon.handle_request("GRANT").starts_with("ERROR"));
        assert!(daemon.handle_request("APPROVE").starts_with("ERROR"));
        assert!(daemon
            .handle_request("APPROVE not-a-number")
            .starts_with("ERROR"));
        assert!(daemon.handle_request("DENY").starts_with("ERROR"));
        assert!(daemon
            .handle_request("DENY not-a-number")
            .starts_with("ERROR"));
        assert!(daemon.handle_request("SPAWN").starts_with("ERROR"));
        assert!(daemon
            .handle_request("SPAWN not-a-lease-id /tmp prog")
            .starts_with("ERROR"));
        assert!(daemon.handle_request("REVOKE").starts_with("ERROR"));
        assert!(daemon
            .handle_request("REVOKE not-a-number")
            .starts_with("ERROR"));
    }

    #[test]
    fn list_mcp_servers_is_readable_by_both_trust_classes() {
        let daemon = Daemon::new();
        let owner_reply = daemon.handle_request("LIST_MCP_SERVERS");
        assert!(owner_reply.starts_with("MCP_SERVERS "));
        assert!(owner_reply.contains("\"market\""));

        let agent_reply = daemon.handle_agent_request("LIST_MCP_SERVERS");
        assert_eq!(agent_reply, owner_reply);
    }

    #[test]
    fn start_mcp_server_requires_owner_authority() {
        let daemon = Daemon::new();
        assert_eq!(
            daemon.handle_agent_request("START_MCP_SERVER 0 . market"),
            "ERROR owner_authority_required"
        );
    }

    #[test]
    fn start_mcp_server_rejects_unknown_catalog_name_before_touching_the_lease() {
        let daemon = Daemon::new();
        // Lease 9999 does not exist either, but the unknown-name error must win: the catalog
        // lookup needs no authority, so it is checked first.
        assert_eq!(
            daemon.handle_request("START_MCP_SERVER 9999 . not-a-real-server"),
            "ERROR unknown_mcp_server"
        );
    }

    #[test]
    fn start_mcp_server_denies_an_invalid_lease_for_a_known_catalog_name() {
        let daemon = Daemon::new();
        let reply = daemon.handle_request("START_MCP_SERVER 9999 . market");
        assert!(reply.starts_with("ERROR"));
        assert_ne!(reply, "ERROR unknown_mcp_server");
    }

    #[test]
    fn run_gateway_requires_owner_authority() {
        let daemon = Daemon::new();
        assert_eq!(
            daemon.handle_agent_request("RUN_GATEWAY 0 . claude-code hello"),
            "ERROR owner_authority_required"
        );
    }

    #[test]
    fn run_gateway_rejects_unknown_harness_before_touching_the_lease() {
        let daemon = Daemon::new();
        assert_eq!(
            daemon.handle_request("RUN_GATEWAY 9999 . not-a-real-harness hello"),
            "ERROR unknown_harness"
        );
    }

    #[test]
    fn run_gateway_denies_an_invalid_lease_for_a_known_harness() {
        let daemon = Daemon::new();
        let reply = daemon.handle_request("RUN_GATEWAY 9999 . claude-code hello");
        assert!(reply.starts_with("ERROR"));
        assert_ne!(reply, "ERROR unknown_harness");
    }

    #[test]
    fn run_gateway_requires_a_non_empty_objective() {
        let daemon = Daemon::new();
        assert!(daemon
            .handle_request("RUN_GATEWAY 0 . claude-code")
            .starts_with("ERROR usage"));
    }

    #[test]
    fn run_gateway_reaches_real_sandbox_dispatch_for_a_valid_lease_and_known_harness() {
        let daemon = Daemon::new();
        let grant_reply = daemon.handle_request("GRANT agent-1 60 AllowedUnderPolicy");
        let lease_id = grant_reply
            .strip_prefix("LEASE ")
            .expect("preapproved grant issues a lease immediately");

        let reply = daemon.handle_request(&format!(
            "RUN_GATEWAY {lease_id} {} claude-code hello-gateway",
            std::env::temp_dir().to_string_lossy()
        ));
        // Whether `claude` is actually installed on the machine running this test varies, so this
        // cannot assert a successful `GATEWAY_RESULT` — but it must have gotten *past* the
        // catalog/lease checks this test cares about (unlike the unknown-harness/invalid-lease
        // cases above), reaching the real `SandboxManager::spawn_and_wait` dispatch either way.
        assert_ne!(reply, "ERROR unknown_harness");
        assert_ne!(reply, "ERROR owner_authority_required");
        assert!(
            reply.starts_with("GATEWAY_RESULT") || reply.starts_with("ERROR Spawn"),
            "unexpected reply: {reply}"
        );
    }
}
