//! The **Agent Gateway** (architecture plan §32, from the owner's interoperability appendix): the
//! boundary that lets an *external* agent harness (Claude Code, Codex, Cursor, or a future one)
//! own its own reasoning loop while SatBraid supplies tools, capability enforcement, and
//! observability underneath it — the "Opaque Worker" case.
//!
//! # What exists today
//!
//! [`SubprocessGateway`] is the one concrete implementation: it runs any CLI-shaped harness as a
//! single bounded, blocking subprocess via [`crate::sandbox::SandboxManager::spawn_and_wait`] and
//! reports [`ObservabilityFidelity::OpaqueWorker`] — exit status and captured stdout/stderr, never
//! more, because a subprocess call is genuinely all this implementation can observe. This
//! deliberately requires no research into any specific harness's native SDK, CLI flag surface, or
//! agent protocol (ACP, etc.) — see this type's own docs for why that remains future work.
//!
//! A harness-specific gateway (structured tool-call streaming, [`ObservabilityFidelity::
//! FullyObservable`] or `PartiallyObservable`) still needs its own research pass per harness
//! before it can be written — the architecture plan §32's list of unresearched integration
//! surfaces (native SDK vs. CLI vs. an agent protocol, for each of Claude Code, Codex, Cursor,
//! Antigravity, Goose, Hermes, Kimi, OpenCode, Ollama, OpenRouter) is unaffected by
//! [`SubprocessGateway`] existing and remains open.
//!
//! # Devin (local) / Antigravity / Hermes Agent — research findings (2026-09-12)
//!
//! Investigated as a follow-up task, same "opaque CLI subprocess" bar as [`Self::claude_code`]/
//! [`Self::codex`] (a genuinely documented, non-interactive, single-shot invocation that runs one
//! prompt and exits):
//!
//! - **Hermes Agent** ([`SubprocessGateway::hermes`]): added. NousResearch's own repository docs
//!   (`hermes-agent` GitHub, `website/docs/reference/cli-commands.md` and
//!   `website/docs/user-guide/cli.md`) document `hermes chat --oneshot -q "<prompt>"` as a
//!   single-query mode that processes one prompt and exits without requiring a running `hermes
//!   serve` instance — the same shape as `claude -p`/`codex exec`. `--oneshot` is passed explicitly
//!   (rather than relying on non-TTY auto-exit) so behavior does not depend on how the subprocess's
//!   stdin happens to be connected.
//! - **Antigravity**: not added. Secondary sources (blog posts, cheat-sheet sites) claim an
//!   `agy -p "<prompt>"` headless flag, but the one primary source actually reachable from this
//!   environment (`google-antigravity/antigravity-cli`'s own `README.md`) documents only the
//!   interactive `agy` TUI entry point and says nothing about a headless/print flag; the official
//!   `antigravity.google/docs/cli/*` pages that would settle this are blocked by this
//!   environment's network egress policy. Rather than encode a flag from unverified secondary
//!   sources, this is left unimplemented — a future session with access to the official docs
//!   should re-check `antigravity.google/docs/cli/using/` directly before adding it.
//! - **Devin (local)**: not added, and likely not addable in this shape at all. The official
//!   `cli.devin.ai` product is fundamentally an interactive session client — `devin -c`/`devin -r`
//!   resume sessions, and `/handoff` explicitly moves a running session between local and a
//!   Cognition-hosted cloud sandbox — with no documented single-shot "run one prompt and exit"
//!   invocation found anywhere reachable from this environment. The one CLI that does advertise a
//!   headless/non-interactive mode (`devin-cli` on PyPI/GitHub, `create-session ... --wait`) states
//!   plainly it is "not affiliated with Cognition AI," and its own `create-session` naming implies
//!   it is still talking to Devin's cloud session API rather than running the agent as a local
//!   opaque subprocess — the same reason Devin Cloud itself is out of scope for this gateway shape
//!   (see `TASK.md`). Treated as the same "cloud-hosted, not a local CLI subprocess" case as Devin
//!   Cloud/Jules, not as a gap in this research.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;

use crate::capability::{LeaseId, ResourceKind};
use crate::policy::PolicyEngine;
use crate::sandbox::{SandboxBackend, SandboxManager, SpawnRequest};

/// How much of a run this gateway can actually observe. Mirrors the architecture plan §32's
/// explicit three-way distinction — the UI must never imply a fidelity an integration cannot
/// provide, the same honesty discipline the design document applies to evidence classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservabilityFidelity {
    /// Every tool call, file access, and reasoning step is visible to SatBraid.
    FullyObservable,
    /// Some structured events are visible (e.g. diffs, tool names) but not the full reasoning
    /// loop.
    PartiallyObservable,
    /// Only externally observable effects are visible: inputs supplied, outputs produced,
    /// filesystem/network changes, wall-clock time, exit status. Nothing about how the harness
    /// got there.
    OpaqueWorker,
}

/// One unit of work handed to an external harness.
#[derive(Debug, Clone)]
pub struct GatewayTask {
    /// A human-readable description of what the harness is being asked to do.
    pub objective: String,
    /// The capability lease(s) governing what this task is allowed to touch. An `AgentGateway`
    /// implementation is responsible for translating these into whatever sandboxing/scoping
    /// mechanism the external harness itself supports — this trait does not specify how.
    pub leases: Vec<LeaseId>,
}

/// The outcome of a gateway-run task, at whatever fidelity the harness could report.
#[derive(Debug, Clone)]
pub struct GatewayOutcome {
    /// What fidelity the events below were actually captured at.
    pub fidelity: ObservabilityFidelity,
    /// Free-form summary of what happened, exactly as the harness reported it — this trait makes
    /// no claim about the truthfulness of harness self-reports; that stays a UI/timeline labeling
    /// concern (see the architecture plan §20 on absence/timeout never being upgraded to proof).
    pub summary: String,
}

/// A gateway to one external agent harness. **No implementation exists yet** — see this module's
/// docs. The trait shape itself is reserved now so a future implementation does not require
/// reshaping `capability.rs`/`policy.rs` underneath it.
pub trait AgentGateway {
    /// A stable identifier for which harness this gateway talks to (e.g. `"claude-code"`,
    /// `"codex"`) — used for display and for the Run Timeline's "which harness executed it"
    /// question (architecture plan §32/§AZ).
    fn harness_id(&self) -> &str;

    /// Runs one task through the external harness, returning whatever fidelity of outcome that
    /// harness could report. A real implementation must never claim
    /// [`ObservabilityFidelity::FullyObservable`] for a harness it cannot actually fully observe.
    fn run(&self, task: GatewayTask) -> GatewayOutcome;
}

/// The first concrete [`AgentGateway`]: runs any CLI-shaped harness as one bounded, blocking
/// subprocess and reports only what a subprocess can ever prove — exit status, stdout, stderr.
/// This is deliberately the *only* fidelity such a call can honestly claim: since SatBraid never
/// sees the harness's internal reasoning steps or intermediate tool calls, every outcome is
/// [`ObservabilityFidelity::OpaqueWorker`], never upgraded.
///
/// **Why this is the safe starting point named in this module's own docs**: it requires no
/// research into any specific harness's SDK, CLI flags, or agent protocol — it treats `program`
/// as an arbitrary black box invoked with `base_args` followed by the task's objective as one
/// final argument, and needs nothing beyond what [`crate::sandbox::SandboxManager`] already
/// authorizes and runs. A harness-specific gateway (native SDK, structured tool-call streaming)
/// remains future work requiring its own research pass per this module's original docs; this type
/// does not attempt that and must not be read as satisfying it.
///
/// Authorization is not weakened by wrapping the call in a trait: [`Self::run`] uses
/// [`SandboxManager::spawn_and_wait`], which re-evaluates the caller-supplied lease against the
/// policy engine itself, exactly like every other spawn path in this crate.
pub struct SubprocessGateway {
    harness_id: String,
    program: String,
    base_args: Vec<String>,
    cwd: PathBuf,
    policy: Mutex<PolicyEngine>,
    sandbox: Mutex<SandboxManager>,
}

impl SubprocessGateway {
    /// Builds a gateway that runs `program base_args... <objective>` inside `cwd`, authorized by
    /// whichever lease [`GatewayTask::leases`] supplies at call time. `policy`/`sandbox` are owned
    /// here (not shared with the rest of the daemon) so this gateway's lease re-checks cannot be
    /// confused with, or bypass, the daemon's own policy/sandbox state — a caller wiring this into
    /// the daemon is responsible for keeping the two in sync if that is ever desired; this type
    /// does not assume it.
    #[must_use]
    pub fn new(
        harness_id: impl Into<String>,
        program: impl Into<String>,
        base_args: Vec<String>,
        cwd: PathBuf,
        policy: PolicyEngine,
        sandbox: SandboxManager,
    ) -> Self {
        Self {
            harness_id: harness_id.into(),
            program: program.into(),
            base_args,
            cwd,
            policy: Mutex::new(policy),
            sandbox: Mutex::new(sandbox),
        }
    }

    /// Convenience constructor for Anthropic's Claude Code CLI's documented non-interactive
    /// "print mode" (`claude -p "<prompt>"`, exits after one response instead of opening an
    /// interactive session). **This is still exactly [`SubprocessGateway`]** — same
    /// [`ObservabilityFidelity::OpaqueWorker`] ceiling, same authorization path, same "treats the
    /// harness as an opaque CLI" mechanism this module's docs describe. It does not constitute the
    /// "harness-specific gateway" research pass the architecture plan §32 still calls for (no
    /// structured tool-call streaming, no ACP/native-SDK integration) — only a named shortcut for
    /// the one invocation form already common to every `SubprocessGateway` use, so a caller does
    /// not need to hand-roll `program`/`base_args` for this specific, well-documented case. If a
    /// future `claude` CLI release changes this flag's name or behavior, only this one function
    /// needs updating.
    #[must_use]
    pub fn claude_code(cwd: PathBuf, policy: PolicyEngine, sandbox: SandboxManager) -> Self {
        Self::new(
            "claude-code",
            "claude",
            vec!["-p".to_owned()],
            cwd,
            policy,
            sandbox,
        )
    }

    /// Convenience constructor for OpenAI's Codex CLI's documented non-interactive `exec`
    /// subcommand (`codex exec "<prompt>"`, runs one task headlessly and exits). Same caveats as
    /// [`Self::claude_code`]: still [`ObservabilityFidelity::OpaqueWorker`], still no
    /// harness-specific research pass beyond this one invocation form.
    #[must_use]
    pub fn codex(cwd: PathBuf, policy: PolicyEngine, sandbox: SandboxManager) -> Self {
        Self::new(
            "codex",
            "codex",
            vec!["exec".to_owned()],
            cwd,
            policy,
            sandbox,
        )
    }

    /// Convenience constructor for Nous Research's Hermes Agent CLI's documented single-query
    /// mode (`hermes chat --oneshot -q "<prompt>"`, processes one prompt and exits — see this
    /// module's own docs on where that's documented). Same caveats as [`Self::claude_code`]/
    /// [`Self::codex`]: still [`ObservabilityFidelity::OpaqueWorker`], still no harness-specific
    /// research pass beyond this one invocation form. `--oneshot` is passed explicitly so this
    /// does not depend on Hermes's own TTY-detection fallback behavior.
    #[must_use]
    pub fn hermes(cwd: PathBuf, policy: PolicyEngine, sandbox: SandboxManager) -> Self {
        Self::new(
            "hermes",
            "hermes",
            vec!["chat".to_owned(), "--oneshot".to_owned(), "-q".to_owned()],
            cwd,
            policy,
            sandbox,
        )
    }
}

/// Resolves a known `harness_id` (`"claude-code"`, `"codex"`, `"hermes"`, or `"subprocess"` for an
/// arbitrary caller-named program) to the `(program, base_args)` pair
/// [`SubprocessGateway::claude_code`]/[`SubprocessGateway::codex`]/[`SubprocessGateway::hermes`]
/// use internally. Exists so [`crate::daemon::Daemon`] can run a task through this exact invocation
/// logic using the daemon's own live policy/sandbox state (a real lease check against what was
/// actually granted this connection) rather than the fixed snapshot [`SubprocessGateway`]'s owned
/// constructors take a copy of — see this module's docs on why `SubprocessGateway` owns its own
/// state, and why a caller wiring this into a shared daemon needs its own integration point
/// instead of reusing that type directly.
#[must_use]
pub fn known_harness_invocation(harness_id: &str) -> Option<(&'static str, Vec<String>)> {
    match harness_id {
        "claude-code" => Some(("claude", vec!["-p".to_owned()])),
        "codex" => Some(("codex", vec!["exec".to_owned()])),
        "hermes" => Some((
            "hermes",
            vec!["chat".to_owned(), "--oneshot".to_owned(), "-q".to_owned()],
        )),
        _ => None,
    }
}

impl AgentGateway for SubprocessGateway {
    fn harness_id(&self) -> &str {
        &self.harness_id
    }

    fn run(&self, task: GatewayTask) -> GatewayOutcome {
        let Some(&lease) = task.leases.first() else {
            return GatewayOutcome {
                fidelity: ObservabilityFidelity::OpaqueWorker,
                summary: "refused: no lease supplied for this task".to_owned(),
            };
        };

        let Ok(policy) = self.policy.lock() else {
            return GatewayOutcome {
                fidelity: ObservabilityFidelity::OpaqueWorker,
                summary: "refused: policy lock poisoned".to_owned(),
            };
        };
        let Ok(mut sandbox) = self.sandbox.lock() else {
            return GatewayOutcome {
                fidelity: ObservabilityFidelity::OpaqueWorker,
                summary: "refused: sandbox lock poisoned".to_owned(),
            };
        };

        if task.objective.len() > sandbox.limits().max_objective_bytes {
            return GatewayOutcome {
                fidelity: ObservabilityFidelity::OpaqueWorker,
                summary: format!(
                    "refused: ObjectiveTooLarge {{ size: {}, limit: {} }}",
                    task.objective.len(),
                    sandbox.limits().max_objective_bytes
                ),
            };
        }

        let mut args = self.base_args.clone();
        args.push(task.objective);

        let request = SpawnRequest {
            backend: SandboxBackend::Process,
            security_level: crate::sandbox::SandboxSecurityLevel::TrustedDevelopment,
            program: self.program.clone(),
            args,
            cwd: self.cwd.clone(),
        };

        // As in `daemon.rs`'s `spawn_with_backend`: use the lease's actual granted resource
        // (including its real `FsScope`), never a caller-asserted literal, so `cwd` scoping is
        // enforced against what was really granted. An unknown lease id falls through to
        // `spawn_and_wait`'s own `policy.evaluate` check, which denies it first regardless.
        let resource = policy
            .get(lease)
            .map(|granted| granted.resource.clone())
            .unwrap_or(ResourceKind::ShellExecute(crate::capability::FsScope {
                allowed_prefixes: vec![String::new()],
            }));

        let summary =
            match sandbox.spawn_and_wait(&policy, lease, &resource, request, SystemTime::now()) {
                Ok(outcome) => format!(
                    "status={:?} exit={:?} stdout_len={} stderr_len={} truncated={}\n--- stdout ---\n{}\n--- stderr ---\n{}",
                    outcome.status,
                    outcome.exit_code,
                    outcome.stdout.len(),
                    outcome.stderr.len(),
                    outcome.stdout_truncated || outcome.stderr_truncated,
                    outcome.stdout,
                    outcome.stderr
                ),
                Err(err) => format!("refused: {err:?}"),
            };

        GatewayOutcome {
            fidelity: ObservabilityFidelity::OpaqueWorker,
            summary,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::capability::{AgentId, Approval, Ttl};
    use crate::policy::GrantRequest;
    use std::time::Duration;

    fn gateway_with_shell_lease() -> (SubprocessGateway, LeaseId) {
        let mut policy = PolicyEngine::new();
        let lease = policy.grant(
            GrantRequest {
                subject: AgentId("agent-1".into()),
                resource: ResourceKind::ShellExecute(crate::capability::FsScope {
                    allowed_prefixes: vec![String::new()],
                }),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            SystemTime::now(),
        );

        #[cfg(windows)]
        let (program, base_args) = (
            "cmd".to_string(),
            vec!["/C".to_string(), "echo".to_string()],
        );
        #[cfg(not(windows))]
        let (program, base_args) = ("echo".to_string(), vec![]);

        let gateway = SubprocessGateway::new(
            "test-harness",
            program,
            base_args,
            std::env::temp_dir(),
            policy,
            SandboxManager::new(),
        );
        (gateway, lease)
    }

    #[test]
    fn runs_a_real_subprocess_and_reports_opaque_fidelity() {
        let (gateway, lease) = gateway_with_shell_lease();
        assert_eq!(gateway.harness_id(), "test-harness");

        let outcome = gateway.run(GatewayTask {
            objective: "hello-from-task".to_owned(),
            leases: vec![lease],
        });

        assert_eq!(outcome.fidelity, ObservabilityFidelity::OpaqueWorker);
        assert!(outcome.summary.contains("hello-from-task"));
        assert!(outcome.summary.contains("exit=Some(0)"));
    }

    #[test]
    fn refuses_without_a_lease() {
        let (gateway, _lease) = gateway_with_shell_lease();
        let outcome = gateway.run(GatewayTask {
            objective: "irrelevant".to_owned(),
            leases: vec![],
        });
        assert!(outcome.summary.starts_with("refused: no lease supplied"));
    }

    #[test]
    fn refuses_for_an_unknown_lease() {
        let (gateway, _lease) = gateway_with_shell_lease();
        let outcome = gateway.run(GatewayTask {
            objective: "irrelevant".to_owned(),
            leases: vec![LeaseId::from_u64(999)],
        });
        assert!(outcome.summary.starts_with("refused:"));
        assert!(outcome.summary.contains("LeaseNotValid"));
    }

    #[test]
    fn claude_code_constructor_sets_the_documented_harness_id_and_invocation() {
        let gateway = SubprocessGateway::claude_code(
            std::env::temp_dir(),
            PolicyEngine::new(),
            SandboxManager::new(),
        );
        assert_eq!(gateway.harness_id(), "claude-code");
        assert_eq!(gateway.program, "claude");
        assert_eq!(gateway.base_args, vec!["-p".to_owned()]);
    }

    #[test]
    fn codex_constructor_sets_the_documented_harness_id_and_invocation() {
        let gateway = SubprocessGateway::codex(
            std::env::temp_dir(),
            PolicyEngine::new(),
            SandboxManager::new(),
        );
        assert_eq!(gateway.harness_id(), "codex");
        assert_eq!(gateway.program, "codex");
        assert_eq!(gateway.base_args, vec!["exec".to_owned()]);
    }

    #[test]
    fn hermes_constructor_sets_the_documented_harness_id_and_invocation() {
        let gateway = SubprocessGateway::hermes(
            std::env::temp_dir(),
            PolicyEngine::new(),
            SandboxManager::new(),
        );
        assert_eq!(gateway.harness_id(), "hermes");
        assert_eq!(gateway.program, "hermes");
        assert_eq!(
            gateway.base_args,
            vec!["chat".to_owned(), "--oneshot".to_owned(), "-q".to_owned()]
        );
    }

    #[test]
    fn known_harness_invocation_resolves_hermes() {
        assert_eq!(
            known_harness_invocation("hermes"),
            Some((
                "hermes",
                vec!["chat".to_owned(), "--oneshot".to_owned(), "-q".to_owned()]
            ))
        );
    }
}
