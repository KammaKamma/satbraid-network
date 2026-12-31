//! The sandbox manager: turns a caller's already-issued [`crate::capability::Lease`] for
//! [`crate::capability::ResourceKind::ShellExecute`] into an actual restricted child process.
//!
//! This is the next narrowest slice after the capability/policy engine and IPC skeleton
//! (`HANDOFF.md`'s "what's built vs. designed" table lists the sandbox manager as design-only
//! before this module). Windows-first per the owner's explicit instruction — the process-spawn
//! path here is cross-platform (`std::process::Command`), but the hardening notes below are
//! Windows-specific and the only platform this module has been exercised on.
//!
//! # What this does
//!
//! [`SandboxManager::spawn`] takes a [`crate::policy::PolicyEngine`] reference, a
//! [`crate::capability::LeaseId`] the caller claims authorizes the run, and a [`SpawnRequest`]. It
//! **re-evaluates the lease itself** (deny-by-default, via [`crate::policy::PolicyEngine::evaluate`])
//! rather than trusting a decision made earlier by another component — a lease that was valid when
//! granted may have been revoked or expired since. Only a [`crate::capability::ResourceKind::ShellExecute`]
//! lease authorizes a spawn; any other resource kind on the named lease is rejected. The child's
//! working directory is confined to the lease's `cwd` allowlist scope (checked with canonical path-component
//! containment, the same primitive [`crate::capability::FsScope::is_subset_of`] is built on — no
//! new containment logic invented here) and its environment is cleared rather than inherited, so a
//! sandboxed process does not implicitly see the daemon's own environment (tokens, paths, etc.).
//!
//! # What containment exists
//!
//! - **Windows Process Tree Containment via Job Objects (Windows builds, [`SandboxBackend::Process`]
//!   only):** Every spawned process is assigned to a dedicated Windows Job Object configured with
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. When a process is terminated via [`SandboxManager::kill`],
//!   [`SandboxManager::kill_all`], or when the `SandboxManager` is dropped, the Job Object is
//!   terminated. This guarantees that both the directly spawned child process and any
//!   descendant/grandchild processes it launched (e.g. child processes spawned via `cmd.exe`) are
//!   reliably killed together. [`SandboxBackend::Docker`] still gets its `docker` CLI client process
//!   wrapped in a Job Object the same way, but that only reaches the client process — the container
//!   it starts is a separate process tree the Job Object cannot see or terminate; `docker run --rm`
//!   is what actually cleans up the container itself.
//! - **macOS/Linux Process Group Containment (`unix` builds):** every spawned process starts in a
//!   new process group of its own ([`unix_pgroup::ProcessGroup`], `std`'s stable
//!   `CommandExt::process_group` — no new dependency). Termination sends `SIGKILL` to the whole
//!   group (negative-pgid `kill`), reaching descendants the direct child spawned, not just the
//!   child itself — the same intent as the Windows Job Object, through a different, weaker OS
//!   primitive (a child that re-`setpgid`s itself can still escape a process group; a Windows Job
//!   Object's containment is kernel-enforced and cannot be escaped that way). **Unverified**: this
//!   project is developed and gated on Windows first, so this path has only been `cargo check`ed
//!   cross-target, never actually run on real macOS or Linux.
//! - **Execution Environment & Directory Scoping:** Process spawning re-evaluates the caller's
//!   [`crate::capability::LeaseId`] against the [`crate::policy::PolicyEngine`] at spawn time. The
//!   child's working directory (`cwd`) is validated against the lease's filesystem scope, and the
//!   process environment is cleared (`env_clear`) so daemon tokens or secrets are not inherited.
//!
//! # What remains out of scope
//!
//! - **Filesystem ACL / AppContainer Scoping:** A spawned child process can still open files outside
//!   its `cwd` by absolute path if OS filesystem permissions permit it. OS-level filesystem ACL
//!   scoping, restricted tokens, or AppContainer isolation remain explicitly out of scope for this
//!   slice and are not implemented here.
//! - **No macOS/Linux native sandbox backend** (`sandbox-exec`, seccomp/namespaces, Landlock) — the
//!   process-group containment above bounds *which processes get killed together*, it is not
//!   filesystem/network/syscall isolation the way those mechanisms are. Windows is first per the
//!   owner's instruction; a real native sandbox backend needs its own research pass. (The Docker
//!   backend is cross-platform wherever Docker itself runs, and is not a substitute for that native
//!   research — Docker may be unavailable or undesired on a given machine, and containers have
//!   their own, different isolation properties.)
//! - **No stdout/stderr capture or artifact wiring** — [`crate::artifact::ArtifactStore`] is still
//!   a reserved, unimplemented trait; a spawned process's output is inherited to the parent's own
//!   streams for now, exactly as `std::process::Command` defaults to.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::capability::{FsScope, LeaseId, ResourceKind};
use crate::policy::{Decision, PolicyEngine};

/// Atomic handle representing the single winning terminal status of a process execution run.
#[derive(Debug, Clone)]
pub struct RunStatusHandle {
    status: Arc<AtomicU8>,
}

impl Default for RunStatusHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl RunStatusHandle {
    /// Creates a status handle initialized to `ProcessStatus::Completed`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            status: Arc::new(AtomicU8::new(ProcessStatus::Completed as u8)),
        }
    }

    /// Creates a status handle initialized to active running state (`0`).
    #[must_use]
    pub fn running() -> Self {
        Self {
            status: Arc::new(AtomicU8::new(0)),
        }
    }

    /// Returns the current process status.
    #[must_use]
    pub fn current(&self) -> ProcessStatus {
        match self.status.load(Ordering::SeqCst) {
            0 => ProcessStatus::Running,
            1 => ProcessStatus::Completed,
            2 => ProcessStatus::TimedOut,
            3 => ProcessStatus::Cancelled,
            4 => ProcessStatus::Revoked,
            5 => ProcessStatus::Error,
            _ => ProcessStatus::Error,
        }
    }

    /// Returns whether the run is still active (not in a terminal state).
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.status.load(Ordering::SeqCst) == (ProcessStatus::Running as u8)
    }

    /// Atomically transitions the run status to `target` if still running (`0`).
    /// Returns the winning terminal status (either `target` if transition succeeded,
    /// or the pre-existing terminal status if already transitioned).
    pub fn try_transition(&self, target: ProcessStatus) -> ProcessStatus {
        let target_u8 = target as u8;
        match self.status.compare_exchange(
            ProcessStatus::Running as u8,
            target_u8,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => target,
            Err(_) => self.current(),
        }
    }
}

/// Host-fixed resource limits for sandbox executions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxLimits {
    /// Maximum allowed objective text bytes (64 KiB default).
    pub max_objective_bytes: usize,
    /// Maximum number of command arguments (256 default).
    pub max_arg_count: usize,
    /// Maximum total bytes across program name and arguments (64 KiB default).
    pub max_arg_bytes: usize,
    /// Maximum captured stdout bytes (1 MiB default).
    pub max_stdout_bytes: usize,
    /// Maximum captured stderr bytes (1 MiB default).
    pub max_stderr_bytes: usize,
    /// Maximum combined stdout + stderr captured bytes (2 MiB default).
    pub max_total_output_bytes: usize,
    /// Default execution timeout (30 seconds default).
    pub default_timeout: Duration,
    /// Maximum concurrent tracked/running sandboxes (32 default).
    pub max_concurrent_runs: usize,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            max_objective_bytes: 64 * 1024,
            max_arg_count: 256,
            max_arg_bytes: 64 * 1024,
            max_stdout_bytes: 1024 * 1024,
            max_stderr_bytes: 1024 * 1024,
            max_total_output_bytes: 2 * 1024 * 1024,
            default_timeout: Duration::from_secs(30),
            max_concurrent_runs: 32,
        }
    }
}

/// Security level of a sandbox execution environment.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum SandboxSecurityLevel {
    /// Local process execution allowed — development and trusted operator tools only.
    /// **UNSAFE_FOR_UNTRUSTED_AGENTS**: Autonomously acting LLM agents MUST NOT use this level.
    TrustedDevelopment,
    /// Hardened container with capability drop, read-only root, and resource limits.
    Restricted,
    /// Untrusted external agent execution (hardened container or gVisor sandbox).
    UntrustedAgent,
    /// High risk / adversarial workloads (MicroVM isolation, zero host mounts, brokered network).
    HighRisk,
}

impl SandboxSecurityLevel {
    /// Returns true if this security level permits autonomous untrusted agent workloads.
    #[must_use]
    pub const fn permits_autonomous_agent(&self) -> bool {
        match self {
            Self::TrustedDevelopment => false,
            Self::Restricted | Self::UntrustedAgent | Self::HighRisk => true,
        }
    }
}

/// Which execution backend a [`SpawnRequest`] runs under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxBackend {
    /// A direct OS child process via `std::process::Command`.
    /// **UNSAFE_FOR_UNTRUSTED_AGENTS**: Process backend provides no filesystem or network containment.
    /// Autonomous agents are forbidden from using this backend by default.
    Process,
    /// A hardened container run via the `docker` CLI with mandatory security constraints:
    /// `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, resource limits,
    /// non-root user, tmpfs `/tmp`, and default `--network none`.
    /// **Docker socket access (`docker.sock`) is strictly forbidden and rejected.**
    Docker {
        /// Container image name.
        image: String,
        /// Container working directory.
        container_workdir: String,
        /// Whether root filesystem is read-only.
        read_only: bool,
        /// Drop all capabilities.
        cap_drop_all: bool,
        /// No new privileges security option.
        no_new_privileges: bool,
        /// Memory limit string (e.g. "512m").
        memory_limit: Option<String>,
        /// CPU limit string (e.g. "1.0").
        cpu_limit: Option<String>,
        /// Max process IDs limit.
        pids_limit: Option<u64>,
        /// Non-root container user.
        user: Option<String>,
        /// Input mount host path.
        input_mount: Option<PathBuf>,
        /// Output mount host path.
        output_mount: Option<PathBuf>,
        /// Network none setting.
        network_none: bool,
    },
    /// Any engine/isolation pairing described by a [`crate::runtime::RuntimeSpec`]: Docker,
    /// Podman, nerdctl, or a Kubernetes pod; runc, gVisor or a micro-VM. Validated against the
    /// request's [`SandboxSecurityLevel`] before anything is spawned.
    Runtime(Box<crate::runtime::RuntimeSpec>),
}

impl SandboxBackend {
    /// Constructs a standard hardened Docker backend config for untrusted workloads.
    #[must_use]
    pub fn hardened_docker(image: String, container_workdir: String) -> Self {
        Self::Docker {
            image,
            container_workdir,
            read_only: true,
            cap_drop_all: true,
            no_new_privileges: true,
            memory_limit: Some("512m".to_string()),
            cpu_limit: Some("1.0".to_string()),
            pids_limit: Some(100),
            user: Some("nobody".to_string()),
            input_mount: None,
            output_mount: None,
            network_none: true,
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    /// Encapsulates a Windows Job Object handle for process tree containment.
    ///
    /// # Safety & Unsafe Rationale
    ///
    /// Raw Win32 FFI calls (`CreateJobObjectW`, `SetInformationJobObject`,
    /// `AssignProcessToJobObject`, `TerminateJobObject`, `CloseHandle`) are isolated
    /// strictly within this internal module. Unsafe blocks are required because `windows-sys`
    /// foreign functions operate on raw handle pointers.
    #[derive(Debug)]
    pub(crate) struct JobObject {
        handle: HANDLE,
    }

    // SAFETY: Windows Job Object handles can be safely sent and shared across threads.
    unsafe impl Send for JobObject {}
    unsafe impl Sync for JobObject {}

    impl JobObject {
        /// Creates a new Windows Job Object configured to terminate all contained
        /// processes when the job object handle is closed or explicitly terminated.
        pub(crate) fn create() -> Result<Self, String> {
            // SAFETY: Creating an unnamed job object with default security attributes.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle == 0 as HANDLE {
                return Err(format!(
                    "CreateJobObjectW failed with OS error code: {}",
                    std::io::Error::last_os_error()
                ));
            }

            // SAFETY: Zeroing struct layout before setting limit flags.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            // SAFETY: Setting JOBOBJECT_EXTENDED_LIMIT_INFORMATION with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const _,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };

            if ok == 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: Closing handle on error path.
                unsafe { CloseHandle(handle) };
                return Err(format!("SetInformationJobObject failed: {err}"));
            }

            Ok(Self { handle })
        }

        /// Assigns a spawned child process to this job object.
        pub(crate) fn assign_child(&self, child: &Child) -> Result<(), String> {
            let proc_handle = child.as_raw_handle() as HANDLE;
            // SAFETY: AssignProcessToJobObject called with valid job handle and valid process handle from Child.
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
            if ok == 0 {
                Err(format!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                ))
            } else {
                Ok(())
            }
        }

        /// Explicitly terminates all processes in the job object.
        pub(crate) fn terminate(&self) {
            // SAFETY: TerminateJobObject called with valid job handle.
            unsafe {
                TerminateJobObject(self.handle, 1);
            }
        }
    }

    impl Drop for JobObject {
        fn drop(&mut self) {
            // SAFETY: Closing the job object handle. Due to JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            // closing the handle also terminates any remaining processes in the job object.
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

/// macOS/Linux process-tree containment: puts the spawned child in its own new process group (via
/// `std::os::unix::process::CommandExt::process_group`, stable `std` — no new dependency) and, on
/// termination, sends `SIGKILL` to the whole group (negative pgid) rather than just the direct
/// child. This is the Unix analogue of [`win_job::JobObject`], not a port of it — process groups and
/// Windows Job Objects are different OS primitives with different guarantees (a process group is
/// just process membership; a child that calls `setpgid` again can still escape it, which a Job
/// Object's kernel-enforced containment does not allow). Shells out to the `kill` command instead of
/// binding `libc::kill` directly, deliberately: this crate has zero non-Windows external
/// dependencies today, and a signal to a process group is exactly the kind of one-shot OS action a
/// subprocess call already covers correctly, matching [`SandboxBackend::Docker`]'s own
/// shell-out-rather-than-link-a-client-library choice for the same reason.
///
/// Exercised on Linux by this crate's test suite; not yet run on macOS.
#[cfg(unix)]
mod unix_pgroup {
    use std::os::unix::process::CommandExt;
    use std::process::Child;

    /// The process group id of a spawned child — equal to the child's own pid, since
    /// [`configure`] always creates a brand-new group rather than joining an existing one.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct ProcessGroup {
        pgid: u32,
    }

    impl ProcessGroup {
        /// Configures `command` to start its child in a new process group of its own, called
        /// before `spawn()`. `process_group(0)` means "use the child's own future pid as the new
        /// group id" — the standard `setpgid(0, 0)` idiom, not a literal group id `0`.
        pub(crate) fn configure(command: &mut std::process::Command) {
            command.process_group(0);
        }

        /// Reads back the process group id after `spawn()` succeeded. Correct only because
        /// [`Self::configure`] was called on the same command first — a child not placed in its
        /// own group would report a stale/inherited pgid here, which is why this type is never
        /// constructed independently of a successful `configure`+`spawn` pair.
        pub(crate) fn from_spawned_child(child: &Child) -> Self {
            Self { pgid: child.id() }
        }

        /// Sends `SIGKILL` to every process in the group, not just the direct child — this is what
        /// actually reaches grandchildren the direct child spawned, the same guarantee
        /// [`win_job::JobObject::terminate`] provides on Windows. An already-empty group is not an
        /// error: there is nothing further to signal.
        ///
        /// This is a direct `kill(2)` and must never go back to running the `kill` program.
        /// procps-ng 4.0.4 parses `kill -KILL -12345` as pid `-1` when the group id starts with
        /// `1`, so ending one sandbox ended **every process the user could signal**. Found
        /// 2026-12-31 when this crate's own test suite took down the machine running it.
        pub(crate) fn terminate(self) {
            let Some(group) = i32::try_from(self.pgid)
                .ok()
                .filter(|raw| *raw > 1)
                .and_then(rustix::process::Pid::from_raw)
            else {
                return;
            };
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
    }
}

/// A tracked sandboxed process handle, bundling the child process, its OS containment object, and
/// the lease that authorized it — the latter exists so [`SandboxManager::kill_by_lease`] can find
/// every process a given lease is responsible for without a caller having to track
/// [`SandboxId`]s itself.
#[derive(Debug)]
struct TrackedProcess {
    child: Arc<Mutex<Child>>,
    lease: LeaseId,
    status_handle: RunStatusHandle,
    #[cfg(windows)]
    job: win_job::JobObject,
    #[cfg(unix)]
    pgroup: unix_pgroup::ProcessGroup,
}

impl TrackedProcess {
    fn terminate_with_status(&mut self, status: ProcessStatus) -> ProcessStatus {
        let final_status = self.status_handle.try_transition(status);
        #[cfg(windows)]
        {
            self.job.terminate();
        }
        #[cfg(unix)]
        {
            self.pgroup.terminate();
        }
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.wait();
        }
        final_status
    }
}

impl Drop for TrackedProcess {
    fn drop(&mut self) {
        let _ = self.terminate_with_status(ProcessStatus::Cancelled);
    }
}

/// A request to spawn one sandboxed child process.
#[derive(Debug, Clone)]
pub struct SpawnRequest {
    /// Which backend runs `program`.
    pub backend: SandboxBackend,
    /// Security level under which this request operates.
    pub security_level: SandboxSecurityLevel,
    /// The executable to run.
    pub program: String,
    /// Arguments passed to `program`.
    pub args: Vec<String>,
    /// The **host** working directory.
    pub cwd: PathBuf,
}

/// Why [`SandboxManager::spawn`] refused to start a process. Deny-by-default, mirroring
/// [`crate::policy::DenyReason`]'s discipline — every variant is a refusal, never a silent
/// downgrade to a narrower-but-still-granted run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    /// The named lease is not currently valid — see the wrapped [`crate::policy::Decision`] deny
    /// reason for why (unknown, revoked, expired).
    LeaseNotValid(crate::policy::DenyReason),
    /// The named lease is valid but does not authorize [`crate::capability::ResourceKind::ShellExecute`].
    WrongResourceKind,
    /// `cwd` in the [`SpawnRequest`] is not within the lease's filesystem scope.
    CwdOutsideScope,
    /// An untrusted autonomous agent attempted to use the uncontained Process backend.
    UntrustedProcessBackendForbidden,
    /// Attempted to mount or expose a Docker socket (`docker.sock`), which is equivalent to host takeover.
    DockerSocketExposedForbidden,
    /// The [`crate::runtime::RuntimeSpec`] is weaker than the security level it claims, or
    /// malformed.
    Runtime(crate::runtime::RuntimeError),
    /// Objective text size exceeds configured limit.
    ObjectiveTooLarge {
        /// Actual byte size of objective.
        size: usize,
        /// Maximum allowed byte limit.
        limit: usize,
    },
    /// Command arguments exceeded count or byte limit.
    ArgumentLimitExceeded {
        /// Number of arguments supplied.
        count: usize,
        /// Total byte size of arguments.
        bytes: usize,
    },
    /// Maximum concurrent running sandboxes limit reached.
    MaxConcurrentRunsReached {
        /// Maximum concurrent runs limit.
        limit: usize,
    },
    /// Process execution timed out.
    TimedOut {
        /// Configured timeout duration.
        duration: Duration,
    },
    /// Process execution was cancelled.
    Cancelled,
    /// Process execution was revoked.
    Revoked,
    /// The OS refused to start the process; the message is `io::Error`'s own display text, not
    /// reconstructed — never swallowed as a silent no-op.
    Spawn(String),
}

/// Opaque handle for one running sandboxed process, assigned by [`SandboxManager::spawn`] — never
/// constructed by a caller, mirroring [`LeaseId`]'s own discipline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SandboxId(u64);

impl SandboxId {
    /// The raw numeric id, for callers (e.g. [`crate::daemon`]) serializing it over the wire.
    #[must_use]
    pub(crate) fn as_u64(self) -> u64 {
        self.0
    }
}

/// Tracks and can terminate every process it has spawned. Holds no lease-issuing authority itself
/// — every spawn re-checks the caller-supplied [`LeaseId`] against the [`PolicyEngine`] passed in,
/// so this manager cannot be used to bypass the policy engine by holding a stale decision.
#[derive(Debug, Default)]
pub struct SandboxManager {
    next_id: u64,
    limits: SandboxLimits,
    running: HashMap<SandboxId, TrackedProcess>,
}

impl SandboxManager {
    /// A fresh manager with no running processes and default limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A fresh manager with custom resource limits.
    #[must_use]
    pub fn with_limits(limits: SandboxLimits) -> Self {
        Self {
            next_id: 0,
            limits,
            running: HashMap::new(),
        }
    }

    /// Returns the resource limits configured for this manager.
    #[must_use]
    pub fn limits(&self) -> &SandboxLimits {
        &self.limits
    }

    /// How many processes are currently tracked as running. Does not reap exited children —
    /// [`SandboxManager::reap_exited`] does that explicitly, so this count can include processes
    /// that have already exited but not yet been reaped.
    #[must_use]
    pub fn running_count(&self) -> usize {
        self.running.len()
    }

    /// Re-evaluates `lease` against `policy` at `now`, checks it authorizes `ShellExecute` with a
    /// scope covering `request.cwd`, and only then spawns the process. Returns the new process's
    /// [`SandboxId`] on success. On Windows, assigns the spawned child process to a new Windows
    /// Job Object configured to terminate the entire process tree upon closure/kill.
    pub fn spawn(
        &mut self,
        policy: &PolicyEngine,
        lease: LeaseId,
        resource: &ResourceKind,
        request: SpawnRequest,
        now: SystemTime,
    ) -> Result<SandboxId, SandboxError> {
        self.spawn_internal(policy, lease, resource, request, now, false)
    }

    /// Same authorization/validation path as [`Self::spawn`], with one addition: when
    /// `capture_output` is set, the child's stdout/stderr are piped instead of inherited, so a
    /// caller (namely [`Self::spawn_and_wait_with_timeout`]) can read them back. [`Self::spawn`]
    /// always passes `false` here — a tracked, fire-and-forget process keeps inheriting stdio
    /// exactly as before, so nothing reads (or must read) its pipes to prevent it blocking on a
    /// full pipe buffer.
    fn spawn_internal(
        &mut self,
        policy: &PolicyEngine,
        lease: LeaseId,
        resource: &ResourceKind,
        request: SpawnRequest,
        now: SystemTime,
        capture_output: bool,
    ) -> Result<SandboxId, SandboxError> {
        match policy.evaluate(lease, now) {
            Decision::Allow => {}
            Decision::Deny(reason) => return Err(SandboxError::LeaseNotValid(reason)),
        }

        let ResourceKind::ShellExecute(scope) = resource else {
            return Err(SandboxError::WrongResourceKind);
        };
        if !cwd_within_scope(scope, &request.cwd) {
            return Err(SandboxError::CwdOutsideScope);
        }

        if self.running.len() >= self.limits.max_concurrent_runs {
            return Err(SandboxError::MaxConcurrentRunsReached {
                limit: self.limits.max_concurrent_runs,
            });
        }

        let arg_count = request.args.len();
        let mut total_arg_bytes = request.program.len();
        for arg in &request.args {
            total_arg_bytes = total_arg_bytes.saturating_add(arg.len());
        }

        if arg_count > self.limits.max_arg_count || total_arg_bytes > self.limits.max_arg_bytes {
            return Err(SandboxError::ArgumentLimitExceeded {
                count: arg_count,
                bytes: total_arg_bytes,
            });
        }

        if request.backend == SandboxBackend::Process
            && request.security_level != SandboxSecurityLevel::TrustedDevelopment
        {
            return Err(SandboxError::UntrustedProcessBackendForbidden);
        }

        if let SandboxBackend::Docker {
            input_mount,
            output_mount,
            ..
        } = &request.backend
        {
            let is_docker_socket = |p: &PathBuf| {
                let s = p.to_string_lossy().to_lowercase();
                s.contains("docker.sock") || s.contains("docker_engine")
            };
            if is_docker_socket(&request.cwd)
                || input_mount.as_ref().is_some_and(is_docker_socket)
                || output_mount.as_ref().is_some_and(is_docker_socket)
            {
                return Err(SandboxError::DockerSocketExposedForbidden);
            }
        }

        if let SandboxBackend::Runtime(spec) = &request.backend {
            if !request.security_level.permits_autonomous_agent() {
                return Err(SandboxError::Runtime(
                    crate::runtime::RuntimeError::LevelNotForAgents,
                ));
            }
            spec.validate(request.security_level)
                .map_err(SandboxError::Runtime)?;
            let cwd = request.cwd.to_string_lossy().to_lowercase();
            if ["docker.sock", "podman.sock", "containerd.sock", "crio.sock"]
                .iter()
                .any(|n| cwd.contains(n))
            {
                return Err(SandboxError::DockerSocketExposedForbidden);
            }
        }

        #[cfg(windows)]
        let job = win_job::JobObject::create().map_err(SandboxError::Spawn)?;

        let mut command = build_command(&request, capture_output);
        #[cfg(unix)]
        unix_pgroup::ProcessGroup::configure(&mut command);

        let child = command
            .spawn()
            .map_err(|e| SandboxError::Spawn(e.to_string()))?;

        #[cfg(windows)]
        if let Err(err) = job.assign_child(&child) {
            let mut child = child;
            let _ = child.kill();
            let _ = child.wait();
            return Err(SandboxError::Spawn(err));
        }

        #[cfg(unix)]
        let pgroup = unix_pgroup::ProcessGroup::from_spawned_child(&child);

        let child_arc = Arc::new(Mutex::new(child));
        let status_handle = RunStatusHandle::running();

        let tracked = TrackedProcess {
            child: child_arc,
            lease,
            status_handle,
            #[cfg(windows)]
            job,
            #[cfg(unix)]
            pgroup,
        };

        let id = SandboxId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.running.insert(id, tracked);
        Ok(id)
    }

    /// Kills one tracked process immediately, terminating its job object (and all descendant
    /// processes) on Windows with status `ProcessStatus::Cancelled`. Returns true if killed.
    pub fn kill(&mut self, id: SandboxId) -> bool {
        self.kill_with_status(id, ProcessStatus::Cancelled)
    }

    /// Kills one tracked process with an explicit terminal status transition.
    pub fn kill_with_status(&mut self, id: SandboxId, status: ProcessStatus) -> bool {
        match self.running.remove(&id) {
            Some(mut proc) => {
                let _ = proc.terminate_with_status(status);
                true
            }
            None => false,
        }
    }

    /// The emergency "stop everything this manager started" control — mirrors
    /// [`crate::policy::PolicyEngine::revoke_all`]'s role for leases. Returns how many processes
    /// were actually killed.
    pub fn kill_all(&mut self) -> usize {
        let ids: Vec<SandboxId> = self.running.keys().copied().collect();
        let mut killed = 0usize;
        for id in ids {
            if self.kill(id) {
                killed = killed.saturating_add(1);
            }
        }
        killed
    }

    /// Kills every currently-running process this manager tracks as having been spawned under
    /// `lease` — the piece [`crate::daemon::Daemon`]'s `REVOKE` command was missing when it was
    /// first added (see that module's own docs): revoking a lease is of limited use if a process
    /// it already authorized just keeps running. Returns how many were actually killed; `0` for a
    /// lease with no currently-tracked processes, which is not an error — an unknown or
    /// already-expired lease simply has nothing left to kill.
    pub fn kill_by_lease(&mut self, lease: LeaseId) -> usize {
        let ids: Vec<SandboxId> = self
            .running
            .iter()
            .filter(|(_, proc)| proc.lease == lease)
            .map(|(id, _)| *id)
            .collect();
        let mut killed = 0usize;
        for id in ids {
            if self.kill_with_status(id, ProcessStatus::Revoked) {
                killed = killed.saturating_add(1);
            }
        }
        killed
    }

    /// Stops tracked processes authorized by a lease or any of its delegated descendants.
    /// The caller must retain the policy lock through this operation to serialize with spawn.
    pub fn kill_lease_tree(&mut self, policy: &PolicyEngine, root: LeaseId) -> usize {
        let ids: Vec<SandboxId> = self
            .running
            .iter()
            .filter(|(_, process)| policy.is_within_lease_tree(process.lease, root))
            .map(|(id, _)| *id)
            .collect();
        let mut killed = 0usize;
        for id in ids {
            if self.kill_with_status(id, ProcessStatus::Revoked) {
                killed = killed.saturating_add(1);
            }
        }
        killed
    }

    /// Drops any tracked handle whose process has already exited on its own, without killing
    /// anything still running. Returns how many were reaped.
    pub fn reap_exited(&mut self) -> usize {
        let exited: Vec<SandboxId> = self
            .running
            .iter_mut()
            .filter_map(|(id, proc)| {
                let mut guard = proc.child.lock().ok()?;
                match guard.try_wait() {
                    Ok(Some(_)) => Some(*id),
                    _ => None,
                }
            })
            .collect();
        for id in &exited {
            self.running.remove(id);
        }
        exited.len()
    }

    /// Same authorization path as [`Self::spawn`] — re-checks `lease` against `policy` and
    /// requires [`ResourceKind::ShellExecute`] — but blocks until the process exits and returns
    /// its captured stdout/stderr/exit status instead of tracking it as a running sandbox. Exists
    /// for callers that need a request/response result (e.g. an [`crate::gateway::AgentGateway`]
    /// running an [`crate::gateway::ObservabilityFidelity::OpaqueWorker`] harness as one bounded
    /// subprocess call) rather than a fire-and-forget long-lived process — [`Self::spawn`] remains
    /// the right choice for anything meant to keep running and be `kill`ed later. Not tracked in
    /// `running`, so [`Self::kill_all`]/[`Self::kill_by_lease`] have no effect on a call already in
    /// progress; the process is not left running past this call either way.
    pub fn spawn_and_wait(
        &mut self,
        policy: &PolicyEngine,
        lease: LeaseId,
        resource: &ResourceKind,
        request: SpawnRequest,
        now: SystemTime,
    ) -> Result<ProcessOutcome, SandboxError> {
        self.spawn_and_wait_with_timeout(
            policy,
            lease,
            resource,
            request,
            now,
            self.limits.default_timeout,
        )
    }

    /// Spawns a process and blocks until completion or `timeout`, concurrently draining stdout and
    /// stderr pipes up to host-fixed limits to prevent pipe deadlocks.
    pub fn spawn_and_wait_with_timeout(
        &mut self,
        policy: &PolicyEngine,
        lease: LeaseId,
        resource: &ResourceKind,
        request: SpawnRequest,
        now: SystemTime,
        timeout: Duration,
    ) -> Result<ProcessOutcome, SandboxError> {
        let sandbox_id = self.spawn_internal(policy, lease, resource, request, now, true)?;

        let (child_arc, status_handle, stdout_pipe, stderr_pipe) = {
            let proc = self
                .running
                .get_mut(&sandbox_id)
                .ok_or_else(|| SandboxError::Spawn("tracked process disappeared".to_string()))?;
            let mut child_guard = proc
                .child
                .lock()
                .map_err(|_| SandboxError::Spawn("child process mutex poisoned".to_string()))?;
            let stdout_pipe = child_guard.stdout.take();
            let stderr_pipe = child_guard.stderr.take();

            (
                proc.child.clone(),
                proc.status_handle.clone(),
                stdout_pipe,
                stderr_pipe,
            )
        };

        let max_stdout = self.limits.max_stdout_bytes;
        let stdout_handle = std::thread::spawn(move || {
            if let Some(pipe) = stdout_pipe {
                drain_pipe(pipe, max_stdout)
            } else {
                PipeDrainResult::default()
            }
        });

        let max_stderr = self.limits.max_stderr_bytes;
        let stderr_handle = std::thread::spawn(move || {
            if let Some(pipe) = stderr_pipe {
                drain_pipe(pipe, max_stderr)
            } else {
                PipeDrainResult::default()
            }
        });

        let start = std::time::Instant::now();
        let mut exit_code = None;

        loop {
            if !status_handle.is_running() {
                break;
            }

            let check_res = {
                if let Ok(mut child) = child_arc.lock() {
                    child.try_wait()
                } else {
                    break;
                }
            };

            match check_res {
                Ok(Some(exit_status)) => {
                    exit_code = exit_status.code();
                    let target_status = if exit_status.success() {
                        ProcessStatus::Completed
                    } else {
                        ProcessStatus::Error
                    };
                    let _ = status_handle.try_transition(target_status);
                    break;
                }
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        let _ = self.kill_with_status(sandbox_id, ProcessStatus::TimedOut);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = self.kill_with_status(sandbox_id, ProcessStatus::Error);
                    break;
                }
            }
        }

        self.running.remove(&sandbox_id);

        let stdout_res = stdout_handle.join().unwrap_or_default();
        let stderr_res = stderr_handle.join().unwrap_or_default();

        let mut stdout_str = stdout_res.data;
        let mut stderr_str = stderr_res.data;
        let mut stdout_truncated = stdout_res.truncated;
        let mut stderr_truncated = stderr_res.truncated;

        let total_bytes = stdout_str.len().saturating_add(stderr_str.len());
        if total_bytes > self.limits.max_total_output_bytes {
            let excess = total_bytes.saturating_sub(self.limits.max_total_output_bytes);
            if stderr_str.len() >= excess {
                let new_len = stderr_str.len().saturating_sub(excess);
                truncate_to_char_boundary(&mut stderr_str, new_len);
                stderr_truncated = true;
            } else {
                let remaining_excess = excess.saturating_sub(stderr_str.len());
                stderr_str.clear();
                stderr_truncated = true;
                let new_stdout_len = stdout_str.len().saturating_sub(remaining_excess);
                truncate_to_char_boundary(&mut stdout_str, new_stdout_len);
                stdout_truncated = true;
            }
        }

        Ok(ProcessOutcome {
            exit_code,
            stdout: stdout_str,
            stderr: stderr_str,
            stdout_truncated,
            stderr_truncated,
            status: status_handle.current(),
        })
    }
}

/// Builds the not-yet-spawned `std::process::Command` for `request`, identically for
/// [`SandboxManager::spawn`] (tracked, backgrounded) and [`SandboxManager::spawn_and_wait`]
/// (blocking, output-capturing) — one place decides how a [`SpawnRequest`] becomes an OS command,
/// so the two entry points cannot silently diverge on backend handling.
fn build_command(request: &SpawnRequest, capture_output: bool) -> std::process::Command {
    let mut command = match &request.backend {
        SandboxBackend::Process => {
            let mut command = std::process::Command::new(&request.program);
            command
                .args(&request.args)
                .current_dir(&request.cwd)
                .env_clear();
            command
        }
        SandboxBackend::Docker {
            image,
            container_workdir,
            read_only,
            cap_drop_all,
            no_new_privileges,
            memory_limit,
            cpu_limit,
            pids_limit,
            user,
            input_mount,
            output_mount,
            network_none,
        } => {
            let mut command = std::process::Command::new("docker");
            let mut args = vec!["run".to_string(), "--rm".to_string()];

            if *read_only {
                args.push("--read-only".to_string());
            }
            if *cap_drop_all {
                args.push("--cap-drop=ALL".to_string());
            }
            if *no_new_privileges {
                args.push("--security-opt".to_string());
                args.push("no-new-privileges:true".to_string());
            }
            if let Some(mem) = memory_limit {
                args.push("-m".to_string());
                args.push(mem.clone());
            }
            if let Some(cpus) = cpu_limit {
                args.push("--cpus".to_string());
                args.push(cpus.clone());
            }
            if let Some(pids) = pids_limit {
                args.push(format!("--pids-limit={pids}"));
            }
            if let Some(u) = user {
                args.push("-u".to_string());
                args.push(u.clone());
            }
            if *network_none {
                args.push("--network".to_string());
                args.push("none".to_string());
            }

            args.push("--tmpfs".to_string());
            args.push("/tmp:rw,noexec,nosuid,nodev,size=64m".to_string());

            if let Some(input) = input_mount {
                args.push("-v".to_string());
                args.push(format!("{}:/input:ro", input.to_string_lossy()));
            }
            if let Some(output) = output_mount {
                args.push("-v".to_string());
                args.push(format!("{}:/output:rw", output.to_string_lossy()));
            }

            let cwd_str = request.cwd.to_string_lossy().into_owned();
            let mount = format!("{cwd_str}:{container_workdir}");
            args.push("-v".to_string());
            args.push(mount);

            args.push("-w".to_string());
            args.push(container_workdir.clone());

            args.push(image.clone());
            args.push(request.program.clone());
            args.extend(request.args.iter().cloned());

            command.args(args).env_clear();
            command
        }
        SandboxBackend::Runtime(spec) => {
            let program = &request.program;
            let mut command = std::process::Command::new(spec.engine.binary());
            let args = if spec.engine == crate::runtime::Engine::Kubernetes {
                spec.kubectl_args(&crate::runtime::fresh_run_name(), program, &request.args)
            } else {
                // A high-risk workload gets no host directory at all; the cwd was still checked
                // against the lease scope, it is just not mounted.
                let mount_cwd = request.security_level != SandboxSecurityLevel::HighRisk;
                spec.oci_args(&request.cwd, mount_cwd, program, &request.args)
            };
            command.args(args).env_clear();
            for name in spec.engine.client_env() {
                if let Some(value) = std::env::var_os(name) {
                    command.env(name, value);
                }
            }
            command
        }
    };

    if capture_output {
        command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
    }

    // Windows PowerShell and parts of the Win32 runtime require the operating-system root even
    // when every user-controlled/inheritable environment variable is intentionally removed.
    // Restore only these non-secret OS location variables; in particular, do not restore PATH,
    // HOME/USERPROFILE, credentials, tokens, or application configuration.
    #[cfg(windows)]
    for name in ["SystemRoot", "WINDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }

    command
}

/// Status outcome of a process execution run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessStatus {
    /// Process is currently active/running.
    Running = 0,
    /// Process exited normally.
    Completed = 1,
    /// Process timed out and was killed.
    TimedOut = 2,
    /// Process was explicitly cancelled.
    Cancelled = 3,
    /// Process was terminated due to lease revocation.
    Revoked = 4,
    /// Process exited with a non-zero exit code or OS execution error.
    Error = 5,
}

/// The result of [`SandboxManager::spawn_and_wait`]: everything an [`crate::gateway::AgentGateway`]
/// implementation needs to report an [`crate::gateway::ObservabilityFidelity::OpaqueWorker`]
/// outcome — inputs/outputs and exit status, nothing about how the process got there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOutcome {
    /// The process's exit code, or `None` if it was terminated by a signal or timeout.
    pub exit_code: Option<i32>,
    /// Captured standard output, lossily converted to UTF-8 (never fails, never panics).
    pub stdout: String,
    /// Captured standard error, lossily converted to UTF-8.
    pub stderr: String,
    /// Whether stdout was truncated due to capture limits.
    pub stdout_truncated: bool,
    /// Whether stderr was truncated due to capture limits.
    pub stderr_truncated: bool,
    /// The terminal status of the process execution.
    pub status: ProcessStatus,
}

#[derive(Debug, Clone, Default)]
struct PipeDrainResult {
    data: String,
    truncated: bool,
    #[allow(dead_code)]
    bytes_read: usize,
}

fn drain_pipe<R: std::io::Read>(mut reader: R, limit: usize) -> PipeDrainResult {
    let mut captured = Vec::new();
    let mut buf = [0u8; 4096];
    let mut total_read: usize = 0;
    let mut truncated = false;

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total_read = total_read.saturating_add(n);
                if captured.len() < limit {
                    let available = limit.saturating_sub(captured.len());
                    let to_take = n.min(available);
                    captured.extend_from_slice(&buf[..to_take]);
                    if n > to_take {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
    }

    let mut data = String::from_utf8_lossy(&captured).into_owned();
    truncate_to_char_boundary(&mut data, limit);

    PipeDrainResult {
        data,
        truncated,
        bytes_read: total_read,
    }
}

fn truncate_to_char_boundary(s: &mut String, max_len: usize) {
    if s.len() <= max_len {
        return;
    }
    let mut new_len = max_len;
    while new_len > 0 && !s.is_char_boundary(new_len) {
        new_len = new_len.saturating_sub(1);
    }
    s.truncate(new_len);
}

/// Safely checks whether `requested` path is canonicalized/normalized as a descendant of (or equal to) `allowed_root`.
/// Uses real path component semantics instead of naive string prefix checks.
/// Resolves symlinks, `..` traversals, and handles non-existent trailing components.
#[must_use]
pub fn is_path_descendant(requested: &std::path::Path, allowed_root: &std::path::Path) -> bool {
    let allowed_str = allowed_root.to_string_lossy();
    if allowed_str.is_empty() {
        return true;
    }

    let req_str = requested.to_string_lossy();
    if req_str.is_empty() {
        return false;
    }

    let canonical_root = match canonicalize_or_normalize(allowed_root) {
        Some(path) => path,
        None => return false,
    };

    let canonical_req = match canonicalize_or_normalize(requested) {
        Some(path) => path,
        None => return false,
    };

    canonical_req.starts_with(&canonical_root)
}

/// Normalizes or canonicalizes a path. If the path exists on disk, `fs::canonicalize` is used to resolve
/// all symlinks and relative segments. If parts of the path do not exist yet (e.g. new output files/dirs),
/// it canonicalizes the deepest existing parent and appends the normalized non-existent components.
fn canonicalize_or_normalize(path: &std::path::Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(clean_windows_prefix(canon));
    }

    let mut stack = Vec::new();
    let mut curr = path.to_path_buf();

    while !curr.exists() {
        if let Some(filename) = curr.file_name() {
            let filename_str = filename.to_string_lossy();
            if filename_str == ".." || filename_str == "." {
                return None;
            }
            stack.push(filename.to_os_string());
            if let Some(parent) = curr.parent() {
                curr = parent.to_path_buf();
            } else {
                break;
            }
        } else {
            break;
        }
    }

    let mut base = if curr.exists() {
        std::fs::canonicalize(&curr).ok()?
    } else {
        normalize_path_components(path)
    };

    base = clean_windows_prefix(base);

    while let Some(segment) = stack.pop() {
        base.push(segment);
    }

    Some(normalize_path_components(&base))
}

fn clean_windows_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let path_str = path.to_string_lossy();
        if let Some(stripped) = path_str.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path
}

fn normalize_path_components(path: &std::path::Path) -> PathBuf {
    use std::path::Component;
    let mut components = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(Component::Normal(_)) = components.last() {
                    components.pop();
                } else {
                    components.push(comp);
                }
            }
            _ => components.push(comp),
        }
    }
    components.iter().collect()
}

/// Whether `cwd` falls within `scope`'s allowed prefixes — canonical component-based containment.
#[must_use]
pub fn cwd_within_scope(scope: &FsScope, cwd: &std::path::Path) -> bool {
    scope.allowed_prefixes.iter().any(|prefix| {
        if prefix.is_empty() {
            true
        } else {
            is_path_descendant(cwd, std::path::Path::new(prefix))
        }
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
mod tests {
    use super::*;
    use crate::capability::{AgentId, Approval, FsScope, ResourceKind, Ttl};
    use crate::policy::GrantRequest;
    use std::time::Duration;

    #[cfg(windows)]
    fn windows_powershell() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"))
            .join("System32/WindowsPowerShell/v1.0/powershell.exe")
    }

    #[cfg(windows)]
    struct TemporaryTestFile(PathBuf);

    #[cfg(windows)]
    impl TemporaryTestFile {
        fn new(extension: &str, bytes: &[u8]) -> Self {
            static NEXT_FILE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let sequence = NEXT_FILE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "satbraid-sandbox-{}-{sequence}.{extension}",
                std::process::id()
            ));
            std::fs::write(&path, bytes).expect("write temporary sandbox test helper");
            Self(path)
        }

        fn short_executable(bytes: &[u8]) -> Self {
            // tasklist.exe truncates long image names in its text output. Keep this deliberately
            // short so the process-presence assertion observes the exact, unique executable.
            let path = std::env::temp_dir().join(format!("sbg{}.exe", std::process::id()));
            std::fs::write(&path, bytes).expect("write temporary sandbox test executable");
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    #[cfg(windows)]
    impl Drop for TemporaryTestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// An unrestricted `FsScope` — matches any path, since `""` is a prefix of every string. Used
    /// by tests that grant a `ShellExecute` lease but aren't testing `cwd` scoping itself.
    fn unrestricted() -> FsScope {
        FsScope {
            allowed_prefixes: vec![String::new()],
        }
    }

    fn shell_lease(policy: &mut PolicyEngine) -> LeaseId {
        shell_lease_scoped(policy, unrestricted())
    }

    fn shell_lease_scoped(policy: &mut PolicyEngine, scope: FsScope) -> LeaseId {
        policy.grant(
            GrantRequest {
                subject: AgentId("agent-1".into()),
                resource: ResourceKind::ShellExecute(scope),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            SystemTime::now(),
        )
    }

    #[test]
    fn spawn_denied_for_unknown_lease() {
        let policy = PolicyEngine::new();
        let mut mgr = SandboxManager::new();
        let err = mgr
            .spawn(
                &policy,
                LeaseId(999),
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: "irrelevant".into(),
                    args: vec![],
                    cwd: PathBuf::from("."),
                },
                SystemTime::now(),
            )
            .unwrap_err();
        assert!(matches!(err, SandboxError::LeaseNotValid(_)));
    }

    #[test]
    fn spawn_denied_for_wrong_resource_kind() {
        let mut policy = PolicyEngine::new();
        let lease = policy.grant(
            GrantRequest {
                subject: AgentId("agent-1".into()),
                resource: ResourceKind::NostrPublish,
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            SystemTime::now(),
        );
        let mut mgr = SandboxManager::new();
        let err = mgr
            .spawn(
                &policy,
                lease,
                &ResourceKind::NostrPublish,
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: "irrelevant".into(),
                    args: vec![],
                    cwd: PathBuf::from("."),
                },
                SystemTime::now(),
            )
            .unwrap_err();
        assert_eq!(err, SandboxError::WrongResourceKind);
    }

    #[test]
    fn spawn_denied_after_revoke() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let _ = policy.revoke(lease);
        let mut mgr = SandboxManager::new();
        let err = mgr
            .spawn(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: "irrelevant".into(),
                    args: vec![],
                    cwd: PathBuf::from("."),
                },
                SystemTime::now(),
            )
            .unwrap_err();
        assert!(matches!(err, SandboxError::LeaseNotValid(_)));
    }

    #[test]
    fn spawn_real_process_and_kill_all() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        #[cfg(windows)]
        let (program, args) = (
            "cmd".to_string(),
            vec![
                "/C".to_string(),
                PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"))
                    .join("System32/ping.exe")
                    .to_string_lossy()
                    .into_owned(),
                "-n".to_string(),
                "5".to_string(),
                "127.0.0.1".to_string(),
            ],
        );
        #[cfg(not(windows))]
        let (program, args) = ("sleep".to_string(), vec!["5".to_string()]);

        let id = mgr
            .spawn(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program,
                    args,
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
            )
            .expect("spawn should succeed for a valid ShellExecute lease");

        assert_eq!(mgr.running_count(), 1);
        assert_eq!(mgr.kill_all(), 1);
        assert_eq!(mgr.running_count(), 0);
        // killing again finds nothing left
        assert!(!mgr.kill(id));
    }

    #[test]
    fn spawn_and_wait_captures_real_stdout_and_exit_code() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        #[cfg(windows)]
        let (program, args) = (
            "cmd".to_string(),
            vec!["/C".to_string(), "echo hi".to_string()],
        );
        #[cfg(not(windows))]
        let (program, args) = ("echo".to_string(), vec!["hi".to_string()]);

        let outcome = mgr
            .spawn_and_wait(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program,
                    args,
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
            )
            .expect("spawn_and_wait should succeed for a valid ShellExecute lease");

        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.stdout.contains("hi"));
        // spawn_and_wait never tracks the (already-exited) process
        assert_eq!(mgr.running_count(), 0);
    }

    #[test]
    fn spawn_refuses_a_cwd_outside_the_leases_scope() {
        let mut policy = PolicyEngine::new();
        let scoped = FsScope {
            allowed_prefixes: vec!["C:\\allowed-sandbox-root".to_owned()],
        };
        let lease = shell_lease_scoped(&mut policy, scoped.clone());
        let mut mgr = SandboxManager::new();

        let err = mgr
            .spawn(
                &policy,
                lease,
                &ResourceKind::ShellExecute(scoped),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: "irrelevant".into(),
                    args: vec![],
                    cwd: PathBuf::from("C:\\somewhere-else-entirely"),
                },
                SystemTime::now(),
            )
            .unwrap_err();

        assert_eq!(err, SandboxError::CwdOutsideScope);
        assert_eq!(mgr.running_count(), 0);
    }

    #[test]
    fn spawn_and_wait_refuses_a_cwd_outside_the_leases_scope() {
        let mut policy = PolicyEngine::new();
        let scoped = FsScope {
            allowed_prefixes: vec!["C:\\allowed-sandbox-root".to_owned()],
        };
        let lease = shell_lease_scoped(&mut policy, scoped.clone());
        let mut mgr = SandboxManager::new();

        let err = mgr
            .spawn_and_wait(
                &policy,
                lease,
                &ResourceKind::ShellExecute(scoped),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: "irrelevant".into(),
                    args: vec![],
                    cwd: PathBuf::from("C:\\somewhere-else-entirely"),
                },
                SystemTime::now(),
            )
            .unwrap_err();

        assert_eq!(err, SandboxError::CwdOutsideScope);
    }

    #[test]
    fn spawn_allows_a_cwd_actually_within_the_leases_scope() {
        let mut policy = PolicyEngine::new();
        let real_dir = std::env::temp_dir();
        let scoped = FsScope {
            allowed_prefixes: vec![real_dir.to_string_lossy().into_owned()],
        };
        let lease = shell_lease_scoped(&mut policy, scoped.clone());
        let mut mgr = SandboxManager::new();

        #[cfg(windows)]
        let (program, args) = (
            "cmd".to_string(),
            vec!["/C".to_string(), "exit".to_string()],
        );
        #[cfg(not(windows))]
        let (program, args) = ("true".to_string(), vec![]);

        let id = mgr
            .spawn(
                &policy,
                lease,
                &ResourceKind::ShellExecute(scoped),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program,
                    args,
                    cwd: real_dir,
                },
                SystemTime::now(),
            )
            .expect("a cwd genuinely within the lease's own scope must be allowed");

        assert_eq!(mgr.kill_all(), 1);
        let _ = id;
    }

    #[test]
    fn spawn_and_wait_denied_for_unknown_lease() {
        let policy = PolicyEngine::new();
        let mut mgr = SandboxManager::new();
        let err = mgr
            .spawn_and_wait(
                &policy,
                LeaseId(999),
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: "irrelevant".into(),
                    args: vec![],
                    cwd: PathBuf::from("."),
                },
                SystemTime::now(),
            )
            .unwrap_err();
        assert!(matches!(err, SandboxError::LeaseNotValid(_)));
    }

    #[test]
    fn spawn_and_wait_denied_for_wrong_resource_kind() {
        let mut policy = PolicyEngine::new();
        let lease = policy.grant(
            GrantRequest {
                subject: AgentId("agent-1".into()),
                resource: ResourceKind::NostrPublish,
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            SystemTime::now(),
        );
        let mut mgr = SandboxManager::new();
        let err = mgr
            .spawn_and_wait(
                &policy,
                lease,
                &ResourceKind::NostrPublish,
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: "irrelevant".into(),
                    args: vec![],
                    cwd: PathBuf::from("."),
                },
                SystemTime::now(),
            )
            .unwrap_err();
        assert_eq!(err, SandboxError::WrongResourceKind);
    }

    #[test]
    fn spawn_and_wait_denied_after_revoke() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let _ = policy.revoke(lease);
        let mut mgr = SandboxManager::new();
        let err = mgr
            .spawn_and_wait(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: "irrelevant".into(),
                    args: vec![],
                    cwd: PathBuf::from("."),
                },
                SystemTime::now(),
            )
            .unwrap_err();
        assert!(matches!(err, SandboxError::LeaseNotValid(_)));
    }

    #[test]
    fn kill_by_lease_only_kills_processes_under_that_lease() {
        let mut policy = PolicyEngine::new();
        let lease_a = shell_lease(&mut policy);
        let lease_b = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        let program = if cfg!(windows) { "cmd" } else { "sleep" };
        let args: Vec<String> = if cfg!(windows) {
            vec!["/C".into(), "exit".into()]
        } else {
            vec!["5".into()]
        };
        let spawn = |mgr: &mut SandboxManager, lease: LeaseId| {
            mgr.spawn(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: program.to_string(),
                    args: args.clone(),
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
            )
            .expect("spawn should succeed for a valid ShellExecute lease")
        };

        spawn(&mut mgr, lease_a);
        spawn(&mut mgr, lease_b);
        assert_eq!(mgr.running_count(), 2);

        assert_eq!(mgr.kill_by_lease(lease_a), 1);
        assert_eq!(mgr.running_count(), 1);

        // killing lease_a again finds nothing left under it — lease_b's process is untouched.
        assert_eq!(mgr.kill_by_lease(lease_a), 0);
        assert_eq!(mgr.running_count(), 1);

        assert_eq!(mgr.kill_all(), 1);
    }

    #[test]
    fn kill_by_lease_on_unknown_lease_is_zero_not_an_error() {
        let mut mgr = SandboxManager::new();
        assert_eq!(mgr.kill_by_lease(LeaseId(999)), 0);
    }

    #[cfg(windows)]
    #[test]
    fn job_object_terminates_grandchild_process() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        // Give the grandchild a unique image name so other concurrently-running tests (some of
        // which also use ping as a portable wait primitive) cannot create false positives.
        // A copy of cmd.exe counting in a loop: unlike a copied ping.exe it needs no language file
        // beside it and no network, so it also stays alive on a server edition of Windows.
        let source_cmd =
            PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"))
                .join("System32/cmd.exe");
        let grandchild =
            TemporaryTestFile::short_executable(&std::fs::read(source_cmd).expect("cmd"));
        let image_name = grandchild
            .path()
            .file_name()
            .expect("temporary executable name")
            .to_string_lossy()
            .into_owned();
        // cmd.exe is the direct child; its uniquely-named copy is the grandchild. The first loop is
        // a short delay that gives spawn_internal time to assign the child to the Job before it
        // starts anything. No argument contains a space, so cmd.exe receives the line unquoted.
        // Its own path must not contain a forward slash: it would read "/cmd.exe" as "/c md.exe".
        let mut args: Vec<String> = "/d /c (for /L %i in (1,1,50000) do @set _=1)&"
            .split(' ')
            .map(str::to_string)
            .collect();
        args.push(grandchild.path().to_string_lossy().into_owned());
        args.extend(
            "/d /c for /L %i in (1,1,2000000000) do @set _=1"
                .split(' ')
                .map(str::to_string),
        );
        let id = mgr
            .spawn(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: PathBuf::from(
                        std::env::var_os("SystemRoot").expect("Windows system root"),
                    )
                    .join("System32")
                    .join("cmd.exe")
                    .to_string_lossy()
                    .into_owned(),
                    args,
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
            )
            .expect("spawn grandchild process should succeed");

        let is_grandchild_running = || -> bool {
            std::process::Command::new(
                PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"))
                    .join("System32/tasklist.exe"),
            )
            .args(["/FI", &format!("IMAGENAME eq {image_name}")])
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).contains(&image_name))
            .unwrap_or(false)
        };

        // Poll until the grandchild process appears (timeout: 30 seconds)
        let timeout = Duration::from_secs(30);
        let start = std::time::Instant::now();
        let mut ping_appeared = false;

        while start.elapsed() < timeout {
            if is_grandchild_running() {
                ping_appeared = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let child = mgr.running[&id].child.lock().expect("child").try_wait();
        assert!(
            ping_appeared,
            "the unique grandchild should be present in the process list before kill; \
             direct child: {child:?}"
        );

        // Kill the job object contained sandbox
        assert!(mgr.kill(id));

        // Poll until the grandchild process ping.exe disappears (timeout: 5 seconds)
        let start_after = std::time::Instant::now();
        let mut ping_disappeared = false;

        while start_after.elapsed() < timeout {
            if !is_grandchild_running() {
                ping_disappeared = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        assert!(
            ping_disappeared,
            "the unique grandchild should be terminated and gone after killing the Job"
        );
    }

    // Renamed from `non_windows_fallback_spawn_and_kill`: this now exercises the process-group
    // containment path (`unix_pgroup`) added alongside it, not a bare fallback with no
    // containment.
    #[cfg(not(windows))]
    #[test]
    fn unix_pgroup_spawn_and_kill() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        let id = mgr
            .spawn(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: "sleep".to_string(),
                    args: vec!["10".to_string()],
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
            )
            .expect("non-windows fallback spawn should succeed");

        assert_eq!(mgr.running_count(), 1);
        assert!(mgr.kill(id));
        assert_eq!(mgr.running_count(), 0);
    }

    /// Terminating a group must reach its grandchildren and nothing outside it. The bystander is
    /// what the `kill`-program version of `terminate` also killed.
    #[cfg(unix)]
    #[test]
    fn terminating_a_group_reaches_grandchildren_and_spares_bystanders() {
        use std::process::{Command, Stdio};

        let mut bystander = Command::new("sleep").arg("30").spawn().expect("bystander");
        let mut command = Command::new("sh");
        command
            .args(["-c", "sleep 30 & echo $!; wait"])
            .stdout(Stdio::piped());
        unix_pgroup::ProcessGroup::configure(&mut command);
        let mut child = command.spawn().expect("group leader");
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().expect("piped")),
            &mut line,
        )
        .expect("grandchild pid");
        let raw: i32 = line.trim().parse().expect("pid");
        let grandchild = rustix::process::Pid::from_raw(raw).expect("nonzero");

        unix_pgroup::ProcessGroup::from_spawned_child(&child).terminate();
        assert!(!child.wait().expect("reap").success());
        // An orphan may linger as a zombie until its new parent reaps it, so ask for its state.
        let gone = (0..50).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            rustix::process::test_kill_process(grandchild).is_err()
                || std::fs::read_to_string(format!("/proc/{raw}/stat"))
                    .is_ok_and(|stat| stat.contains(") Z "))
        });
        assert!(gone, "the grandchild outlived its group");
        assert!(
            bystander.try_wait().expect("bystander state").is_none(),
            "a process outside the group was killed"
        );
        bystander.kill().expect("clean up");
        bystander.wait().expect("reap");
    }

    #[test]
    fn docker_backend_denied_for_unknown_lease_before_ever_touching_docker() {
        // Same deny-by-default guarantee as the Process backend: the lease check happens before
        // `SandboxManager::spawn` looks at `backend` at all, so an invalid lease never reaches the
        // point of shelling out to `docker`, regardless of whether Docker is installed or running.
        let policy = PolicyEngine::new();
        let mut mgr = SandboxManager::new();
        let err = mgr
            .spawn(
                &policy,
                LeaseId(999),
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::hardened_docker("alpine".into(), "/workspace".into()),
                    security_level: SandboxSecurityLevel::UntrustedAgent,
                    program: "true".into(),
                    args: vec![],
                    cwd: PathBuf::from("."),
                },
                SystemTime::now(),
            )
            .unwrap_err();
        assert!(matches!(err, SandboxError::LeaseNotValid(_)));
    }

    #[test]
    fn docker_backend_with_valid_lease_shells_out_and_reports_a_real_result() {
        // Does not assume Docker Desktop is installed or its daemon is running in whatever
        // environment runs this test — only that a valid lease reaches the `docker` CLI and gets a
        // real answer back, success or a surfaced `SandboxError::Spawn`, never a panic and never a
        // silently-ignored failure. `docker run --rm alpine true` is the actual command attempted.
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        let result = mgr.spawn(
            &policy,
            lease,
            &ResourceKind::ShellExecute(unrestricted()),
            SpawnRequest {
                backend: SandboxBackend::hardened_docker("alpine".into(), "/workspace".into()),
                security_level: SandboxSecurityLevel::UntrustedAgent,
                program: "true".into(),
                args: vec![],
                cwd: PathBuf::from("/"),
            },
            SystemTime::now(),
        );

        match result {
            Ok(id) => {
                assert_eq!(mgr.running_count(), 1);
                assert_eq!(mgr.kill_all(), 1);
                let _ = id;
            }
            Err(SandboxError::Spawn(_)) => {
                // Expected when `docker` is missing or its daemon isn't running (this crate does
                // not require Docker to be installed to build/test) — a clean, typed error, not a
                // hang or a panic, is exactly what this test verifies.
            }
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn docker_backend_bind_mount_actually_shares_a_file_with_the_host() {
        // The previous Docker test only checks that *some* result comes back cleanly; it never
        // exercises the actual bind-mount fix (host_cwd:container_workdir) end to end. This one
        // does: writes a marker file on the host, spawns a container that appends to it from
        // *inside* the mount, waits for the container to exit, then reads the file back from the
        // host side. If Docker isn't installed or its daemon isn't running, this degrades to the
        // same tolerant "no panic, typed error" check as the sibling test above — it does not
        // require Docker to be present to build/test this crate.
        //
        // A real gap found running this: `SandboxManager::spawn` only reports `Err(Spawn(_))` when
        // the `docker` binary itself cannot be exec'd (e.g. not installed). When `docker` is
        // present but its daemon is unreachable, or an image pull is blocked (a sandboxed CI
        // environment's egress policy, say), `docker run` still spawns as an OS process, `spawn`
        // returns `Ok`, and the container exits quickly having done nothing — the bind mount never
        // happens. The old tolerant match arm never caught that case, so the test panicked on the
        // assertion below instead of skipping. Preflight for an actually-working Docker (binary
        // present, daemon reachable, base image pullable) before touching the manager at all, so
        // every one of those non-functional-Docker states degrades the same tolerant way.
        let docker_actually_works = std::process::Command::new("docker")
            .args(["run", "--rm", "alpine", "true"])
            .output()
            .is_ok_and(|output| output.status.success());
        if !docker_actually_works {
            return;
        }

        let host_dir = std::env::temp_dir().join(format!(
            "satbraid-desktop-docker-bind-test-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&host_dir).expect("create temp host dir");
        let marker = host_dir.join("marker.txt");
        std::fs::write(&marker, "before\n").expect("write initial marker file");

        // `hardened_docker` runs the container as `-u nobody` (uid 65534). The bind mount is
        // read-write, but the host-side directory and marker file are owned by whichever uid runs
        // this test, mode 0755/0644 — so uid 65534 gets EACCES and the container's `>>` fails with
        // "sh: can't create /workspace/marker.txt: Permission denied". That is the sandbox
        // behaving exactly as configured, not a bug: the fix belongs in this test's setup, never
        // in `hardened_docker`'s security posture.
        //
        // This was invisible until CI gained a working Docker daemon. In a sandboxed development
        // environment (no reachable daemon, or a blocked image pull) the preflight above returns
        // early and the body never runs, so the test passed vacuously while asserting nothing.
        //
        // Widening these two to world-writable is safe and does not weaken the assertion: both
        // live in a uniquely-named throwaway temp directory removed at the end of the test, and
        // the property under test — that the container's write is visible on the host through the
        // bind mount — is exactly what is still asserted below.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&host_dir, std::fs::Permissions::from_mode(0o777))
                .expect("make host dir writable by the container's unprivileged user");
            std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o666))
                .expect("make marker file writable by the container's unprivileged user");
        }

        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        let result = mgr.spawn(
            &policy,
            lease,
            &ResourceKind::ShellExecute(unrestricted()),
            SpawnRequest {
                backend: SandboxBackend::hardened_docker("alpine".into(), "/workspace".into()),
                security_level: SandboxSecurityLevel::UntrustedAgent,
                program: "sh".into(),
                args: vec![
                    "-c".into(),
                    "echo written-from-container >> /workspace/marker.txt".into(),
                ],
                cwd: host_dir.clone(),
            },
            SystemTime::now(),
        );

        match result {
            Ok(_id) => {
                // Poll for the container's exit rather than a fixed sleep — bounded, but generous
                // enough for a `docker run` cold pull/start on a real daemon.
                let deadline = SystemTime::now() + Duration::from_secs(30);
                loop {
                    let reaped = mgr.reap_exited();
                    if reaped > 0 || mgr.running_count() == 0 {
                        break;
                    }
                    if SystemTime::now() > deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                let contents = std::fs::read_to_string(&marker).unwrap_or_default();
                assert!(
                    contents.contains("written-from-container"),
                    "container should have appended to the host-side marker file via the bind \
                     mount; got: {contents:?}"
                );
            }
            Err(SandboxError::Spawn(_)) => {
                // Docker missing or daemon not running in whatever environment runs this test —
                // same tolerance as the sibling test.
            }
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&host_dir);
    }

    #[test]
    fn kill_by_lease_only_kills_matching_lease_sandboxes() {
        let mut policy = PolicyEngine::new();
        let lease1 = policy.grant(
            GrantRequest {
                subject: AgentId("agent-1".into()),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            SystemTime::now(),
        );
        let lease2 = policy.grant(
            GrantRequest {
                subject: AgentId("agent-2".into()),
                resource: ResourceKind::ShellExecute(unrestricted()),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
            },
            SystemTime::now(),
        );

        let mut mgr = SandboxManager::new();

        #[cfg(windows)]
        let (program, args) = (
            "cmd".to_string(),
            vec![
                "/C".to_string(),
                PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"))
                    .join("System32/ping.exe")
                    .to_string_lossy()
                    .into_owned(),
                "-n".to_string(),
                "10".to_string(),
                "127.0.0.1".to_string(),
            ],
        );
        #[cfg(not(windows))]
        let (program, args) = ("sleep".to_string(), vec!["10".to_string()]);

        let _id1 = mgr
            .spawn(
                &policy,
                lease1,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program: program.clone(),
                    args: args.clone(),
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
            )
            .expect("spawn 1");

        let _id2 = mgr
            .spawn(
                &policy,
                lease2,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program,
                    args,
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
            )
            .expect("spawn 2");

        assert_eq!(mgr.running_count(), 2);

        // Kill only lease1's sandboxes
        assert_eq!(mgr.kill_by_lease(lease1), 1);
        assert_eq!(mgr.running_count(), 1);

        // Kill lease2's sandboxes
        assert_eq!(mgr.kill_by_lease(lease2), 1);
        assert_eq!(mgr.running_count(), 0);
    }

    #[test]
    fn untrusted_agent_attempting_process_backend_is_forbidden() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        let err = mgr
            .spawn(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::UntrustedAgent,
                    program: "true".into(),
                    args: vec![],
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
            )
            .unwrap_err();

        assert_eq!(err, SandboxError::UntrustedProcessBackendForbidden);
    }

    fn runtime_request(
        spec: crate::runtime::RuntimeSpec,
        level: SandboxSecurityLevel,
    ) -> SpawnRequest {
        SpawnRequest {
            backend: SandboxBackend::Runtime(Box::new(spec)),
            security_level: level,
            program: "true".into(),
            args: vec![],
            cwd: std::env::temp_dir(),
        }
    }

    fn runtime_spawn(req: SpawnRequest) -> Result<SandboxId, SandboxError> {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        SandboxManager::new().spawn(
            &policy,
            lease,
            &ResourceKind::ShellExecute(unrestricted()),
            req,
            SystemTime::now(),
        )
    }

    #[test]
    fn runtime_backend_refuses_a_spec_weaker_than_its_level_before_spawning() {
        use crate::runtime::{builtin_profiles, RuntimeError};
        let plain = builtin_profiles()
            .into_iter()
            .find(|p| p.name == "docker-hardened")
            .expect("built-in");
        // Runc claiming HighRisk: refused by validation, never reaching the engine binary.
        let err =
            runtime_spawn(runtime_request(plain.spec, SandboxSecurityLevel::HighRisk)).unwrap_err();
        assert!(matches!(
            err,
            SandboxError::Runtime(RuntimeError::IsolationTooWeak { .. })
        ));
    }

    #[test]
    fn runtime_backend_is_never_available_at_trusted_development() {
        use crate::runtime::{builtin_profiles, RuntimeError};
        let spec = builtin_profiles().remove(0).spec;
        let err = runtime_spawn(runtime_request(
            spec,
            SandboxSecurityLevel::TrustedDevelopment,
        ))
        .unwrap_err();
        assert_eq!(err, SandboxError::Runtime(RuntimeError::LevelNotForAgents));
    }

    #[test]
    fn runtime_backend_refuses_an_engine_socket_as_cwd() {
        use crate::runtime::builtin_profiles;
        let spec = builtin_profiles().remove(0).spec;
        let mut req = runtime_request(spec, SandboxSecurityLevel::Restricted);
        req.cwd = PathBuf::from("/run/podman/podman.sock");
        assert_eq!(
            runtime_spawn(req).unwrap_err(),
            SandboxError::DockerSocketExposedForbidden
        );
    }

    #[test]
    fn runtime_backend_without_the_engine_installed_reports_a_spawn_error_not_a_panic() {
        use crate::runtime::{builtin_profiles, engine_present, Engine};
        if engine_present(Engine::Nerdctl) {
            return;
        }
        let spec = builtin_profiles()
            .into_iter()
            .find(|p| p.name == "nerdctl-hardened")
            .expect("built-in")
            .spec;
        let err =
            runtime_spawn(runtime_request(spec, SandboxSecurityLevel::Restricted)).unwrap_err();
        assert!(matches!(err, SandboxError::Spawn(_)), "{err:?}");
    }

    #[test]
    fn docker_socket_mount_attempt_is_rejected() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        let socket_path = PathBuf::from("/var/run/docker.sock");
        let result = mgr.spawn(
            &policy,
            lease,
            &ResourceKind::ShellExecute(unrestricted()),
            SpawnRequest {
                backend: SandboxBackend::Docker {
                    image: "alpine".into(),
                    container_workdir: "/workspace".into(),
                    read_only: true,
                    cap_drop_all: true,
                    no_new_privileges: true,
                    memory_limit: None,
                    cpu_limit: None,
                    pids_limit: None,
                    user: None,
                    input_mount: Some(socket_path),
                    output_mount: None,
                    network_none: true,
                },
                security_level: SandboxSecurityLevel::UntrustedAgent,
                program: "true".into(),
                args: vec![],
                cwd: std::env::temp_dir(),
            },
            SystemTime::now(),
        );

        assert_eq!(
            result.unwrap_err(),
            SandboxError::DockerSocketExposedForbidden
        );
    }

    #[test]
    fn path_descendant_and_traversal_prevention_tests() {
        let temp_dir = std::env::temp_dir();
        let safe_dir = temp_dir.join("satbraid_safe_dir");
        let safe_evil_dir = temp_dir.join("satbraid_safe_dir_evil");
        let safe_project = safe_dir.join("project");
        let secret_dir = temp_dir.join("satbraid_secret_dir");

        let _ = std::fs::create_dir_all(&safe_project);
        let _ = std::fs::create_dir_all(&safe_evil_dir);
        let _ = std::fs::create_dir_all(&secret_dir);

        let scope = FsScope {
            allowed_prefixes: vec![safe_dir.to_string_lossy().into_owned()],
        };

        // 1. Allowed child path succeeds
        assert!(cwd_within_scope(&scope, &safe_project));

        // 2. Sibling prefix path rejected
        assert!(!cwd_within_scope(&scope, &safe_evil_dir));

        // 3. Traversal `..` rejected
        let traversal_path = safe_dir.join("..").join("satbraid_secret_dir");
        assert!(!cwd_within_scope(&scope, &traversal_path));

        // 4. Nonexistent writable output path inside scope succeeds
        let new_output = safe_dir.join("new_sub_dir").join("output.txt");
        assert!(cwd_within_scope(&scope, &new_output));

        // 5. Nonexistent output path traversing outside scope fails
        let bad_output = safe_dir
            .join("..")
            .join("outside_new_dir")
            .join("output.txt");
        assert!(!cwd_within_scope(&scope, &bad_output));

        // 6. Symlink escape test (where symlinks supported)
        #[cfg(unix)]
        {
            let symlink_path = safe_dir.join("link_to_secret");
            let _ = std::fs::remove_file(&symlink_path);
            if std::os::unix::fs::symlink(&secret_dir, &symlink_path).is_ok() {
                assert!(!cwd_within_scope(&scope, &symlink_path));
                let _ = std::fs::remove_file(&symlink_path);
            }
        }

        let _ = std::fs::remove_dir_all(&safe_dir);
        let _ = std::fs::remove_dir_all(&safe_evil_dir);
        let _ = std::fs::remove_dir_all(&secret_dir);
    }

    #[test]
    fn pipe_deadlock_prevention_under_large_stdout_and_stderr() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let limits = SandboxLimits {
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
            max_total_output_bytes: 1500,
            ..SandboxLimits::default()
        };
        let mut mgr = SandboxManager::with_limits(limits);

        #[cfg(windows)]
        let helper = TemporaryTestFile::new(
            "ps1",
            br#"$stdout = [Text.Encoding]::UTF8.GetBytes(('X' * 100000))
$stderr = [Text.Encoding]::UTF8.GetBytes(('Y' * 100000))
[Console]::OpenStandardOutput().Write($stdout, 0, $stdout.Length)
[Console]::OpenStandardError().Write($stderr, 0, $stderr.Length)
"#,
        );
        #[cfg(windows)]
        let (program, args) = (
            windows_powershell().to_string_lossy().into_owned(),
            vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-File".to_string(),
                helper.path().to_string_lossy().into_owned(),
            ],
        );
        #[cfg(not(windows))]
        let (program, args) = (
            "sh".to_string(),
            vec![
                "-c".to_string(),
                "python3 -c \"import sys; sys.stdout.write('X'*100000); sys.stderr.write('Y'*100000)\"".to_string(),
            ],
        );

        let outcome = mgr
            .spawn_and_wait(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program,
                    args,
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
            )
            .expect("large output run should complete without deadlock");

        assert!(outcome.stdout_truncated || outcome.stderr_truncated);
        assert!(outcome.stdout.len() + outcome.stderr.len() <= 1500);
    }

    #[test]
    fn silent_hang_timeout_termination() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        #[cfg(windows)]
        let (program, args) = (
            "cmd".to_string(),
            vec![
                "/C".to_string(),
                PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"))
                    .join("System32/ping.exe")
                    .to_string_lossy()
                    .into_owned(),
                "-n".to_string(),
                "60".to_string(),
                "127.0.0.1".to_string(),
            ],
        );
        #[cfg(not(windows))]
        let (program, args) = ("sleep".to_string(), vec!["60".to_string()]);

        let start = std::time::Instant::now();
        let outcome = mgr
            .spawn_and_wait_with_timeout(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program,
                    args,
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
                Duration::from_millis(200),
            )
            .expect("timed out process outcome");

        assert_eq!(outcome.status, ProcessStatus::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn metacharacter_and_unicode_injection_safety() {
        let mut policy = PolicyEngine::new();
        let lease = shell_lease(&mut policy);
        let mut mgr = SandboxManager::new();

        // No `\0`: a NUL byte cannot appear inside an OS process argument at all (argv entries
        // are NUL-terminated C strings), so `std::process::Command` rejects it outright,
        // regardless of how safely this crate builds the command — that's not a shell-injection
        // gap to test for here, just an unrepresentable input.
        let adversarial_objective = "test; echo VULN | & ' \" \n \r \t unicode_🚀_✓";

        #[cfg(windows)]
        let helper = TemporaryTestFile::new(
            "ps1",
            br#"$bytes = [Text.Encoding]::UTF8.GetBytes($args[0])
[Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)
"#,
        );
        #[cfg(windows)]
        let (program, args) = (
            windows_powershell().to_string_lossy().into_owned(),
            vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-File".to_string(),
                helper.path().to_string_lossy().into_owned(),
                adversarial_objective.to_string(),
            ],
        );
        #[cfg(not(windows))]
        let (program, args) = ("echo".to_string(), vec![adversarial_objective.to_string()]);

        let outcome = mgr
            .spawn_and_wait(
                &policy,
                lease,
                &ResourceKind::ShellExecute(unrestricted()),
                SpawnRequest {
                    backend: SandboxBackend::Process,
                    security_level: SandboxSecurityLevel::TrustedDevelopment,
                    program,
                    args,
                    cwd: std::env::temp_dir(),
                },
                SystemTime::now(),
            )
            .expect("direct process invocation safely handles metacharacters");

        assert_eq!(outcome.exit_code, Some(0));
        // Not `!stdout.contains("VULN")`: that substring is literally part of
        // `adversarial_objective` itself, so it necessarily appears in `echo`'s own output no
        // matter how safely the argument was passed -- its presence proves nothing about shell
        // injection either way. What actually proves no shell parsed `;`/`|`/`&`/quotes out of
        // this argument before it reached `echo` is that the *trailing* marker, which a shell
        // splitting on those metacharacters would never let survive to the end of a first
        // command's output, still arrives intact.
        //
        // The two platform branches differ by exactly one byte: Unix `echo` terminates its output
        // with a newline, while the PowerShell helper writes the argument's bytes and nothing
        // else. Pinned exactly rather than trimmed, so neither branch can pass on a truncated or
        // re-quoted argument.
        #[cfg(windows)]
        assert_eq!(outcome.stdout, adversarial_objective);
        #[cfg(not(windows))]
        assert_eq!(outcome.stdout, format!("{adversarial_objective}\n"));
    }
}
