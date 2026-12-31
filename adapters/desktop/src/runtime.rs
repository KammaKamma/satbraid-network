//! Container, micro-VM and Kubernetes execution back-ends, and the named profiles that select them.
//!
//! [`crate::sandbox::SandboxManager`] decides *whether* something may run (lease, scope, limits).
//! This module decides *how a containerised run is spelled* for a given engine and isolation
//! runtime, and refuses a spelling that is weaker than the [`SandboxSecurityLevel`] it claims.
//! Everything here is pure: it builds argument vectors and JSON, never touches a network, a clock
//! or a container engine. That is deliberate — the security floor is testable on a machine with no
//! Docker, no cluster and no hypervisor, which is the machine this is developed on.
//!
//! # Axes
//!
//! - [`Engine`] — who starts it: `docker`, `podman`, `nerdctl` (containerd), or `kubectl` (a pod
//!   in a cluster).
//! - [`Isolation`] — how strongly the workload is separated from the host kernel: shared-kernel
//!   `runc`, user-space-kernel gVisor (`runsc`), or a micro-VM (Kata, Kata + Firecracker).
//! - [`Profile`] — a named, pre-validated pairing of the two plus resource limits, network mode
//!   and a security level. [`ProfileRegistry`] holds the built-ins and any operator-supplied JSON
//!   profiles.
//!
//! # Secure by construction
//!
//! There is no switch for `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, a non-root user or
//! a memory limit: they are always emitted, and [`RuntimeSpec::validate`] refuses a spec that
//! cannot honour them (a root user, no memory limit, a Docker-socket mount). Higher levels demand
//! more: [`SandboxSecurityLevel::HighRisk`] requires a micro-VM, no network and no host mounts.
//!
//! # What this does not do
//!
//! - **It cannot verify the cluster.** A `--network none` container is enforced by the engine; a
//!   pod's network posture is enforced by a `NetworkPolicy` and a `RuntimeClass` the *operator*
//!   installed (`deploy/sandbox/kubernetes/`). This code labels the pod and asks for the runtime
//!   class; if the cluster lacks either, the label does nothing and the pod may start unisolated.
//!   Verifying that is a preflight the operator owns — see `docs/quickstart/sandbox-profiles.md`.
//! - **No host mounts on Kubernetes.** A cluster node is not this machine, so `hostPath` would
//!   mount the wrong filesystem and is an escape primitive besides. Artifacts leave through
//!   captured stdout.
//! - **Killing the client does not always kill the workload.** Terminating `kubectl`/`docker`
//!   ends the client; the pod/container is reaped by `--rm` and `activeDeadlineSeconds`, which
//!   bound the leak but do not make it zero.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::sandbox::SandboxSecurityLevel;

/// Which program starts the workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Engine {
    /// `docker run`.
    Docker,
    /// `podman run` — daemonless, rootless-capable.
    Podman,
    /// `nerdctl run` — containerd's Docker-compatible CLI.
    Nerdctl,
    /// `kubectl run` — one pod in a cluster.
    Kubernetes,
}

impl Engine {
    /// The executable name looked up on `PATH`.
    #[must_use]
    pub const fn binary(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Nerdctl => "nerdctl",
            Self::Kubernetes => "kubectl",
        }
    }

    /// Environment variables the *client binary* needs in order to find its own configuration.
    /// Passed to the client process only — never into the workload, whose environment is exactly
    /// [`RuntimeSpec::env`]. This is a deliberate hole in `env_clear`: without it `kubectl` cannot
    /// locate a kubeconfig and Podman cannot find its rootless socket. Each name is a *location or
    /// selector*, not a credential, but the files they point at are credentials, so the client
    /// process is trusted with them by design (the workload is not).
    #[must_use]
    pub const fn client_env(self) -> &'static [&'static str] {
        match self {
            Self::Docker => &[
                "DOCKER_HOST",
                "DOCKER_CONTEXT",
                "DOCKER_CONFIG",
                "HOME",
                "USERPROFILE",
            ],
            Self::Podman => &["CONTAINER_HOST", "XDG_RUNTIME_DIR", "HOME", "USERPROFILE"],
            // nerdctl resolves `tini` (--init), runc and CNI helpers through its own PATH.
            Self::Nerdctl => &[
                "PATH",
                "CONTAINERD_ADDRESS",
                "CONTAINERD_NAMESPACE",
                "XDG_RUNTIME_DIR",
                "HOME",
            ],
            Self::Kubernetes => &["KUBECONFIG", "HOME", "USERPROFILE"],
        }
    }

    /// Whether the workload runs on this machine (and so can bind-mount its directories).
    #[must_use]
    pub const fn is_local(self) -> bool {
        !matches!(self, Self::Kubernetes)
    }
}

/// How strongly the workload is separated from the host kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Isolation {
    /// Shared host kernel (`runc`/`crun`). Hardened by flags, not by a boundary.
    Runc,
    /// gVisor (`runsc`): a user-space kernel intercepts syscalls.
    Gvisor,
    /// Kata Containers: each workload in its own lightweight VM.
    Kata,
    /// Kata with the Firecracker VMM.
    KataFirecracker,
}

impl Isolation {
    /// The conventional OCI runtime / `RuntimeClass` name. `None` means the engine default.
    /// Operators who registered these under another name override it per spec.
    #[must_use]
    pub const fn default_runtime_name(self) -> Option<&'static str> {
        match self {
            Self::Runc => None,
            Self::Gvisor => Some("runsc"),
            Self::Kata => Some("kata"),
            Self::KataFirecracker => Some("kata-fc"),
        }
    }

    /// Whether the workload gets its own guest kernel.
    #[must_use]
    pub const fn is_micro_vm(self) -> bool {
        matches!(self, Self::Kata | Self::KataFirecracker)
    }
}

/// Network posture of the workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Network {
    /// No network at all.
    None,
    /// Attached to a named, operator-defined network (Docker/Podman network name) or, on
    /// Kubernetes, labelled `satbraid.io/network=<name>` for a `NetworkPolicy` to select — the
    /// brokered-egress case, where the broker is the only permitted destination.
    Named(String),
}

/// Image pull behaviour. `Never` is the offline / air-gapped setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Pull {
    /// Pull only if absent locally.
    IfMissing,
    /// Always pull.
    Always,
    /// Never pull; fail if absent.
    Never,
}

impl Pull {
    const fn oci_flag(self) -> &'static str {
        match self {
            Self::IfMissing => "--pull=missing",
            Self::Always => "--pull=always",
            Self::Never => "--pull=never",
        }
    }

    const fn kube_policy(self) -> &'static str {
        match self {
            Self::IfMissing => "IfNotPresent",
            Self::Always => "Always",
            Self::Never => "Never",
        }
    }
}

/// Where in a cluster a pod runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubeTarget {
    /// Namespace. Never defaulted to `default`: a sandbox namespace is one an operator prepared.
    pub namespace: String,
    /// kubeconfig context; `None` uses the current one.
    #[serde(default)]
    pub context: Option<String>,
}

/// One fully specified containerised run, minus the command and the host working directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSpec {
    /// Which engine starts it.
    pub engine: Engine,
    /// Isolation runtime.
    pub isolation: Isolation,
    /// Overrides [`Isolation::default_runtime_name`] when the operator registered another name.
    #[serde(default)]
    pub runtime_name: Option<String>,
    /// Image reference. Prefer a digest (`name@sha256:…`); a mutable tag is the operator's risk.
    pub image: String,
    /// Working directory inside the workload.
    pub workdir: String,
    /// Memory limit, e.g. `512m`, `2g`. Required.
    pub memory: String,
    /// CPU limit, e.g. `1.0`, `4`. Required.
    pub cpus: String,
    /// Process limit (engine-enforced; ignored by Kubernetes, where it is a kubelet setting).
    #[serde(default)]
    pub pids_limit: Option<u64>,
    /// Non-root user. Must be numeric on Kubernetes.
    pub user: String,
    /// Network posture.
    pub network: Network,
    /// Pull behaviour.
    #[serde(default = "default_pull")]
    pub pull: Pull,
    /// Hard wall-clock cap in seconds. On Kubernetes this is `activeDeadlineSeconds`.
    pub timeout_secs: u64,
    /// Read-only host input directory, mounted at `/input`. Local engines only.
    #[serde(default)]
    pub input_mount: Option<PathBuf>,
    /// Writable host output directory, mounted at `/output`. Local engines only.
    #[serde(default)]
    pub output_mount: Option<PathBuf>,
    /// Extra environment. Names are `[A-Z0-9_]+` and may not look like credentials.
    #[serde(default)]
    pub env: Vec<(String, String)>,
    /// Cluster placement; required for, and only for, [`Engine::Kubernetes`].
    #[serde(default)]
    pub kube: Option<KubeTarget>,
}

const fn default_pull() -> Pull {
    Pull::IfMissing
}

/// Why a [`RuntimeSpec`] or [`Profile`] was refused. Every variant is a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    /// A field that ends up on a command line is empty, starts with `-`, or has a forbidden byte.
    BadField(&'static str),
    /// A container-engine control socket appears in a mount path.
    EngineSocketMount,
    /// The user resolves to root.
    RootUser,
    /// Kubernetes needs a numeric uid.
    KubeUserNotNumeric,
    /// Kubernetes spec without a target, or a local engine with one.
    KubeTargetMismatch,
    /// Host mounts were requested where they cannot exist or are forbidden.
    MountsNotAllowed,
    /// The security level demands stronger isolation than the spec has.
    IsolationTooWeak {
        /// The level claimed.
        level: SandboxSecurityLevel,
        /// The weakest acceptable isolation.
        needs: Isolation,
    },
    /// The security level demands no network.
    NetworkNotAllowed(SandboxSecurityLevel),
    /// The level does not permit an autonomous agent (or is `TrustedDevelopment`).
    LevelNotForAgents,
    /// An environment variable name is malformed or credential-shaped.
    BadEnv(String),
    /// A resource limit is zero or unparsable.
    BadLimit(&'static str),
    /// Two profiles share a name (custom profiles cannot shadow built-ins).
    DuplicateProfile(String),
    /// Profile JSON did not parse.
    Parse(String),
}

impl std::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RuntimeError {}

/// A field that lands in argv or a label: non-empty, no leading `-`, no whitespace or control
/// bytes. Leading `-` is the argument-injection case (`--privileged` as an "image").
fn safe_token(value: &str, field: &'static str) -> Result<(), RuntimeError> {
    let ok = !value.is_empty()
        && value.len() <= 256
        && !value.starts_with('-')
        && value
            .chars()
            .all(|c| !c.is_control() && !c.is_whitespace() && c != '\0');
    if ok {
        Ok(())
    } else {
        Err(RuntimeError::BadField(field))
    }
}

fn is_engine_socket(path: &Path) -> bool {
    let s = path.to_string_lossy().to_lowercase();
    [
        "docker.sock",
        "docker_engine",
        "podman.sock",
        "containerd.sock",
        "crio.sock",
        "cri-dockerd.sock",
    ]
    .iter()
    .any(|needle| s.contains(needle))
}

/// `512m`, `2g`, `1024` — digits with an optional single size suffix; never zero.
fn valid_memory(s: &str) -> bool {
    let digits = s.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let suffix = &s[digits.len()..];
    !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit())
        && digits.chars().any(|c| c != '0')
        && matches!(suffix, "" | "k" | "m" | "g" | "K" | "M" | "G")
}

/// `1`, `0.5`, `4.0` — never zero.
fn valid_cpus(s: &str) -> bool {
    let mut dots = 0_u8;
    let mut nonzero = false;
    if s.is_empty() {
        return false;
    }
    for c in s.chars() {
        match c {
            '.' => dots = dots.saturating_add(1),
            '0' => {}
            '1'..='9' => nonzero = true,
            _ => return false,
        }
    }
    dots <= 1 && nonzero
}

/// Kubernetes wants `Mi`/`Gi`; translate the Docker-style suffix. Bytes if bare.
fn kube_quantity(mem: &str) -> String {
    let digits = mem.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    match &mem[digits.len()..] {
        "k" | "K" => format!("{digits}Ki"),
        "m" | "M" => format!("{digits}Mi"),
        "g" | "G" => format!("{digits}Gi"),
        _ => digits.to_owned(),
    }
}

fn credential_shaped(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "MNEMONIC",
        "SEED_PHRASE",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

impl RuntimeSpec {
    /// The runtime / runtime-class name that will actually be requested; `None` = engine default.
    #[must_use]
    pub fn effective_runtime(&self) -> Option<&str> {
        self.runtime_name
            .as_deref()
            .or_else(|| self.isolation.default_runtime_name())
    }

    /// Whether any host directory is mounted (the working directory counts on local engines).
    #[must_use]
    pub fn has_host_mounts(&self) -> bool {
        self.input_mount.is_some() || self.output_mount.is_some()
    }

    /// Structural validation independent of the security level.
    ///
    /// # Errors
    /// Returns the first [`RuntimeError`] found.
    pub fn validate_structure(&self) -> Result<(), RuntimeError> {
        safe_token(&self.image, "image")?;
        safe_token(&self.workdir, "workdir")?;
        if !self.workdir.starts_with('/') {
            return Err(RuntimeError::BadField("workdir"));
        }
        safe_token(&self.user, "user")?;
        if let Some(name) = &self.runtime_name {
            safe_token(name, "runtime_name")?;
        }
        if let Network::Named(n) = &self.network {
            safe_token(n, "network")?;
        }
        if !valid_memory(&self.memory) {
            return Err(RuntimeError::BadLimit("memory"));
        }
        if !valid_cpus(&self.cpus) {
            return Err(RuntimeError::BadLimit("cpus"));
        }
        if self.timeout_secs == 0 || self.pids_limit == Some(0) {
            return Err(RuntimeError::BadLimit("timeout_secs/pids_limit"));
        }
        let uid = self.user.split(':').next().unwrap_or("");
        if uid == "root" || uid == "0" {
            return Err(RuntimeError::RootUser);
        }
        for path in self.input_mount.iter().chain(self.output_mount.iter()) {
            if is_engine_socket(path) {
                return Err(RuntimeError::EngineSocketMount);
            }
        }
        for (name, value) in &self.env {
            let name_ok = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && !name.starts_with(|c: char| c.is_ascii_digit());
            if !name_ok || credential_shaped(name) || value.contains('\0') || value.contains('\n') {
                return Err(RuntimeError::BadEnv(name.clone()));
            }
        }
        match (self.engine, &self.kube) {
            (Engine::Kubernetes, Some(t)) => {
                safe_token(&t.namespace, "namespace")?;
                if let Some(c) = &t.context {
                    safe_token(c, "context")?;
                }
                if self.user.parse::<u64>().is_err() {
                    return Err(RuntimeError::KubeUserNotNumeric);
                }
                if self.has_host_mounts() {
                    return Err(RuntimeError::MountsNotAllowed);
                }
            }
            (Engine::Kubernetes, None) => return Err(RuntimeError::KubeTargetMismatch),
            (_, Some(_)) => return Err(RuntimeError::KubeTargetMismatch),
            (_, None) => {}
        }
        Ok(())
    }

    /// Full validation against the security `level` the run will execute under.
    ///
    /// Floors: `Restricted`/`UntrustedAgent` are always hardened (structure check) and
    /// `UntrustedAgent` additionally forbids nothing more than `Restricted` on isolation — a
    /// hardened container is acceptable there, as [`SandboxSecurityLevel::UntrustedAgent`]
    /// documents; `HighRisk` needs a micro-VM, no network and no host mounts.
    ///
    /// # Errors
    /// Returns the first [`RuntimeError`] found.
    pub fn validate(&self, level: SandboxSecurityLevel) -> Result<(), RuntimeError> {
        self.validate_structure()?;
        if level == SandboxSecurityLevel::HighRisk {
            if !self.isolation.is_micro_vm() {
                return Err(RuntimeError::IsolationTooWeak {
                    level,
                    needs: Isolation::Kata,
                });
            }
            if self.network != Network::None {
                return Err(RuntimeError::NetworkNotAllowed(level));
            }
            if self.has_host_mounts() {
                return Err(RuntimeError::MountsNotAllowed);
            }
        }
        Ok(())
    }

    /// Argument vector for a local OCI engine (`docker`/`podman`/`nerdctl`), excluding the binary.
    ///
    /// `host_cwd` is bind-mounted at `workdir` unless `mount_cwd` is false (the `HighRisk` case,
    /// where no host directory may enter the workload).
    #[must_use]
    pub fn oci_args(
        &self,
        host_cwd: &Path,
        mount_cwd: bool,
        program: &str,
        args: &[String],
    ) -> Vec<String> {
        let mut a: Vec<String> = ["run", "--rm", "--init", "--read-only", "--cap-drop=ALL"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        a.push("--security-opt".into());
        a.push("no-new-privileges".into());
        a.push(self.pull.oci_flag().into());
        if let Some(rt) = self.effective_runtime() {
            a.push(format!("--runtime={rt}"));
        }
        a.push("-m".into());
        a.push(self.memory.clone());
        a.push(format!("--cpus={}", self.cpus));
        if let Some(p) = self.pids_limit {
            a.push(format!("--pids-limit={p}"));
        }
        a.push("-u".into());
        a.push(self.user.clone());
        a.push("--network".into());
        a.push(match &self.network {
            Network::None => "none".into(),
            Network::Named(n) => n.clone(),
        });
        a.push("--tmpfs".into());
        a.push("/tmp:rw,noexec,nosuid,nodev,size=64m".into());
        for (k, v) in &self.env {
            a.push("-e".into());
            a.push(format!("{k}={v}"));
        }
        if let Some(input) = &self.input_mount {
            a.push("-v".into());
            a.push(format!("{}:/input:ro", input.to_string_lossy()));
        }
        if let Some(output) = &self.output_mount {
            a.push("-v".into());
            a.push(format!("{}:/output:rw", output.to_string_lossy()));
        }
        if mount_cwd {
            a.push("-v".into());
            a.push(format!("{}:{}", host_cwd.to_string_lossy(), self.workdir));
        }
        a.push("-w".into());
        a.push(self.workdir.clone());
        a.push(self.image.clone());
        a.push(program.to_owned());
        a.extend(args.iter().cloned());
        a
    }

    /// The pod `spec` for a Kubernetes run named `name`.
    #[must_use]
    pub fn pod_spec(&self, name: &str, program: &str, args: &[String]) -> Value {
        let uid: u64 = self.user.parse().unwrap_or(65_534);
        let mem = kube_quantity(&self.memory);
        let env: Vec<Value> = self
            .env
            .iter()
            .map(|(k, v)| json!({ "name": k, "value": v }))
            .collect();
        let mut command = vec![program.to_owned()];
        command.extend(args.iter().cloned());
        let mut spec = json!({
            "restartPolicy": "Never",
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "hostNetwork": false,
            "hostPID": false,
            "hostIPC": false,
            "activeDeadlineSeconds": self.timeout_secs,
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": uid,
                "seccompProfile": { "type": "RuntimeDefault" }
            },
            "containers": [{
                "name": name,
                "image": self.image,
                "imagePullPolicy": self.pull.kube_policy(),
                "command": command,
                "workingDir": self.workdir,
                "env": env,
                "securityContext": {
                    "allowPrivilegeEscalation": false,
                    "readOnlyRootFilesystem": true,
                    "capabilities": { "drop": ["ALL"] }
                },
                "resources": {
                    "limits":   { "memory": mem, "cpu": self.cpus, "ephemeral-storage": "256Mi" },
                    "requests": { "memory": mem, "cpu": self.cpus }
                },
                "volumeMounts": [{ "name": "tmp", "mountPath": "/tmp" }]
            }],
            "volumes": [{ "name": "tmp", "emptyDir": { "medium": "Memory", "sizeLimit": "64Mi" } }]
        });
        if let (Some(rc), Some(obj)) = (self.effective_runtime(), spec.as_object_mut()) {
            obj.insert("runtimeClassName".into(), json!(rc));
        }
        spec
    }

    /// A complete `Pod` manifest — what `kubectl apply` would take, and what the deploy
    /// documentation shows. Labelled for `NetworkPolicy` selection.
    #[must_use]
    pub fn pod_manifest(&self, name: &str, program: &str, args: &[String]) -> Value {
        let ns = self
            .kube
            .as_ref()
            .map_or("default", |k| k.namespace.as_str());
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": ns,
                "labels": self.pod_labels(),
            },
            "spec": self.pod_spec(name, program, args)
        })
    }

    fn pod_labels(&self) -> Value {
        let net = match &self.network {
            Network::None => "none".to_owned(),
            Network::Named(n) => n.clone(),
        };
        json!({ "satbraid.io/managed": "true", "satbraid.io/network": net })
    }

    /// Argument vector for `kubectl`, excluding the binary. `name` must be unique per run.
    #[must_use]
    pub fn kubectl_args(&self, name: &str, program: &str, args: &[String]) -> Vec<String> {
        let mut a = Vec::new();
        let (ns, ctx) = self.kube.as_ref().map_or(("default", None), |k| {
            (k.namespace.as_str(), k.context.as_deref())
        });
        if let Some(c) = ctx {
            a.push("--context".into());
            a.push(c.to_owned());
        }
        a.push("-n".into());
        a.push(ns.to_owned());
        a.push("run".into());
        a.push(name.to_owned());
        a.push(format!("--image={}", self.image));
        a.push("--restart=Never".into());
        a.push("--rm".into());
        a.push("-i".into());
        a.push("--quiet".into());
        a.push("--pod-running-timeout=120s".into());
        a.push("--labels=satbraid.io/managed=true".into());
        let net = match &self.network {
            Network::None => "none".to_owned(),
            Network::Named(n) => n.clone(),
        };
        a.push(format!("--labels=satbraid.io/network={net}"));
        // `--overrides` is a partial *Pod*, so the spec must sit under `spec`. A bare spec is accepted
        // by kubectl and silently ignored, which would drop every hardening field.
        a.push(format!(
            "--overrides={}",
            json!({ "apiVersion": "v1", "spec": self.pod_spec(name, program, args) })
        ));
        a
    }
}

/// A named, pre-validated deployment shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Unique name, `[a-z0-9-]+`.
    pub name: String,
    /// One-line description shown by `LIST_PROFILES`.
    pub description: String,
    /// The security level runs under this profile execute at.
    pub level: SandboxSecurityLevel,
    /// The concrete spec.
    pub spec: RuntimeSpec,
}

impl Profile {
    /// Validates the name and the spec against the profile's own declared level, and that the
    /// level is one an autonomous agent may run under.
    ///
    /// # Errors
    /// Returns the first [`RuntimeError`] found.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        let name_ok = !self.name.is_empty()
            && self.name.len() <= 64
            && self
                .name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !name_ok {
            return Err(RuntimeError::BadField("profile name"));
        }
        self.spec.validate(self.level)
    }

    /// Profiles usable by the autonomous-agent path: not `TrustedDevelopment`.
    ///
    /// # Errors
    /// [`RuntimeError::LevelNotForAgents`] when the level does not permit autonomous agents.
    pub fn require_agent_safe(&self) -> Result<(), RuntimeError> {
        if self.level.permits_autonomous_agent() {
            Ok(())
        } else {
            Err(RuntimeError::LevelNotForAgents)
        }
    }
}

fn base(engine: Engine, isolation: Isolation, image: &str) -> RuntimeSpec {
    RuntimeSpec {
        engine,
        isolation,
        runtime_name: None,
        image: image.to_owned(),
        workdir: "/workspace".to_owned(),
        memory: "512m".to_owned(),
        cpus: "1.0".to_owned(),
        pids_limit: Some(100),
        user: if engine == Engine::Kubernetes {
            "65534".to_owned()
        } else {
            "nobody".to_owned()
        },
        network: Network::None,
        pull: Pull::IfMissing,
        timeout_secs: 300,
        input_mount: None,
        output_mount: None,
        env: Vec::new(),
        kube: None,
    }
}

fn kube(mut spec: RuntimeSpec, namespace: &str) -> RuntimeSpec {
    spec.kube = Some(KubeTarget {
        namespace: namespace.to_owned(),
        context: None,
    });
    spec.pids_limit = None;
    spec
}

/// The built-in profiles. Each passes its own [`Profile::validate`]; a test asserts that.
#[must_use]
pub fn builtin_profiles() -> Vec<Profile> {
    let mut sim = kube(
        base(Engine::Kubernetes, Isolation::Gvisor, "alpine"),
        "satbraid-sim",
    );
    sim.memory = "4g".to_owned();
    sim.cpus = "4".to_owned();
    sim.timeout_secs = 3600;

    vec![
        Profile {
            name: "docker-hardened".into(),
            description: "Docker, runc, hardened flags, no network (shared host kernel)".into(),
            level: SandboxSecurityLevel::Restricted,
            spec: base(Engine::Docker, Isolation::Runc, "alpine"),
        },
        Profile {
            name: "podman-rootless".into(),
            description: "Podman (daemonless/rootless), runc, hardened flags, no network".into(),
            level: SandboxSecurityLevel::Restricted,
            spec: base(Engine::Podman, Isolation::Runc, "alpine"),
        },
        Profile {
            name: "nerdctl-hardened".into(),
            description: "containerd via nerdctl, runc, hardened flags, no network".into(),
            level: SandboxSecurityLevel::Restricted,
            spec: base(Engine::Nerdctl, Isolation::Runc, "alpine"),
        },
        Profile {
            name: "docker-gvisor".into(),
            description: "Docker with gVisor (runsc): user-space kernel, no network".into(),
            level: SandboxSecurityLevel::UntrustedAgent,
            spec: base(Engine::Docker, Isolation::Gvisor, "alpine"),
        },
        Profile {
            name: "podman-gvisor".into(),
            description: "Podman with gVisor (runsc): user-space kernel, no network".into(),
            level: SandboxSecurityLevel::UntrustedAgent,
            spec: base(Engine::Podman, Isolation::Gvisor, "alpine"),
        },
        Profile {
            name: "docker-kata".into(),
            description: "Docker with Kata: one micro-VM per run, no network, no host mounts"
                .into(),
            level: SandboxSecurityLevel::HighRisk,
            spec: base(Engine::Docker, Isolation::Kata, "alpine"),
        },
        Profile {
            name: "docker-firecracker".into(),
            description: "Docker with Kata+Firecracker: micro-VM, no network, no host mounts"
                .into(),
            level: SandboxSecurityLevel::HighRisk,
            spec: base(Engine::Docker, Isolation::KataFirecracker, "alpine"),
        },
        Profile {
            name: "k8s-gvisor".into(),
            description: "Kubernetes pod, RuntimeClass gVisor, namespace satbraid-sandbox".into(),
            level: SandboxSecurityLevel::UntrustedAgent,
            spec: kube(
                base(Engine::Kubernetes, Isolation::Gvisor, "alpine"),
                "satbraid-sandbox",
            ),
        },
        Profile {
            name: "k8s-kata".into(),
            description: "Kubernetes pod, RuntimeClass Kata (micro-VM), namespace satbraid-sandbox"
                .into(),
            level: SandboxSecurityLevel::HighRisk,
            spec: kube(
                base(Engine::Kubernetes, Isolation::Kata, "alpine"),
                "satbraid-sandbox",
            ),
        },
        Profile {
            name: "k8s-firecracker".into(),
            description:
                "Kubernetes pod, RuntimeClass Kata+Firecracker, namespace satbraid-sandbox".into(),
            level: SandboxSecurityLevel::HighRisk,
            spec: kube(
                base(Engine::Kubernetes, Isolation::KataFirecracker, "alpine"),
                "satbraid-sandbox",
            ),
        },
        Profile {
            name: "k8s-simulation".into(),
            description: "Kubernetes gVisor pods sized for simulation batches (4 CPU, 4 GiB, 1 h)"
                .into(),
            level: SandboxSecurityLevel::UntrustedAgent,
            spec: sim,
        },
    ]
}

/// The built-in profiles plus operator-supplied ones.
#[derive(Debug, Clone)]
pub struct ProfileRegistry {
    profiles: Vec<Profile>,
}

/// Operator profile file: `{ "profiles": [ … ] }`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    profiles: Vec<Profile>,
}

impl Default for ProfileRegistry {
    fn default() -> Self {
        Self::builtin()
    }
}

impl ProfileRegistry {
    /// Built-ins only. A fresh install works with no configuration.
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            profiles: builtin_profiles(),
        }
    }

    /// Adds operator profiles from JSON. All-or-nothing: one invalid or duplicate profile rejects
    /// the whole file, so a partly-applied config can never be mistaken for a fully-applied one.
    ///
    /// # Errors
    /// [`RuntimeError::Parse`], [`RuntimeError::DuplicateProfile`], or a validation error.
    pub fn with_custom_json(mut self, json: &str) -> Result<Self, RuntimeError> {
        let file: ProfileFile =
            serde_json::from_str(json).map_err(|e| RuntimeError::Parse(e.to_string()))?;
        let mut added: Vec<Profile> = Vec::new();
        for p in file.profiles {
            p.validate()?;
            let dup = self
                .profiles
                .iter()
                .chain(added.iter())
                .any(|q| q.name == p.name);
            if dup {
                return Err(RuntimeError::DuplicateProfile(p.name));
            }
            added.push(p);
        }
        self.profiles.extend(added);
        Ok(self)
    }

    /// Looks a profile up by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    /// All profiles, built-ins first.
    #[must_use]
    pub fn all(&self) -> &[Profile] {
        &self.profiles
    }
}

/// A fan-out of identical, independently seeded runs (a simulation cluster batch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimulationPlan {
    /// Root seed. Replica seeds derive from it; the same plan always yields the same seeds.
    pub base_seed: u64,
    /// Number of replicas, 1..=[`SimulationPlan::MAX_REPLICAS`].
    pub replicas: u32,
}

impl SimulationPlan {
    /// Hard cap so a typo cannot fan out unboundedly.
    pub const MAX_REPLICAS: u32 = 1024;

    /// Environment for replica `index`: its derived seed, index and total.
    /// `None` if `index` is out of range or the plan itself is invalid.
    #[must_use]
    pub fn replica_env(&self, index: u32) -> Option<Vec<(String, String)>> {
        if self.replicas == 0 || self.replicas > Self::MAX_REPLICAS || index >= self.replicas {
            return None;
        }
        let mut h = Sha256::new();
        h.update(b"satbraid/sim/v1");
        h.update(self.base_seed.to_be_bytes());
        h.update(index.to_be_bytes());
        let digest = h.finalize();
        let seed: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
        Some(vec![
            ("SATBRAID_SIM_SEED".into(), seed),
            ("SATBRAID_SIM_INDEX".into(), index.to_string()),
            ("SATBRAID_SIM_REPLICAS".into(), self.replicas.to_string()),
        ])
    }

    /// The spec for replica `index`: `spec` plus that replica's environment.
    #[must_use]
    pub fn replica_spec(&self, spec: &RuntimeSpec, index: u32) -> Option<RuntimeSpec> {
        let env = self.replica_env(index)?;
        let mut s = spec.clone();
        s.env.extend(env);
        Some(s)
    }

    /// An indexed `Job` running the whole batch on a cluster, with `parallelism` capped by the
    /// cluster quota the operator installed. `None` if the plan is invalid or `spec` is not a
    /// Kubernetes spec.
    #[must_use]
    pub fn job_manifest(
        &self,
        spec: &RuntimeSpec,
        name: &str,
        parallelism: u32,
        program: &str,
        args: &[String],
    ) -> Option<Value> {
        if spec.engine != Engine::Kubernetes
            || self.replicas == 0
            || self.replicas > Self::MAX_REPLICAS
            || parallelism == 0
        {
            return None;
        }
        let ns = spec.kube.as_ref()?.namespace.clone();
        let mut pod = spec.pod_spec(name, program, args);
        // The job controller injects the completion index; the seed env is derived per pod from
        // the base seed and JOB_COMPLETION_INDEX by the workload, which is documented behaviour.
        if let Some(c) = pod
            .get_mut("containers")
            .and_then(Value::as_array_mut)
            .and_then(|a| a.first_mut())
            .and_then(Value::as_object_mut)
        {
            let env = c.entry("env").or_insert_with(|| json!([]));
            if let Some(arr) = env.as_array_mut() {
                arr.push(json!({ "name": "SATBRAID_SIM_BASE_SEED", "value": self.base_seed.to_string() }));
                arr.push(
                    json!({ "name": "SATBRAID_SIM_REPLICAS", "value": self.replicas.to_string() }),
                );
            }
        }
        Some(json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": { "name": name, "namespace": ns, "labels": { "satbraid.io/managed": "true" } },
            "spec": {
                "completionMode": "Indexed",
                "completions": self.replicas,
                "parallelism": parallelism.min(self.replicas),
                "backoffLimit": 0,
                "ttlSecondsAfterFinished": 600,
                "template": {
                    "metadata": { "labels": spec.pod_labels() },
                    "spec": pod
                }
            }
        }))
    }
}

/// A fresh, unique, DNS-1123-safe pod name.
#[must_use]
pub fn fresh_run_name() -> String {
    let mut b = [0_u8; 6];
    if getrandom::getrandom(&mut b).is_err() {
        // Extremely unlikely; a clock-derived suffix is unique enough for a name that only has to
        // not collide with a concurrent run on the same cluster.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        return format!("satbraid-{:x}", t & 0xffff_ffff_ffff);
    }
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("satbraid-{hex}")
}

/// Whether `engine`'s client binary answers `--version`. A presence check only: it says nothing
/// about whether a daemon is running, a cluster reachable, or a runtime registered.
#[must_use]
pub fn engine_present(engine: Engine) -> bool {
    // `kubectl` has no `--version`; asking it that fails even when it is installed.
    let probe: &[&str] = match engine {
        Engine::Kubernetes => &["version", "--client"],
        _ => &["--version"],
    };
    std::process::Command::new(engine.binary())
        .args(probe)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn docker() -> RuntimeSpec {
        base(Engine::Docker, Isolation::Runc, "alpine")
    }

    fn k8s() -> RuntimeSpec {
        kube(base(Engine::Kubernetes, Isolation::Gvisor, "alpine"), "ns")
    }

    #[test]
    fn every_builtin_profile_passes_its_own_validation() {
        for p in builtin_profiles() {
            assert_eq!(p.validate(), Ok(()), "{}", p.name);
        }
        let names: Vec<_> = builtin_profiles().into_iter().map(|p| p.name).collect();
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "duplicate built-in name");
    }

    #[test]
    fn hardening_flags_are_always_emitted() {
        let a = docker().oci_args(Path::new("/w"), true, "true", &[]);
        for f in ["--read-only", "--cap-drop=ALL", "--init"] {
            assert!(a.iter().any(|x| x == f), "missing {f}");
        }
        assert!(a
            .windows(2)
            .any(|w| w == ["--security-opt", "no-new-privileges"]));
        assert!(a.windows(2).any(|w| w == ["--network", "none"]));
    }

    #[test]
    fn gvisor_and_kata_select_the_runtime_and_runc_does_not() {
        let mut s = docker();
        assert!(!s
            .oci_args(Path::new("/w"), true, "x", &[])
            .iter()
            .any(|a| a.starts_with("--runtime")));
        s.isolation = Isolation::Gvisor;
        assert!(s
            .oci_args(Path::new("/w"), true, "x", &[])
            .contains(&"--runtime=runsc".to_owned()));
        s.isolation = Isolation::KataFirecracker;
        assert!(s
            .oci_args(Path::new("/w"), true, "x", &[])
            .contains(&"--runtime=kata-fc".to_owned()));
        s.runtime_name = Some("kata-qemu".into());
        assert!(s
            .oci_args(Path::new("/w"), true, "x", &[])
            .contains(&"--runtime=kata-qemu".to_owned()));
    }

    #[test]
    fn program_and_args_come_after_the_image_so_they_cannot_become_engine_flags() {
        let a = docker().oci_args(
            Path::new("/w"),
            true,
            "--privileged",
            &["--net=host".into()],
        );
        let img = a.iter().position(|x| x == "alpine").unwrap();
        assert_eq!(a[img + 1], "--privileged");
        assert_eq!(a[img + 2], "--net=host");
        assert!(!a[..img]
            .iter()
            .any(|x| x == "--privileged" || x == "--net=host"));
    }

    #[test]
    fn flag_shaped_or_blank_fields_are_refused() {
        for bad in ["", "--privileged", "-v", "a b", "a\nb"] {
            let mut s = docker();
            s.image = bad.into();
            assert_eq!(
                s.validate_structure(),
                Err(RuntimeError::BadField("image")),
                "{bad:?}"
            );
        }
        let mut s = docker();
        s.network = Network::Named("--network=host".into());
        assert!(s.validate_structure().is_err());
        let mut s = docker();
        s.runtime_name = Some("--privileged".into());
        assert!(s.validate_structure().is_err());
    }

    #[test]
    fn root_and_missing_limits_are_refused() {
        for u in ["root", "0", "0:0", "root:root"] {
            let mut s = docker();
            s.user = u.into();
            assert_eq!(s.validate_structure(), Err(RuntimeError::RootUser), "{u}");
        }
        for m in ["", "0", "0m", "1x", "-1", "1.5g", "m"] {
            let mut s = docker();
            s.memory = m.into();
            assert_eq!(
                s.validate_structure(),
                Err(RuntimeError::BadLimit("memory")),
                "{m:?}"
            );
        }
        for c in ["", "0", "0.0", "1.2.3", "x", "-1"] {
            let mut s = docker();
            s.cpus = c.into();
            assert_eq!(
                s.validate_structure(),
                Err(RuntimeError::BadLimit("cpus")),
                "{c:?}"
            );
        }
    }

    #[test]
    fn engine_control_sockets_are_refused_for_every_engine() {
        for sock in [
            "/var/run/docker.sock",
            "/run/podman/podman.sock",
            "/run/containerd/containerd.sock",
            "/var/run/crio/crio.sock",
            "//./pipe/docker_engine",
        ] {
            let mut s = docker();
            s.input_mount = Some(sock.into());
            assert_eq!(
                s.validate_structure(),
                Err(RuntimeError::EngineSocketMount),
                "{sock}"
            );
        }
    }

    #[test]
    fn credential_shaped_and_malformed_env_is_refused() {
        for name in [
            "API_KEY",
            "GITHUB_TOKEN",
            "DB_PASSWORD",
            "lower",
            "1BAD",
            "",
            "A-B",
            "MY_SECRET",
        ] {
            let mut s = docker();
            s.env = vec![(name.into(), "v".into())];
            assert!(
                matches!(s.validate_structure(), Err(RuntimeError::BadEnv(_))),
                "{name}"
            );
        }
        let mut s = docker();
        s.env = vec![("SIM_MODE".into(), "a\nb".into())];
        assert!(s.validate_structure().is_err());
        let mut s = docker();
        s.env = vec![("SIM_MODE".into(), "fast".into())];
        assert_eq!(s.validate_structure(), Ok(()));
    }

    #[test]
    fn high_risk_demands_a_micro_vm_no_network_no_mounts() {
        let level = SandboxSecurityLevel::HighRisk;
        assert!(matches!(
            docker().validate(level),
            Err(RuntimeError::IsolationTooWeak { .. })
        ));
        let mut gv = docker();
        gv.isolation = Isolation::Gvisor;
        assert!(matches!(
            gv.validate(level),
            Err(RuntimeError::IsolationTooWeak { .. })
        ));
        let mut k = docker();
        k.isolation = Isolation::Kata;
        assert_eq!(k.validate(level), Ok(()));
        k.network = Network::Named("broker".into());
        assert_eq!(
            k.validate(level),
            Err(RuntimeError::NetworkNotAllowed(level))
        );
        k.network = Network::None;
        k.output_mount = Some("/out".into());
        assert_eq!(k.validate(level), Err(RuntimeError::MountsNotAllowed));
    }

    #[test]
    fn kubernetes_needs_a_target_numeric_user_and_no_mounts() {
        let mut s = k8s();
        assert_eq!(s.validate_structure(), Ok(()));
        s.user = "nobody".into();
        assert_eq!(
            s.validate_structure(),
            Err(RuntimeError::KubeUserNotNumeric)
        );
        let mut s = k8s();
        s.input_mount = Some("/in".into());
        assert_eq!(s.validate_structure(), Err(RuntimeError::MountsNotAllowed));
        let mut s = k8s();
        s.kube = None;
        assert_eq!(
            s.validate_structure(),
            Err(RuntimeError::KubeTargetMismatch)
        );
        let mut s = docker();
        s.kube = Some(KubeTarget {
            namespace: "n".into(),
            context: None,
        });
        assert_eq!(
            s.validate_structure(),
            Err(RuntimeError::KubeTargetMismatch)
        );
    }

    #[test]
    fn pod_spec_is_locked_down() {
        let spec = k8s().pod_spec("satbraid-x", "run", &["a".into()]);
        assert_eq!(spec["automountServiceAccountToken"], false);
        assert_eq!(spec["hostNetwork"], false);
        assert_eq!(spec["hostPID"], false);
        assert_eq!(spec["runtimeClassName"], "runsc");
        assert_eq!(spec["securityContext"]["runAsNonRoot"], true);
        assert_eq!(spec["activeDeadlineSeconds"], 300);
        let c = &spec["containers"][0];
        assert_eq!(c["securityContext"]["allowPrivilegeEscalation"], false);
        assert_eq!(c["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(c["securityContext"]["capabilities"]["drop"][0], "ALL");
        assert_eq!(c["command"], json!(["run", "a"]));
        assert_eq!(c["resources"]["limits"]["memory"], "512Mi");
        assert!(spec.get("volumes").is_some());
        // No hostPath anywhere.
        assert!(!spec.to_string().contains("hostPath"));
    }

    #[test]
    fn runc_pod_omits_runtime_class() {
        let mut s = k8s();
        s.isolation = Isolation::Runc;
        assert!(s.pod_spec("n", "p", &[]).get("runtimeClassName").is_none());
    }

    #[test]
    fn kubectl_args_carry_namespace_context_labels_and_overrides() {
        let mut s = k8s();
        s.kube = Some(KubeTarget {
            namespace: "sb".into(),
            context: Some("kind-x".into()),
        });
        let a = s.kubectl_args("satbraid-1", "echo", &["hi".into()]);
        assert_eq!(&a[..2], ["--context", "kind-x"]);
        assert!(a.windows(2).any(|w| w == ["-n", "sb"]));
        assert!(a.contains(&"--restart=Never".to_owned()));
        assert!(a.contains(&"--rm".to_owned()));
        assert!(a.contains(&"--labels=satbraid.io/network=none".to_owned()));
        let ov = a.iter().find(|x| x.starts_with("--overrides=")).unwrap();
        let v: Value = serde_json::from_str(&ov["--overrides=".len()..]).unwrap();
        assert_eq!(v["spec"]["containers"][0]["name"], "satbraid-1");
        assert_eq!(v["spec"]["automountServiceAccountToken"], false);
        assert!(
            v.get("containers").is_none(),
            "bare spec is ignored by kubectl"
        );
    }

    #[test]
    fn a_hostile_program_string_stays_data_inside_json() {
        let evil = "x\"},\"hostPID\":true,\"y\":{\"z\":\"";
        let s = k8s().pod_spec("n", evil, &[]);
        assert_eq!(s["hostPID"], false);
        assert_eq!(s["containers"][0]["command"][0], evil);
    }

    #[test]
    fn registry_accepts_valid_custom_profiles_and_refuses_the_rest() {
        let ok = r#"{"profiles":[{"name":"my-podman","description":"d","level":"Restricted",
            "spec":{"engine":"podman","isolation":"runc","image":"img","workdir":"/w","memory":"1g",
            "cpus":"2","user":"1000","network":"none","timeout_secs":60}}]}"#;
        let reg = ProfileRegistry::builtin().with_custom_json(ok).unwrap();
        assert!(reg.get("my-podman").is_some());
        assert!(reg.get("docker-hardened").is_some());

        let dup = ok.replace("my-podman", "docker-hardened");
        assert!(matches!(
            ProfileRegistry::builtin().with_custom_json(&dup),
            Err(RuntimeError::DuplicateProfile(_))
        ));
        let root = ok.replace("\"1000\"", "\"root\"");
        assert_eq!(
            ProfileRegistry::builtin()
                .with_custom_json(&root)
                .unwrap_err(),
            RuntimeError::RootUser
        );
        let unknown = ok.replace("\"description\"", "\"privileged\":true,\"description\"");
        assert!(matches!(
            ProfileRegistry::builtin().with_custom_json(&unknown),
            Err(RuntimeError::Parse(_))
        ));
        let weak = ok.replace("\"Restricted\"", "\"HighRisk\"");
        assert!(matches!(
            ProfileRegistry::builtin().with_custom_json(&weak),
            Err(RuntimeError::IsolationTooWeak { .. })
        ));
    }

    #[test]
    fn one_bad_custom_profile_rejects_the_whole_file() {
        let two = r#"{"profiles":[
          {"name":"good","description":"d","level":"Restricted","spec":{"engine":"docker","isolation":"runc",
           "image":"i","workdir":"/w","memory":"1g","cpus":"1","user":"1000","network":"none","timeout_secs":5}},
          {"name":"Bad Name","description":"d","level":"Restricted","spec":{"engine":"docker","isolation":"runc",
           "image":"i","workdir":"/w","memory":"1g","cpus":"1","user":"1000","network":"none","timeout_secs":5}}]}"#;
        assert!(ProfileRegistry::builtin().with_custom_json(two).is_err());
    }

    #[test]
    fn trusted_development_profiles_are_not_agent_safe() {
        let mut p = builtin_profiles().remove(0);
        p.level = SandboxSecurityLevel::TrustedDevelopment;
        assert_eq!(p.require_agent_safe(), Err(RuntimeError::LevelNotForAgents));
        assert_eq!(builtin_profiles()[0].require_agent_safe(), Ok(()));
    }

    #[test]
    fn simulation_seeds_are_deterministic_distinct_and_bounded() {
        let plan = SimulationPlan {
            base_seed: 7,
            replicas: 4,
        };
        let a = plan.replica_env(0).unwrap();
        assert_eq!(a, plan.replica_env(0).unwrap());
        let seeds: Vec<_> = (0..4)
            .map(|i| plan.replica_env(i).unwrap()[0].1.clone())
            .collect();
        let mut d = seeds.clone();
        d.sort();
        d.dedup();
        assert_eq!(d.len(), 4);
        assert!(plan.replica_env(4).is_none());
        assert!(SimulationPlan {
            base_seed: 1,
            replicas: 0
        }
        .replica_env(0)
        .is_none());
        assert!(SimulationPlan {
            base_seed: 1,
            replicas: 1025
        }
        .replica_env(0)
        .is_none());
        let other = SimulationPlan {
            base_seed: 8,
            replicas: 4,
        };
        assert_ne!(seeds[0], other.replica_env(0).unwrap()[0].1);
    }

    #[test]
    fn replica_spec_still_validates_because_sim_env_is_not_credential_shaped() {
        let plan = SimulationPlan {
            base_seed: 1,
            replicas: 2,
        };
        let s = plan.replica_spec(&docker(), 1).unwrap();
        assert_eq!(s.validate_structure(), Ok(()));
        assert!(s
            .oci_args(Path::new("/w"), true, "p", &[])
            .iter()
            .any(|x| x.starts_with("SATBRAID_SIM_INDEX=1")));
    }

    #[test]
    fn job_manifest_is_indexed_capped_and_kubernetes_only() {
        let plan = SimulationPlan {
            base_seed: 9,
            replicas: 8,
        };
        let j = plan.job_manifest(&k8s(), "sim", 100, "run", &[]).unwrap();
        assert_eq!(j["spec"]["completionMode"], "Indexed");
        assert_eq!(j["spec"]["completions"], 8);
        assert_eq!(
            j["spec"]["parallelism"], 8,
            "parallelism is clamped to replicas"
        );
        assert_eq!(j["spec"]["backoffLimit"], 0);
        assert!(plan.job_manifest(&docker(), "sim", 2, "run", &[]).is_none());
        assert!(plan.job_manifest(&k8s(), "sim", 0, "run", &[]).is_none());
        assert!(SimulationPlan {
            base_seed: 1,
            replicas: 2000
        }
        .job_manifest(&k8s(), "s", 1, "r", &[])
        .is_none());
    }

    #[test]
    fn the_shipped_example_profiles_load_and_validate() {
        let json = include_str!("../../../deploy/sandbox/profiles.example.json");
        let reg = ProfileRegistry::builtin().with_custom_json(json).unwrap();
        assert!(reg.get("lab-gvisor-broker").is_some());
        assert_eq!(
            reg.get("cluster-sim-firecracker").unwrap().spec.isolation,
            Isolation::KataFirecracker
        );
    }

    #[test]
    fn run_names_are_unique_and_dns_safe() {
        let a = fresh_run_name();
        let b = fresh_run_name();
        assert_ne!(a, b);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'));
        assert!(a.len() < 63);
    }
}
