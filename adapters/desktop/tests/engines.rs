//! Opt-in integration tests against real container engines and clusters.
//!
//! Off by default: `cargo test` never touches Docker or a cluster. Enable by naming what to run:
//!
//! ```text
//! SATBRAID_IT=docker,podman,kubernetes,docker-gvisor,docker-kata cargo test --test engines -- --nocapture
//! ```
//!
//! Tokens: `docker`, `podman`, `nerdctl`, `kubernetes`, `docker-gvisor`, `docker-kata`,
//! `k8s-gvisor`, `k8s-kata`. A test whose token is not listed prints SKIP and passes. A test whose
//! token *is* listed **fails** if its engine is missing — an opted-in run must not silently pass.
//! `SATBRAID_IT_IMAGE` overrides the image (default `alpine:3.20`); `SATBRAID_IT_KUBE_NAMESPACE`
//! (default `default`) and `SATBRAID_IT_KUBE_CONTEXT` select the cluster. Kubernetes tests need
//! permission to create pods there; they use plain runc so no RuntimeClass is required unless the
//! `k8s-gvisor`/`k8s-kata` tokens are listed.
//!
//! What a pass proves: the engine accepted our exact flags/manifest and the workload observed the
//! hardening from the inside. What it does not prove: that gVisor/Kata is *stronger* than runc, or
//! that a cluster enforces NetworkPolicy — see docs/quickstart/sandbox-profiles.md.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, SystemTime};

use satbraid_desktop::capability::{AgentId, Approval, FsScope, ResourceKind, Ttl};
use satbraid_desktop::policy::{GrantRequest, PolicyEngine};
use satbraid_desktop::runtime::{
    engine_present, Engine, Isolation, KubeTarget, Network, Pull, RuntimeSpec, SimulationPlan,
};
use satbraid_desktop::sandbox::{
    ProcessOutcome, SandboxBackend, SandboxManager, SandboxSecurityLevel, SpawnRequest,
};

fn enabled(token: &str) -> bool {
    std::env::var("SATBRAID_IT")
        .map(|v| v.split(',').any(|t| t.trim() == token))
        .unwrap_or(false)
}

/// Returns false (after printing SKIP) when `token` is not opted in.
fn gate(token: &str, engine: Engine) -> bool {
    if !enabled(token) {
        eprintln!("SKIP {token}: not listed in SATBRAID_IT");
        return false;
    }
    assert!(
        engine_present(engine),
        "SATBRAID_IT lists `{token}` but `{}` is not runnable",
        engine.binary()
    );
    true
}

fn image() -> String {
    std::env::var("SATBRAID_IT_IMAGE").unwrap_or_else(|_| "alpine:3.20".to_owned())
}

fn spec(engine: Engine, isolation: Isolation) -> RuntimeSpec {
    let kube = (engine == Engine::Kubernetes).then(|| KubeTarget {
        namespace: std::env::var("SATBRAID_IT_KUBE_NAMESPACE").unwrap_or_else(|_| "default".into()),
        context: std::env::var("SATBRAID_IT_KUBE_CONTEXT").ok(),
    });
    RuntimeSpec {
        engine,
        isolation,
        runtime_name: None,
        image: image(),
        workdir: "/workspace".into(),
        memory: "256m".into(),
        cpus: "1".into(),
        pids_limit: kube.is_none().then_some(64),
        user: if kube.is_some() { "65534" } else { "nobody" }.into(),
        network: Network::None,
        pull: Pull::IfMissing,
        timeout_secs: 120,
        input_mount: None,
        output_mount: None,
        env: vec![],
        kube,
    }
}

fn run(spec: RuntimeSpec, level: SandboxSecurityLevel, script: &str) -> ProcessOutcome {
    let mut policy = PolicyEngine::new();
    let scope = FsScope {
        allowed_prefixes: vec![String::new()],
    };
    let lease = policy.grant(
        GrantRequest {
            subject: AgentId("it".into()),
            resource: ResourceKind::ShellExecute(scope.clone()),
            approval: Approval::AllowedUnderPolicy,
            ttl: Ttl::Expires(Duration::from_secs(600)),
        },
        SystemTime::now(),
    );
    let mut mgr = SandboxManager::new();
    mgr.spawn_and_wait_with_timeout(
        &policy,
        lease,
        &ResourceKind::ShellExecute(scope),
        SpawnRequest {
            backend: SandboxBackend::Runtime(Box::new(spec)),
            security_level: level,
            program: "sh".into(),
            args: vec!["-c".into(), script.into()],
            cwd: std::env::temp_dir(),
        },
        SystemTime::now(),
        Duration::from_secs(300),
    )
    .expect("spawn")
}

/// Runs inside the workload; every line is a fact the hardening flags should have produced.
const PROBE: &str = "echo uid=$(id -u); \
    (touch /rootfs-write-test 2>/dev/null && echo rootfs=writable) || echo rootfs=readonly; \
    echo $(grep CapEff /proc/self/status); \
    echo nics=$(ls /sys/class/net | tr '\\n' ',')";

fn assert_hardened(out: &ProcessOutcome) {
    let so = &out.stdout;
    assert_eq!(out.exit_code, Some(0), "stdout={so} stderr={}", out.stderr);
    assert!(!so.contains("uid=0"), "ran as root: {so}");
    assert!(so.contains("rootfs=readonly"), "root fs writable: {so}");
    assert!(
        so.contains("CapEff: 0000000000000000"),
        "capabilities kept: {so}"
    );
    assert!(!so.contains("eth0"), "network interface present: {so}");
}

#[test]
fn docker_runc_hardening_holds_from_the_inside() {
    if !gate("docker", Engine::Docker) {
        return;
    }
    assert_hardened(&run(
        spec(Engine::Docker, Isolation::Runc),
        SandboxSecurityLevel::Restricted,
        PROBE,
    ));
}

#[test]
fn podman_hardening_holds_from_the_inside() {
    if !gate("podman", Engine::Podman) {
        return;
    }
    assert_hardened(&run(
        spec(Engine::Podman, Isolation::Runc),
        SandboxSecurityLevel::Restricted,
        PROBE,
    ));
}

#[test]
fn nerdctl_hardening_holds_from_the_inside() {
    if !gate("nerdctl", Engine::Nerdctl) {
        return;
    }
    assert_hardened(&run(
        spec(Engine::Nerdctl, Isolation::Runc),
        SandboxSecurityLevel::Restricted,
        PROBE,
    ));
}

#[test]
fn docker_gvisor_runs_under_the_runsc_runtime() {
    if !gate("docker-gvisor", Engine::Docker) {
        return;
    }
    // A runtime that is not registered makes `docker run` fail, so success means runsc really ran.
    assert_hardened(&run(
        spec(Engine::Docker, Isolation::Gvisor),
        SandboxSecurityLevel::UntrustedAgent,
        PROBE,
    ));
}

#[test]
fn docker_kata_high_risk_runs_in_a_micro_vm_without_host_mounts() {
    if !gate("docker-kata", Engine::Docker) {
        return;
    }
    let out = run(
        spec(Engine::Docker, Isolation::Kata),
        SandboxSecurityLevel::HighRisk,
        &format!("{PROBE}; echo mounted=$(ls /workspace 2>/dev/null | wc -l)"),
    );
    assert_hardened(&out);
    assert!(
        out.stdout.contains("mounted=0"),
        "host dir visible: {}",
        out.stdout
    );
}

#[test]
fn kubernetes_pod_is_hardened_and_returns_stdout() {
    if !gate("kubernetes", Engine::Kubernetes) {
        return;
    }
    let out = run(
        spec(Engine::Kubernetes, Isolation::Runc),
        SandboxSecurityLevel::Restricted,
        // Network is a NetworkPolicy matter and is deliberately not asserted here.
        "echo uid=$(id -u); (touch /w 2>/dev/null && echo rootfs=writable) || echo rootfs=readonly; \
         echo $(grep CapEff /proc/self/status); ls /var/run/secrets 2>&1 | head -1",
    );
    assert_eq!(out.exit_code, Some(0), "{} / {}", out.stdout, out.stderr);
    assert!(out.stdout.contains("uid=65534"), "{}", out.stdout);
    assert!(out.stdout.contains("rootfs=readonly"), "{}", out.stdout);
    assert!(
        out.stdout.contains("CapEff: 0000000000000000"),
        "{}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("kubernetes.io"),
        "service-account token mounted: {}",
        out.stdout
    );
}

#[test]
fn kubernetes_nonzero_exit_code_propagates() {
    if !gate("kubernetes", Engine::Kubernetes) {
        return;
    }
    let out = run(
        spec(Engine::Kubernetes, Isolation::Runc),
        SandboxSecurityLevel::Restricted,
        "exit 7",
    );
    assert_eq!(out.exit_code, Some(7), "{} / {}", out.stdout, out.stderr);
}

#[test]
fn k8s_gvisor_and_kata_pods_start_when_the_runtime_class_exists() {
    for (token, iso, level) in [
        (
            "k8s-gvisor",
            Isolation::Gvisor,
            SandboxSecurityLevel::UntrustedAgent,
        ),
        ("k8s-kata", Isolation::Kata, SandboxSecurityLevel::HighRisk),
    ] {
        if !gate(token, Engine::Kubernetes) {
            continue;
        }
        let out = run(spec(Engine::Kubernetes, iso), level, "echo ok");
        assert_eq!(
            out.exit_code,
            Some(0),
            "{token}: {} / {}",
            out.stdout,
            out.stderr
        );
        assert!(out.stdout.contains("ok"));
    }
}

#[test]
fn simulation_replicas_get_distinct_repeatable_seeds_through_a_real_container() {
    if !gate("docker", Engine::Docker) {
        return;
    }
    let plan = SimulationPlan {
        base_seed: 42,
        replicas: 3,
    };
    let seed_of = |i: u32| {
        let s = plan
            .replica_spec(&spec(Engine::Docker, Isolation::Runc), i)
            .unwrap();
        let out = run(
            s,
            SandboxSecurityLevel::Restricted,
            "echo $SATBRAID_SIM_SEED:$SATBRAID_SIM_INDEX",
        );
        assert_eq!(out.exit_code, Some(0), "{}", out.stderr);
        out.stdout.trim().to_owned()
    };
    let seeds: Vec<String> = (0..3).map(seed_of).collect();
    assert_eq!(seeds[0], seed_of(0), "same plan, same seed");
    assert!(seeds[0].ends_with(":0") && seeds[2].ends_with(":2"));
    let mut uniq: Vec<_> = seeds
        .iter()
        .map(|s| s.split(':').next().unwrap().to_owned())
        .collect();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), 3);
}
