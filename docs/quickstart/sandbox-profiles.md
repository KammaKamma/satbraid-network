# Sandbox profiles: Docker, Podman, Kubernetes, gVisor, Kata, Firecracker

A fresh install works with no configuration: the built-in profiles are available, and a profile
whose engine is not installed simply fails to spawn with an error. Nothing here is a hosted
dependency.

```text
LIST_PROFILES
SPAWN_PROFILE <lease_id> <profile> <host_cwd> <program> [args...]
```

Both are owner-side daemon commands. The lease decides *whether*; the profile decides *how*.

| Profile | Engine | Isolation | Level | Network |
| --- | --- | --- | --- | --- |
| `docker-hardened` / `podman-rootless` / `nerdctl-hardened` | local | runc (shared kernel) | Restricted | none |
| `docker-gvisor` / `podman-gvisor` | local | gVisor `runsc` | UntrustedAgent | none |
| `docker-kata` / `docker-firecracker` | local | micro-VM | HighRisk | none, no mounts |
| `k8s-gvisor` | pod | RuntimeClass `runsc` | UntrustedAgent | none |
| `k8s-kata` / `k8s-firecracker` | pod | RuntimeClass `kata` / `kata-fc` | HighRisk | none |
| `k8s-simulation` | pod | gVisor, 4 CPU / 4 GiB / 1 h | UntrustedAgent | none |

Pick by threat, not convenience: runc shares the host kernel (a kernel exploit escapes it); gVisor
narrows the syscall surface; a micro-VM gives the workload its own kernel.

## Your own profiles

Copy `deploy/sandbox/profiles.example.json`, edit, then:

```bash
SATBRAID_SANDBOX_PROFILES=/path/to/profiles.json satbraid-desktop
```

The file is all-or-nothing: any invalid profile (root user, no memory limit, `HighRisk` with runc,
an engine-socket mount, a credential-shaped env name, a name that shadows a built-in) stops startup.

## Setting up the engines (`deploy/sandbox/`)

- **gVisor / Kata on Docker or Podman:** install the runtime, then register it with
  `engines/docker-daemon.json` / `engines/podman-containers.conf`.
- **Kubernetes:** `kubectl apply -f deploy/sandbox/kubernetes/` — namespace with Pod Security
  `restricted`, quota, default-deny `NetworkPolicy`, `RuntimeClass`es, least-privilege RBAC.
  `kubernetes/kind-cluster.yaml` is a throwaway local cluster **without** NetworkPolicy or
  gVisor/Kata: the profiles start there but the isolation is not real.

## Preflight you must do (the code cannot)

1. `kubectl get runtimeclass` shows the class the profile names — and a probe pod on it really runs
   under that runtime.
2. Your CNI enforces `NetworkPolicy`; verify with a pod that must fail to reach the internet.
3. The identity in your kubeconfig context is the `satbraid-runner` role, not cluster-admin.
4. Images are pinned by digest.

## Simulation batches

`runtime::SimulationPlan` gives ≤1024 replicas deterministic seeds
(`SATBRAID_SIM_SEED/INDEX/REPLICAS`) and can emit an Indexed `Job` manifest for a cluster. It runs
workloads; it does not decide what they are worth — no settlement follows from a simulation result.

## Integration tests (opt-in)

`cargo test` never touches an engine. To run against real ones, from `adapters/desktop`:

```bash
SATBRAID_IT=docker,kubernetes SATBRAID_IT_KUBE_CONTEXT=docker-desktop cargo test --test engines -- --nocapture
```

Tokens: `docker`, `podman`, `nerdctl`, `kubernetes`, `docker-gvisor`, `docker-kata`, `k8s-gvisor`,
`k8s-kata`. A listed token whose engine is missing **fails** rather than skipping. The tests probe
from inside the workload: non-root uid, read-only root, zero capabilities, no NIC, no service-account
token, exit-code propagation, seed determinism.

## Verification status

- **Run for real (2026-09-21):** `docker` and `kubernetes` (Docker 29.6 + Docker Desktop cluster,
  runc, Windows host); `docker` and `docker-gvisor` (Docker 29.1 + gVisor `release-20260914.0` in an
  Ubuntu 26.04 WSL2 distro; workload kernel reported `4.19.0-gvisor`). The whole desktop suite
  (190 tests) also passes on Linux, which covers the Unix process-group path for the first time.
- **Never run:** Podman, nerdctl, Kata, Firecracker, `k8s-gvisor`, `k8s-kata`.
- **Cannot run on this WSL2:** Kata/Firecracker need `/dev/kvm`, which the WSL kernel does not
  expose here (nested virtualisation not enabled).
- A passing gVisor test shows the runtime was used and the hardening held from inside; it does not
  show gVisor is *stronger* than runc, and says nothing about `NetworkPolicy` or RuntimeClasses.

### Reproducing the gVisor run on WSL2

Use a separate distro, not Docker Desktop's internal one (it is not persistent):

```bash
wsl --install Ubuntu-26.04 --no-launch
# inside the distro, as root:
apt-get install -y docker.io build-essential curl
curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" > /etc/apt/sources.list.d/gvisor.list
apt-get update && apt-get install -y runsc
echo '{"runtimes":{"runsc":{"path":"/usr/bin/runsc"}}}' > /etc/docker/daemon.json
systemctl restart docker
# then, with Rust installed there:
SATBRAID_IT=docker,docker-gvisor cargo test --test engines -- --nocapture
```

Two defects were found only by these tests and are fixed: `kubectl run --overrides` needs the spec
under `spec` (a bare spec was silently ignored, dropping all hardening), and `kubectl` has no
`--version`. Constructed-JSON unit tests could not see either. See ADR-0058.
