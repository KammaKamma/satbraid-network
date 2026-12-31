# ADR-0058: Sandbox engines, isolation runtimes and profiles

Status: accepted · 2026-09-21 · Scope: `adapters/desktop` only

## Context

`SandboxBackend` had `Process` and one Docker shape, plus two placeholders (`Gvisor`, `MicroVm`)
that returned `BackendNotImplemented`. Operators run Podman, containerd, Kubernetes, gVisor, Kata
and Firecracker, and want to choose per workload. Doing this ad hoc would scatter security-relevant
flags across call sites.

## Decision

1. **Two orthogonal axes, one spec.** `Engine` (docker, podman, nerdctl, kubernetes) × `Isolation`
   (runc, gvisor, kata, kata-firecracker), carried in one `RuntimeSpec`, replace the placeholders as
   a single `SandboxBackend::Runtime`.
2. **Secure by construction.** Read-only rootfs, `--cap-drop=ALL`, no-new-privileges, non-root user,
   memory and CPU limits, a wall-clock cap and a `tmpfs` `/tmp` are always emitted and cannot be
   turned off. A spec that cannot honour them is refused at validation.
3. **Level floors are checked, not trusted.** `HighRisk` requires a micro-VM, no network, no host
   mounts. `TrustedDevelopment` is never available through `Runtime` or `SPAWN_PROFILE`.
4. **Profiles are data.** Built-ins ship in code; operators add JSON via
   `SATBRAID_SANDBOX_PROFILES`. Loading is all-or-nothing, cannot shadow a built-in, and validates
   every profile against its own declared level. A bad file stops the daemon rather than running with
   fewer profiles than the operator believes.
5. **Kubernetes has no host mounts.** `hostPath` would mount the wrong machine and is an escape
   primitive. Artifacts leave via captured stdout. Network posture is a pod label that an
   operator-installed `NetworkPolicy` enforces.
6. **Execution stays owner-only.** `SPAWN_PROFILE` and `LIST_PROFILES` are daemon commands behind the
   same lease check as `SPAWN_DOCKER`; none is exposed over the agent-facing MCP server.
7. **Simulation clusters** are a fan-out helper (`SimulationPlan`): bounded replicas (≤1024),
   deterministic per-replica seeds, an Indexed `Job` manifest. It adds no new authority.

## Consequences and limits (stated, not hidden)

- The code cannot verify that a cluster has the `RuntimeClass` handler or enforces `NetworkPolicy`.
  A missing handler fails the pod; a missing policy does **not** fail it — the pod runs with an
  unenforced label. Operator preflight is required (`docs/quickstart/sandbox-profiles.md`).
- Killing the local client (`docker`/`kubectl`) does not synchronously kill the workload; `--rm`
  and `activeDeadlineSeconds` bound the leak.
- Only pure argument/JSON construction is unit-tested here. No engine, cluster, gVisor or Kata was
  run in this environment; **the isolation claims are unverified on real hosts.**
- No kernel dependency, no network or clock in the kernel crates; the desktop edge test still holds.
