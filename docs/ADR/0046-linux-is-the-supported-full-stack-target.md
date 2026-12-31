# ADR 0046: Linux is the supported full-stack target

- Status: Accepted
- Date: 2026-09-20
- Decides: **P1-5** of [docs/COMPLETION_PLAN.md](../COMPLETION_PLAN.md) — "there is currently no
  platform on which the full stack can run".
- Under: ADR-0026 (separate-process host), ADR-0016, I-15/I-16.

## Context

`adapters/kernel-host` is Linux-only: it authenticates its client by **peer credentials on a Unix
domain socket** (`SO_PEERCRED` via `nix`), and enforces 0700 directory and 0600 socket modes.
`adapters/desktop` targets Windows first. The completion plan named the three ways out: port the
host transport to a Windows named pipe, run the host beside the desktop app in WSL or a container,
or declare Linux the supported target.

## Decision

**Linux is the supported full-stack target.** `satbraidd`, `adapters/kernel-host` and therefore
every path that touches money run on Linux. Everything above the host boundary — `adapters/mcp`,
`adapters/nostr`, `adapters/market-safety`, `adapters/dashboard`, the kernel crates themselves —
stays cross-platform and keeps its own gates on every platform it builds on.

A Windows named pipe is a real option and is not rejected on the merits; it is rejected *for now*
because it is a **second authentication mechanism on the one boundary that decides whether a
process may ask for money**. Named-pipe peer identity is `GetNamedPipeClientProcessId` plus a token
lookup, with different semantics from `SO_PEERCRED` around impersonation — a port is not a
transport swap, it is a second trusted path needing its own threat model and its own tests. Two
implementations of an authorization boundary is how one of them ends up weaker.

### What this means in practice

- `KernelClient` already compiles everywhere and returns `HostError::UnsupportedPlatform` off
  Linux. That stays: a cross-platform adapter linking it keeps building, and simply cannot reach a
  daemon. `adapters/mcp`'s new contract tools inherit exactly that behaviour, and say so.
- A Windows-first desktop app reaches a daemon in WSL2 or a Linux container/host. The socket path
  is configuration; nothing in the protocol assumes co-location beyond the UID check, and a WSL2
  socket shared into Windows is still peer-credential-checked on the Linux side, which is where the
  check has to happen anyway.
- The README must say this plainly rather than leaving a reader to find out at run time.

## Consequences

- P1-5 is closed without inventing a second trusted transport.
- `adapters/desktop` (P4-3) still needs its own decisions; this ADR removes the ambiguity about
  *what it would connect to*, not the three decisions the desktop app is held on.
- If Windows-native hosting is later wanted, it is a new ADR with its own threat model for
  named-pipe peer identity, not an implementation detail of this one.
