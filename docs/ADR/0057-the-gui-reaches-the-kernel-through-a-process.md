# ADR 0057: The GUI reaches the kernel through a process, not a library

- Status: Accepted
- Date: 2026-09-21
- Under: ADR-0026 (separate-process host), ADR-0045 (`satbraidd`), ADR-0046 (Linux is the supported
  full-stack target), ADR-0053 (the desktop app's three decisions), ADR-0054 (operating budgets),
  I-1, I-15.
- Closes the wiring half of `docs/COMPLETION_PLAN.md` § P4-3.

## Context

ADR-0053 decided two things that, taken together, had no implementation:

1. `adapters/desktop` is an **IPC client of `satbraidd`** and never holds a key. `kernel_edge`
   makes that mechanical — the crate's own manifest is read at test time and any dependency on a
   kernel crate, or any `../../crates/` path, fails the build.
2. What remained for P4-3 was "wiring".

But the kernel-host wire is canonically encoded frames built from kernel types (`ContractId`,
`Msat`, `SignedBudgetCommand`, the protocol codec). A client needs those types. The desktop crate
is forbidden from linking them. So the wiring was not a small task left undone; it was blocked on a
question nobody had written down: **how does a process that may not link the kernel speak to it?**

Three answers were available.

- **A — Re-implement the frame and the encoder inside `adapters/desktop`.** Keeps the dependency
  graph clean on paper and duplicates the one thing in this project that must never drift: the
  canonical encoding. A second encoder that agrees today and disagrees after a codec change is
  worse than no second encoder, and the disagreement would appear as refused requests in a GUI,
  which is where it would be least legible.
- **B — Relax `kernel_edge` to allow `satbraid-protocol` "because it is just types".** The
  protocol crate is where contract ids, money and signing digests live. A GUI that can build a
  signing digest is one library call away from a GUI that holds the thing that signs it, and the
  invariant stops being structural the moment it acquires its first exception.
- **C — Put the wire knowledge in a binary the GUI runs.**

## Decision

**C. `adapters/kernel-host` gains `satbraidctl`, and `adapters/desktop` reaches the kernel by
running it.**

- `satbraidctl` is a separate binary, not a `satbraidd` subcommand: the daemon is long-running and
  holds the journal lock, and an operator tool that had to be the daemon would be a tool that
  cannot run while the daemon does.
- It exposes `budget-status`, `payment-status` and `budget-apply`. Output is JSON on stdout.
  Refusals stay coarse — the host does not say *why* it refused an economic request, and the tool
  does not invent a reason to display.
- **`budget-apply` transmits; it does not sign.** The command file carries canonical command bytes
  and the owner's BIP-340 signature over them, produced wherever that key actually lives. The tool
  is deliberately not a command *builder*: a builder would need the key in the same process, which
  is the arrangement this whole decision exists to avoid.
- `adapters/desktop::kernel_view` is **read-only by construction** — `budget-apply` is refused
  inside the runner rather than merely not called from the two public methods.

## Consequences

- The `kernel_edge` invariant survives unchanged and unrelaxed. No exception, so no first
  exception.
- One encoder. A codec change cannot make a GUI and a daemon disagree, because there is nothing in
  the GUI to disagree with.
- The cost is a process spawn per read. That is acceptable for the reads a GUI does (status, on
  demand or on a slow refresh) and would not be acceptable for a stream; if a live feed is ever
  wanted, the honest answer is a long-lived `satbraidctl` mode that emits lines, not a linked
  client.
- A hung daemon must not hang the GUI: `kernel_view` waits a bounded time and then kills the
  child. `Command::output` waits forever, and a frozen window is the failure mode users read as
  "the app is broken".
- Linux only, like the rest of the host (ADR-0046). The desktop crate builds everywhere; the read
  simply reports that the tool could not be run.

## Reopen trigger

A GUI feature that needs more than status-on-demand — live payment progress, or a per-contract
event stream. That is the point at which a streaming mode on `satbraidctl` should be compared
against a linked client again, with the `kernel_edge` argument restated rather than assumed.
