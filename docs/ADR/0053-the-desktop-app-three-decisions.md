# ADR 0053: The desktop app's three held decisions, taken

- Status: Accepted
- Date: 2026-09-20
- Decides: `COMPLETION_PLAN` § 1.3's "**Desktop app**, held on three decisions (wallet wiring,
  per-harness gateways, live-window verification)" and § 2's **P4-3**.
- Under: ADR-0046 (Linux is the supported full-stack target), ADR-0026 (kernel host transport),
  ADR-0045 (`satbraidd`), the ARCHITECTURE freeze.

## Context

P4-3 has read "three owner decisions, then the wiring" since the completion plan was written. The
three were named in a single parenthesis in § 1.3 and **nowhere else in the repository** — no
statement of what the options were, what turned on them, or what would decide them.

That is worth saying plainly, because it is the actual finding here: *three decisions nobody ever
wrote down are not decisions, they are a label*. Two of the three turn out to be already settled by
things decided since, and the label was keeping a closed question open.

`adapters/desktop` is a working owner-authority capability and sandbox control plane with 154
tests, a Tauri UI, `SubprocessGateway`, a policy engine and a persistence layer. Nothing below
changes any of it.

## Decision 1 — Wallet wiring: none. The desktop app is an IPC client of `satbraidd`.

**The desktop app never holds a key, constructs a rail, or reserves exposure. It asks.**

This was open when the desktop app was the only long-lived local process with a UI, which made it
the obvious place to hang a wallet. ADR-0045 closed that by giving the kernel a process of its own:
`satbraidd` owns the kernel, the anchors and the rail, behind the authenticated Unix socket of
ADR-0026. So the question is no longer "where should wallet authority live" but "should a second
process also have it", and the answer to that is no in every case.

`adapters/desktop/src/lib.rs` already declares "**No wallet wiring or kernel dependency**" and has
no path dependency on `primitives`..`core`, `risk` or `wallet-policy`. This ADR **promotes that
from a current property to a committed one.** It is the same structural argument ADR-0050 made for
`crates/market`: a component that must not be able to authorize payment should be *incapable* of
it by the dependency graph, not merely disciplined about it. A GUI is the single most
attack-exposed surface in this project — it renders counterparty-controlled strings and hosts a
WebView — and it is the last place a signing key should be reachable from.

Consequence: any future payment feature in the UI is a **request** over the kernel-host socket,
displayed and confirmed, and the refusal or the receipt comes back from the daemon. The desktop app
may show a balance; it may never move one.

## Decision 2 — Per-harness gateways: not built. `SubprocessGateway` is the supported shape.

`SubprocessGateway` runs any CLI-shaped harness as one bounded subprocess and reports
`ObservabilityFidelity::OpaqueWorker` — exit status and captured output, never more, because that
is genuinely all a subprocess call can observe. Harness-specific gateways offering
`FullyObservable`/`PartiallyObservable` fidelity are **declined for now**, and the reason is the
fidelity enum itself, not the effort.

`ObservabilityFidelity` exists so that "the UI must never imply a fidelity an integration cannot
provide" — the same honesty discipline `crates/evidence` applies to evidence classes. A
harness-specific gateway's fidelity claim is only as true as that vendor's current CLI or SDK, and
`gateway.rs`'s own research log is a record of how unstable that ground is: Antigravity's headless
flag is attested only by secondary sources while the primary docs are unreachable; Devin has no
single-shot local invocation at all and the one CLI that advertises it is unaffiliated. A gateway
that claims `FullyObservable` and silently degrades when a vendor changes a flag is **a lie in the
UI about how much of an agent's behaviour is being watched** — worse than the honest
`OpaqueWorker` it replaced.

`OpaqueWorker` is not a placeholder. The security properties an operator actually relies on —
capability leases, the policy engine, the sandbox boundary, bounded runtime — are enforced *around*
the subprocess and do not depend on seeing inside it.

Reopen per harness, never globally, on: a **primary-source** document from that vendor specifying a
stable structured-event interface, plus a test that fails when the interface changes rather than
degrading quietly.

## Decision 3 — Live-window verification: accepted for the UI shell, and bounded in writing.

The Tauri IPC layer cannot be tested with `tauri::test::mock_builder` on the machine that built it
(`STATUS_ENTRYPOINT_NOT_FOUND`, a DLL-loading failure unrelated to this crate's code), so the
`daemon_request` token path was verified on 2026-09-14 by launching the real binary and driving the
live window by hand.

**That is accepted as sufficient for the UI shell, and for nothing else.** The bound is what makes
it acceptable:

- It covers the **window→command** hop only: that the frontend is served the injected token and
  that a command arriving without it is refused. Everything the command then reaches — the policy
  engine, capability leases, the sandbox, persistence — is covered by the crate's 154 ordinary
  tests and must stay that way. No logic may migrate into the Tauri layer to escape testing.
- Every hand-verified claim names the run that produced it, as the 2026-09-14 entry does.
- **ADR-0046 changes the trajectory.** The DLL failure is a Windows one; Linux is now the supported
  full-stack target, so an automated Tauri harness should be re-attempted there. Until it exists,
  the hand-verification stands rather than the check being skipped.

The alternative was to block the desktop app on a test harness for a WebView shell, which would
trade a real, bounded verification gap for an indefinite one.

## Consequences

- **P4-3 is unblocked. No decision remains; what is left is wiring**, and the wiring is now
  specified: an IPC client of `satbraidd`, `SubprocessGateway` only, logic out of the Tauri layer.
- `adapters/desktop`'s "no wallet wiring or kernel dependency" becomes an invariant that needs a
  superseding ADR to change, not a comment.
- No code changes in this ADR. Two of the three decisions ratify what the code already does; the
  value is that a later session can no longer read them as open and build the other way.
- The unresearched-harness list in `gateway.rs` stays open and is now correctly labelled: open
  *research*, not an open decision.
