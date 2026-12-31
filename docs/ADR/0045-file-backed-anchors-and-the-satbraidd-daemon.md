# ADR 0045: File-backed anchors, and what `satbraidd` does and does not assume

- Status: Accepted
- Date: 2026-09-20
- Decides: the trust posture of the first real implementations of
  `satbraid_core::RollbackAnchor` and `satbraid_core::TrustedTimeAnchor`, and the refuse-rather-
  than-default rules of the `satbraidd` binary.
- Implements: **P1-3** and **P1-4** of [docs/COMPLETION_PLAN.md](../COMPLETION_PLAN.md).
- Under: ADR-0024 (external journal rollback anchor), ADR-0025 (trusted time), ADR-0026
  (separate-process host), ADR-0034 (no required hosted service), I-17.

## Context

ADR-0026's separate-process payment host existed as a library with **no `[[bin]]`**: nothing ran
it. Two of its three preconditions had no implementation at all outside test code — the rollback
anchor and the trusted-time anchor existed only as in-memory doubles, which lose exactly the state
whose loss they are meant to detect. And no payment rail in the repository had ever been
constructed outside an `#[ignore]`d test.

## Decision

### 1. The anchors are file-backed, in a directory the daemon refuses to nest

`AnchorDirectory` holds two one-value files, each replaced atomically (same-directory temporary,
`fsync`, `rename`, `fsync` of the directory). Both refuse to operate when the anchor directory is
the state directory, or nested either way round — checked on canonicalized paths, so `..` and
symlinks cannot smuggle the anchor back inside the domain it anchors.

**This is a weaker assumption than ADR-0024 ultimately wants, and is documented as such rather than
presented as satisfying it.** A separate directory on the same machine does not survive a
whole-machine snapshot restore or an adversary with write access to both paths. What it does buy is
real: restoring the state directory from a backup without its anchors is detected as a conflict
instead of silently replaying spent exposure, and a clock rewound between runs is refused. Both
traits stay public and take no part of this module, so a deployment needing a remote or
hardware-backed monotone counter supplies its own. `DEPLOYMENT_BOUNDARY_REVIEW.md`'s anchor
independence remains a **deployment obligation**, undischarged here.

A torn or short anchor file is `Unavailable`, never "no checkpoint yet". Reading a damaged file as
an empty slot would re-admit every already-spent reservation in the journal; failing closed on a
file the daemon cannot parse costs an operator a restart and costs an attacker the attack.

### 2. The time source is the host clock, and says so

`SystemClockSource` reports this machine's clock. It is not authenticated and is not claimed to be.
The property that survives that admission is the anchor's: a clock moved backwards across a restart
is `TrustedTimeError::Rewind` regardless of who moved it. Time-source authenticity stays a P3-3
mainnet gate. The shipped systemd unit deliberately does not set `ProtectClock=`, and says why:
that setting is about *setting* the clock, which this process never does.

### 3. `satbraidd` refuses rather than defaults

No default state directory, no default limit, no default rail, no hosted anything (ADR-0034). A
missing key names itself and the process exits non-zero. Two rules go further than "required":

- an **unknown key is refused**, not ignored — a typo in a limit name would otherwise silently
  apply a different policy than the operator wrote;
- a **duplicated key is refused**, not last-one-wins — guessing which of two limits was meant is
  not a payment host's call.

`network = mainnet` (and `bitcoin`) is refused by name, on top of `satbraid_lightning::Network`
having no mainnet variant to select.

### 4. Two rails, and `none` never fabricates a receipt

`rail = cln` is the first production construction site of any payment rail in this project's
history. `rail = none` runs the **real** BOLT11 validation boundary and then refuses every dispatch
with `PaymentError::Uncertain` — it does not return a synthetic success. A test double that returns
a receipt is how "no money moved" becomes "settled" in someone's later summary; `Uncertain` is both
honest and the variant on which the kernel retains exposure and records nothing as paid.

**Breez and Ark are not selectable from the daemon yet, and this is a deferral, not an oversight.**
`satbraid-breez` declares `rust-version = 1.88` with edition 2024 and needs `protoc` at build time;
making it a non-dev dependency of the host would raise the host library's own declared 1.75 floor
for every deployment, rail selected or not. Adding them behind optional Cargo features is the
obvious route and is left to a task that can verify both in CI rather than asserting they compile.

### 5. Stale sockets: prove, then unlink

`KernelHost` refuses to bind over an existing socket path — correct, and it means a killed daemon
blocks its own restart. `--remove-stale-socket` unlinks the path **only** after a connect attempt
is refused, proving nothing is listening. Unlinking unconditionally would let a second daemon take
a live socket away from the first, which is a worse failure than a manual cleanup.

## Consequences

- The second half of the vertical seam exists: a formed contract can be opened in a real,
  separate, hardened host process. The smoke test drives exactly that, through the real binary.
- Signal handling is not implemented; the process ends when its supervisor stops it, and
  `--remove-stale-socket` covers the ungraceful case. A `SIGTERM` handler would need either unsafe
  code or a non-blocking accept loop, and neither is worth doing before someone needs it.
- No payment has still ever been made. P3-1 is unchanged by this ADR.
