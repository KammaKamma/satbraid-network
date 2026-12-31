# Deployment-boundary review — hardened payment path

This review covers the joint behavior of ADR-0024 (anchored journal continuity), ADR-0025
(trusted monotonic time), ADR-0026 (separate-process kernel host) and ADR-0027 (exact human
payment approval) as one hardened path, and states what a real deployment must independently
trust. It does not re-review each component's own isolated test coverage — see each ADR and
`HANDOFF.md` for that.

## What was exercised, and what was not

This execution environment has no `bitcoind` or `lightningd` binary and cannot provision a real
Bitcoin/Core Lightning regtest topology. The joint exercise in `docs/TASK_QUEUE.md`'s "joint
approved-host regtest" task is therefore **not performed against a real node** here. What is
verified, on the actual target platform (Linux, pinned Rust 1.75 and current stable):

- `adapters/kernel-host`'s own integration test suite exercises the full IPC surface — including
  `exact_human_approval_crosses_ipc_and_dispatches_once`, which drives a below-threshold and an
  above-threshold (signed-approval) payment through the real Unix-socket transport against a mock
  `InvoiceRail`, plus disconnect/no-redispatch and hostile-input tests.
- `adapters/kernel-host/tests/approved_cln_regtest.rs` contains a marked `#[ignore]` test,
  `signed_approval_settles_once_through_separate_host_and_survives_restart`, that runs the same
  flow against a real Core Lightning node via `SATBRAID_CLN_*` environment variables when one is
  available. It is not runnable here and was not run here; nothing in this review claims
  otherwise.
- Root and adapter fmt/Clippy/test gates all pass on this run (confirmed directly in this
  environment, not merely asserted).

Whoever runs this in a real regtest-capable environment should invoke that ignored test with a
funded two-node Bitcoin/Core Lightning topology before treating the joint path as proven beyond
what is checked here. Until that happens, "joint exercise on a real Lightning node" stays
**unresolved** for this repository's own CI, not merely deferred.

## No unresolved authorization bypass found

Within what could be reviewed (source, the mock-rail IPC integration test, and the existing unit/
property/fuzz-style tests across `crates/risk`, `crates/payments`, `crates/core`, and
`adapters/kernel-host`), no path was found by which:

- transport authentication (peer UID + capability) alone admits an above-threshold payment,
- an approval for one action (contract/counterparty/milestone/invoice/payment-hash/amount/debit
  ceiling) authorizes a different one,
- a replayed, expired, mutated, all-zero-nonce, or wrong-approver-key envelope is accepted,
- an approval widens any other independent limit (max single payment, contract, counterparty,
  global, rolling daily), or
- the kernel-host client, or any IPC response, carries a kernel/wallet/rail/permit/anchor/time/
  receipt-preimage handle.

This is a statement about what was reviewed, not an unconditional guarantee — see below for what
remains an external trust assumption rather than something this codebase can enforce.

## Concrete external trust assumptions per component

A real operator must independently satisfy each of these; none is enforced by the code itself:

**Journal rollback anchor (ADR-0024).** The anchor must live on storage independent of the
journal's own filesystem (a separate device, host, or service) with its own compare-and-advance
semantics. A same-filesystem anchor is explicitly outside the trust contract — an attacker or
operator error with write access to both the journal and its anchor can still stage a rollback.
The anchor's own availability and integrity are entirely an operator/infrastructure
responsibility.

**Trusted monotonic time (ADR-0025).** `TrustedTimeSource` must be backed by a real
authenticated time source (e.g. a hardware clock the host does not control, or a signed external
time attestation) in production. This repository's own tests use a source the test controls,
which is correct for testing the rewind/advance logic but says nothing about a specific real
source's authenticity. Whichever concrete source is chosen must itself resist operator or
attacker rollback, independent of anything in this repository.

**Kernel-host transport (ADR-0026).** Its guarantee is limited to what the same host's
authenticated Unix socket, peer-UID check and constant-time capability comparison can enforce.
It assumes: the socket's directory and files genuinely have the modes/ownership the host
validated (no prior tampering by a process with a head start), that Linux `SO_PEERCRED` UID
identification is not itself defeated by a compromised kernel or namespace boundary, and that the
32-byte capability is delivered to the legitimate client over a channel that channel does not
itself defend (this repository specifies no capability-provisioning transport). None of this
authenticates a specific *human* — only a specific *process* with the right UID and capability.

**Payment approval (ADR-0027).** The security of the whole gate reduces to two things entirely
outside this repository: (1) the approver's private key must be held and used only by the actual
authorizing human, on a device and workflow this repository does not specify or control, and (2)
the approval envelope's *delivery* channel from that human/device back to the agent or host is
unspecified — this repository assumes the agent can obtain and relay a validly-signed envelope,
but says nothing about how a human is shown what they are signing, how compromise of the signing
device is detected, or how the envelope reaches the host without inspection/tampering in transit
(tampering would simply be caught by signature verification, but *withholding* or *social
engineering of what the human is shown* is not something a signature can prevent).

## Conclusion

No unresolved authorization bypass was found in what this review could exercise. Mainnet remains
unrepresentable: the joint real-Lightning-node exercise has not been run in any environment this
review had access to, and every trust assumption named above is a real, unresolved external
dependency — not a defect in this codebase, but a boundary a deploying operator must consciously
satisfy before treating any of this as production-grade custody of real funds.
