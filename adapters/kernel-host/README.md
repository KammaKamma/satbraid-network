# SatBraid Kernel Host

Standalone adapter workspace (`satbraid-kernel-host`). Provides an authenticated, bounded local Unix
IPC server around `satbraid_core::HardenedKernel`. The server exclusively owns the hardened payment
kernel, payment journal, trusted clock, rollback anchor, and Lightning RPC socket handle in a
separate OS process. ADR-0024, ADR-0025, ADR-0026, and ADR-0027 record the underlying architecture and
security boundaries.

## Security and Transport Boundaries

- **Filesystem Hardening**: The server validates an existing owner-only directory (mode `0700` on Unix)
  or creates it, atomically creates or validates a fixed mode `0600` payment journal, and exclusively
  binds a fixed mode `0600` Unix socket (`satbraid-kernel.sock`). Symlinks, permissive modes, wrong
  ownership, non-socket paths, and concurrent server processes fail closed at startup.
- **Transport Authentication**: Connections verify the client process UID via Linux `SO_PEERCRED` and
  require a 32-byte transport capability checked with constant-time equality before reading any
  economic payload. Transport authentication is transport access only, never economic authorization.
- **Bounded Protocol**: Requests and responses use versioned canonical CBOR frames bounded to 128 KiB,
  with a 5-second socket I/O timeout.
- **Authority Isolation**: `KernelClient` exposes only coarse status queries and payment submission.
  No handle to the underlying kernel, wallet, payment rail, permit, rollback anchor, clock, or
  receipt preimage is ever exposed to client processes.

## Signed Human Payment Approval

Above-threshold payments require an exact-scope `PaymentApproval` envelope signed by a host-configured
BIP-340 Schnorr key (ADR-0027). The envelope binds the contract, counterparty, milestone, invoice digest,
payment hash, exact amount, fee ceiling, expiry, and a nonce. The approver key is host-configured, never
agent-controlled.

## Operating budgets, and `satbraidctl`

A host may enforce an owner-controlled operating budget (ADR-0054) on top of the risk limits.
Configure it with the five all-or-none `budget_*` keys in `deploy/satbraidd.conf.example`; the
endowment is written into the journal at first start and is immutable afterwards, so editing those
lines later makes `satbraidd` refuse to start rather than quietly re-endow the ledger.

`satbraidctl` is the operator's client for a running daemon (ADR-0057):

```bash
satbraidctl --config /etc/satbraid/satbraidd.conf budget-status
satbraidctl --config /etc/satbraid/satbraidd.conf budget-apply --command refill.json
satbraidctl --config /etc/satbraid/satbraidd.conf payment-status --contract <64 hex> --milestone 0
```

`budget-apply` reads `{"command_hex": "...", "signature_hex": "..."}` — the canonical command bytes
and the owner's BIP-340 signature over them. **It does not sign, and it never asks for a key.** The
signature is produced wherever the owner key actually lives; this tool transmits, the kernel
authenticates, and a command whose bytes were altered in transit is refused rather than applied
differently. Holding the transport capability authenticates a connection and authorizes nothing.

It is also how processes that are forbidden to link the kernel reach it: `adapters/desktop` fails
its own build if it gains a dependency on any kernel crate, so its `kernel_view` module runs this
binary instead, read-only.

## Building and Testing

Run separately from the root kernel workspace:

```sh
cargo fmt --manifest-path adapters/kernel-host/Cargo.toml --all -- --check
cargo clippy --manifest-path adapters/kernel-host/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path adapters/kernel-host/Cargo.toml
```

Tests cover canonical codec framing, private owned artifact enforcement, symlink and permissive mode
refusal, peer UID and capability rejection, malformed payload predecode rejection, authorized event
transport, and exact human approval dispatch across local IPC.
