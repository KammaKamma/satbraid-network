# SatBraid Lightning validation

Standalone adapter workspace. Validates real signed BOLT11 invoices and checks a node's reported
payment result. InvoiceAdapter implements the kernel's InvoiceRail and delegates a consumed wallet
permit to an InvoiceExecutor. `ClnRpcExecutor` is the first concrete executor: on Unix it talks
directly to a local Core Lightning JSON-RPC socket. Validation alone authorizes nothing. ADR-0017,
ADR-0020, ADR-0022 and ADR-0023 record these boundaries.

The trusted host supplies `InvoiceTerms`: configured network, independently authenticated node
key, payment hash, exact amount, maximum fee, and description digest. `ValidatedInvoice::parse`
checks the invoice against these terms and trusted Unix seconds. `check_time` must run again
immediately before dispatch. `maximum_debit` includes the fee and must be reserved upstream.

`ValidatedInvoice::parse_bound` also authenticates a `SignedPaymentBinding` from the seller
against the trusted host's admitted Contract. It checks the full contract document digest,
milestone, amount, exact invoice bytes, payment hash and exclusive expiry. It retains the immutable
authenticated binding and narrows invoice expiry to the earlier deadline. The seller's nomination
authenticates the invoice's node key without equating it to an AgentId. `InvoicePolicy` supplies
the independent host network, fee ceiling and description expectation. See ADR-0018 and
`docs/PAYMENT_BINDING_V0.md` for the canonical signing format. Production code never signs.

`check_result` verifies the returned preimage's SHA-256 and the exact amount, with total debit
between amount and amount plus fee. It checks a node report, not task quality or independent
evidence that this payer paid. A receiver knows the preimage before receiving a payment. Failed or
missing result checks leave exposure reserved for hash lookup, never automatically retry with a
fresh hash. No fallback on-chain payment happens here.

`ClnRpcExecutor` checks `getinfo` on the same connection before each `xpay` or `listpays` call,
requires the configured non-mainnet network, applies the permit's absolute routing-fee ceiling and
uses bounded JSON replies and socket timeouts. It invokes no shell and stores no node credential.
Core Lightning's current `xpay` has no plaintext-description parameter, so this executor accepts
direct-description BOLT11 invoices and refuses description-hash invoices before RPC. The abstract
validator continues to validate both forms for other reviewed executors.

Only regtest, signet and testnet are enabled. SatBraid agent keys (32 bytes) are **not** Lightning
node keys (33 bytes). Supplying both the invoice and matching expectations as an untrusted agent
does not establish a seller-to-invoice binding. No API in this crate returns a wallet capability.
Raw validated invoices have no Debug implementation; error strings contain no input values.

Run separately from the root kernel workspace:

```sh
cargo fmt --manifest-path adapters/lightning/Cargo.toml --all -- --check
cargo clippy --manifest-path adapters/lightning/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path adapters/lightning/Cargo.toml
```

Tests sign synthetic invoices using a fixed test-only key and preimage. The committed regtest
vector is for 50,000 msat, timestamp 1,000, expiry 60 seconds, description
`SatBraid synthetic milestone fixture`. It is not payable and contains no real wallet secret.
Tests cover recovered payees, direct and hashed descriptions, all supported networks, mainnet
rejection, required features, wrong signatures with valid checksums, malformed inputs, all pinned
terms, expiry boundaries and fee/result checks. No network access occurs in tests.
Malformed fixed-length p/h/s/n fields are rejected even when the underlying library skips them
as unknown extensions. The adapter suite has 19 tests on Windows and two additional direct
Unix-socket RPC tests on Unix. The pre-transport 17 tests also pass on Rust 1.75.0,
including actual seller signatures, invoice substitution and same-id contract substitution.
Use `--locked` when building/testing. The adapter lock selects zeroize 1.8.1 and base64ct 1.6.0
to preserve this MSRV; newer versions selected by the root's existing lock require Rust 1.85.

The kernel integration tests use actual synthetic BOLT11 and seller signatures, through the
kernel/validator/permit boundary to a recording executor. Fresh time is checked after validation
and before dispatch; a permit expiring in between cannot reach the executor. This is not a real
Lightning-node test.

ADR-0022's persistent kernel synchronizes admissions before dispatch, restores replay keys and
uncertain exposure, reconciles by hash without dispatch, and retains actual completed debit in the
rolling daily limit while freeing open exposure.

`tests/cln_regtest.rs` is the opt-in live settlement check. Provide a funded, active channel from
the payer node to the invoice issuer, mount the payer's local RPC socket, create a direct-description
invoice for exactly 50,000 msat with description `SatBraid live regtest settlement`, and run on
Unix:

```sh
SATBRAID_CLN_PAYER_RPC=/path/to/regtest/lightning-rpc \
SATBRAID_CLN_BOLT11=lnbcrt... \
cargo test --locked --test cln_regtest -- --ignored --exact \
  persistent_kernel_settles_real_cln_invoice_once_and_restores_success
```

The check pays through the persistent kernel, closes and reopens the journal, confirms the restored
success state, and reconciles without another dispatch. It passed on 2026-09-10 with Bitcoin Core
31.1, Core Lightning 26.06.7 and Rust 1.75 in disposable Docker regtest nodes. No node data or
credential is committed. Mainnet remains unavailable pending independently anchored rollback
detection, trusted monotonic time, separate-process ownership and a human-approval channel.
