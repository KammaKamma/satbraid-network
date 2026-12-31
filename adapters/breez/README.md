# SatBraid Breez adapter

Standalone adapter workspace. A second `satbraid_lightning::InvoiceExecutor` — alongside
`ClnRpcExecutor` — backed by Breez's `breez-sdk-spark` Rust SDK instead of a direct Core Lightning
RPC socket. The same `satbraid_lightning::InvoiceAdapter<E>` does all BOLT11/scope/fee validation
on top of either executor; this crate supplies only `now`/`execute`/`lookup`, nothing else. See
`adapters/lightning/README.md` for that shared contract.

## What this is (and is not) — read before using

- **Lightning is wired all the way through the kernel boundary; Spark-native is adapter-only, not
  yet wired.** `satbraid_payments::InvoiceRail` is BOLT11-shaped and does not model a bare
  Spark-address payment — `crates/payments` is frozen v0.1 architecture, so a Spark-shaped trait
  there needs a superseding ADR before code (`docs/ADR/0038-spark-native-payment-rail-proposal.md`,
  still `Proposed` as of this writing). `BreezExecutor::send_spark_htlc`/`lookup_spark_htlc` exist,
  are unit-tested, and always require `htlc_options` (never a plain, non-atomic Spark transfer —
  ADR-0038 states this is not optional, not merely a default) — but nothing in this repository
  calls them yet, since there is no trait for a kernel to call them *through*. `BreezExecutor`'s
  `InvoiceExecutor` impl (Lightning) is the one half actually reachable from a running kernel, via
  `as_invoice_rail`.
- **Ark is not touched at all.** A separate protocol (shared UTXOs / vTXOs, not statechain-based
  like Spark), with its own Rust implementations (`bark-wallet`/`ark-client`, MIT, "pre-production"
  per its own docs as of 0.7.1). Worth its own adapter and its own review later, not folded into
  this one.
- **Seed-based signing, not external-signer mode.** `BreezExecutor::connect` hands a raw
  `breez_sdk_spark::Seed` (mnemonic or entropy) directly to the SDK, which then holds full signing
  authority for the wallet **in this process**. This is a materially weaker trust posture than
  `ClnRpcExecutor`, which never touches a key at all — it only relays RPC to an already-running,
  separately-secured `lightningd`/`cln` node. `breez-sdk-spark` does support connecting with an
  external signer instead (`SdkBuilder::new_with_signer`, `ExternalBreezSigner`/
  `ExternalSparkSigner`), keeping the seed outside this process entirely — genuinely the right
  direction before this executor should ever hold real funds, and deliberately **not implemented
  here**: that trait surface needs its own careful study, not a bolt-on under time pressure.
- **No receive-side wiring, no kernel wiring.** This crate only implements the payer-side
  `InvoiceExecutor` contract. Nothing calls `BreezExecutor::connect` from `crates/core` or any
  adapter yet — it is a rail, ready to be composed with `InvoiceAdapter::new(..)`, not yet plugged
  into anything that dispatches real work.

## Network

`breez-sdk-spark`'s own `Network` enum is a **binary** choice: `Mainnet` or `Regtest` — there is no
testnet/signet in this SDK's model. `BreezExecutor::connect` hard-codes `Regtest` and exposes no
parameter to reach `Mainnet` — the same structural guarantee `satbraid_lightning::Network` already
gives `ClnRpcExecutor` (whose own enum has no `Mainnet` variant at all).

## Requires a Breez API key

`breez-sdk-spark` will not connect against Breez's production regtest/mainnet Spark operators
without one (`Config::api_key`) — request one from Breez; this project neither provides nor
defaults one. That is an adapter-level, opt-in dependency on Breez's infrastructure, exactly like
`adapters/lightning`'s own dependency on a locally-run Core Lightning node: neither is a default,
and neither is required to use anything else in this project (`CLAUDE.md`'s mission, ADR-0034).
Never place the key in the repository, fixtures, or a committed `.env` file.

## Dependency: git, not crates.io — and its size

`breez-sdk-spark` is not published to crates.io as of this writing; the dependency is pinned to
the `0.25.0` tag's exact commit (`rev = "512453108958a7e31c870b30c8cc67d44fa3607b"`, not a
floating branch). License: MIT.

Flagging the dependency tree size and shape for review, per `CLAUDE.md`: this pulls in a large
graph — `tokio`, `tonic`/`prost` (gRPC), `axum`, `rusqlite` (via the `sqlite` feature this crate
enables for wallet persistence), `frost-secp256k1-tr` (from a `lightsparkdev/frost` git fork,
threshold signatures), `boltz-client` (also git-pinned, atomic swaps), and — notably, in a
Bitcoin-native project — the `alloy-*` crate family (Ethereum RPC/ABI/signing types), pulled in for
Spark's cross-chain/stablecoin-conversion features this crate does not use. None of this touches
the frozen kernel workspace (`primitives` through `core`) or any sibling adapter; it is isolated to
this standalone workspace, same as every other adapter's own dependencies.

Building requires a `protoc` (Protocol Buffers compiler) on the build host —
`apt-get install protobuf-compiler` on Debian/Ubuntu — for `spark`/`spark-token-primitives`'s
gRPC codegen. Not needed to build or test anything else in this repository.

## Gates

Run separately from the root kernel workspace, same as every other adapter:

```sh
cargo fmt --manifest-path adapters/breez/Cargo.toml --all -- --check
cargo clippy --manifest-path adapters/breez/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path adapters/breez/Cargo.toml
```

Verified 2026-09-15 inside a Linux container (`rust:1.98` + `protobuf-compiler`) — this crate was
not compile-checked on Windows in this repository's usual development environment, since nothing
about it is platform-gated the way `adapters/kernel-host`'s server half is, but the SDK's own build
scripts and some transitive dependencies are more reliably exercised on Linux. Three unit tests
cover the pure functions (`parse_hex32`, the deterministic idempotency key, and the
completed/pending/wrong-method receipt-construction refusals) — everything that needs a live
connection is untested here for lack of a Breez API key and funded regtest wallet in this
environment. A live regtest smoke test, gated the same way `adapters/lightning/tests/cln_regtest.rs`
is (`#[ignore]`, env-var-supplied credentials, opt-in), is the natural next addition once real
regtest credentials are available.
