# ADR 0037: Breez SDK (`breez-sdk-spark`) as a second Lightning `InvoiceExecutor`

- Status: Accepted (Phase 1 only — see Scope)
- Date: 2026-09-15
- Implements under: `docs/ARCHITECTURE.md`'s adapter layer (no kernel-crate dependency edge
  added), `docs/security/WALLET_SECURITY.md` §§ 5, 7, ADR-0017/0020/0022/0023 (the
  `InvoiceRail`/`InvoiceExecutor` boundary those already established).

## Context

The owner asked for Lightning, Spark and Ark support, "completely integrated into the payment
system," via the Breez SDK. Breez's SDK (`breez-sdk-spark`) now runs on Spark's Bitcoin-native
Layer 2 and offers one Rust API for both classic BOLT11 Lightning payments and Spark-native
transfers; it is MIT-licensed, actively maintained, and not yet published to crates.io (pinned via
git to the `0.25.0` tag's commit instead). Ark is a separate, unrelated protocol (shared UTXOs /
vTXOs, not statechain-based) with its own, considerably less mature Rust implementations.

`satbraid_lightning::{InvoiceAdapter, InvoiceExecutor}` (ADR-0017 et al.) already separates BOLT11
validation (generic, reused by every executor) from dispatch (one `InvoiceExecutor` impl per rail).
`ClnRpcExecutor` is the first such executor, talking to a locally-run Core Lightning node over its
own RPC socket. Adding Breez support only requires a second `InvoiceExecutor` — no change to the
kernel, to `crates/payments`'s frozen trait shape, or to the validation logic.

## Decision

**Phase 1, implemented this session:** `adapters/breez::BreezExecutor`, a new standalone adapter
crate (same convention as every other adapter — its own detached Cargo workspace, no dependency
edge into the frozen kernel graph) implementing `InvoiceExecutor` against `breez-sdk-spark`. Only
the Lightning half of the SDK is used (`SendPaymentOptions::Bolt11Invoice`); the executor is
regtest-only by construction (the SDK's own `Network` enum is `Mainnet`/`Regtest` only — no
testnet/signet — and `BreezExecutor::connect` never exposes `Mainnet`); it holds a raw
`Seed` (mnemonic/entropy) and therefore full signing authority for the wallet, in-process. See
`adapters/breez/README.md` for the full trust-posture writeup, the dependency-tree disclosure
(pulls in `alloy-*`/Ethereum types via Spark's cross-chain feature, `tonic`/`prost`, `boltz-client`
— none of it reaching the frozen kernel), and the mandatory-Breez-API-key note (opt-in, never
defaulted, per ADR-0034).

**Explicitly deferred, not decided against:**

1. **Spark-native payments** (a bare Spark address, no BOLT11 wrapper). `InvoiceRail` is
   BOLT11-shaped; a Spark-native payment is a different shape of value transfer this trait does
   not model. Needs its own trait/rail design, not a forced fit into `InvoiceRail`.
2. **Ark.** Different protocol, different (less mature) Rust implementations
   (`bark-wallet`/`ark-client`, "pre-production" per their own docs). Its own adapter, its own
   review, not started here.
3. **External-signer mode.** `breez-sdk-spark` supports connecting with the seed kept outside this
   process (`SdkBuilder::new_with_signer`), which would bring this executor's trust posture back in
   line with `ClnRpcExecutor`'s (never touches a key). That trait surface
   (`ExternalBreezSigner`/`ExternalSparkSigner`) was not studied deeply enough this session to wire
   up safely under time pressure — a real hardening step, not a nice-to-have, before this executor
   should hold funds beyond disposable regtest amounts.
4. **Wiring into anything that dispatches real work.** `adapters/breez::as_invoice_rail` composes
   a connected `BreezExecutor` with `satbraid_lightning::InvoiceAdapter` into exactly the
   `Box<dyn InvoiceRail>` shape `satbraid_core::HardenedKernel::open`/`Kernel::with_invoice_rail`
   accept — compile-verified (a `#[cfg(test)]`-only function proves the type satisfies
   `InvoiceRail` and boxes correctly), so the composition itself is no longer a gap. What remains
   open is a real *deployment* call site: nothing in this repository actually constructs a live
   `BreezExecutor::connect(...)` and hands it to a running kernel — that needs real credentials
   (API key, funded regtest wallet) this environment does not have, and a decision about where
   that connection is made from (a CLI entry point? `adapters/kernel-host`? something else?).

## Normative rules

1. Never construct with `Network::Mainnet` — there is no code path to do so today; keep it that
   way until a durable, isolated mainnet story exists for this project generally (same gate every
   other Lightning path in this repo is already held to).
2. `Seed`/mnemonic/entropy and the Breez API key follow `docs/security/WALLET_SECURITY.md` § 5
   exactly: never in files, fixtures, logs, prompts, or committed env files; regtest secrets only
   until external-signer mode lands.
3. Every `SdkError` maps to an existing, already-uninformative `PaymentError` variant
   (`docs/security/WALLET_SECURITY.md` § 7, I-9) — no new variant, no claim about *why* a send
   failed.
4. `lightning_receipt` re-derives and compares the payment hash from the SDK's own response before
   trusting it, exactly like `ClnRpcExecutor::parse_receipt` — the rail's claim of success is
   never taken on faith.
5. `execute` sends a deterministic, hash-derived idempotency key on every dispatch, so a retried
   call for the same admitted payment hash cannot cause the SDK to pay twice — defense in depth
   alongside the kernel's own attempt/hash replay guard, not a substitute for it.

## Gates (acceptance for Phase 1)

Fmt/clippy/test green for `adapters/breez` (verified inside a Linux container — see the crate's
own README for why). Three unit tests exercise the pure hash/idempotency/receipt-construction
logic; nothing requiring a live connection was exercised (no Breez API key or funded regtest
wallet available in this session) — a `#[ignore]`d live-regtest smoke test, matching
`adapters/lightning/tests/cln_regtest.rs`'s pattern, is the natural next addition once real
credentials exist.

## 2026-09-15 addendum: item 4 (real dispatch wiring) closed

Owner instruction, same day: wire `BreezExecutor` into real dispatch. Added
`adapters/kernel-host/tests/approved_breez_regtest.rs` — the Breez-backed twin of
`approved_cln_regtest.rs`: a real `HardenedKernel`, behind a real `KernelHost` Unix-socket
transport, paying through a real `InvoiceAdapter<BreezExecutor>` rail built with
`adapters/breez::as_invoice_rail`. This is the same "real dispatch" shape this repository already
uses for `ClnRpcExecutor` — there is no persistent server `main` for either executor to be wired
into yet, only this pattern: an `#[ignore]`d, env-var-gated integration test proving the full path
compiles and (once run with real credentials) executes. `adapters/kernel-host/Cargo.toml` gained
`satbraid-breez`/`breez-sdk-spark` as *dev-dependencies only* (never the library target, never the
frozen kernel workspace) — pulling in `breez-sdk-spark`'s dependency tree and its `rust-version =
1.88` floor for this one test target, a documented deviation from `kernel-host`'s own declared
1.75 floor, which still holds for the library target itself.

Verified: `adapters/kernel-host`'s fmt/clippy/test gate re-run green inside the same Linux
container, including this new test compiling (it cannot *run* without a funded Breez regtest
wallet and API key, which this environment does not have — same limitation Phase 1 already
documented, now also true for this second ignored test). Root kernel workspace gate (`cargo fmt
--all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test
--workspace`) re-confirmed green and unaffected, run natively — nothing in this addendum touches
`crates/*`.

`BreezExecutor::connect`'s *production* call site (a CLI entry point? `adapters/kernel-host`
itself, generalized beyond this test? something else?) is still not decided — this addendum closes
the "does the wiring compile and work at all" gap, not the "where does this run in a real
deployment" question, which remains a legitimate open design question, not an oversight.
