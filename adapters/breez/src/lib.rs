//! Lightning payment execution via the Breez SDK (`breez-sdk-spark`), behind
//! `satbraid_lightning`'s [`InvoiceExecutor`](satbraid_lightning::InvoiceExecutor) boundary.
//!
//! This crate adds a *second* [`InvoiceExecutor`] alongside
//! [`satbraid_lightning::ClnRpcExecutor`] — same trait, same narrow contract, same
//! `satbraid_lightning::InvoiceAdapter<E>` wrapper does all the BOLT11/scope/fee validation on
//! top of it. Nothing about the kernel, wallet-policy or risk boundary changes: this crate is a
//! rail, never an authority. See `docs/security/WALLET_SECURITY.md` § 7 for what a rail may and
//! may not be trusted to mean.
//!
//! # What this is, concretely
//!
//! Breez's SDK now runs on Spark's Bitcoin-native Layer 2 and offers one API for both classic
//! BOLT11 Lightning payments and Spark-native transfers. [`BreezExecutor`]'s
//! [`satbraid_lightning::InvoiceExecutor`] impl uses only the Lightning half
//! (`ReceivePaymentMethod::Bolt11Invoice` / `SendPaymentOptions::Bolt11Invoice`) through the
//! existing BOLT11-shaped `InvoiceExecutor` contract — that half is wired all the way through
//! [`as_invoice_rail`] to `satbraid_core::HardenedKernel`.
//!
//! Spark-native payments (a bare Spark address, no BOLT11 wrapper) go through
//! `satbraid_payments::SparkPaymentRail` instead (ADR-0038, Option B, dual-rail — accepted
//! 2026-09-15). [`BreezExecutor`] implements that trait directly (see `executor.rs`), reusing
//! [`BreezExecutor::send_spark_htlc`]/[`BreezExecutor::lookup_spark_htlc`] — a tested HTLC-only
//! (never a plain, non-atomic transfer — ADR-0038's explicit, non-negotiable recommendation) Spark
//! send/lookup capability — rather than reimplementing dispatch or receipt-checking. [`as_spark_rail`]
//! boxes a connected executor exactly as `satbraid_core::Kernel::with_spark_rail`/
//! `with_invoice_and_spark_rails` require. See the crate's `README.md` for the full status.
//!
//! # Trust posture — read before wiring this into a live wallet
//!
//! [`BreezExecutor::connect`] takes a raw [`breez_sdk_spark::Seed`]: the mnemonic/entropy is
//! handed directly to the SDK, which then holds full signing authority for the wallet, in this
//! process. This is a materially different, *weaker* posture than
//! [`satbraid_lightning::ClnRpcExecutor`], which never touches a key at all — it only relays RPC
//! calls to an already-running, separately-secured `lightningd`/`cln` node. `breez-sdk-spark`
//! does support connecting with an *external* signer instead
//! (`SdkBuilder::new_with_signer`/`ExternalBreezSigner`/`ExternalSparkSigner`, keeping the seed
//! outside this process entirely) — that mode is **not implemented here**, deliberately: its
//! trait surface needs its own careful study before being relied on for real funds, rather than
//! bolted on under time pressure. Follow `docs/security/WALLET_SECURITY.md` § 5 exactly for
//! whatever seed this crate is given: never in files, fixtures, logs, prompts or committed env
//! files; regtest/signet secrets only until that external-signer mode lands.
//!
//! # Network
//!
//! `breez-sdk-spark`'s own [`breez_sdk_spark::Network`] is a *binary* choice: `Mainnet` or
//! `Regtest` — no testnet/signet. [`BreezExecutor::connect`] hard-codes `Regtest` and exposes no
//! way to select `Mainnet`, the same structural guarantee
//! `satbraid_lightning::Network` already gives the CLN executor (its enum has no `Mainnet`
//! variant at all).
//!
//! # Requires a Breez API key
//!
//! `breez-sdk-spark` will not connect without one (`Config::api_key`) — request one from Breez;
//! it is not this project's to provide or default. This is an adapter-level, opt-in dependency on
//! a specific company's infrastructure, exactly like `adapters/lightning`'s own dependency on a
//! locally-run Core Lightning node: neither is a default, and neither is required to use the rest
//! of the project (`CLAUDE.md`'s mission, ADR-0034). Never place the key in the repository,
//! fixtures, or a committed `.env` file — pass it in at construction from the caller's own
//! out-of-band configuration.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects, missing_docs)]

mod executor;

pub use executor::{BreezExecutor, BreezExecutorError};

/// Composes a connected [`BreezExecutor`] with `satbraid_lightning`'s BOLT11 validation into a
/// full [`satbraid_payments::InvoiceRail`] — exactly the type `satbraid_core::HardenedKernel::open`
/// and `satbraid_core::Kernel::with_invoice_rail` accept as `Box<dyn InvoiceRail>` (`satbraid-core`
/// is intentionally not a dependency of this crate, so those names are plain text, not doc links).
/// No policy or validation logic lives here: this function only wires two already-reviewed pieces
/// together.
///
/// Takes `Arc<BreezExecutor>` rather than `BreezExecutor` by value so the *same* connected wallet
/// can also back [`as_spark_rail`] at once — see that function's docs for why sharing one
/// `Arc<BreezExecutor>` across both rail slots is sound. A caller with only one rail slot to fill
/// may still pass a freshly wrapped `Arc::new(executor)`; nothing about this signature forces
/// sharing.
///
/// `description_hash` must be the trusted host's own expected BOLT11 description digest — the
/// same value already required by `satbraid_lightning::InvoiceAdapter::new` for the CLN executor.
#[must_use]
pub fn as_invoice_rail(
    description_hash: [u8; 32],
    executor: std::sync::Arc<BreezExecutor>,
) -> satbraid_lightning::InvoiceAdapter<std::sync::Arc<BreezExecutor>> {
    // Regtest is the only network BreezExecutor::connect can ever produce.
    satbraid_lightning::InvoiceAdapter::new(
        satbraid_lightning::Network::Regtest,
        description_hash,
        executor,
    )
}

/// Boxes a connected [`BreezExecutor`] as a full [`satbraid_payments::SparkPaymentRail`] — exactly
/// the type `satbraid_core::Kernel::with_spark_rail`/`with_invoice_and_spark_rails` accept as
/// `Box<dyn SparkPaymentRail>`. Unlike [`as_invoice_rail`], no wrapping adapter type is needed:
/// `BreezExecutor` implements `SparkPaymentRail` directly (`executor.rs`), so this function only
/// boxes an already-connected, shared executor for the kernel boundary.
///
/// # Sharing one `BreezExecutor` across both rail slots
///
/// Takes `Arc<BreezExecutor>`, the same handle [`as_invoice_rail`] accepts, so a single connected
/// wallet (one SDK/runtime instance) can back a `Kernel`'s invoice rail *and* Spark rail slots at
/// once — no second `BreezExecutor::connect` call, and therefore no second connection to the same
/// regtest node, is needed for `Kernel::with_invoice_and_spark_rails`.
///
/// This is sound, not merely `Arc<>` syntax papering over a real hazard, for two independent
/// reasons:
/// - Every trait method both `InvoiceExecutor` and `SparkPaymentRail` require of this executor
///   takes `&self`, never `&mut self` — sharing via `Arc` adds no interior mutability and
///   `BreezExecutor` holds no lock a concurrent call could contend or deadlock on internally.
/// - [`BreezExecutor`] blocks on its own dedicated **multi-thread** Tokio runtime
///   (`tokio::runtime::Builder::new_multi_thread`), and `Runtime::block_on` on a multi-thread
///   runtime is documented-safe to call concurrently from separate OS threads: each caller's
///   thread blocks while the submitted future runs on the runtime's worker pool, exactly like any
///   other blocking call into a thread-safe library. The unsound pattern this project must avoid
///   is *nested* `block_on` — calling it again from a thread that is already inside a `block_on`
///   call on the *same* runtime (Tokio panics with "Cannot start a runtime from within a runtime").
///   That never happens here: `execute`/`pay`/`lookup`/`lookup_payment` are plain synchronous entry
///   points invoked by kernel/rail call sites, never from inside an async task already running on
///   this executor's own runtime. Two threads each calling `Arc<BreezExecutor>::pay` (Spark) and
///   `Arc<BreezExecutor>::execute` (Lightning) concurrently is therefore two independent top-level
///   `block_on` calls on two different threads — supported, not reentrant.
#[must_use]
pub fn as_spark_rail(
    executor: std::sync::Arc<BreezExecutor>,
) -> Box<dyn satbraid_payments::SparkPaymentRail> {
    Box::new(executor)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    /// Not executed — a compile-time proof that a *single* `Arc<BreezExecutor>` value (one
    /// connected wallet) can back both [`as_invoice_rail`] and [`as_spark_rail`] at once: this is
    /// the actual gap being closed here. Before this change, `as_invoice_rail`/`as_spark_rail`
    /// each consumed `BreezExecutor` by value, so this function would not have compiled with a
    /// single `executor` binding passed to both — it would have required two separate
    /// `BreezExecutor::connect` calls. Confirms the "wiring" claim in
    /// `docs/ADR/0037-breez-sdk-lightning-executor.md` without needing a live Breez connection
    /// (unavailable in this environment — no API key, no funded regtest wallet).
    #[allow(dead_code)]
    fn _one_shared_executor_backs_both_rail_slots_at_once(
        executor: Arc<BreezExecutor>,
    ) -> (
        Box<dyn satbraid_payments::InvoiceRail>,
        Box<dyn satbraid_payments::SparkPaymentRail>,
    ) {
        let invoice_rail = Box::new(as_invoice_rail([0u8; 32], Arc::clone(&executor)));
        // The same `executor` binding (only cloned, never re-connected) also backs the Spark rail.
        let spark_rail = as_spark_rail(executor);
        (invoice_rail, spark_rail)
    }

    /// Executed. [`BreezExecutor`] blocks on its own dedicated **multi-thread** Tokio runtime from
    /// `&self` (see `executor.rs`'s `runtime: tokio::runtime::Runtime` field and every
    /// `self.runtime.block_on(...)` call site). Sharing one `BreezExecutor` behind an `Arc` across
    /// both rail slots means two different threads (an invoice-rail dispatch and a Spark-rail
    /// dispatch, called from the kernel independently) can call `block_on` on the *same* runtime
    /// concurrently.
    ///
    /// This test does not reconnect the real SDK (unavailable here) — it isolates exactly the
    /// mechanism in question by reproducing `BreezExecutor`'s own shape (a struct holding a
    /// multi-thread `tokio::runtime::Runtime`, called via `&self`) and proves, for real, that
    /// `Arc`-sharing it across two OS threads and calling `block_on` on each concurrently completes
    /// correctly with no panic, deadlock or cross-talk between the two logical dispatches. A
    /// `std::sync::Barrier` forces both threads into their `block_on` call at the same time, so
    /// this is not merely two sequential calls that happened not to overlap.
    #[test]
    fn arc_shared_multi_thread_runtime_serves_two_concurrent_block_on_dispatches() {
        struct RuntimeHolder {
            runtime: tokio::runtime::Runtime,
            invoice_dispatches: AtomicUsize,
            spark_dispatches: AtomicUsize,
        }

        impl RuntimeHolder {
            fn dispatch_invoice(&self) -> &'static str {
                self.invoice_dispatches.fetch_add(1, Ordering::SeqCst);
                self.runtime.block_on(async { "invoice-receipt" })
            }

            fn dispatch_spark(&self) -> &'static str {
                self.spark_dispatches.fetch_add(1, Ordering::SeqCst);
                self.runtime.block_on(async { "spark-receipt" })
            }
        }

        let holder = Arc::new(RuntimeHolder {
            runtime: tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("multi-thread runtime"),
            invoice_dispatches: AtomicUsize::new(0),
            spark_dispatches: AtomicUsize::new(0),
        });
        // Forces both threads to reach their own `block_on` call at (as close to) the same instant
        // as possible, rather than letting the OS scheduler happen to run them one after another.
        let barrier = Arc::new(Barrier::new(2));

        let invoice_thread = {
            let holder = Arc::clone(&holder);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                holder.dispatch_invoice()
            })
        };
        let spark_thread = {
            let holder = Arc::clone(&holder);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                holder.dispatch_spark()
            })
        };

        assert_eq!(
            invoice_thread.join().expect("invoice thread"),
            "invoice-receipt"
        );
        assert_eq!(spark_thread.join().expect("spark thread"), "spark-receipt");
        assert_eq!(holder.invoice_dispatches.load(Ordering::SeqCst), 1);
        assert_eq!(holder.spark_dispatches.load(Ordering::SeqCst), 1);
    }
}
