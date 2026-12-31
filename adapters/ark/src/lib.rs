//! Lightning payment execution over Ark via `bark-wallet`, behind `satbraid_lightning`'s
//! [`InvoiceExecutor`](satbraid_lightning::InvoiceExecutor) boundary. **Signet only.**
//!
//! This crate adds a *third* [`InvoiceExecutor`] alongside
//! [`satbraid_lightning::ClnRpcExecutor`] and `satbraid_breez::BreezExecutor` — same trait, same
//! narrow contract; the same `satbraid_lightning::InvoiceAdapter<E>` wrapper does all the
//! BOLT11/scope/fee validation on top of it. Nothing about the kernel, wallet-policy or risk
//! boundary changes: this crate is a rail, never an authority. See
//! `docs/security/WALLET_SECURITY.md` § 7 for what a rail may and may not be trusted to mean.
//!
//! # Scope: ADR-0039 Phase A only
//!
//! [`ArkExecutor`] pays standard BOLT11 invoices out of Ark vTXOs (`bark-wallet`'s
//! `pay_lightning_invoice`; the Ark server bridges to the Lightning Network). It is wired all the
//! way through [`as_invoice_rail`] to `satbraid_core::HardenedKernel`. Ark-*native* value transfer
//! (vTXO-to-vTXO payments, boarding, offboarding, round participation, unilateral exit) is
//! ADR-0039 **Phase B** and is deliberately not built here — it needs its own design document
//! (see `docs/ADR/0040-ark-native-payment-rail-proposal.md`, status `Proposed`).
//!
//! # Trust posture — read before wiring this into a live wallet
//!
//! Two independent weaknesses, both stated plainly:
//!
//! 1. **Seed-based, in-process custody.** [`ArkExecutor::connect`] takes a raw BIP-39 mnemonic;
//!    `bark-wallet` derives every key from it and holds full signing authority **in this
//!    process**. This is a materially weaker posture than [`satbraid_lightning::ClnRpcExecutor`],
//!    which never touches a key at all. Follow `docs/security/WALLET_SECURITY.md` § 5 exactly for
//!    the mnemonic: never in files, fixtures, logs, prompts or committed env files.
//! 2. **`bark-wallet` describes itself as beta software that may corrupt your wallet on
//!    update.** Its own maintainers say updating it "may corrupt your wallet", that development
//!    "prioritizes velocity over backward compatibility", and that it "should only be used on
//!    signet or testnet". This project's "signet before mainnet" discipline protects against a
//!    wrong *network*, not against this software-maturity risk. The owner accepted it for signet
//!    use only (ADR-0039, Accepted 2026-09-19). Pin the exact version, never auto-update the
//!    dependency, and treat any wallet directory as disposable across an upgrade.
//!
//! # Network
//!
//! [`ArkExecutor::connect`] hard-codes `Signet` and exposes no parameter to select any other
//! network; [`as_invoice_rail`] likewise pins `satbraid_lightning::Network::Signet`, and the
//! executor independently refuses any invoice that is not a signet invoice. There is no
//! `Mainnet` path anywhere in this crate.
//!
//! # No hosted default
//!
//! The Ark server and the chain source are the caller's own choice. This crate defaults to
//! neither and names no operator's service (`CLAUDE.md` mission, ADR-0034).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects, missing_docs)]

mod executor;

pub use executor::{ArkExecutor, ArkExecutorError};

/// Composes a connected [`ArkExecutor`] with `satbraid_lightning`'s BOLT11 validation into a full
/// [`satbraid_payments::InvoiceRail`] — exactly the type `satbraid_core::HardenedKernel::open`
/// and `satbraid_core::Kernel::with_invoice_rail` accept as `Box<dyn InvoiceRail>`
/// (`satbraid-core` is intentionally not a dependency of this crate, so those names are plain
/// text, not doc links). No policy or validation logic lives here: this function only wires two
/// already-reviewed pieces together.
///
/// Takes `Arc<ArkExecutor>` rather than `ArkExecutor` by value, matching
/// `satbraid_breez::as_invoice_rail`, so one connected wallet (one runtime, one wallet lock) can
/// be shared by a caller that needs a handle elsewhere. A caller with a single use may pass a
/// freshly wrapped `Arc::new(executor)`.
///
/// `description_hash` must be the trusted host's own expected BOLT11 description digest — the
/// same value `satbraid_lightning::InvoiceAdapter::new` requires for the CLN executor.
#[must_use]
pub fn as_invoice_rail(
    description_hash: [u8; 32],
    executor: std::sync::Arc<ArkExecutor>,
) -> satbraid_lightning::InvoiceAdapter<std::sync::Arc<ArkExecutor>> {
    // Signet is the only network ArkExecutor::connect can ever produce.
    satbraid_lightning::InvoiceAdapter::new(
        satbraid_lightning::Network::Signet,
        description_hash,
        executor,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Not executed — a compile-time proof that a shared `Arc<ArkExecutor>` composes into the
    /// exact boxed type the kernel's invoice-rail slot takes.
    #[allow(dead_code)]
    fn _executor_composes_into_the_kernels_invoice_rail_slot(
        executor: Arc<ArkExecutor>,
    ) -> Box<dyn satbraid_payments::InvoiceRail> {
        Box::new(as_invoice_rail([0u8; 32], executor))
    }
}
