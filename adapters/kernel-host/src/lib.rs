//! Authenticated, bounded local IPC around [`satbraid_core::HardenedKernel`].
//!
//! This standalone adapter is outside the economic-kernel workspace. The server owns the hardened
//! kernel; the client can submit only signed economic inputs and receives status values without
//! payment preimages or authority handles. Transport authentication is never economic authority.
//!
//! ```compile_fail
//! use satbraid_kernel_host::KernelClient;
//!
//! fn authority_escape(client: &KernelClient) {
//!     let _kernel = client.kernel();
//! }
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects, missing_docs)]

/// File-backed rollback and trusted-time anchors for a real host process.
pub mod anchor;
/// Configuration, rail selection and accept loop for the `satbraidd` binary.
pub mod daemon;
/// Canonical CBOR protocol types and framing codec for the kernel host IPC.
pub mod protocol;
/// Durable seller-side work ledger: reservations bound to exact settlements.
pub mod seller;
mod transport;

pub use protocol::{HostProtocolError, PaymentStatus, TransportCapability};
pub use seller::{
    ReplayReport, SellerHostError, SellerLedger, SettlementBinding, SELLER_JOURNAL_FILE_NAME,
};
pub use transport::{HostError, KernelClient, KernelHost, JOURNAL_FILE_NAME, SOCKET_FILE_NAME};
