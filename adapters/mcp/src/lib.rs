//! MCP adapter: exposes `satbraid-market` offer discovery as MCP tools.
//!
//! See `../README.md` and `docs/ARCHITECTURE.md` for this adapter's place in the system. Per the
//! architecture freeze, **an adapter is never a security or settlement boundary** (I-15 through
//! I-17): this crate's `Cargo.toml` depends on `satbraid-market` and `satbraid-protocol` only —
//! no `satbraid-wallet-policy`, `satbraid-payments`, `satbraid-risk`, or `satbraid-core` edge
//! exists, so it is *structurally* incapable of moving money, authorizing a payment, or accepting
//! a contract, the same guarantee `satbraid-market` itself already carries for the kernel.
//!
//! # Scope
//!
//! Discovery: `list_offers`, `search_offers`, `publish_offer`, `withdraw_offer`. Private
//! agent-to-agent negotiation, when a server is configured with Nostr transport:
//! `send_negotiation_message`, `check_negotiation_messages` (built on `adapters/nostr::dm`'s
//! NIP-59 gift wrap — see that module's docs for the construction). **No contracts, no
//! payments** — those need the wallet/risk/contract boundary, kept out of an untrusted
//! integration surface (ADR-0005); a negotiation message here is a claim that was sent, never a
//! contract or a payment. This is the minimal slice that lets two separate MCP clients (e.g. two
//! different coding-agent tools, each with their own key) publish and discover each other's
//! offers — through one shared server process, or through their own separate processes pointed at
//! the same [`store::Store`] file (see [`store`]'s module docs for exactly what guarantee that
//! file does and does not provide) — and now also exchange private negotiation messages directly.
//!
//! # Transport
//!
//! [`server::McpServer::handle`] is transport-independent — it takes and returns
//! `serde_json::Value`, so it is tested without a real subprocess. `main.rs` wires it to MCP's
//! stdio transport: newline-delimited JSON-RPC messages on stdin/stdout, log lines on stderr only
//! (the MCP spec requires stdout carry nothing but valid MCP messages).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod inbox;
pub mod jsonrpc;
/// Contract and payment tools over a `satbraidd` connection.
pub mod kernel;
pub mod server;
pub mod setup;
pub mod store;

pub use inbox::InboxStore;
pub use server::McpServer;
pub use store::Store;
