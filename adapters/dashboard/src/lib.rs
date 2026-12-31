//! Local-only HTTP dashboard reading a [`satbraid_events::EventLog`].
//!
//! # What this is
//!
//! A read model over `adapters/events`' local business event log — nothing here writes to that
//! log, and nothing here depends on any kernel crate (`crates/primitives` through `crates/core`)
//! or on `crates/market`. Every response is derived by re-reading the log file on each request; no
//! kernel or protocol code is involved, and no data here is ever sent to Nostr or any relay.
//!
//! # Security default: localhost only; authenticated TLS boundary for remote access
//!
//! [`resolve_bind_config`] refuses to bind any address other than a loopback address unless
//! `SATBRAID_DASHBOARD_ALLOW_REMOTE=1` is also set — see its docs.
//!
//! Bearer-token authentication can be configured via `SATBRAID_DASHBOARD_TOKEN`. When
//! set, all HTTP requests must include a matching `Authorization: Bearer <token>` header, or the
//! server responds `401 Unauthorized` without reading or touching the event log. When unset, no
//! authentication is performed, preserving default loopback usage and existing behavior.
//!
//! Remote access (`SATBRAID_DASHBOARD_ALLOW_REMOTE=1`) additionally requires a non-empty token and
//! a declared HTTPS reverse-proxy boundary. See this crate's `README.md` for the full security note.
//!
//! # Transport
//!
//! A hand-rolled minimal HTTP/1.1 server (`std::net::TcpListener`, one thread per connection),
//! matching this repository's convention of not adding a web framework — see `adapters/mcp`'s
//! hand-rolled JSON-RPC transport for the same discipline applied to a different protocol.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod http;
pub mod metrics;

pub use http::{resolve_bind_config, run, BindConfig, DashboardError};
pub use metrics::{AgentSummary, GlobalMetrics, StatusSummary};
