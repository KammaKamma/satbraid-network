//! Minimal JSON-RPC 2.0 message construction — exactly what MCP's base protocol needs, no more.
//!
//! Hand-rolled rather than depending on a JSON-RPC crate, the same discipline
//! `satbraid_protocol`'s hand-written CBOR codec follows for a wire format this project's own
//! correctness depends on directly: the shape MCP actually uses (a `jsonrpc`/`id`/`method`/
//! `params` request, a `jsonrpc`/`id`/`result-or-error` response) is small enough to construct
//! directly with `serde_json::json!` and does not need a general-purpose library.

use serde_json::{json, Value};

/// Standard JSON-RPC 2.0 error codes this server returns.
///
/// Values fixed by the JSON-RPC 2.0 specification itself, not chosen by this project.
pub mod error_code {
    /// The request itself was not a valid JSON-RPC request (e.g. `method` missing or not a
    /// string) — distinct from [`METHOD_NOT_FOUND`], where `method` is a well-formed string that
    /// just names nothing this server implements.
    pub const INVALID_REQUEST: i64 = -32600;
    /// The `method` named in a request does not exist on this server.
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// The request's `params` were missing a required field or had the wrong shape.
    pub const INVALID_PARAMS: i64 = -32602;
    /// The request names an MCP version this server does not speak (MCP 2026-07-28).
    pub const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
}

/// Builds a successful JSON-RPC 2.0 response to the request identified by `id`.
#[must_use]
pub fn success(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// Builds a JSON-RPC 2.0 error response to the request identified by `id`.
///
/// This is a *protocol*-level error (unknown method, malformed params) — distinct from a tool
/// *execution* error, which is a normal `tools/call` response with `isError: true` instead (see
/// `server::tool_error`). Conflating the two would make a client unable to tell "you asked for
/// something that doesn't exist" apart from "the thing you asked for failed."
#[must_use]
pub fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}
