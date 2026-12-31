//! An MCP server exposing `daemon.rs`'s capability/sandbox surface to any MCP-speaking coding
//! agent tool (Claude Code, Cursor, Codex, ...) — the "Tool integrations" half of the owner's
//! standing `/goal`. Hand-rolled JSON-RPC over stdio, no SDK dependency, mirroring
//! `adapters/mcp/src/server.rs`'s own convention exactly (same protocol version, same
//! `initialize`/`tools/list`/`tools/call` shape, same `tool_text_result`/`tool_error` reply
//! convention) rather than inventing a second MCP implementation style in this repository.
//!
//! # What this is not
//!
//! - **Not a second protocol.** Every tool here is a thin wrapper that builds the exact wire-format
//!   line [`crate::daemon::Daemon::handle_request`] already documents and parses, then relays the
//!   reply back as MCP tool text. The authorization logic, the lease re-check, the sandbox spawn —
//!   none of it is reimplemented; this module cannot diverge from `daemon.rs`'s own behavior
//!   because it never re-derives it.
//! - **Request-only, never an owner surface.** An MCP client is the untrusted agent boundary. It
//!   may submit a pending capability request and cannot approve, inspect, consume, revoke or kill
//!   capabilities. Those operations live only on the independently authenticated owner IPC
//!   surface. Numeric lease ids are not accepted from MCP because they are not subject-bound,
//!   unforgeable capabilities.
//! - **Not started over the network.** Same as `adapters/mcp`, this speaks MCP over stdio only; a
//!   coding agent tool spawns it as a local subprocess, exactly like `satbraid-mcp`.

use serde_json::{json, Value};

use crate::daemon::Daemon;

const PROTOCOL_VERSION: &str = "2025-06-18";
const SERVER_NAME: &str = "satbraid-desktop-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// JSON-RPC 2.0 error codes, identical meaning to `adapters/mcp::jsonrpc::error_code` — duplicated
/// rather than shared across the two independent adapter workspaces (see `docs/ARCHITECTURE.md`'s
/// architecture freeze: `adapters/desktop` has no dependency on `adapters/mcp`, and small enough
/// constants are not worth breaking that isolation for).
mod error_code {
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
}

fn success(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_text_result(text: &str) -> Value {
    json!({ "content": [ { "type": "text", "text": text } ], "isError": false })
}

fn tool_error(text: &str) -> Value {
    json!({ "content": [ { "type": "text", "text": text } ], "isError": true })
}

/// The MCP server itself: one shared [`Daemon`], reached over stdio by exactly one connected
/// client (an MCP server process is 1:1 with the tool that spawned it, unlike `ipc.rs`'s
/// multi-connection TCP listener).
#[derive(Default)]
pub struct DesktopMcpServer {
    daemon: Daemon,
}

impl DesktopMcpServer {
    /// A fresh server with no leases granted and nothing running.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Handles one already-parsed JSON-RPC message and returns the response to send, if any.
    /// `None` for a notification (no `id`) — MCP forbids responding to one. Mirrors
    /// `adapters/mcp::McpServer::handle`'s exact contract.
    #[must_use]
    pub fn handle(&self, message: &Value) -> Option<Value> {
        let id = message.get("id").cloned()?;
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            return Some(rpc_error(
                id,
                error_code::INVALID_REQUEST,
                "missing or non-string method",
            ));
        };

        Some(match method {
            "initialize" => self.handle_initialize(id),
            "tools/list" => self.handle_tools_list(id),
            "tools/call" => {
                self.handle_tools_call(id, message.get("params").unwrap_or(&Value::Null))
            }
            "ping" => success(id, json!({})),
            other => rpc_error(
                id,
                error_code::METHOD_NOT_FOUND,
                &format!("unknown method: {other}"),
            ),
        })
    }

    fn handle_initialize(&self, id: Value) -> Value {
        success(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
                "instructions": "SatBraid Desktop request-only agent surface. \
                    request_capability records a pending owner-review request and never grants or \
                    consumes authority. Approval, denial, execution, revocation and emergency \
                    stop require the independently authenticated owner IPC surface."
            }),
        )
    }

    fn handle_tools_list(&self, id: Value) -> Value {
        success(id, json!({ "tools": tool_definitions() }))
    }

    fn handle_tools_call(&self, id: Value, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return rpc_error(id, error_code::INVALID_PARAMS, "missing tool name");
        };
        let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);

        let result = match name {
            "request_capability" => self.tool_request(&arguments),
            other => {
                return rpc_error(
                    id,
                    error_code::INVALID_PARAMS,
                    &format!("unknown tool: {other}"),
                )
            }
        };
        success(id, result)
    }

    fn tool_request(&self, arguments: &Value) -> Value {
        let Some(agent_id) = arguments.get("agent_id").and_then(Value::as_str) else {
            return tool_error("missing required argument: agent_id (string)");
        };
        let ttl_secs = arguments
            .get("ttl_secs")
            .and_then(Value::as_u64)
            .unwrap_or(3600);
        let line = format!("GRANT {agent_id} {ttl_secs}");
        tool_text_result(&self.daemon.handle_agent_request(&line))
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "request_capability",
            "title": "Request owner review for a capability",
            "description": "Records a pending ShellExecute request for independent owner review. \
                This agent-facing tool never grants, reveals or consumes a capability.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_id": { "type": "string" },
                    // Mirrors the daemon's agent-path cap: larger values are refused with
                    // `agent_ttl_exceeds_maximum`, huge ones with `use_explicit_never`.
                    "ttl_secs": { "type": "integer", "minimum": 1, "maximum": 2592000 }
                },
                "required": ["agent_id"]
            }
        }
    ])
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn call(server: &DesktopMcpServer, id: i64, name: &str, arguments: Value) -> Value {
        server
            .handle(&json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }))
            .expect("a request with an id always gets a response")
    }

    fn tool_text(response: &Value) -> String {
        response["result"]["content"][0]["text"]
            .as_str()
            .expect("tool_text_result/tool_error always set content[0].text")
            .to_owned()
    }

    #[test]
    fn initialize_reports_protocol_version_and_server_name() {
        let server = DesktopMcpServer::new();
        let response = server
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .expect("checked above");
        assert_eq!(response["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(response["result"]["serverInfo"]["name"], SERVER_NAME);
    }

    #[test]
    fn tools_list_exposes_only_request_capability() {
        let server = DesktopMcpServer::new();
        let response = server
            .handle(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
            .expect("checked above");
        let tools = response["result"]["tools"]
            .as_array()
            .expect("tools/list result.tools is always an array");
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().expect("every tool has a name"))
            .collect();
        assert_eq!(names, vec!["request_capability"]);
    }

    #[test]
    fn request_capability_returns_pending_without_authority() {
        let server = DesktopMcpServer::new();

        let grant = call(
            &server,
            1,
            "request_capability",
            json!({ "agent_id": "agent-1", "ttl_secs": 60 }),
        );
        let grant_text = tool_text(&grant);
        assert!(
            grant_text.starts_with("PENDING "),
            "unexpected: {grant_text}"
        );
    }

    #[test]
    fn agent_supplied_approval_mode_cannot_grant_authority() {
        let server = DesktopMcpServer::new();
        let grant = call(
            &server,
            1,
            "request_capability",
            json!({ "agent_id": "agent-1", "ttl_secs": 60, "approval_mode": "AllowedUnderPolicy" }),
        );
        assert!(tool_text(&grant).starts_with("PENDING "));
    }

    #[test]
    fn owner_and_execution_tools_are_not_exposed_over_mcp() {
        let server = DesktopMcpServer::new();
        for tool in [
            "grant_capability",
            "list_pending_approvals",
            "approve_capability",
            "deny_capability",
            "revoke_capability",
            "spawn_process",
            "spawn_docker_container",
            "kill_all_sandboxes",
        ] {
            let response = call(&server, 1, tool, json!({}));
            assert_eq!(
                response["error"]["code"],
                error_code::INVALID_PARAMS,
                "dangerous tool unexpectedly exposed: {tool}"
            );
        }
    }

    #[test]
    fn missing_required_argument_is_a_tool_error() {
        let server = DesktopMcpServer::new();
        let response = call(&server, 1, "request_capability", json!({}));
        assert_eq!(response["result"]["isError"], true);
    }

    #[test]
    fn unknown_tool_is_a_protocol_level_invalid_params_error() {
        let server = DesktopMcpServer::new();
        let response = server
            .handle(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "not_a_real_tool", "arguments": {} }
            }))
            .expect("checked above");
        assert_eq!(response["error"]["code"], error_code::INVALID_PARAMS);
    }

    #[test]
    fn notification_without_id_gets_no_response() {
        let server = DesktopMcpServer::new();
        assert!(server
            .handle(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .is_none());
    }
}
