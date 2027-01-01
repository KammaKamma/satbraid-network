//! stdio transport for [`satbraid_mcp::McpServer`].
//!
//! Per `docs/PROTOCOL_ENCODING_V0.md`-adjacent discipline elsewhere in this project: this is
//! **not** SatBraid's own canonical encoding — it is plain JSON-RPC over stdio, exactly as MCP's
//! `2025-06-18` transport spec requires (newline-delimited messages, no embedded newlines,
//! nothing on stdout that isn't a valid MCP message; logs go to stderr instead).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use satbraid_events::{BusinessEvent, EventLog, EventType};
use satbraid_mcp::{McpServer, Store};
use serde_json::Value;

const USAGE: &str = "usage: satbraid-mcp [setup <client> | print-config | --version | --help]\n\
\n\
Without arguments: an MCP server on stdin/stdout. Start it from an MCP client.\n\
setup: create a key if there is none and register this server with a client, in one step;\n\
`satbraid-mcp setup --help` lists the clients.\n\
print-config: print a client configuration entry for this binary, carrying over the\n\
SATBRAID_* variables that are set right now.\n\
All variables: docs/CONFIGURATION.md";

fn main() -> ExitCode {
    // Answered before anything is read, bound or created. Configuration is by environment, so any
    // other argument is a misunderstanding worth reporting rather than ignoring.
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--version" | "-V") => {
            println!("satbraid-mcp {}", env!("CARGO_PKG_VERSION"));
            return std::process::ExitCode::SUCCESS;
        }
        Some("--help" | "-h") => {
            println!("{USAGE}");
            return std::process::ExitCode::SUCCESS;
        }
        Some("print-config") => return print_config(),
        Some("setup") => {
            let arguments: Vec<String> = std::env::args().skip(2).collect();
            return match satbraid_mcp::setup::run(&arguments) {
                Ok(()) => ExitCode::SUCCESS,
                Err(message) => {
                    eprintln!("satbraid-mcp: {message}");
                    ExitCode::FAILURE
                }
            };
        }
        Some(other) => {
            eprintln!("satbraid-mcp: unexpected argument {other:?}\n{USAGE}");
            return std::process::ExitCode::FAILURE;
        }
    }
    let store = Store::from_env();
    let store_is_active = store.is_active();
    let events = EventLog::from_env();
    let nostr = match nostr_from_env() {
        Ok(nostr) => nostr,
        Err(err) => {
            eprintln!("satbraid-mcp: {err}");
            return ExitCode::FAILURE;
        }
    };
    let nostr_is_active = nostr.is_some();
    let server = match McpServer::with_store_events_and_nostr(store, events.clone(), nostr) {
        Ok(server) => server,
        Err(err) => {
            eprintln!("satbraid-mcp: failed to load shared store on startup: {err}");
            if let Some(events) = &events {
                emit_agent_error(
                    events,
                    &format!("failed to load shared store on startup: {err}"),
                );
            }
            return ExitCode::FAILURE;
        }
    };
    if nostr_is_active {
        eprintln!("satbraid-mcp: connected to Nostr transport for public discovery");
    }
    if store_is_active {
        eprintln!(
            "satbraid-mcp: sharing offers via {}={:?}",
            satbraid_mcp::store::STORE_PATH_ENV,
            std::env::var_os(satbraid_mcp::store::STORE_PATH_ENV)
        );
    }
    if let Some(events) = &events {
        if let Err(err) = events.append(&BusinessEvent {
            timestamp: satbraid_events::now_rfc3339(),
            agent_id: "satbraid-mcp".to_owned(),
            event_type: EventType::AgentStarted,
            correlation_id: None,
            offer_id: None,
            peer_id: None,
            amount_msat: None,
            cost_msat: None,
            revenue_msat: None,
            status: None,
            metadata: Value::Null,
        }) {
            eprintln!("satbraid-mcp: failed to append AgentStarted event: {err}");
        }
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(err) => {
                eprintln!("satbraid-mcp: stdin read error: {err}");
                if let Some(events) = &events {
                    emit_agent_error(events, &format!("stdin read error: {err}"));
                }
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }

        let message: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(err) => {
                eprintln!("satbraid-mcp: dropping unparseable line: {err}");
                continue;
            }
        };

        let Some(response) = server.handle(&message) else {
            continue;
        };

        let Ok(serialized) = serde_json::to_string(&response) else {
            eprintln!("satbraid-mcp: failed to serialize response, dropping");
            continue;
        };
        if writeln!(stdout, "{serialized}").is_err() || stdout.flush().is_err() {
            eprintln!("satbraid-mcp: stdout write failed, exiting");
            if let Some(events) = &events {
                emit_agent_error(events, "stdout write failed");
            }
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}

/// Variables whose presence means the operator asked for Nostr transport.
const NOSTR_INTENT: [&str; 4] = [
    satbraid_nostr::config::ENV_SECRET,
    satbraid_nostr::config::ENV_SECRET_FILE,
    satbraid_nostr::config::ENV_RELAYS,
    satbraid_nostr::node_profile::ENV_NODE_PROFILE,
];

/// Nostr transport is optional, but a *broken* configuration is not the same as an absent one.
/// Swallowing the error would leave an operator with a server that looks healthy and reaches
/// nobody, so once any of [`NOSTR_INTENT`] is set, an unusable configuration is fatal.
fn nostr_from_env() -> Result<Option<satbraid_nostr::config::Config>, String> {
    if NOSTR_INTENT
        .iter()
        .all(|name| std::env::var_os(name).is_none())
    {
        return Ok(None);
    }
    satbraid_nostr::config::Config::from_env()
        .map(Some)
        .map_err(|err| format!("Nostr transport is configured but unusable: {err}"))
}

/// Variables `print-config` copies. The inline secret is deliberately absent: this output is
/// meant to be pasted, and [`satbraid_nostr::config::ENV_SECRET_FILE`] carries a path instead.
const PRINTED_VARIABLES: [&str; 14] = [
    "SATBRAID_MCP_STORE",
    "SATBRAID_MCP_INBOX",
    "SATBRAID_EVENTS_LOG",
    "SATBRAID_KERNEL_SOCKET",
    "SATBRAID_KERNEL_CAPABILITY_FILE",
    "SATBRAID_NOSTR_PROFILE",
    "SATBRAID_NOSTR_RELAYS",
    "SATBRAID_NOSTR_BOOTSTRAP",
    "SATBRAID_NOSTR_SECRET_FILE",
    "SATBRAID_NOSTR_RELAY_STORE",
    "SATBRAID_NOSTR_RELAY_DISCOVERY",
    "SATBRAID_NOSTR_MIN_PUBLISH_SUCCESS",
    "SATBRAID_NOSTR_TIMEOUT_SECS",
    "SATBRAID_NOSTR_ALLOW_UNROUTABLE",
];

/// Prints the `mcpServers` JSON most MCP clients accept, with this binary's own absolute path.
fn print_config() -> ExitCode {
    let command = match std::env::current_exe() {
        Ok(path) => path.display().to_string(),
        Err(err) => {
            eprintln!("satbraid-mcp: cannot determine this program's own path: {err}");
            return ExitCode::FAILURE;
        }
    };
    let mut env = serde_json::Map::new();
    for name in PRINTED_VARIABLES {
        if let Ok(value) = std::env::var(name) {
            env.insert(name.to_owned(), Value::String(value));
        }
    }
    if std::env::var_os(satbraid_nostr::config::ENV_SECRET).is_some() {
        eprintln!(
            "satbraid-mcp: {} is set and was NOT copied; use `satbraid-nostr keygen <file>` and {}",
            satbraid_nostr::config::ENV_SECRET,
            satbraid_nostr::config::ENV_SECRET_FILE
        );
    }
    let config = serde_json::json!({
        "mcpServers": { "satbraid-market": { "command": command, "args": [], "env": env } }
    });
    match serde_json::to_string_pretty(&config) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("satbraid-mcp: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Appends a sanitized `AgentError` event — `message` must already be free of secrets and stack
/// traces (the callers above pass a short, fixed description or a typed error's `Display`, never
/// a debug dump). A failure to append is logged to stderr and otherwise ignored, matching
/// `McpServer::emit`'s "best-effort, never fails the caller" discipline.
fn emit_agent_error(events: &EventLog, message: &str) {
    if let Err(err) = events.append(&BusinessEvent {
        timestamp: satbraid_events::now_rfc3339(),
        agent_id: "satbraid-mcp".to_owned(),
        event_type: EventType::AgentError,
        correlation_id: None,
        offer_id: None,
        peer_id: None,
        amount_msat: None,
        cost_msat: None,
        revenue_msat: None,
        status: Some(message.to_owned()),
        metadata: Value::Null,
    }) {
        eprintln!("satbraid-mcp: failed to append AgentError event: {err}");
    }
}
