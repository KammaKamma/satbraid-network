//! stdio transport for [`satbraid_desktop::mcp_server::DesktopMcpServer`]. Same shape as
//! `adapters/mcp`'s own `main.rs`: newline-delimited JSON-RPC on stdin/stdout, everything else to
//! stderr, one process per connected MCP client.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use satbraid_desktop::mcp_server::DesktopMcpServer;
use serde_json::Value;

const USAGE: &str = "usage: satbraid-desktop-mcp [--version | --help]\n\
\n\
An MCP server on stdin/stdout. Start it from an MCP client.";

fn main() -> ExitCode {
    // Answered before anything is read, bound or created. Configuration is by environment, so any
    // other argument is a misunderstanding worth reporting rather than ignoring.
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--version" | "-V") => {
            println!("satbraid-desktop-mcp {}", env!("CARGO_PKG_VERSION"));
            return std::process::ExitCode::SUCCESS;
        }
        Some("--help" | "-h") => {
            println!("{USAGE}");
            return std::process::ExitCode::SUCCESS;
        }
        Some(other) => {
            eprintln!("satbraid-desktop-mcp: unexpected argument {other:?}\n{USAGE}");
            return std::process::ExitCode::FAILURE;
        }
    }
    let server = DesktopMcpServer::new();
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(err) => {
                eprintln!("satbraid-desktop-mcp: stdin read error: {err}");
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }

        let message: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(err) => {
                eprintln!("satbraid-desktop-mcp: dropping unparseable line: {err}");
                continue;
            }
        };

        let Some(response) = server.handle(&message) else {
            continue;
        };

        let Ok(serialized) = serde_json::to_string(&response) else {
            eprintln!("satbraid-desktop-mcp: failed to serialize response, dropping");
            continue;
        };
        if writeln!(stdout, "{serialized}").is_err() || stdout.flush().is_err() {
            eprintln!("satbraid-desktop-mcp: stdout write failed, exiting");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}
