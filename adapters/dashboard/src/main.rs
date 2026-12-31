//! `satbraid-dashboard` binary: binds the hand-rolled HTTP server from `lib.rs` and serves it
//! until terminated.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]

use std::net::TcpListener;
use std::process::ExitCode;

use satbraid_dashboard::http::bind_config_from_env;
use satbraid_events::{EventLog, EVENTS_LOG_PATH_ENV};

const USAGE: &str = "usage: satbraid-dashboard [--version | --help]\n\
\n\
Configured by environment only:\n\
\x20 SATBRAID_EVENTS_LOG      event log to show (required)\n\
\x20 SATBRAID_DASHBOARD_PORT  default 4477\n\
\x20 SATBRAID_DASHBOARD_HOST  default 127.0.0.1\n\
All variables: docs/CONFIGURATION.md";

fn main() -> ExitCode {
    // Answered before anything is read, bound or created. Configuration is by environment, so any
    // other argument is a misunderstanding worth reporting rather than ignoring.
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--version" | "-V") => {
            println!("satbraid-dashboard {}", env!("CARGO_PKG_VERSION"));
            return std::process::ExitCode::SUCCESS;
        }
        Some("--help" | "-h") => {
            println!("{USAGE}");
            return std::process::ExitCode::SUCCESS;
        }
        Some(other) => {
            eprintln!("satbraid-dashboard: unexpected argument {other:?}\n{USAGE}");
            return std::process::ExitCode::FAILURE;
        }
    }
    let Some(events) = EventLog::from_env() else {
        eprintln!(
            "satbraid-dashboard: {EVENTS_LOG_PATH_ENV} is not set — nothing to serve. Set it to \
             the same path an adapter (e.g. adapters/mcp via its own SATBRAID_EVENTS_LOG) is \
             writing to."
        );
        return ExitCode::FAILURE;
    };

    let config = match bind_config_from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("satbraid-dashboard: {err}");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind((config.host, config.port)) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!(
                "satbraid-dashboard: failed to bind {}:{}: {err}",
                config.host, config.port
            );
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "satbraid-dashboard: serving {} on http://{}:{}",
        events.path().display(),
        config.host,
        config.port
    );

    if let Err(err) = satbraid_dashboard::http::run(listener, events) {
        eprintln!("satbraid-dashboard: server error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
