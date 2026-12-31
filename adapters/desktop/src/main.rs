//! `satbraid-desktop` binary: binds the role-separated authenticated IPC listener from `ipc.rs`
//! and serves the shared capability-policy daemon until terminated.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]

use std::env;
use std::net::TcpListener;
use std::process::ExitCode;

use satbraid_desktop::ipc::{
    resolve_bind_config, resolve_credentials, run, ALLOW_REMOTE_ENV, HOST_ENV, IPC_TOKEN_ENV,
    OWNER_IPC_TOKEN_ENV, PORT_ENV,
};

const USAGE: &str = "usage: satbraid-desktop [--version | --help]\n\
\n\
Configured by environment only:\n\
\x20 SATBRAID_DESKTOP_IPC_TOKEN        agent credential (required)\n\
\x20 SATBRAID_DESKTOP_OWNER_IPC_TOKEN  owner credential (required, different)\n\
\x20 SATBRAID_DESKTOP_IPC_PORT         default 4488\n\
All variables: docs/CONFIGURATION.md";

fn main() -> ExitCode {
    // Answered before anything is read, bound or created. Configuration is by environment, so any
    // other argument is a misunderstanding worth reporting rather than ignoring.
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--version" | "-V") => {
            println!("satbraid-desktop {}", env!("CARGO_PKG_VERSION"));
            return std::process::ExitCode::SUCCESS;
        }
        Some("--help" | "-h") => {
            println!("{USAGE}");
            return std::process::ExitCode::SUCCESS;
        }
        Some(other) => {
            eprintln!("satbraid-desktop: unexpected argument {other:?}\n{USAGE}");
            return std::process::ExitCode::FAILURE;
        }
    }
    let host = env::var(HOST_ENV).ok();
    let port = env::var(PORT_ENV).ok();
    let allow_remote = env::var(ALLOW_REMOTE_ENV).ok();
    let token_env = env::var(IPC_TOKEN_ENV).ok();
    let owner_token_env = env::var(OWNER_IPC_TOKEN_ENV).ok();

    let config =
        match resolve_bind_config(host.as_deref(), port.as_deref(), allow_remote.as_deref()) {
            Ok(config) => config,
            Err(err) => {
                eprintln!("satbraid-desktop: {err}");
                return ExitCode::FAILURE;
            }
        };

    let credentials = match resolve_credentials(token_env.as_deref(), owner_token_env.as_deref()) {
        Ok(credentials) => credentials,
        Err(err) => {
            eprintln!("satbraid-desktop: {err}");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind((config.host, config.port)) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!(
                "satbraid-desktop: failed to bind {}:{}: {err}",
                config.host, config.port
            );
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "satbraid-desktop: serving authenticated IPC on {}:{}",
        config.host, config.port
    );

    if let Err(err) = run(listener, &credentials) {
        eprintln!("satbraid-desktop: server error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
