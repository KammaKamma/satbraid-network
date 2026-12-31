//! `satbraidd` — the separate-process hardened payment host ADR-0026 specified.
//!
//! Usage:
//!
//! ```text
//! satbraidd --config /etc/satbraid/satbraidd.conf [--remove-stale-socket] [--check]
//! ```
//!
//! - `--check` validates the configuration, binds nothing and exits. Intended for
//!   `ExecStartPre=` and for an operator editing limits.
//! - `--remove-stale-socket` unlinks the socket path **only** after proving nothing is listening
//!   on it (a connect attempt that is refused). A socket left behind by a killed process would
//!   otherwise block every restart, and unlinking unconditionally would let a second daemon steal
//!   a live socket from the first.
//!
//! Logging goes to stderr and is deliberately sparse: the host's own results are already coarse
//! (`HostError`) so that a client cannot learn *why* an economic request was refused, and the log
//! does not widen that. No invoice, preimage, key or capability is ever printed.

use std::path::PathBuf;
use std::process::ExitCode;

use satbraid_kernel_host::daemon::{self, DaemonConfig};
use satbraid_kernel_host::SOCKET_FILE_NAME;

const USAGE: &str = "usage: satbraidd --config <path> [--remove-stale-socket] [--check]";

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("--version" | "-V") => {
            println!("satbraidd {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some("--help" | "-h") => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("satbraidd: {message}");
            ExitCode::FAILURE
        }
    }
}

struct Arguments {
    config: PathBuf,
    remove_stale_socket: bool,
    check_only: bool,
}

fn parse_arguments() -> Result<Arguments, String> {
    let mut config: Option<PathBuf> = None;
    let mut remove_stale_socket = false;
    let mut check_only = false;
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--config" => {
                config = Some(PathBuf::from(
                    arguments
                        .next()
                        .ok_or_else(|| "--config needs a path".to_owned())?,
                ));
            }
            "--remove-stale-socket" => remove_stale_socket = true,
            "--check" => check_only = true,
            "--help" | "-h" => return Err(USAGE.to_owned()),
            other => return Err(format!("unrecognised argument `{other}`")),
        }
    }
    Ok(Arguments {
        config: config.ok_or_else(|| "missing --config <path>".to_owned())?,
        remove_stale_socket,
        check_only,
    })
}

fn run() -> Result<(), String> {
    let arguments = parse_arguments()?;
    let config = DaemonConfig::load(&arguments.config).map_err(|error| error.to_string())?;

    if arguments.check_only {
        eprintln!("satbraidd: configuration is valid");
        return Ok(());
    }

    if arguments.remove_stale_socket {
        remove_socket_if_dead(&config.state_dir.join(SOCKET_FILE_NAME))?;
    }

    let mut host = daemon::bind(&config).map_err(|error| error.to_string())?;
    eprintln!(
        "satbraidd: listening on {}",
        config.state_dir.join(SOCKET_FILE_NAME).display()
    );
    if matches!(config.rail, daemon::RailChoice::None) {
        eprintln!("satbraidd: rail = none — invoices are validated, no payment is ever dispatched");
    }

    // Serving is unconditional; the process ends when its supervisor stops it. `KernelHost`'s
    // `Drop` removes the socket on an ordinary exit, and `--remove-stale-socket` covers the case
    // where the process was killed instead.
    daemon::serve(
        &mut host,
        || true,
        |error| eprintln!("satbraidd: connection refused: {error}"),
    );
    Ok(())
}

/// Unlinks a socket path only once a connection attempt proves nothing is listening.
fn remove_socket_if_dead(path: &std::path::Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => Err(format!(
                "a daemon is already listening on {}",
                path.display()
            )),
            Err(_) => std::fs::remove_file(path)
                .map_err(|_| format!("could not remove stale socket {}", path.display())),
        }
    }
    #[cfg(not(unix))]
    {
        Err("satbraidd requires a Unix platform".to_owned())
    }
}
