//! Authenticated local IPC transport (architecture plan §5/§29): lets agent and owner processes
//! authenticate to distinct daemon authority surfaces over loopback TCP, deliberately breaking from
//! `adapters/dashboard`'s unauthenticated-GET-only pattern — a control plane that can (eventually)
//! start sandboxes or spend sats must never inherit a purely-read-model's threat model.
//!
//! # What this is not
//!
//! This remains a bounded control plane, not a production identity system. A connection must
//! present one of two role-separated tokens. Agent authentication authorizes only pending
//! capability requests. Owner authentication is required for approval, denial, execution,
//! revocation and emergency-stop commands. Per-agent credentials remain unresolved.
//!
//! # Token handling
//!
//! This module deliberately does **not** generate either token itself — token generation
//! needs a cryptographically secure random source, which is a real security decision (and a real
//! dependency choice) this module does not make. The tokens are supplied by the caller and passed
//! as plain `String`s. `main.rs` reads [`IPC_TOKEN_ENV`] and [`OWNER_IPC_TOKEN_ENV`], requires both
//! to be non-empty and distinct, and never falls back to a compiled-in default.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::daemon::Daemon;

/// Classification of Desktop IPC channel trust domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcChannel {
    /// Owner administrative control plane channel (full policy grants, approvals, revokes).
    OwnerControl,
    /// Agent action submission channel (pending capability requests, non-privileged operations).
    AgentAction,
    /// Security kernel channel (economic authorization pre-dispatch).
    SecurityKernel,
}

impl IpcChannel {
    /// Returns whether this channel allows executing privileged owner commands.
    #[must_use]
    pub const fn permits_owner_commands(&self) -> bool {
        matches!(self, Self::OwnerControl | Self::SecurityKernel)
    }
}

/// Environment variable naming the port to bind. Unset defaults to [`DEFAULT_PORT`].
pub const PORT_ENV: &str = "SATBRAID_DESKTOP_IPC_PORT";
/// Environment variable naming the host to bind. Unset defaults to the loopback address.
pub const HOST_ENV: &str = "SATBRAID_DESKTOP_IPC_HOST";
/// Environment variable that must be set to exactly `"1"` to allow binding a non-loopback host.
pub const ALLOW_REMOTE_ENV: &str = "SATBRAID_DESKTOP_IPC_ALLOW_REMOTE";
/// Environment variable naming the request-only agent authentication token.
pub const IPC_TOKEN_ENV: &str = "SATBRAID_DESKTOP_IPC_TOKEN";
/// Environment variable naming the independent owner-control authentication token.
pub const OWNER_IPC_TOKEN_ENV: &str = "SATBRAID_DESKTOP_OWNER_IPC_TOKEN";
/// The default port, used when [`PORT_ENV`] is unset. Distinct from `adapters/dashboard`'s 4477
/// so both can run on one machine at once.
pub const DEFAULT_PORT: u16 = 4488;

const AUTH_PREFIX: &str = "AUTH ";
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_AUTH_LINE_BYTES: usize = 1024;
const MAX_CONNECTIONS: usize = 64;

/// What went wrong resolving configuration or running the IPC server. Mirrors
/// `adapters/dashboard::http::DashboardError`'s shape deliberately — same failure modes, same
/// "never silently downgrade a security-relevant default" discipline.
#[derive(Debug)]
pub enum IpcError {
    /// A non-loopback host was requested without also setting [`ALLOW_REMOTE_ENV`].
    RemoteBindRefused {
        /// The host that was requested.
        host: String,
    },
    /// [`PORT_ENV`] was set but is not a valid `u16`.
    InvalidPort {
        /// The value that failed to parse.
        value: String,
    },
    /// [`HOST_ENV`] was set but is not a valid IP address.
    InvalidHost {
        /// The value that failed to parse.
        value: String,
    },
    /// [`IPC_TOKEN_ENV`] was unset or empty.
    MissingAgentToken,
    /// [`OWNER_IPC_TOKEN_ENV`] was unset or empty.
    MissingOwnerToken,
    /// Agent and owner used the same token, collapsing the authority boundary.
    IdenticalTokens,
    /// A socket I/O error.
    Io(io::Error),
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RemoteBindRefused { host } => write!(
                f,
                "refusing to bind non-loopback host {host:?} without {ALLOW_REMOTE_ENV}=1"
            ),
            Self::InvalidPort { value } => write!(f, "{PORT_ENV} is not a valid port: {value:?}"),
            Self::InvalidHost { value } => {
                write!(f, "{HOST_ENV} is not a valid IP address: {value:?}")
            }
            Self::MissingAgentToken => write!(
                f,
                "{IPC_TOKEN_ENV} is unset or empty — refusing to start an unauthenticated IPC \
                 listener"
            ),
            Self::MissingOwnerToken => write!(
                f,
                "{OWNER_IPC_TOKEN_ENV} is unset or empty — refusing to start without an owner \
                 authority credential"
            ),
            Self::IdenticalTokens => write!(
                f,
                "{IPC_TOKEN_ENV} and {OWNER_IPC_TOKEN_ENV} must be distinct"
            ),
            Self::Io(err) => write!(f, "desktop IPC I/O error: {err}"),
        }
    }
}

impl std::error::Error for IpcError {}

impl From<io::Error> for IpcError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// A resolved bind address and port. See `adapters/dashboard::http::BindConfig` for the sibling
/// crate using the identical shape and default-loopback discipline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindConfig {
    /// The address to bind.
    pub host: IpAddr,
    /// The port to bind.
    pub port: u16,
}

/// Resolves the bind configuration from explicit optional values, kept as plain `Option<&str>`
/// parameters so this is testable without mutating real process environment variables.
///
/// # Security default
///
/// Identical discipline to `adapters/dashboard::http::resolve_bind_config`: `host` unset defaults
/// to `127.0.0.1`, never `0.0.0.0`; a non-loopback `host` is refused unless `allow_remote` is
/// exactly `Some("1")`.
///
/// # Errors
///
/// See [`IpcError::InvalidPort`], [`IpcError::InvalidHost`], [`IpcError::RemoteBindRefused`].
pub fn resolve_bind_config(
    host: Option<&str>,
    port: Option<&str>,
    allow_remote: Option<&str>,
) -> Result<BindConfig, IpcError> {
    let port = match port {
        None => DEFAULT_PORT,
        Some(value) => value.parse::<u16>().map_err(|_| IpcError::InvalidPort {
            value: value.to_owned(),
        })?,
    };

    let host_addr: IpAddr = match host {
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(value) => value.parse().map_err(|_| IpcError::InvalidHost {
            value: value.to_owned(),
        })?,
    };

    if !host_addr.is_loopback() && allow_remote != Some("1") {
        return Err(IpcError::RemoteBindRefused {
            host: host_addr.to_string(),
        });
    }

    Ok(BindConfig {
        host: host_addr,
        port,
    })
}

/// Validated role-separated IPC credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcCredentials {
    /// Request-only agent credential.
    pub agent: String,
    /// Owner control-plane credential.
    pub owner: String,
}

/// Reads and validates both IPC trust classes. Equal credentials are rejected because they would
/// make a syntactically separate owner channel security-equivalent to the agent channel.
///
/// # Errors
///
/// Missing/empty credentials or an identical pair fail closed.
pub fn resolve_credentials(
    agent: Option<&str>,
    owner: Option<&str>,
) -> Result<IpcCredentials, IpcError> {
    let Some(agent) = agent.filter(|token| !token.is_empty()) else {
        return Err(IpcError::MissingAgentToken);
    };
    let Some(owner) = owner.filter(|token| !token.is_empty()) else {
        return Err(IpcError::MissingOwnerToken);
    };
    if agent == owner {
        return Err(IpcError::IdenticalTokens);
    }
    Ok(IpcCredentials {
        agent: agent.to_owned(),
        owner: owner.to_owned(),
    })
}

/// Runs the IPC server with independently handled, bounded connections.
///
/// # Errors
///
/// Propagates any I/O error from accepting a connection.
pub fn run(listener: TcpListener, credentials: &IpcCredentials) -> io::Result<()> {
    // One `Daemon` shared across every connection accepted by this listener — the whole point of
    // wiring it in here rather than constructing one per connection, which would make a lease
    // granted on one connection invisible (and every id "unknown") on the next.
    // Operator sandbox profiles: `SATBRAID_SANDBOX_PROFILES=<path to JSON>`. Unset means built-ins
    // only. A file that is unreadable or contains any invalid profile refuses to start the daemon
    // rather than silently running with fewer profiles than the operator believes they have.
    let profiles = match std::env::var_os("SATBRAID_SANDBOX_PROFILES") {
        None => crate::runtime::ProfileRegistry::builtin(),
        Some(path) => {
            let text = std::fs::read_to_string(&path)?;
            crate::runtime::ProfileRegistry::builtin()
                .with_custom_json(&text)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
        }
    };
    let daemon = Arc::new(Daemon::new().with_profiles(profiles));
    let credentials = Arc::new(credentials.clone());
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let mut stream = stream?;
        if active.load(Ordering::Acquire) >= MAX_CONNECTIONS {
            let _ = stream.write_all(b"BUSY\n");
            continue;
        }
        active.fetch_add(1, Ordering::AcqRel);
        let daemon = Arc::clone(&daemon);
        let credentials = Arc::clone(&credentials);
        let active = Arc::clone(&active);
        let _ = std::thread::spawn(move || {
            let _guard = ConnectionGuard(active);
            // A slow unauthenticated peer has an absolute deadline and cannot block accept or any
            // already-authenticated owner connection.
            if let Err(err) = handle_connection(stream, &credentials, &daemon) {
                eprintln!("satbraid-desktop: ipc connection error: {err}");
            }
        });
    }
    Ok(())
}

struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Compares two byte slices in constant time so the AUTH handshake does not leak the
/// credential through a timing side channel. Same shape as the dashboard's token check;
/// length mismatch fails closed without comparing content.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

/// Handles exactly one connection: reads the first line as an `AUTH <token>` handshake, and only
/// on a match proceeds to the request loop, dispatching anything [`crate::daemon::Daemon`] doesn't
/// recognize as `PING`/`QUIT` unchanged from before. Every non-matching handshake gets `DENIED` and
/// the connection is closed — there is no partial-credit or retry-on-the-same-socket path,
/// deliberately, to keep the auth check simple enough to audit.
fn handle_connection(
    stream: TcpStream,
    credentials: &IpcCredentials,
    daemon: &Daemon,
) -> io::Result<()> {
    handle_channel_connection(stream, credentials, daemon, IpcChannel::OwnerControl)
}

/// Handles a connection tied to a specific [`IpcChannel`].
pub fn handle_channel_connection(
    mut stream: TcpStream,
    credentials: &IpcCredentials,
    daemon: &Daemon,
    channel: IpcChannel,
) -> io::Result<()> {
    let Some(first_line) = read_auth_line(&mut stream, AUTH_TIMEOUT)? else {
        return Ok(());
    };
    stream.set_read_timeout(None)?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    let presented_token = first_line.strip_prefix(AUTH_PREFIX);
    let owner = match (channel, presented_token) {
        (IpcChannel::OwnerControl | IpcChannel::SecurityKernel, Some(token))
            if constant_time_eq(token.as_bytes(), credentials.owner.as_bytes()) =>
        {
            true
        }
        (IpcChannel::AgentAction, Some(token))
            if constant_time_eq(token.as_bytes(), credentials.agent.as_bytes()) =>
        {
            false
        }
        _ => {
            writer.write_all(b"DENIED\n")?;
            return Ok(());
        }
    };

    writer.write_all(b"OK\n")?;

    let mut line = String::new();
    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line)?;
        if bytes_read == 0 {
            return Ok(());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        match trimmed {
            "PING" => writer.write_all(b"PONG\n")?,
            "QUIT" => return Ok(()),
            other => {
                let reply = if owner {
                    daemon.handle_owner_request(other)
                } else {
                    daemon.handle_agent_request(other)
                };
                writer.write_all(reply.as_bytes())?;
                writer.write_all(b"\n")?;
            }
        }
    }
}

fn read_auth_line(stream: &mut TcpStream, timeout: Duration) -> io::Result<Option<String>> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid auth timeout"))?;
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "authentication deadline exceeded",
            ));
        }
        stream.set_read_timeout(Some(remaining))?;
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) if bytes.is_empty() => return Ok(None),
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => {
                if bytes.len() >= MAX_AUTH_LINE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "authentication line too long",
                    ));
                }
                bytes.push(byte[0]);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "authentication deadline exceeded",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    if bytes.last() == Some(&b'\r') {
        let _ = bytes.pop();
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "authentication is not UTF-8"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;

    #[test]
    fn default_bind_is_loopback() {
        let config = resolve_bind_config(None, None, None).expect("defaults are always valid");
        assert!(config.host.is_loopback());
        assert_eq!(config.port, DEFAULT_PORT);
    }

    #[test]
    fn token_comparison_is_exact_but_length_opaque() {
        assert!(constant_time_eq(b"owner-token", b"owner-token"));
        assert!(!constant_time_eq(b"owner-token", b"owner-tokem"));
        assert!(!constant_time_eq(b"owner-token", b"owner-toke"));
        assert!(!constant_time_eq(b"owner-token", b"owner-token-2"));
        assert!(!constant_time_eq(b"", b"owner-token"));
    }

    #[test]
    fn explicit_port_is_respected() {
        let config = resolve_bind_config(None, Some("9999"), None).expect("valid port must parse");
        assert_eq!(config.port, 9999);
    }

    #[test]
    fn invalid_port_is_rejected() {
        let result = resolve_bind_config(None, Some("not-a-port"), None);
        assert!(matches!(result, Err(IpcError::InvalidPort { .. })));
    }

    #[test]
    fn non_loopback_host_without_allow_remote_is_refused() {
        let result = resolve_bind_config(Some("0.0.0.0"), None, None);
        assert!(matches!(result, Err(IpcError::RemoteBindRefused { .. })));
    }

    #[test]
    fn non_loopback_host_with_allow_remote_is_permitted() {
        let config = resolve_bind_config(Some("0.0.0.0"), None, Some("1"))
            .expect("explicit allow_remote=1 must permit a non-loopback bind");
        assert!(!config.host.is_loopback());
    }

    #[test]
    fn missing_or_collapsed_credentials_are_rejected() {
        assert!(matches!(
            resolve_credentials(None, Some("owner")),
            Err(IpcError::MissingAgentToken)
        ));
        assert!(matches!(
            resolve_credentials(Some("agent"), None),
            Err(IpcError::MissingOwnerToken)
        ));
        assert!(matches!(
            resolve_credentials(Some("same"), Some("same")),
            Err(IpcError::IdenticalTokens)
        ));
    }

    #[test]
    fn ipc_channel_separation_permissions() {
        assert!(IpcChannel::OwnerControl.permits_owner_commands());
        assert!(IpcChannel::SecurityKernel.permits_owner_commands());
        assert!(!IpcChannel::AgentAction.permits_owner_commands());
    }

    #[test]
    fn distinct_credentials_are_accepted() {
        assert!(matches!(
            resolve_credentials(Some("agent"), Some("owner")),
            Ok(credentials)
                if credentials.agent == "agent" && credentials.owner == "owner"
        ));
    }

    /// End-to-end: a real `TcpListener`, a real `TcpStream` client, the real handshake — not just
    /// unit-testing `handle_connection`'s logic in isolation. Matches
    /// `adapters/dashboard/tests/http.rs`'s convention of testing the hand-rolled transport over
    /// an actual OS-assigned ephemeral loopback port.
    #[test]
    fn credentials_authenticate_distinct_authority_surfaces() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().expect("listener has a local addr");
        let credentials =
            resolve_credentials(Some("agent-token"), Some("owner-token")).expect("valid pair");

        let server = std::thread::spawn(move || {
            let daemon = Daemon::new();
            let mut streams = listener.incoming();
            if let Some(Ok(stream)) = streams.next() {
                let _ = handle_channel_connection(
                    stream,
                    &credentials,
                    &daemon,
                    IpcChannel::OwnerControl,
                );
            }
            if let Some(Ok(stream)) = streams.next() {
                let _ = handle_channel_connection(
                    stream,
                    &credentials,
                    &daemon,
                    IpcChannel::AgentAction,
                );
            }
            if let Some(Ok(stream)) = streams.next() {
                let _ = handle_channel_connection(
                    stream,
                    &credentials,
                    &daemon,
                    IpcChannel::OwnerControl,
                );
            }
        });

        // First connection: wrong token, must be denied.
        {
            let mut client = TcpStream::connect(addr).expect("connect must succeed");
            client
                .write_all(b"AUTH wrong-token\n")
                .expect("write must succeed");
            let mut reader = BufReader::new(&client);
            let mut response = String::new();
            reader.read_line(&mut response).expect("read must succeed");
            assert_eq!(response.trim_end(), "DENIED");
        }

        // Agent credential authenticates, but cannot assert owner policy or consume a lease.
        {
            let client = TcpStream::connect(addr).expect("connect must succeed");
            let mut writer = client.try_clone().expect("clone must succeed");
            let mut reader = BufReader::new(client);

            writer
                .write_all(b"AUTH agent-token\n")
                .expect("write must succeed");
            let mut response = String::new();
            reader.read_line(&mut response).expect("read must succeed");
            assert_eq!(response.trim_end(), "OK");

            writer
                .write_all(b"GRANT agent-1 60 AllowedUnderPolicy\n")
                .expect("write must succeed");
            response.clear();
            reader.read_line(&mut response).expect("read must succeed");
            assert_eq!(response.trim_end(), "ERROR owner_authority_required");

            writer.write_all(b"QUIT\n").expect("write must succeed");
        }

        // Owner credential reaches the distinct control surface.
        {
            let client = TcpStream::connect(addr).expect("connect must succeed");
            let mut writer = client.try_clone().expect("clone must succeed");
            let mut reader = BufReader::new(client);

            writer
                .write_all(b"AUTH owner-token\n")
                .expect("write must succeed");
            let mut response = String::new();
            reader.read_line(&mut response).expect("read must succeed");
            assert_eq!(response.trim_end(), "OK");

            writer
                .write_all(b"GRANT agent-1 60 AllowedUnderPolicy\n")
                .expect("write must succeed");
            response.clear();
            reader.read_line(&mut response).expect("read must succeed");
            assert!(response.trim_end().starts_with("LEASE "));

            writer.write_all(b"QUIT\n").expect("write must succeed");
        }

        server.join().expect("server thread must not panic");
    }

    #[test]
    fn unauthenticated_client_has_an_absolute_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().expect("listener has an address");
        let client = TcpStream::connect(addr).expect("connect");
        let (mut server, _) = listener.accept().expect("accept");
        let started = Instant::now();
        let error = read_auth_line(&mut server, Duration::from_millis(50))
            .expect_err("silent client must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client);
    }
}
