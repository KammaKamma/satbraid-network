//! Hand-rolled minimal HTTP/1.1 server: `std::net::TcpListener`, one thread per connection, no
//! framework. GET only, with loopback defaults and mandatory authentication plus an HTTPS boundary
//! for remote access enforced by [`resolve_bind_config`].

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;

use satbraid_events::EventLog;
use serde::Serialize;
use serde_json::json;

use crate::metrics::{
    activity_for_agent, activity_most_recent_first, aggregate_by_agent, aggregate_global,
    status_summary,
};

/// Environment variable naming the port to bind. Unset defaults to [`DEFAULT_PORT`].
pub const PORT_ENV: &str = "SATBRAID_DASHBOARD_PORT";
/// Environment variable naming the host to bind. Unset defaults to the loopback address.
pub const HOST_ENV: &str = "SATBRAID_DASHBOARD_HOST";
/// Environment variable that must be set to exactly `"1"` to allow binding a non-loopback host.
pub const ALLOW_REMOTE_ENV: &str = "SATBRAID_DASHBOARD_ALLOW_REMOTE";
/// Environment variable setting the bearer token required for remote HTTP requests.
pub const TOKEN_ENV: &str = "SATBRAID_DASHBOARD_TOKEN";
/// Confirms that a non-loopback listener is reachable only through an HTTPS reverse proxy.
pub const TLS_TERMINATED_ENV: &str = "SATBRAID_DASHBOARD_TLS_TERMINATED";
/// Marks a container-internal listener whose published host port remains loopback-only.
pub const CONTAINER_INTERNAL_ENV: &str = "SATBRAID_DASHBOARD_CONTAINER_INTERNAL";
/// The default port, used when [`PORT_ENV`] is unset.
pub const DEFAULT_PORT: u16 = 4477;

/// Maximum allowed length of an HTTP request line or header line in bytes (8 KiB).
pub const MAX_HEADER_LINE_BYTES: usize = 8192;
/// Maximum allowed number of HTTP headers per request.
pub const MAX_HEADER_COUNT: usize = 100;

/// The static dashboard page, embedded at compile time — never written to disk at runtime.
const DASHBOARD_HTML: &str = include_str!("../dashboard.html");

/// What went wrong resolving configuration or running the server.
#[derive(Debug)]
pub enum DashboardError {
    /// A non-loopback host was requested without also setting [`ALLOW_REMOTE_ENV`].
    RemoteBindRefused {
        /// The host that was requested.
        host: String,
    },
    /// Remote access was requested without a non-empty bearer token.
    RemoteAuthenticationRequired,
    /// Remote access was requested without an HTTPS termination boundary.
    RemoteTlsRequired,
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
    /// A filesystem/socket I/O error.
    Io(io::Error),
}

impl std::fmt::Display for DashboardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RemoteBindRefused { host } => write!(
                f,
                "refusing to bind non-loopback host {host:?} without {ALLOW_REMOTE_ENV}=1"
            ),
            Self::RemoteAuthenticationRequired => write!(
                f,
                "remote dashboard access requires a non-empty {TOKEN_ENV}"
            ),
            Self::RemoteTlsRequired => write!(
                f,
                "remote dashboard access requires {TLS_TERMINATED_ENV}=1; serve this HTTP listener only behind an HTTPS reverse proxy"
            ),
            Self::InvalidPort { value } => write!(f, "{PORT_ENV} is not a valid port: {value:?}"),
            Self::InvalidHost { value } => {
                write!(f, "{HOST_ENV} is not a valid IP address: {value:?}")
            }
            Self::Io(err) => write!(f, "dashboard I/O error: {err}"),
        }
    }
}

impl std::error::Error for DashboardError {}

impl From<io::Error> for DashboardError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// A resolved bind address and port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindConfig {
    /// The address to bind.
    pub host: IpAddr,
    /// The port to bind.
    pub port: u16,
}

/// Resolves the bind configuration from explicit optional values (typically read from
/// [`PORT_ENV`], [`HOST_ENV`], [`ALLOW_REMOTE_ENV`] by the caller — kept as plain `Option<&str>`
/// parameters here so this function is testable without mutating real process environment
/// variables).
///
/// # Security default
///
/// `host` unset defaults to `127.0.0.1` — never `0.0.0.0`. If `host` is set to anything that does
/// not parse as a loopback address, this returns [`DashboardError::RemoteBindRefused`] *unless*
/// `allow_remote` is exactly `Some("1")`. There is no way to silently downgrade a remote bind
/// request into a loopback one, and no way to bind a non-loopback address by omission — the
/// caller must set `host`, `allow_remote=1`, a bearer token, and either the HTTPS-proxy or
/// container-internal boundary marker explicitly.
///
/// # Errors
///
/// `port` is set but not a valid `u16`; `host` is set but not a valid IP address; or `host` is a
/// non-loopback address without `allow_remote` set to `"1"`.
pub fn resolve_bind_config(
    host: Option<&str>,
    port: Option<&str>,
    allow_remote: Option<&str>,
    token: Option<&str>,
    tls_terminated: Option<&str>,
    container_internal: Option<&str>,
) -> Result<BindConfig, DashboardError> {
    let port = match port {
        None => DEFAULT_PORT,
        Some(value) => value
            .parse::<u16>()
            .map_err(|_| DashboardError::InvalidPort {
                value: value.to_owned(),
            })?,
    };

    let host_addr: IpAddr = match host {
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(value) => value.parse().map_err(|_| DashboardError::InvalidHost {
            value: value.to_owned(),
        })?,
    };

    if !host_addr.is_loopback() && allow_remote != Some("1") {
        return Err(DashboardError::RemoteBindRefused {
            host: host_addr.to_string(),
        });
    }
    if !host_addr.is_loopback() && token.map_or(true, str::is_empty) {
        return Err(DashboardError::RemoteAuthenticationRequired);
    }
    if !host_addr.is_loopback() && tls_terminated != Some("1") && container_internal != Some("1") {
        return Err(DashboardError::RemoteTlsRequired);
    }

    Ok(BindConfig {
        host: host_addr,
        port,
    })
}

/// Reads [`HOST_ENV`], [`PORT_ENV`], [`ALLOW_REMOTE_ENV`] from the process environment and
/// resolves a [`BindConfig`] via [`resolve_bind_config`].
///
/// # Errors
///
/// Same as [`resolve_bind_config`].
pub fn bind_config_from_env() -> Result<BindConfig, DashboardError> {
    let host = std::env::var(HOST_ENV).ok();
    let port = std::env::var(PORT_ENV).ok();
    let allow_remote = std::env::var(ALLOW_REMOTE_ENV).ok();
    let token = std::env::var(TOKEN_ENV).ok();
    let tls_terminated = std::env::var(TLS_TERMINATED_ENV).ok();
    let container_internal = std::env::var(CONTAINER_INTERNAL_ENV).ok();
    resolve_bind_config(
        host.as_deref(),
        port.as_deref(),
        allow_remote.as_deref(),
        token.as_deref(),
        tls_terminated.as_deref(),
        container_internal.as_deref(),
    )
}

/// Serves `events` over HTTP on `listener`, reading optional bearer token authentication from
/// [`TOKEN_ENV`], one thread per connection, until the listener errors or the process is
/// terminated. Never returns `Ok` under normal operation.
///
/// # Errors
///
/// Accepting a connection failed in a way that is not worth retrying (the listener socket itself
/// is broken).
pub fn run(listener: TcpListener, events: EventLog) -> Result<(), DashboardError> {
    let token = std::env::var(TOKEN_ENV).ok();
    run_with_token(listener, events, token.as_deref())
}

/// Serves `events` over HTTP on `listener` with an explicit expected `expected_token`, one thread
/// per connection, until the listener errors or the process is terminated.
///
/// When `expected_token` is `Some(...)`, every incoming request must supply a matching
/// `Authorization: Bearer <token>` header or the request is rejected with `401 Unauthorized`
/// before reading or touching `events`.
///
/// When `expected_token` is `None`, authentication is omitted and all endpoints behave as
/// before.
///
/// # Security note on remote access vs. token requirements
///
/// When remote binding is enabled (`SATBRAID_DASHBOARD_ALLOW_REMOTE=1`), setting a token is
/// strongly recommended to protect event data. However, requiring a token unconditionally whenever
/// remote access is enabled is intentionally avoided to avoid breaking existing callers, setups, or
/// automated tests that assume unauthenticated remote access.
///
/// # Errors
///
/// Accepting a connection failed in a way that is not worth retrying (the listener socket itself
/// is broken).
pub fn run_with_token(
    listener: TcpListener,
    events: EventLog,
    expected_token: Option<&str>,
) -> Result<(), DashboardError> {
    let events = Arc::new(events);
    let expected_token = expected_token.map(ToOwned::to_owned);
    loop {
        let (stream, _addr) = listener.accept()?;
        let events = Arc::clone(&events);
        let expected_token = expected_token.clone();
        // Deliberately not a bounded thread pool: this is a single-operator local dashboard, not
        // a service under adversarial load. Kept simple per this crate's "no framework, minimal"
        // brief.
        let _ = std::thread::spawn(move || {
            if let Err(err) = handle_connection(stream, &events, expected_token.as_deref()) {
                eprintln!("satbraid-dashboard: connection error: {err}");
            }
        });
    }
}

fn read_line_bounded<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<Option<String>> {
    let mut line = String::new();
    let bytes_read = reader.by_ref().take(limit as u64).read_line(&mut line)?;
    if bytes_read == 0 {
        return Ok(None);
    }
    if bytes_read >= limit && !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP request or header line exceeds maximum allowed length",
        ));
    }
    Ok(Some(line))
}

fn drain_headers_after_oversized_line<R: BufRead>(reader: &mut R) {
    // Best-effort bounded drain so closing after a 400 does not turn the response into a TCP RST
    // on platforms that reject a close with unread request bytes. Never retain attacker bytes.
    for _ in 0..=MAX_HEADER_COUNT {
        match read_line_bounded(reader, MAX_HEADER_LINE_BYTES) {
            Ok(Some(line)) if line.trim().is_empty() => break,
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => break,
        }
    }
}

fn handle_connection(
    mut stream: TcpStream,
    events: &EventLog,
    expected_token: Option<&str>,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let request_line = match read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES) {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()), // client closed without sending anything
        Err(_) => {
            drain_headers_after_oversized_line(&mut reader);
            return write_response(
                &mut stream,
                400,
                "text/plain; charset=utf-8",
                b"bad request: line too long",
            );
        }
    };

    let mut auth_header: Option<String> = None;
    let mut header_count: usize = 0;
    // Inspect headers for Authorization while draining headers up to the blank line.
    loop {
        let header_line = match read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(_) => {
                drain_headers_after_oversized_line(&mut reader);
                return write_response(
                    &mut stream,
                    400,
                    "text/plain; charset=utf-8",
                    b"bad request: line too long",
                );
            }
        };
        if header_line.trim().is_empty() {
            break;
        }
        header_count = header_count.saturating_add(1);
        if header_count > MAX_HEADER_COUNT {
            // Same RST hazard as the oversized-line path above: drain first so the
            // 400 reaches the client instead of being lost to a reset.
            drain_headers_after_oversized_line(&mut reader);
            return write_response(
                &mut stream,
                400,
                "text/plain; charset=utf-8",
                b"bad request: too many headers",
            );
        }
        if let Some((name, value)) = header_line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                auth_header = Some(value.trim().to_string());
            }
        }
    }

    let req_path = request_line
        .split_whitespace()
        .nth(1)
        .map(|target| target.split_once('?').map_or(target, |(p, _)| p));

    if let Some(expected) = expected_token {
        // Serving static dashboard HTML at "/" is unauthenticated so the client page can
        // load in browser and perform authenticated fetch calls for data endpoints.
        if req_path != Some("/") {
            let supplied_token = auth_header.as_deref().and_then(extract_bearer_token);
            let is_valid = match supplied_token {
                Some(token) => constant_time_eq(token.as_bytes(), expected.as_bytes()),
                None => false,
            };
            if !is_valid {
                return write_response(
                    &mut stream,
                    401,
                    "text/plain; charset=utf-8",
                    b"unauthorized",
                );
            }
        }
    }

    let (status, content_type, body) = route(request_line.trim_end(), events);
    write_response(&mut stream, status, content_type, &body)
}

/// Extracts the bearer token value from an `Authorization` header value, if present.
/// Case-insensitive match on "Bearer ".
fn extract_bearer_token(header_val: &str) -> Option<&str> {
    let trimmed = header_val.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        Some(trimmed[7..].trim())
    } else {
        None
    }
}

/// Compares two byte slices in constant time to prevent timing side-channel attacks on token checks.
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

fn route(request_line: &str, events: &EventLog) -> (u16, &'static str, Vec<u8>) {
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return (400, "text/plain; charset=utf-8", b"bad request".to_vec());
    };
    if method != "GET" {
        return (
            405,
            "text/plain; charset=utf-8",
            b"only GET is supported".to_vec(),
        );
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    if path == "/" {
        return (
            200,
            "text/html; charset=utf-8",
            DASHBOARD_HTML.as_bytes().to_vec(),
        );
    }

    let (all_events, _warnings) = match events.read_all() {
        Ok(result) => result,
        Err(err) => {
            return json_response(
                500,
                &json!({ "error": format!("failed to read event log: {err}") }),
            )
        }
    };

    match path {
        "/status" => {
            let status = status_summary(&events.path().to_string_lossy(), &all_events);
            json_response(200, &status)
        }
        "/agents" => {
            let summaries = aggregate_by_agent(&all_events);
            json_response(200, &summaries)
        }
        "/metrics" => {
            let global = aggregate_global(&all_events);
            json_response(200, &global)
        }
        "/activity" => {
            let limit = query_param(query, "limit").and_then(|value| value.parse::<usize>().ok());
            let activity = activity_most_recent_first(&all_events, limit);
            json_response(200, &activity)
        }
        other => {
            if let Some(rest) = other.strip_prefix("/agents/") {
                if let Some(agent_id) = rest.strip_suffix("/activity") {
                    let activity = activity_for_agent(&all_events, agent_id);
                    return json_response(200, &activity);
                }
            }
            (404, "text/plain; charset=utf-8", b"not found".to_vec())
        }
    }
}

fn json_response<T: Serialize>(status: u16, value: &T) -> (u16, &'static str, Vec<u8>) {
    match serde_json::to_vec(value) {
        Ok(body) => (status, "application/json", body),
        Err(err) => (
            500,
            "text/plain; charset=utf-8",
            format!("failed to serialize response: {err}").into_bytes(),
        ),
    }
}

/// Extracts one `key=value` pair from a raw (already-decoded-enough-for-our-purposes) query
/// string. No percent-decoding is performed — the only query parameter this server reads
/// (`limit`) is a plain integer, so decoding would be a no-op for legitimate input and this
/// avoids writing an unused decoder.
fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (candidate_key, value) = pair.split_once('=')?;
        (candidate_key == key).then_some(value)
    })
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let status_text = match status {
        200 => "OK",
        401 => "Unauthorized",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "Unknown",
    };
    let header = format!(
        "HTTP/1.1 {status} {status_text}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    // No `Content-Security-Policy` here, deliberately: `dashboard.html` ships inline
    // `<script>`/`<style>` blocks, so any non-`unsafe-inline` policy would break the page
    // it serves. Framing, sniffing and referrer leakage are covered above without
    // touching page function.
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Reads a full HTTP response from `stream`: status code and body. Hand-rolled rather than
/// adding an HTTP client dependency, matching this crate's "no framework" discipline. Public only
/// for this crate's own integration tests (`tests/http.rs`) to use as a minimal test client —
/// not meant as a general-purpose HTTP client API.
///
/// # Errors
///
/// The stream cannot be read, or the response is truncated before its declared `Content-Length`.
pub fn read_http_response_for_tests(stream: &mut TcpStream) -> io::Result<(u16, Vec<u8>)> {
    use std::io::Read;
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut content_length: usize = 0;
    loop {
        let mut header_line = String::new();
        if reader.read_line(&mut header_line)? == 0 || header_line.trim().is_empty() {
            break;
        }
        if let Some(value) = header_line
            .to_ascii_lowercase()
            .strip_prefix("content-length:")
        {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }

    let mut body = vec![0_u8; content_length];
    reader.read_exact(&mut body)?;
    Ok((status, body))
}

/// Reads a full HTTP response like [`read_http_response_for_tests`], but additionally
/// returns the raw header block so tests can assert on hardening headers. Same
/// test-only scope as [`read_http_response_for_tests`].
///
/// # Errors
///
/// The stream cannot be read, or the response is truncated before its declared
/// `Content-Length`.
pub fn read_http_response_with_headers_for_tests(
    stream: &mut TcpStream,
) -> io::Result<(u16, String, Vec<u8>)> {
    use std::io::Read;
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut head = String::new();
    let mut content_length: usize = 0;
    loop {
        let mut header_line = String::new();
        if reader.read_line(&mut header_line)? == 0 || header_line.trim().is_empty() {
            break;
        }
        if let Some(value) = header_line
            .to_ascii_lowercase()
            .strip_prefix("content-length:")
        {
            content_length = value.trim().parse().unwrap_or(0);
        }
        head.push_str(&header_line);
    }

    let mut body = vec![0_u8; content_length];
    reader.read_exact(&mut body)?;
    Ok((status, head, body))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn default_bind_is_loopback_not_wildcard() {
        let config = resolve_bind_config(None, None, None, None, None, None).unwrap();
        assert_eq!(config.host, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(config.port, DEFAULT_PORT);
    }

    #[test]
    fn wildcard_bind_without_allow_remote_is_refused() {
        let result = resolve_bind_config(Some("0.0.0.0"), None, None, None, None, None);
        assert!(matches!(
            result,
            Err(DashboardError::RemoteBindRefused { .. })
        ));
    }

    #[test]
    fn wildcard_bind_with_allow_remote_set_to_something_other_than_1_is_still_refused() {
        for bad_value in ["true", "yes", "TRUE", "01", ""] {
            let result =
                resolve_bind_config(Some("0.0.0.0"), None, Some(bad_value), None, None, None);
            assert!(
                matches!(result, Err(DashboardError::RemoteBindRefused { .. })),
                "allow_remote={bad_value:?} should still be refused"
            );
        }
    }

    #[test]
    fn wildcard_bind_requires_authentication_and_tls() {
        assert!(matches!(
            resolve_bind_config(Some("0.0.0.0"), None, Some("1"), None, Some("1"), None),
            Err(DashboardError::RemoteAuthenticationRequired)
        ));
        assert!(matches!(
            resolve_bind_config(Some("0.0.0.0"), None, Some("1"), Some("token"), None, None,),
            Err(DashboardError::RemoteTlsRequired)
        ));
        let config = resolve_bind_config(
            Some("0.0.0.0"),
            Some("9999"),
            Some("1"),
            Some("token"),
            Some("1"),
            None,
        )
        .unwrap();
        assert_eq!(config.host, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(config.port, 9999);
    }

    #[test]
    fn an_explicit_loopback_host_never_needs_allow_remote() {
        let config = resolve_bind_config(Some("127.0.0.1"), None, None, None, None, None).unwrap();
        assert_eq!(config.host, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn invalid_port_is_a_typed_error_not_a_panic() {
        let result = resolve_bind_config(None, Some("not a port"), None, None, None, None);
        assert!(matches!(result, Err(DashboardError::InvalidPort { .. })));
    }

    #[test]
    fn invalid_host_is_a_typed_error_not_a_panic() {
        let result = resolve_bind_config(Some("not an ip"), None, None, None, None, None);
        assert!(matches!(result, Err(DashboardError::InvalidHost { .. })));
    }

    #[test]
    fn query_param_extracts_a_simple_value() {
        assert_eq!(query_param("limit=5", "limit"), Some("5"));
        assert_eq!(query_param("a=1&limit=5&b=2", "limit"), Some("5"));
        assert_eq!(query_param("a=1", "limit"), None);
        assert_eq!(query_param("", "limit"), None);
    }

    #[test]
    fn extract_bearer_token_parses_valid_header() {
        assert_eq!(
            extract_bearer_token("Bearer secret-token-123"),
            Some("secret-token-123")
        );
        assert_eq!(
            extract_bearer_token("bearer secret-token-123"),
            Some("secret-token-123")
        );
        assert_eq!(
            extract_bearer_token("BEARER   secret-token-123  "),
            Some("secret-token-123")
        );
        assert_eq!(extract_bearer_token("Basic dXNlcjpwYXNz"), None);
        assert_eq!(extract_bearer_token("Bearer"), None);
    }

    #[test]
    fn constant_time_eq_compares_correctly() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secrets"));
        assert!(constant_time_eq(b"", b""));
    }
}
