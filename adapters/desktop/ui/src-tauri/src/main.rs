// SatBraid Desktop's Tauri shell (ADR-0013). Deliberately thin: this binary owns the window and
// exposes `satbraid_desktop::daemon::Daemon` to the webview via one command, `daemon_request`,
// that reuses the exact same line-based wire protocol `adapters/desktop/src/daemon.rs` documents
// for the TCP transport — so the request format is defined in exactly one place (`daemon.rs`'s own
// module docs), not re-derived here for an in-process call path.
//
// No new economic authority is introduced by putting this behind a window: `Daemon` still
// re-evaluates every lease itself before a `SPAWN`, exactly as it does over `ipc.rs`'s transport.
//
// # Who may call `daemon_request` — design note
//
// Until this change, `daemon_request` forwarded any `line` from any caller straight to
// `Daemon::handle_owner_request` — full owner authority (GRANT/SPAWN/SPAWN_DOCKER/KILL_ALL/
// APPROVE/DENY/REVOKE), unauthenticated. `ipc.rs`'s TCP transport requires an `IpcCredentials`
// token first; this command had no equivalent at all.
//
// Two native Tauri mechanisms were checked before hand-rolling anything:
//   - The v2 capabilities/ACL system gates *which window label* may invoke a command. This app
//     defines no `capabilities/*.json`, so Tauri's permissive default applies: every webview this
//     process ever creates can call every registered command. That is a real, out-of-JS-realm
//     boundary worth closing if a second window/webview is ever added, but today there is exactly
//     one window, so it would add no protection yet — noted for whoever adds a second window.
//   - The isolation pattern runs a secondary, sandboxed iframe that intercepts IPC with a secret
//     the main frontend's own script never sees, specifically so a *compromised main frontend*
//     can't forge calls. That is the correct answer if the threat is arbitrary script execution
//     inside this webview (XSS). It is deliberately not used here: it's a secure-iframe subsystem
//     with its own build step, and the actual injection vectors it defends against — inline
//     scripts, remote script loads — are already closed by this app's CSP (`script-src 'self'`,
//     no remote origins) plus the regression test below asserting no `innerHTML`/inline-handler
//     sink exists to smuggle a script past that CSP in the first place.
//
// What's implemented instead: a random per-launch session token (`getrandom`, the same CSPRNG
// primitive `adapters/desktop/src/persistence.rs` uses for its key file), injected into the main
// window via `append_invoke_initialization_script` — which runs before `dist/app.js`'s own
// `<script>` tag, on every load — and required as `daemon_request`'s first argument, compared in
// constant time.
//
// Be precise about what this token defends against: it does **not** stop a script already running
// inside this window's own JS realm (it could read `window.__SATBRAID_SESSION_TOKEN__` the same
// way `dist/app.js` does — no in-page secret is invisible to in-page code). What it does close:
// a caller reaching this command from *outside* that realm — WebView2's remote-debugging protocol
// left enabled, a future second window/webview that isn't the trusted main frontend, or any other
// process on the machine that finds a way to invoke a Tauri command without having first gone
// through this window's page load. Combined with the CSP + no-injection-sink test above (which is
// what actually keeps attacker script out of the realm in the first place), this closes the literal
// "no credential check at all" gap without a false sense of security about what a token exchanged
// within one JS realm can and cannot do.
//
// An automated `tauri::test::mock_builder`-based IPC test was attempted here (splitting this into
// a lib.rs + main.rs so the command wiring was reachable from `#[cfg(test)]`) and abandoned: the
// resulting test binary fails to even start on this machine with STATUS_ENTRYPOINT_NOT_FOUND,
// a DLL-loading issue distinct from anything in this crate's own code, and `tauri::test` is
// explicitly documented upstream as "unstable". See HANDOFF.md for the real-window verification
// that was done instead (build + launch + tasklist-confirmed-alive + clean kill) — the same applies
// to this change: the token exchange was checked by build + manual click-through against a running
// window, not by an automated IPC test.

#![forbid(unsafe_code)]

use satbraid_desktop::daemon::Daemon;
use tauri::State;

const SESSION_TOKEN_BYTES: usize = 32;

/// Everything the one Tauri command needs: the shared daemon and the per-launch session token
/// callers must present. See the module header for why this token exists and what it doesn't do.
struct AppState {
    daemon: Daemon,
    session_token: String,
}

/// Mints a fresh session token from the OS CSPRNG. Same primitive and length class as
/// `adapters/desktop/src/persistence.rs`'s key generation; hex-encoded so it round-trips cleanly
/// through JSON and the wire protocol's plain-string argument.
fn generate_session_token() -> String {
    let mut bytes = [0u8; SESSION_TOKEN_BYTES];
    #[allow(clippy::expect_used)]
    getrandom::getrandom(&mut bytes).expect("OS CSPRNG must be available to mint a session token");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Same discipline as `adapters/desktop/src/ipc.rs::constant_time_eq`: length-checked first (so a
/// mismatch never even reaches the XOR loop on attacker-controlled length), then XOR-accumulated,
/// so a wrong session token doesn't leak how much of it was right through timing.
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

/// Sends one line of `daemon.rs`'s wire protocol (`GRANT ...` / `SPAWN ...` / `KILL_ALL`) straight
/// to the shared [`Daemon`] and returns its reply line unchanged — but only once `token` matches
/// the per-launch session token minted in `main`. Not a new protocol — see the module docs above.
#[tauri::command]
fn daemon_request(state: State<AppState>, token: String, line: String) -> String {
    if !constant_time_eq(token.as_bytes(), state.session_token.as_bytes()) {
        return "ERROR session_token_required".to_owned();
    }
    state.daemon.handle_owner_request(&line)
}

fn main() {
    let session_token = generate_session_token();
    #[allow(clippy::expect_used)]
    let init_script = format!(
        "window.__SATBRAID_SESSION_TOKEN__ = {};",
        serde_json::to_string(&session_token).expect("a hex string always serializes to JSON")
    );

    tauri::Builder::default()
        .manage(AppState {
            daemon: Daemon::new(),
            session_token,
        })
        .invoke_handler(tauri::generate_handler![daemon_request])
        .append_invoke_initialization_script(&init_script)
        .run(tauri::generate_context!())
        .expect("error while running satbraid-desktop-ui");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_ui_has_no_html_injection_sink_or_inline_handler() {
        let html = include_str!("../../dist/index.html");
        let script = include_str!("../../dist/app.js");
        assert!(!html.contains("onclick="));
        assert!(!html.contains("onerror="));
        assert!(!script.contains("innerHTML"));
        assert!(html.contains("<script src=\"app.js\"></script>"));
    }

    #[test]
    fn frontend_reads_the_injected_session_token_before_invoking() {
        let script = include_str!("../../dist/app.js");
        assert!(script.contains("__SATBRAID_SESSION_TOKEN__"));
        assert!(script.contains("daemon_request"));
    }

    #[test]
    fn session_tokens_are_distinct_and_fixed_length() {
        let first = generate_session_token();
        let second = generate_session_token();
        assert_ne!(first, second);
        assert_eq!(first.len(), SESSION_TOKEN_BYTES * 2);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn constant_time_eq_matches_only_identical_bytes() {
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc123", b"abc12"));
        assert!(!constant_time_eq(b"", b"abc123"));
    }
}
