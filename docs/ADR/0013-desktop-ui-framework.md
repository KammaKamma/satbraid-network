# ADR 0013: SatBraid Desktop UI framework

- Status: Accepted
- Date: 2026-09-08

## Context

`adapters/desktop`'s architecture document (§29 of the original plan, condensed into
`adapters/desktop/ARCHITECTURE.md`) named the UI framework/toolchain as one of five required ADRs,
left deliberately unwritten while the capability engine, IPC transport, sandbox manager, and
`daemon.rs` request schema were built first. `adapters/desktop/design/` already carries a
framework-agnostic design token spec (`tokens.css`, "Forest Mist"/"Deep Forest" theming) written
specifically so it would not need to be redone once a framework was chosen.

The owner has now given a standing goal (`/goal`, 2026-09-08): finish the desktop app,
Windows-first then Mac/Linux, with all discussed functions and integrations. A UI cannot be built
at all — the single largest remaining gap — without this decision being made.

## Decision

**Tauri (v2), with the existing Rust crate as the backend.**

- **Rust-native backend, no second server process.** `adapters/desktop`'s policy engine, sandbox
  manager, and `daemon.rs` request handling are already a Rust library (`satbraid-desktop`). Tauri
  lets that same crate host the UI's command layer directly (`#[tauri::command]` functions calling
  straight into `Daemon`), rather than needing a separate Electron/Node process that would have to
  re-implement or proxy to the existing IPC schema. This keeps `CLAUDE.md`'s "small modules,
  explicit interfaces, no new frameworks [in the kernel]" spirit — the kernel gains nothing; only
  `adapters/desktop` gains a UI dependency, which is exactly where the architecture freeze permits
  UI code to live.
- **Small binary, native webview, no bundled Chromium.** Tauri renders through the OS's own
  webview (WebView2 on Windows, WKWebView on macOS, WebKitGTK on Linux) instead of shipping a
  bundled browser engine, unlike Electron. For a tool whose whole premise is running unattended on
  a user's own machine with local capability/sandbox control, a smaller, more auditable binary and
  no second embedded browser engine matters more than it would for a typical web app.
  WebView2 ships with Windows 11 and is auto-installed by the Tauri Windows bundler on older
  Windows 10, so Windows-first has no extra runtime dependency to ask the user to install.
- **Cross-platform by construction**, matching the owner's explicit Windows-first-then-Mac/Linux
  ordering: the same Rust command layer and frontend ship on macOS/Linux later without a rewrite —
  only per-OS sandbox/IPC backends (already a separately tracked gap, see `HANDOFF.md`) change.
- **Frontend stays plain HTML/CSS/JS**, consuming `design/tokens.css` as-is. No React/Vue/Svelte
  framework is adopted in this ADR — that is a separate, smaller decision left to whoever builds
  the first real screen, and plain JS is sufficient for the MVP scope (`ARCHITECTURE.md` §26)
  already staged as "Built"/"Not started".
- **License**: Tauri is Apache-2.0/MIT dual-licensed — compatible with `docs/ADR/0007`'s
  dependency policy. Recorded in `THIRD_PARTY_NOTICES.md` when the dependency actually lands in a
  `Cargo.toml`/`package.json` (this ADR is the decision; the scaffold commit records the notice).

## Alternatives considered

- **Electron.** Rejected: bundles a full Chromium + Node runtime per app (100+ MB, a second
  language runtime and package ecosystem `docs/ADR/0007` gives no precedent for), and duplicates
  IPC concerns this project already solved in Rust (`adapters/desktop/src/ipc.rs`,
  `daemon.rs`) by putting the main process in JavaScript instead of reusing the existing crate
  directly.
- **A pure web app (self-hosted, opened in the user's normal browser).** Rejected as the *primary*
  interface: this product's core value is *local* capability/sandbox control over the user's own
  machine (filesystem, process execution) — a browser tab has no native OS integration for that
  (no Job Object handles, no native file dialogs scoped by the capability engine, no system tray).
  `adapters/dashboard`'s existing browser-based read-only view remains valid as a lightweight
  monitoring surface and is not superseded by this decision — that is a different, narrower use
  case (observability, not control).
- **egui/iced (native Rust GUI, no webview).** Rejected for now: would require re-deriving
  `design/tokens.css`'s theming as Rust widget styling from scratch, and gives up the ability to
  reuse ordinary web layout/CSS for what is fundamentally a forms-and-panels control-plane UI. Not
  ruled out for a future lightweight system-tray-only component if one is ever needed — that would
  be a narrow addition, not a reversal of this ADR.

## Consequences

- `adapters/desktop` gains a new `src-tauri` Rust binary target (or a sibling crate within the same
  Cargo workspace) plus a plain HTML/CSS/JS frontend directory, and a `package.json`/`node_modules`
  footprint for the Tauri CLI and dev tooling — the first Node.js dependency anywhere in this
  repository. Still outside the frozen kernel workspace and outside `crates/market`'s dependency
  graph, per the architecture freeze; `cargo build --workspace` at the repository root remains
  unaffected.
- `Daemon`'s command surface (`GRANT`/`SPAWN`/`KILL_ALL` today) becomes directly callable from Tauri
  commands in-process, without going through the `ipc.rs` TCP transport at all when the UI and
  daemon are the same process. `ipc.rs`'s authenticated transport remains valuable for a
  UI-and-daemon-in-separate-processes deployment (e.g. a future headless daemon with multiple UI
  frontends) and is not removed.
- Whoever builds the first screen still owns: window chrome, navigation/tab structure, and whether
  a lightweight frontend framework (vs. plain JS) is worth adopting once the UI has more than a
  handful of views — deliberately left open here.
