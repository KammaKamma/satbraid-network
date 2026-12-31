//! `satbraid-desktop` — the first, narrowest slice of the SatBraid Desktop control-plane
//! architecture: the capability-lease policy engine, sandbox process manager, and an authenticated
//! local IPC transport. **No wallet wiring or kernel dependency.**
//!
//! # Why this slice, and only this slice
//!
//! The full design is a large architecture document (kept outside this repo's tracked docs for
//! now — see `HANDOFF.md`/`TASK.md` for where it is referenced). Its own risk analysis names
//! "capability engine bugs that fail open" as the single highest-consequence risk in the whole
//! product: a lease check that defaults to allow on an unexpected input undermines every safety
//! property built on top of it. This crate exists to build and gate that one component — plus the
//! authenticated-IPC transport it will eventually be reached through — in isolation, deny-by-
//! default, before anything (a Tauri UI, a sandbox manager, a wallet-policy bridge) is layered on
//! top of it. This deliberately mirrors how `adapters/nostr` and `adapters/mcp` were each built
//! and gated standalone before being wired together.
//!
//! # What this crate is not, and will not become without a recorded decision
//!
//! - **Not a kernel dependency.** This crate has no path dependency on any of
//!   `primitives`..`core`, `crates/risk`, or `crates/wallet-policy`, and must not gain one without
//!   a superseding ADR. **ADR-0053 decided this rather than merely observing it**: wallet
//!   authority lives in `satbraidd` (ADR-0045), reached over ADR-0026's authenticated socket, and
//!   any payment feature here is a *request* over that socket. A GUI is the most attack-exposed
//!   surface in the project — it renders counterparty-controlled strings and hosts a WebView — so
//!   this crate being *incapable* of authorizing a payment matters more than it being disciplined
//!   about not doing so. The `kernel_edge` test module below enforces the absence mechanically,
//!   by reading this crate's own manifest — a prose invariant is one refactor from being false.
//!   `docs/ARCHITECTURE.md`'s architecture freeze forbids a kernel↔adapter
//!   dependency edge, and this crate's own [`policy`] module is explicit that a [`policy::Lease`]
//!   is a runtime-side pre-filter, never a second source of economic-authorization truth
//!   ([`capability::Lease`] and [`policy::PolicyEngine`]'s module docs).
//! - **Not a settlement authority.** Nothing here can move money, sign anything, or authorize a
//!   contract. See I-2/I-3/I-4 in `docs/security/SECURITY_INVARIANTS.md`.
//! - **Not a UI.** [`ipc`] exposes a bounded role-separated request/control protocol, not a
//!   marketplace action or production per-agent identity protocol.
//! - **Not a working external-harness integration.** [`gateway`] is a reserved trait shape for
//!   external harnesses. [`artifact`] provides a minimal, content-addressed filesystem-backed
//!   [`artifact::FsArtifactStore`].
//!
//! # Module map
//!
//! - [`capability`] — the [`capability::Lease`] data model: typed, scoped, TTL-bound grants.
//! - [`policy`] — [`policy::PolicyEngine`]: issues, evaluates, delegates, and revokes leases,
//!   deny-by-default throughout.
//! - [`agent`] — [`agent::AgentRegistry`]: agent identity, kept separate from model/engine
//!   binding so switching models never manufactures a new economic actor.
//! - [`ipc`] — authenticated local IPC transport (loopback-only by default) with distinct
//!   request-only agent and owner-control credentials.
//! - [`gateway`] — [`gateway::AgentGateway`] trait plus [`gateway::SubprocessGateway`], the first
//!   concrete implementation (any CLI-shaped harness as one bounded subprocess). Reachable from
//!   [`daemon::Daemon`]'s `RUN_GATEWAY` command using the daemon's own live policy/sandbox state.
//! - [`artifact`] — content-addressed [`artifact::FsArtifactStore`] using SHA-256 digests for
//!   tool results.
//! - [`sandbox`] — [`sandbox::SandboxManager`]: turns a `ShellExecute` lease into a real,
//!   policy-checked child process, Windows-first (see the module's own docs for what OS-level
//!   containment is and is not implemented yet).
//! - [`daemon`] — [`daemon::Daemon`]: the first real request/response schema over [`ipc`],
//!   wiring `policy` and `sandbox` together behind one shared, `Mutex`-guarded state a running
//!   daemon process holds across connections.
//! - [`mcp_server`] — [`mcp_server::DesktopMcpServer`]: exposes only the request-only subset to an
//!   MCP-speaking agent; owner and execution commands are deliberately absent.
//! - [`mcp_catalog`] — fixed name-to-binary lookup table for this repo's own MCP tool servers,
//!   used by [`daemon::Daemon`]'s `LIST_MCP_SERVERS`/`START_MCP_SERVER` commands. Adds no new
//!   authorization path: launching a catalog entry still goes through the same lease-checked
//!   [`sandbox::SandboxManager::spawn`] as `SPAWN` does.

// Unsafe code is denied crate-wide and confined strictly to the internal `sandbox::win_job` module
// for raw Windows Job Object Win32 API calls (`windows-sys`).
#![deny(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod agent;
pub mod artifact;
pub mod capability;
pub mod daemon;
pub mod gateway;
pub mod ipc;
pub mod kernel_view;
pub mod mcp_catalog;
pub mod mcp_server;
pub mod persistence;
pub mod policy;
pub mod runtime;
pub mod sandbox;

#[cfg(test)]
mod kernel_edge {
    //! ADR-0053, decision 1, made mechanical.
    //!
    //! The rule is that this crate cannot reach economic authority — not that it currently
    //! happens not to. A comment saying "no kernel dependency" stops being true the moment
    //! someone adds the dependency, and nothing fails. Reading the manifest does fail.

    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    /// Every workspace crate whose presence here would give the GUI a path to keys, exposure
    /// accounting or settlement authority. `satbraid-` covers the kernel; the bare names catch a
    /// `path = "../../crates/risk"` dependency renamed on the way in.
    const FORBIDDEN: &[&str] = &[
        "satbraid-primitives",
        "satbraid-protocol",
        "satbraid-contracts",
        "satbraid-risk",
        "satbraid-verification",
        "satbraid-verifier",
        "satbraid-evidence",
        "satbraid-wallet-policy",
        "satbraid-payments",
        "satbraid-core",
    ];

    #[test]
    fn no_kernel_dependency_edge() {
        let manifest = include_str!("../Cargo.toml");

        for name in FORBIDDEN {
            assert!(
                !manifest.contains(name),
                "adapters/desktop gained a dependency on `{name}`. That is an \
                 architecture-freeze violation and it hands the most attack-exposed process in \
                 this project a path to economic authority. Wallet authority belongs to \
                 satbraidd (ADR-0045); this crate asks over the kernel-host socket (ADR-0026). \
                 Changing this needs an ADR superseding ADR-0053, not an edit to this test."
            );
        }

        // The `crates/` path form, in case a dependency is renamed to something innocuous.
        assert!(
            !manifest.contains("../../crates/"),
            "adapters/desktop gained a path dependency into crates/ — see the message above; \
             the rename does not change what it reaches."
        );
    }
}
