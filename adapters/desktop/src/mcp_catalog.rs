//! A fixed catalog of this repo's own MCP-speaking tool servers, so the desktop daemon can act as
//! a **tool broker**: the owner (or an approved agent lease) can list known MCP servers and launch
//! one under an already-issued `ShellExecute` lease, through the exact same
//! [`crate::sandbox::SandboxManager::spawn`] authorization path every other sandboxed process goes
//! through — this module adds no new execution primitive, only a name-to-command lookup table.
//!
//! # Why a fixed catalog, not an arbitrary command
//!
//! `daemon.rs`'s existing `SPAWN` command already lets an authorized lease run any program; this
//! module exists only so a caller doesn't need to know each server's exact binary name/path ahead
//! of time. The catalog itself carries no authority — [`SandboxManager::spawn`] still evaluates the
//! lease before anything starts, exactly as it does for `SPAWN`. Entries name only binaries this
//! same workspace already builds and documents (`adapters/mcp`, `adapters/nostr`,
//! `adapters/dashboard`); it does not attempt to discover or trust arbitrary third-party MCP
//! servers.

/// One known MCP-speaking (or, for the dashboard, plain HTTP) tool server this repo builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpCatalogEntry {
    /// Stable lookup name used in the `START_MCP_SERVER` wire command, distinct from the actual
    /// binary name so the catalog can rename an underlying binary without breaking callers.
    pub name: &'static str,
    /// The binary this entry launches. Resolved via `PATH`/`cwd` exactly like any other `SPAWN`
    /// call — this module does not hard-code an absolute path, since the working directory a
    /// caller supplies determines where a locally-built `target/release/<program>` actually lives.
    pub program: &'static str,
    /// One-line human-readable description shown in the catalog listing.
    pub description: &'static str,
}

/// The fixed catalog. Kept as a `const` slice rather than a runtime-registered list — adding a
/// server here is a reviewed code change, not something an agent or owner can do at runtime,
/// matching this crate's deny-by-default posture (a runtime-extensible catalog would let a caller
/// broaden what `START_MCP_SERVER` can launch without a lease's own scope ever changing).
pub const CATALOG: &[McpCatalogEntry] = &[
    McpCatalogEntry {
        name: "market",
        program: "satbraid-mcp",
        description: "Marketplace discovery MCP server (list/search/publish/withdraw offers).",
    },
    McpCatalogEntry {
        name: "nostr",
        program: "satbraid-nostr",
        description: "Nostr transport agent process for marketplace discovery.",
    },
    McpCatalogEntry {
        name: "dashboard",
        program: "satbraid-dashboard",
        description: "Local-only observability dashboard (loopback HTTP, not MCP).",
    },
];

/// Looks up a catalog entry by its stable `name`. Returns `None` for anything not in [`CATALOG`],
/// including a caller-supplied raw binary name that happens to collide with one — lookup is by
/// catalog `name` only, never by `program`, so renaming a binary here cannot silently change what
/// callers using the old name launch.
pub fn find(name: &str) -> Option<&'static McpCatalogEntry> {
    CATALOG.iter().find(|entry| entry.name == name)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn find_returns_known_entries_by_catalog_name_not_program() {
        let entry = find("market").expect("market entry must exist");
        assert_eq!(entry.program, "satbraid-mcp");

        assert!(
            find("satbraid-mcp").is_none(),
            "lookup is by name, not program"
        );
        assert!(find("unknown-server").is_none());
    }

    #[test]
    fn catalog_names_are_unique() {
        let mut names: Vec<&str> = CATALOG.iter().map(|e| e.name).collect();
        names.sort_unstable();
        let mut deduped = names.clone();
        deduped.dedup();
        assert_eq!(
            names, deduped,
            "duplicate catalog name would make lookup ambiguous"
        );
    }
}
