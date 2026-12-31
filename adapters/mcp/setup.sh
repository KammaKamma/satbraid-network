#!/usr/bin/env bash
# Builds the release binary and writes a working repo-root .mcp.json with this machine's actual
# absolute paths, so connecting a real MCP client (Claude Code, Codex, ...) needs no manual
# editing. Safe to re-run any time — it only ever touches .mcp.json and the build output. See
# README.md for what to do after running this: restart your MCP client in this project and
# approve the "satbraid-market" server.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/../.." && pwd)"

echo "Building satbraid-mcp (release)..."
(cd "$script_dir" && cargo build --release --quiet)

binary="$script_dir/target/release/satbraid-mcp"
if [ ! -f "$binary" ]; then
    # Windows target names the binary with a .exe suffix.
    binary="$script_dir/target/release/satbraid-mcp.exe"
fi
if [ ! -f "$binary" ]; then
    echo "error: build succeeded but the binary was not found at the expected path" >&2
    exit 1
fi

store="$script_dir/satbraid-market.dev.json"
mcp_json="$repo_root/.mcp.json"

# On Windows this script runs under Git Bash / MSYS, whose /c/... paths mean nothing to a
# process the MCP client spawns directly via the Windows API. Convert to C:/... (cygpath -m:
# forward slashes, no JSON-escaping needed) when cygpath exists; other platforms already have a
# path a native spawn understands, so leave it alone.
to_native_path() {
    if command -v cygpath >/dev/null 2>&1; then
        cygpath -m -- "$1"
    else
        printf '%s' "$1"
    fi
}
binary="$(to_native_path "$binary")"
store="$(to_native_path "$store")"

cat > "$mcp_json" <<EOF
{
  "mcpServers": {
    "satbraid-market": {
      "command": "$binary",
      "env": {
        "SATBRAID_MCP_STORE": "$store"
      }
    }
  }
}
EOF

echo "Wrote $mcp_json"
echo
echo "Next: restart your MCP client in $repo_root and approve the \"satbraid-market\" server"
echo "when asked. Tools appear as mcp__satbraid-market__list_offers, ..._search_offers,"
echo "..._publish_offer, ..._withdraw_offer."
echo
echo "For two clients to share offers (the demo scenario): any client that reads this repo's"
echo ".mcp.json (Claude Code does) shares this store automatically -- just run each in this"
echo "project. A client with its own config format (check its docs) instead needs the same"
echo "command path and SATBRAID_MCP_STORE=$store copied into its own config by hand."
