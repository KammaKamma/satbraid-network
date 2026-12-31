#!/usr/bin/env bash
# Builds the release binary and adds a "satbraid-desktop" entry to the repo-root .mcp.json with
# this machine's actual absolute path, so connecting a real MCP client (Claude Code, Codex, ...)
# needs no manual editing. Unlike adapters/mcp/setup.sh, this MERGES into any existing .mcp.json
# (e.g. one already carrying "satbraid-market") rather than overwriting it -- this repo can and
# does run more than one MCP server at once. Safe to re-run any time.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/../.." && pwd)"

echo "Building satbraid-desktop-mcp (release)..."
(cd "$script_dir" && cargo build --release --quiet --bin satbraid-desktop-mcp)

binary="$script_dir/target/release/satbraid-desktop-mcp"
if [ ! -f "$binary" ]; then
    # Windows target names the binary with a .exe suffix.
    binary="$script_dir/target/release/satbraid-desktop-mcp.exe"
fi
if [ ! -f "$binary" ]; then
    echo "error: build succeeded but the binary was not found at the expected path" >&2
    exit 1
fi

mcp_json="$repo_root/.mcp.json"

# On Windows this script runs under Git Bash / MSYS, whose /c/... paths mean nothing to a process
# the MCP client spawns directly via the Windows API. Convert to C:/... (cygpath -m: forward
# slashes, no JSON-escaping needed) when cygpath exists; other platforms already have a path a
# native spawn understands, so leave it alone. Same discipline as adapters/mcp/setup.sh.
to_native_path() {
    if command -v cygpath >/dev/null 2>&1; then
        cygpath -m -- "$1"
    else
        printf '%s' "$1"
    fi
}
binary="$(to_native_path "$binary")"

python_bin=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" --version >/dev/null 2>&1; then
        python_bin="$candidate"
        break
    fi
done
if [ -z "$python_bin" ]; then
    # Windows ships a "python3"/"python" shim under WindowsApps that exists on PATH but fails
    # (opens the Store) unless a real interpreter is installed and its App Execution Alias is
    # off -- `command -v` alone can't tell the shim apart from a real interpreter, hence the
    # `--version` probe above.
    echo "error: no working python3/python interpreter found on PATH -- it's needed to merge" >&2
    echo "       .mcp.json without clobbering other servers already configured there." >&2
    exit 1
fi

"$python_bin" - "$mcp_json" "$binary" <<'PYEOF'
import json
import sys

mcp_json_path, binary_path = sys.argv[1], sys.argv[2]

try:
    with open(mcp_json_path, "r", encoding="utf-8") as f:
        config = json.load(f)
except FileNotFoundError:
    config = {}
except json.JSONDecodeError as e:
    print(f"error: {mcp_json_path} exists but is not valid JSON: {e}", file=sys.stderr)
    sys.exit(1)

config.setdefault("mcpServers", {})
config["mcpServers"]["satbraid-desktop"] = {"command": binary_path}

with open(mcp_json_path, "w", encoding="utf-8") as f:
    json.dump(config, f, indent=2)
    f.write("\n")

print(f"Wrote {mcp_json_path} (merged, other servers preserved)")
PYEOF

echo
echo "Next: restart your MCP client in $repo_root and approve the \"satbraid-desktop\" server"
echo "when asked. Tools appear as mcp__satbraid-desktop__grant_capability,"
echo "..._list_pending_approvals, ..._approve_capability, ..._deny_capability, ..._spawn_process,"
echo "..._spawn_docker_container, ..._kill_all_sandboxes."
echo
echo "This server holds no persisted state across restarts (Daemon is in-memory, same as the"
echo "IPC transport it mirrors) -- every lease granted through it is gone once the MCP client"
echo "restarts the subprocess."
