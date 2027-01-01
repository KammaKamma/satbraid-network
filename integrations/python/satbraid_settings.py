"""How a framework starts satbraid-mcp: the entry printed by `satbraid-mcp setup print`."""

import json
import subprocess


def connection(program="satbraid-mcp", *options):
    """Creates a key on the first call and keeps it afterwards. `options` are those of
    `satbraid-mcp setup`, for example "--profile", "local-only"."""
    printed = subprocess.run([program, "setup", "print", *options], check=True, text=True,
                             stdout=subprocess.PIPE).stdout
    return json.loads(printed)["mcpServers"]["satbraid-market"]
