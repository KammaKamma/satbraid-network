"""II-Agent MCP configuration and local artifact-integrity reports. No payment authority."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

UPSTREAM_REVISION = "28563d6b738ac24df2c52048bd950afd7db4f4b7"
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
HEX_32 = re.compile(r"[0-9a-f]{64}\Z")


def mcp_config(command: str, store: str) -> dict:
    """Return II-Agent's MCPServersConfig shape; paths refer to its execution sandbox.

    No shell, relative executable resolution, secrets, default relay or hosted endpoint.
    The operator mounts/installs the executable and store in that sandbox.
    """
    for value in (command, store):
        # Permit a Linux sandbox path when this generator runs on Windows, and vice versa.
        if not (value.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", value)):
            raise ValueError("executable and store paths must be absolute in the II-Agent sandbox")
        if any(ord(char) < 32 for char in value):
            raise ValueError("paths cannot contain control characters")
    return {
        "mcpServers": {
            "satbraid": {
                "command": command,
                "args": [],
                "env": {"SATBRAID_MCP_STORE": store},
            }
        }
    }


def artifact_report(offer_id: str, expected_sha256: str, path: Path) -> dict:
    """Compare bounded file bytes with a previously selected offer's output digest.

    This is a local integrity observation, not a signed receipt or economic proof. Caller must
    obtain offer_id and expected_sha256 together from the selected offer; neither is trusted
    merely because it was passed here. No execution or dereferencing of artifact content.
    """
    if not HEX_32.fullmatch(offer_id) or not HEX_32.fullmatch(expected_sha256):
        raise ValueError("offer identifier and expected digest must be 64 lowercase hex characters")
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as source:
        while chunk := source.read(65536):
            total += len(chunk)
            if total > MAX_ARTIFACT_BYTES:
                raise ValueError("artifact exceeds the 16 MiB local verification limit")
            digest.update(chunk)
    observed = digest.hexdigest()
    return {
        "schema": "satbraid/artifact-integrity/v1",
        "offer_id_hex": offer_id,
        "expected_sha256": expected_sha256,
        "observed_sha256": observed,
        "size_bytes": total,
        "matches": observed == expected_sha256,
        "settlement_authority": False,
        "meaning": "Exact-byte integrity only; no semantic, provenance, license or quality proof",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    configure = commands.add_parser("config", help="Generate II-Agent Custom MCP configuration")
    configure.add_argument("--command", required=True)
    configure.add_argument("--store", required=True)
    verify = commands.add_parser("verify", help="Compare delivered bytes with a selected offer digest")
    verify.add_argument("--offer-id", required=True)
    verify.add_argument("--sha256", required=True)
    verify.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "config":
            result = mcp_config(args.command, args.store)
        else:
            result = artifact_report(args.offer_id, args.sha256, args.path)
        print(json.dumps(result, indent=2))
        if result.get("matches") is False:
            raise SystemExit(1)
    except (ValueError, OSError) as error:
        parser.exit(2, f"satbraid: {error}\n")


if __name__ == "__main__":
    main()
