"""Offline tests; the real FastMCP subprocess check lives in smoke.py."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import satbraid_connector as connector


class ConnectorTests(unittest.TestCase):
    def test_config_is_ii_agent_stdio_shape_with_no_hosted_dependency(self):
        config = connector.mcp_config("/opt/satbraid-mcp", "/data/offers.json")
        server = config["mcpServers"]["satbraid"]
        self.assertEqual(server["args"], [])
        self.assertEqual(server["env"], {"SATBRAID_MCP_STORE": "/data/offers.json"})
        self.assertNotIn("url", server)
        self.assertEqual(connector.mcp_config(r"C:\Sat Braid\server.exe", r"C:\state\offers.json")
                         ["mcpServers"]["satbraid"]["command"], r"C:\Sat Braid\server.exe")
        for command, store in [("server", "/data/store"), ("/bin/server", "relative"), ("/bin/server\n", "/data/store")]:
            with self.assertRaises(ValueError):
                connector.mcp_config(command, store)

    def test_artifact_integrity_detects_substitution_without_economic_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "output"
            artifact.write_bytes(b"a\nb\n")
            expected = hashlib.sha256(artifact.read_bytes()).hexdigest()
            report = connector.artifact_report("11" * 32, expected, artifact)
            self.assertTrue(report["matches"])
            self.assertFalse(report["settlement_authority"])
            artifact.write_bytes(b"a\nc\n")
            self.assertFalse(connector.artifact_report("11" * 32, expected, artifact)["matches"])
            with patch.object(connector, "MAX_ARTIFACT_BYTES", 2):
                with self.assertRaises(ValueError):
                    connector.artifact_report("11" * 32, expected, artifact)
            with self.assertRaises(ValueError):
                connector.artifact_report("INVALID", expected, artifact)

    def test_example_hashes_are_real_bytes_not_placeholder_claims(self):
        profile = json.loads((Path(__file__).parent / "examples/service.json").read_text())
        self.assertEqual(profile["datasets"][0]["sha256"], hashlib.sha256(b"a\r\nb\r\n").hexdigest())
        self.assertEqual(profile["delivery"]["sha256"], hashlib.sha256(b"a\nb\n").hexdigest())


if __name__ == "__main__":
    unittest.main()
