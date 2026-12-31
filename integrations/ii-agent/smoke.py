"""Exercise II-Agent's actual FastMCP transport against a real SatBraid subprocess.

No LLM, credentials, hosted II service, Bitcoin node or payment is involved. This tests the
integration seam, not a full deployed II-Agent UI or an economic settlement workflow.
"""

import argparse
import asyncio
import json
from pathlib import Path
import tempfile

from fastmcp import Client
from fastmcp.mcp_config import MCPConfig
from fastmcp.exceptions import ToolError

from satbraid_connector import artifact_report, mcp_config


async def smoke(command: str) -> None:
    with tempfile.TemporaryDirectory(prefix="satbraid-ii-") as directory:
        store = str(Path(directory) / "offers.json")
        config = mcp_config(str(Path(command).resolve(strict=True)), store)
        MCPConfig.model_validate(config)  # same StdioMCPServer model as II-Agent settings
        profile = json.loads((Path(__file__).parent / "examples/service.json").read_text())
        async with Client(config) as client:
            tools = await client.list_tools()
            assert "publish_service_offer" in {tool.name for tool in tools}
            assert "search_service_offers" in {tool.name for tool in tools}
            await client.call_tool("publish_service_offer", {
                "offering_party_hex": "11" * 32, "price_msat": 1500, "profile": profile,
            })
            result = await client.call_tool("search_service_offers", {"kind": "data_processing"})
            offers = json.loads(result.content[0].text)["offers"]
            assert len(offers) == 1 and offers[0]["profile"] == profile
            offer_id = offers[0]["offer_id_hex"]
            assert offers[0]["verified"] is False
            try:
                await client.call_tool("search_service_offers", {"limit": 0})
            except ToolError:
                pass
            else:
                raise AssertionError("tool refusal must reach II-Agent as ToolError")
        # New process, same store: no dependency on an in-process test index.
        async with Client(config) as client:
            result = await client.call_tool("search_service_offers", {})
            assert json.loads(result.content[0].text)["offers"][0]["offer_id_hex"] == offer_id
            output = Path(directory) / "output.txt"
            output.write_bytes(b"a\r\nb\r\n".replace(b"\r\n", b"\n"))
            report = artifact_report(offer_id, profile["delivery"]["sha256"], output)
            assert report["matches"] and not report["settlement_authority"]
            # A funder-published goal travels the same transport, on its own surface: it must
            # not appear in the offer listing, because nobody can buy it.
            goal = {
                "schema": "satbraid/funding-goal/v1",
                "author_hex": "22" * 32,
                "title": "Publish an evaluation corpus",
                "statement": "Run the pinned model over the dataset and publish the outputs.",
                "acceptance": "The outputs, the run script, and the exact model digest used.",
                "target_msat": 250000,
                "expires_at": 1800000000,
            }
            published = await client.call_tool("publish_funding_goal", {"goal": goal})
            criterion = json.loads(published.content[0].text)["criterion_hex"]
            found = await client.call_tool("search_funding_goals", {"query": "corpus"})
            goals = json.loads(found.content[0].text)["goals"]
            assert [entry["criterion_hex"] for entry in goals] == [criterion]
            listed = await client.call_tool("list_offers", {})
            assert "funding-goal" not in listed.content[0].text
            await client.call_tool("withdraw_offer", {"id_hex": offer_id})
            result = await client.call_tool("search_service_offers", {})
            assert json.loads(result.content[0].text)["offers"] == []
    print("II-Agent/FastMCP transport: publish, discover, reject, restart, integrity, goals, withdraw PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--command", required=True)
    asyncio.run(smoke(parser.parse_args().command))
