#!/usr/bin/env python3
"""Two agents trade messages through the client, over a relay on this machine.

Usage: test_python.py <satbraid-mcp> <satbraid-relay>
The framework checks run only where those packages are installed.
"""

import asyncio
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from satbraid_client import SatBraid, SatBraidError
from satbraid_settings import connection

PORT = 7562
LOCAL = ("--profile", "local-only", "--relays", f"ws://127.0.0.1:{PORT}")


def refused(action, *arguments, kind=SatBraidError, **fields):
    try:
        action(*arguments, **fields)
    except kind:
        return
    raise AssertionError("was not refused")


def wait_for(receive, word):
    for _ in range(25):
        text = receive()
        if word in text:
            return re.search(word + r" ([0-9a-f]{64})", text)
        time.sleep(0.2)
    raise AssertionError(f"never received {word}")


def check_client(mcp, folder):
    agents = []
    try:
        for name in ("seller", "buyer"):
            entry = connection(mcp, *LOCAL, "--dir", str(folder / name))
            agents.append(SatBraid(entry["command"], env=entry["env"], timeout=30))
        seller, buyer = agents
        me = seller.status()["nostr"]["npub"]
        assert me.startswith("npub1") and me != buyer.status()["nostr"]["npub"]
        offer = re.search(r"[0-9a-f]{64}", seller.publish("translate a page", 90, 24)).group(0)
        time.sleep(1.1)  # a relay keeps the newer of two listings, counted in seconds
        assert "Accepted by 1 of 1" in seller.publish("translate a page", 90, 48)
        seller.publish("an old coin", 50, 24, ["in-person", "example.org/gold-handover"])
        assert "old coin" in buyer.search(settlement="in-person")
        assert "translate" not in buyer.search(settlement="in-person")
        refused(seller.publish, "x", 1, settlement=["escrow"])
        refused(seller.publish, "x", 1, terms={"redeliveries": 1})
        seller.publish("proofread", 5, 24, terms={"complain_within_hours": 72, "redeliveries": 2,
                                                  "fault": "typing errors left"})
        assert "redeliver 2, fault: typing errors left" in buyer.search("proofread")
        found = buyer.search("translate")
        assert offer in found and "price=90000msat" in found and "expires_unix=" in found
        buyer.quote(me, offer, 60)
        quote = wait_for(seller.messages, "quote").group(1)
        seller.counter(buyer.status()["nostr"]["npub"], quote, 75.5)
        counter = wait_for(buyer.messages, "counter").group(1)
        buyer.accept(me, counter)
        wait_for(seller.messages, "accept")
        seller.withdraw(offer)
        assert offer not in buyer.offers()
        refused(buyer.quote, me + "x", offer, 60)
        refused(buyer.call, "pay_invoice")
        for price in (0.0001, -1, True):
            refused(seller.publish, "x", price, kind=ValueError)
    finally:
        for agent in agents:
            agent.close()
    refused(SatBraid, "satbraid-mcp-that-does-not-exist")
    refused(SatBraid, mcp, key_file=folder / "missing" / "key")


async def check_langchain(mcp):
    from langchain_agent import load_tools
    tools = {tool.name: tool for tool in await load_tools(mcp, *LOCAL)}
    assert "npub1" in str(await tools["agent_status"].ainvoke({}))


async def check_openai_agents(mcp):
    from openai_agents_agent import server
    async with server(mcp, *LOCAL) as satbraid:
        assert "publish_offer" in [tool.name for tool in await satbraid.list_tools()]
        assert "npub1" in (await satbraid.call_tool("agent_status", {})).content[0].text


def main():
    mcp, relay = (str(Path(program).resolve()) for program in sys.argv[1:3])
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        os.environ["HOME"] = os.environ["USERPROFILE"] = str(folder)
        env = dict(os.environ, SATBRAID_RELAY_PROFILE="dev", SATBRAID_RELAY_BIND=f"127.0.0.1:{PORT}")
        with open(folder / "relay.log", "w") as log:
            process = subprocess.Popen([relay], env=env, stderr=log)
            try:
                for _ in range(50):
                    if "listening on" in (folder / "relay.log").read_text():
                        break
                    time.sleep(0.1)
                check_client(mcp, folder)
                print("client: ok")
                for package, check in (("langchain_mcp_adapters", check_langchain),
                                       ("agents", check_openai_agents)):
                    if importlib.util.find_spec(package):
                        asyncio.run(check(mcp))
                        print(f"{package}: ok")
                    else:
                        print(f"{package}: not installed, skipped")
            finally:
                process.terminate()
                process.wait(timeout=10)


if __name__ == "__main__":
    main()
