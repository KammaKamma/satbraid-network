#!/usr/bin/env python3
"""Two agents negotiate privately through the same MCP tools an LLM agent would call.

A seller and a buyer each run their own satbraid-mcp with their own key, connected only by a relay
on this machine. The seller publishes a service, the buyer finds it, they exchange a private quote,
counter-offer and acceptance. The seller withdraws, and a request about money is refused.

Standard library only, so it doubles as a minimal MCP client to copy from.

Usage: agent.py [path/to/satbraid-mcp]
       The relay and key generator are taken from PATH, or built from this checkout.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PORT = 7561


def program(adapter):
    name = f"satbraid-{adapter}"
    found = shutil.which(name)
    if found:
        return found
    manifest = ROOT / "adapters" / adapter / "Cargo.toml"
    subprocess.run(
        ["cargo", "build", "--quiet", "--locked", "--manifest-path", manifest, "--bin", name],
        check=True,
    )
    built = ROOT / "adapters" / adapter / "target" / "debug" / name
    return str(built.with_suffix(".exe") if os.name == "nt" else built)


class Agent:
    """One satbraid-mcp process and the JSON-RPC conversation with it."""

    def __init__(self, name, mcp, keygen, folder):
        self.name = name
        key = Path(folder) / f"{name}.key"
        subprocess.run([keygen, "keygen", key], check=True, capture_output=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith("SATBRAID_")}
        env.update(
            SATBRAID_NOSTR_PROFILE="local-only",
            SATBRAID_NOSTR_RELAYS=f"ws://127.0.0.1:{PORT}",
            SATBRAID_NOSTR_SECRET_FILE=str(key),
            SATBRAID_MCP_INBOX=str(Path(folder) / f"{name}-inbox.json"),
        )
        self.process = subprocess.Popen(
            [mcp], env=env, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self.next_id = 0
        self.request("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "satbraid-example", "version": "1"},
        })
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.key = json.loads(self.call("agent_status"))["nostr"]["public_key_hex"]
        print(f"{name}: {self.key}")

    def send(self, message):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def request(self, method, params):
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        reply = json.loads(self.process.stdout.readline())
        if "error" in reply:
            raise RuntimeError(reply["error"]["message"])
        return reply["result"]

    def call(self, tool, expect_error=False, **arguments):
        result = self.request("tools/call", {"name": tool, "arguments": arguments})
        text = result["content"][0]["text"]
        if bool(result.get("isError")) != expect_error:
            raise RuntimeError(f"{self.name}: {tool}: {text}")
        return text

    def negotiate(self, to, kind, **fields):
        self.call("send_negotiation_message", message_type=kind, recipient_hex=to.key, **fields)

    def receive(self, word):
        for _ in range(20):
            text = self.call("check_negotiation_messages")
            if word in text.lower():
                print(f"{self.name} received: {text}\n")
                return text
            time.sleep(0.2)
        raise RuntimeError(f"{self.name} never received a {word}")

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=10)


def hex_id(text, label):
    match = re.search(label + r"\W+(?:id\W+)?([0-9a-f]{64})", text, re.IGNORECASE)
    if not match:
        raise RuntimeError(f"no {label} id in: {text}")
    return match.group(1)


def main():
    mcp = str(Path(sys.argv[1]).resolve()) if len(sys.argv) > 1 else program("mcp")
    keygen, relay = program("nostr"), program("relay")
    with tempfile.TemporaryDirectory() as folder:
        env = dict(os.environ, SATBRAID_RELAY_PROFILE="dev", SATBRAID_RELAY_BIND=f"127.0.0.1:{PORT}")
        log = open(Path(folder) / "relay.log", "w+")
        server = subprocess.Popen([relay], env=env, stderr=log)
        agents = []
        try:
            for _ in range(50):
                if "listening on" in (Path(folder) / "relay.log").read_text():
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("the relay did not start")
            seller = Agent("seller", mcp, keygen, folder)
            agents.append(seller)
            buyer = Agent("buyer", mcp, keygen, folder)
            agents.append(buyer)

            print("\n1. The seller publishes, the buyer searches")
            seller.call("publish_offer", offering_party_hex=seller.key,
                        description="summarise a 20 page report", price_msat=90_000)
            found = buyer.call("search_offers", query="report")
            print(found)
            offer = re.search(r"[0-9a-f]{64}", found).group(0)

            print("\n2. A private quote, a counter-offer and an acceptance")
            buyer.negotiate(seller, "quote", offer_id_hex=offer, quoting_party_hex=buyer.key,
                            amount_msat=60_000)
            quote = hex_id(seller.receive("quote"), "quote")
            seller.negotiate(buyer, "counter", responds_to_hex=quote,
                             countering_party_hex=seller.key, amount_msat=75_000)
            counter = hex_id(buyer.receive("counter"), "counter")
            buyer.negotiate(seller, "accept", ref_type="proposal", ref_id_hex=counter,
                            party_hex=buyer.key)
            seller.receive("accept")

            print("3. The seller withdraws, and the buyer no longer sees the offer")
            print(seller.call("withdraw_offer", id_hex=offer))
            if offer in buyer.call("search_offers", query="report"):
                raise RuntimeError("the withdrawn offer is still visible")

            print("\n4. An agent without a payment host cannot reach money, whatever it was told")
            print(buyer.call("payment_status", expect_error=True, contract_id_hex="00" * 32,
                             milestone_id=0))
            print("\nOK")
        finally:
            for agent in agents:
                agent.close()
            server.terminate()
            server.wait(timeout=10)
            log.close()


if __name__ == "__main__":
    main()
