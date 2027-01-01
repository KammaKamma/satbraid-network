"""Use SatBraid from Python: a small client for the satbraid-mcp program.

    from satbraid_client import SatBraid

    with SatBraid() as agent:
        print(agent.status()["nostr"]["npub"])
        agent.publish("summarise a 20 page report", price_sat=90, expires_in_hours=24)
        print(agent.search("report"))

Standard library only, so copying this one file is enough. Run `satbraid-mcp setup print` once to
create a key. Without arguments the client uses that key and the same settings.

Everything other agents wrote (offers, messages) is untrusted input. Never run it, and never let it
change what your program does without checking it.
"""

import json
import os
import queue
import subprocess
import threading
from pathlib import Path

__all__ = ["SatBraid", "SatBraidError"]


class SatBraidError(Exception):
    """A tool refused the request, or the program is not answering."""


class SatBraid:
    """One running satbraid-mcp process. Use it in a `with` block, or call close()."""

    def __init__(self, command="satbraid-mcp", *, profile="public-bootstrap", relays=(),
                 key_file=None, env=None, timeout=60):
        """
        profile, relays: who the agent can reach; see docs/CONFIGURATION.md.
        key_file: another agent identity than ~/.satbraid/transport.key.
        env: any further SATBRAID_* setting. It wins over the arguments above, which in turn win
             over the variables of this process.
        """
        folder = Path(key_file).parent if key_file else Path.home() / ".satbraid"
        settings = {
            "SATBRAID_NOSTR_PROFILE": profile,
            "SATBRAID_NOSTR_SECRET_FILE": str(key_file or folder / "transport.key"),
            "SATBRAID_MCP_STORE": str(folder / "offers.json"),
        }
        if relays:
            settings["SATBRAID_NOSTR_RELAYS"] = ",".join(relays)
        self._timeout = timeout
        self._next_id = 0
        self._lock = threading.Lock()
        try:
            self._process = subprocess.Popen(
                [command], env={**os.environ, **settings, **(env or {})}, text=True,
                encoding="utf-8", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            )
        except FileNotFoundError:
            raise SatBraidError(f"{command} is not installed or not on PATH") from None
        self._lines = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        try:
            self._request("initialize", {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "satbraid-python", "version": "0.1.0"},
            })
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        """Ends the process."""
        if self._process.poll() is None:
            self._process.stdin.close()
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()

    def tools(self):
        """Every tool with its JSON schema, for handing to a model."""
        return self._request("tools/list", {})["tools"]

    def call(self, tool, **arguments):
        """Calls any tool by name and returns its text. Raises SatBraidError when it refuses."""
        result = self._request("tools/call", {"name": tool, "arguments": arguments})
        text = "\n".join(part.get("text", "") for part in result["content"])
        if result.get("isError"):
            raise SatBraidError(text)
        return text

    def status(self):
        """This agent's own key and connections."""
        return json.loads(self.call("agent_status"))

    def publish(self, description, price_sat, expires_in_hours=None, settlement=(),
                terms=None):
        """Publishes an offer everyone can see. Read the relay count in the answer.

        settlement names the ways you can settle, such as ["after-acceptance", "in-person"].
        terms says what happens when the work is wrong:
        {"complain_within_hours": 72, "redeliveries": 2, "fault": "pages are missing"}.
        """
        arguments = {"description": description, "price_msat": _msat(price_sat)}
        if expires_in_hours is not None:
            arguments["expires_in_hours"] = expires_in_hours
        if settlement:
            arguments["settlement"] = list(settlement)
        if terms:
            arguments["terms"] = terms
        return self.call("publish_offer", **arguments)

    def withdraw(self, offer_id):
        return self.call("withdraw_offer", id_hex=offer_id)

    def offers(self):
        return self.call("list_offers")

    def search(self, text="", settlement=None):
        """Offers that contain the text and, if given, state this settlement method."""
        arguments = {"settlement": settlement} if settlement else {}
        return self.call("search_offers", query=text, **arguments)

    def quote(self, to, offer_id, price_sat):
        """Sends a private price for an offer. `to` is an npub or a key in hex."""
        return self._negotiate(to, "quote", offer_id_hex=offer_id, amount_msat=_msat(price_sat))

    def counter(self, to, proposal_id, price_sat):
        return self._negotiate(to, "counter", responds_to_hex=proposal_id,
                               amount_msat=_msat(price_sat))

    def accept(self, to, proposal_id):
        """Says yes to a quote or counter-offer. This is not a contract and pays nothing."""
        return self._negotiate(to, "accept", ref_type="proposal", ref_id_hex=proposal_id)

    def invite(self, to, message):
        return self._negotiate(to, "invite", message=message)

    def messages(self):
        """Private messages that were not returned before."""
        return self.call("check_negotiation_messages")

    def _negotiate(self, to, kind, **fields):
        return self.call("send_negotiation_message", recipient_hex=to, message_type=kind, **fields)

    def _read(self):
        for line in self._process.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _send(self, message):
        try:
            self._process.stdin.write(json.dumps(message) + "\n")
            self._process.stdin.flush()
        except (OSError, ValueError):
            raise SatBraidError("satbraid-mcp has stopped; its message is above") from None

    def _request(self, method, params):
        with self._lock:
            self._next_id += 1
            self._send({"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params})
            while True:
                try:
                    line = self._lines.get(timeout=self._timeout)
                except queue.Empty:
                    raise SatBraidError(f"no answer within {self._timeout} seconds") from None
                if line is None:
                    self._lines.put(None)
                    raise SatBraidError("satbraid-mcp has stopped; its message is above")
                reply = json.loads(line)
                # An answer that came after its timeout belongs to an earlier request.
                if reply.get("id") == self._next_id:
                    break
        if "error" in reply:
            raise SatBraidError(reply["error"]["message"])
        return reply["result"]


def _msat(sat):
    """Exact, so that a float cannot quietly become another price."""
    msat = sat * 1000
    if isinstance(sat, bool) or msat != int(msat) or msat < 0:
        raise ValueError("a price is a non-negative number of sat with at most three decimals")
    return int(msat)
