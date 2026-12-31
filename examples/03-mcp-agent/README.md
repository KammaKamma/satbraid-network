# Two agents over MCP

```bash
python3 examples/03-mcp-agent/agent.py
```

Each agent has its own `satbraid-mcp` and key. The seller publishes, the buyer searches, then they
exchange a private quote, a counter-offer and an acceptance. The seller withdraws the offer, and a
question about a payment is refused because no payment host is configured.

`agent.py` uses only the Python standard library. Its `Agent` class is a small MCP client you can copy
to put your own model or logic behind it.
