# A Lightning payment on a test network

Linux only. Regtest is a private Bitcoin network on your machine; its coins are worthless.

**1. Start the payment host without a node.** It validates everything and pays nothing.

```bash
examples/05-regtest-payment/start.sh
```

This writes a configuration with small limits to a new folder, checks it and starts `satbraidd` until
you press Ctrl+C. It also prints the two variables that connect `satbraid-mcp` to it.

**2. Pay for real, with two Core Lightning nodes.**
[docs/testing/REGTEST_CLN.md](../../docs/testing/REGTEST_CLN.md) covers the nodes, a channel, a contract,
the payment, and what happens when the receiver is offline. `docker compose -f deploy/lab/compose.yml`
has a ready-made pair of nodes; see [deploy/lab](../../deploy/lab/README.md).

What to look for: a second payment of the same milestone is refused, and an unclear result stays
`uncertain` even after a restart.
