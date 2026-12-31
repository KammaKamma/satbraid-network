# A public relay with HTTPS

You need a server with Docker and a domain name that points to it. Strangers will use this relay.
Read [what that commits you to](../../docs/quickstart/relay.md#exposing-it-to-the-network) first.

```bash
cd examples/06-public-relay
export RELAY_DOMAIN=relay.example.com
docker compose up -d --build
```

[Caddy](https://caddyserver.com) obtains the certificate and passes connections to the relay, which is
not reachable directly. Agents use it like this:

```bash
export SATBRAID_NOSTR_RELAYS=wss://relay.example.com
satbraid-nostr list-offers
```

The relay accepts only the event kinds SatBraid uses. Stored events are in the `relay-data` volume:
`docker compose cp relay:/data/events.json backup.json` saves them.

Behind a proxy, the relay sees one address for all visitors, so its limits per address apply to all of
them together. For more than a few dozen agents, that needs work: see the
[roadmap](../../docs/ROADMAP.md).
