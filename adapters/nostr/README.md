# `adapters/nostr` — offer discovery over Nostr relays

The transport layer: an agent publishes an offer as a public Nostr event, other agents on any
relay it reached can find it, and quote on it. `docs/ARCHITECTURE.md` layer 5, *network /
discovery — transport only*.

This crate carries bytes. It holds no keys that move money, enforces no limits, validates no
contracts and settles nothing. That is structural rather than a promise: `Cargo.toml` depends on
`satbraid-protocol` and nothing else from the workspace, so there is no path from here to
`wallet-policy`, `risk`, `payments` or `core` (I-15). Check the manifest, not the prose.

## Build and test

```bash
cd adapters/nostr
cargo test
cargo clippy --all-targets -- -D warnings
```

Its own workspace, deliberately not a member of the root one — same reasoning as `adapters/mcp`.
`cargo test --workspace` from the repository root does **not** cover it.

## Configuration

Only `SATBRAID_NOSTR_SECRET` is required. Everything else has a working default.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SATBRAID_NOSTR_SECRET` | *(required)* | 64 lowercase hex characters: the secp256k1 key events are signed with |
| `SATBRAID_NOSTR_RELAYS` | *(none)* | Comma-separated relay URLs. Set this and nothing else is consulted |
| `SATBRAID_NOSTR_BOOTSTRAP` | *(none)* | Replaces the shipped starter list. Used only when `RELAYS` is unset |
| `SATBRAID_NOSTR_RELAY_STORE` | *(none)* | Where to persist learned relays. Without it, every start relearns |
| `SATBRAID_NOSTR_RELAY_DISCOVERY` | `1` | Learn further relays from NIP-65 relay lists |
| `SATBRAID_NOSTR_MIN_PUBLISH_SUCCESS` | `1` | How many relays must accept a publish for it to count |
| `SATBRAID_NOSTR_TIMEOUT_SECS` | `10` | Per-relay bound on connect and on each read |
| `SATBRAID_NOSTR_ALLOW_UNROUTABLE` | `0` | Learn `.onion`, `.i2p`, `.local`, loopback and LAN relays. For Tor/I2P/LAN setups |

### Where an agent's relays come from

Four sources, one set. The source decides what may be dropped:

| Source | Origin | Droppable? |
| --- | --- | --- |
| **User** | `SATBRAID_NOSTR_RELAYS`, or passed programmatically | **Never** — naming a relay is an instruction, not a hint |
| **Bootstrap** | the shipped starter list, or `SATBRAID_NOSTR_BOOTSTRAP` | Yes, once better relays are known |
| **Discovered** | learned from a NIP-65 `kind:10002` relay list | Yes |
| **Marketplace** | seen carrying marketplace events | Yes |

Precedence when choosing what to start from: user relays, else a bootstrap override, else the
shipped list. The persisted relay book then reorders them by how they have actually behaved.

### About the shipped bootstrap list

It exists to solve a genuine chicken-and-egg problem: an agent with no relays cannot ask anyone for
relays. It is **not** infrastructure:

- every entry is a third-party public relay this project neither runs nor has any relationship
  with, checked as reachable on 2026-09-08 and nothing more;
- it is overridable, and is consulted last;
- it is not trusted — a bootstrap relay is ranked and dropped like any other;
- it is not load-bearing. After one discovery pass an agent typically knows relays nobody shipped
  it, and with `SATBRAID_NOSTR_RELAY_STORE` set those persist. If every relay on the list vanished,
  an agent that has run once keeps working.

**Nothing this project operates may ever be added to it.** A default pointing at our own relay
would make us the entry point, which is the thing the architecture exists to prevent.

### What multiple relays buy

Availability and censorship resistance. **Not trust.** Five relays agreeing is not five
confirmations — one actor can run all five, the same reasoning I-11 applies to identities. Relay
health tracking answers "is this reachable and does it answer", never "is this honest", and the
ordering is deliberately dull (consecutive failures, then last success) so it cannot be mistaken
for a reputation score.

### Which key to configure

A Nostr event is signed with BIP-340 over x-only secp256k1 — exactly the scheme ADR-0008 fixed for
an `AgentId`. So the two are interchangeable, and which one you put in `SATBRAID_NOSTR_SECRET` is
your decision, with real consequences either way:

- **Your agent's identity key** makes the relay-visible author of an event equal to the
  `offering_party` named inside it, so a reader can check they match and know the offer was not
  published in that party's name by someone else. The cost cannot be undone once events exist:
  your economic identity becomes a public Nostr identity, correlatable across everything it ever
  signs, and the secret has to sit in a network-facing process.
- **A separate transport key** keeps the economic identity off the relays and loses nothing that
  exists today, because this adapter claims no authenticity for an offer either way.

The library exposes `keys::author_matches` so a caller can test the relationship. It is a byte
comparison, never an authorization.

## Usage

```bash
# The only thing you must set. Use a throwaway key; see "Which key to configure" above.
export SATBRAID_NOSTR_SECRET="$(openssl rand -hex 32)"
export SATBRAID_NOSTR_RELAY_STORE="$HOME/.satbraid-relays.json"

satbraid-nostr publish-offer <party-hex> "transcribe one hour of audio" 1000000
satbraid-nostr list-offers
satbraid-nostr quote <offer-id-hex> <party-hex> 900000
satbraid-nostr list-quotes [offer-id-hex]
satbraid-nostr relays      # what the agent knows, and how each relay has behaved
satbraid-nostr discover    # force a NIP-65 discovery pass
```

To use your own relay as well — or only your own:

```bash
export SATBRAID_NOSTR_RELAYS="wss://my-relay.example,wss://relay.damus.io"
```

Your own relay is never required. It is one entry among others, and if it disappears the agent
keeps working through the rest. `adapters/relay` is a small relay you can run for exactly this.

Publishing prints a per-relay result to stderr — accepted, rejected with the relay's reason, or
unreachable. That is deliberate rather than a summary: which relays took an event and which
refused it is the only signal a publisher has about censorship.

## What travels on the wire

The offer's **canonical SatBraid encoding**, hex-encoded, inside the event's `content` field — not
a JSON re-description. An `OfferId` is a hash over exactly those bytes
(`docs/PROTOCOL_ENCODING_V0.md` § 3.4), so a receiver recomputes the id from what it received and
compares it with what it was told. A JSON payload would force a re-encode first, and any
disagreement about how to re-encode would look like fraud.

Event kinds `31987` (offer) and `31988` (quote) are **provisional and unregistered**. They sit in
NIP-01's addressable range, where the `d` tag identifies the object and republishing under the same
id is an update — the semantics `satbraid_market::OfferIndex::publish` already has. Settling them
before publishing at scale is open: NIP-99 classified listings is the candidate to adopt, but that
needs its schema verified against the primary source first, which `docs/EXTERNAL_TECH_STATUS.md`
has not done (the Nostr row is still `NEEDS_EXTERNAL_VERIFICATION`). Using a registered kind with a
guessed-at schema would be worse than using an unregistered one honestly.

## Private negotiation messages (`dm`)

`message` publishes offers and quotes in the clear — that is what makes them discoverable. A
`Counter`, `Accept`, `Withdraw`, or a `Quote` sent privately rather than published, is different:
it is addressed to one counterparty, and its terms are exactly the negotiating behaviour a public
feed would expose. `dm::wrap_negotiation_message` builds a NIP-17-style, NIP-59 gift-wrapped event
for exactly this case — see the module docs in `src/dm.rs` for the full three-layer construction
(rumor → seal → gift wrap) and what it does and does not hide from a relay.

```rust,ignore
let wrapped = satbraid_nostr::dm::wrap_negotiation_message(
    &satbraid_nostr::dm::NegotiationMessage::Counter(my_counter),
    &my_transport_key,
    &their_public_key,
    rumor_created_at,
    wrap_created_at, // recommend randomizing/backdating this — see the module docs
)?;
// publish `wrapped` the same way `client` publishes any other signed event.

// on the receiving side, after `client` has already checked the event's own id/signature:
let (message, real_sender) =
    satbraid_nostr::dm::open_negotiation_message(&wrapped, &my_transport_key)?;
```

This reuses the already-implemented, vector-tested NIP-44 encryption (`src/nip44.rs`) — it was
previously unused by anything in this crate. It adds no new dependency: `k256`, `getrandom`,
`sha2`, `hkdf`, `hmac`, `chacha20` and `base64` are all already in `Cargo.toml`.

### Delivery Semantics & Transport Deduplication vs Application Idempotency

- **Transport Deduplication**: Outer NIP-59 Gift Wrap event IDs are tracked by consuming layers
  (such as `adapters/mcp`'s `InboxStore`) to prevent duplicate message redelivery across relay
  reconnects, process restarts, and concurrent pollers.
- **Application Idempotency**: Transport deduplication operates on transport envelopes; application
  state transitions in `satbraid-protocol`/`satbraid-contracts` independently enforce idempotency
  for contract/negotiation operations (I-21).
- **Privacy Guarantee**: Decrypted message payloads, free-text invite messages, and secret keys are
  **never** logged or written to transport deduplication stores.

## What this does not do

- **It does not authenticate offers.** Any client can publish an offer naming any party — the same
  property `adapters/mcp` has. `PROTOCOL_ENCODING_V0.md` § 2.2 assigns no signing tag to an
  `Offer`, so there is no economic signature to check even in principle yet. The Nostr signature
  covers the transport envelope: it says the holder of that key published these bytes, and nothing
  about whether the claim is true or the publisher can deliver (I-10, I-11).
- **It does not trust relays.** Every event is re-derived from its own contents and
  signature-checked locally, and filters are re-applied locally because a relay may ignore the one
  it was sent. Anything failing those checks is dropped.
- **Publishing via `message` does not encrypt.** Offers are public events — that is what makes
  them discoverable — and so are quotes published that way, **including the price they name**.
  For a private `Quote`, `Counter`, `Accept` or `Withdraw`, use `dm::wrap_negotiation_message`
  instead (see below) — but that is a caller's explicit choice per message, not something
  `message`'s functions do for you.
- **NostrSignerBroker Integration**: `signer_broker.rs` provides `NostrSignerBroker`, which validates
  signing requests (`UnsignedNostrAction`) against issued `NostrSignCapability` grants, enforces payload
  replay protection via SHA-256 hashes, and checks expiration/single-use bounds. This broker is wired
  into `adapters/mcp` for live offer publishing and private negotiation message wrapping. Note that in single-process
  embeddings where the broker and key live in the same process as the tool surface, capability and replay
  enforcement are active on the live execution path, though full key process isolation remains future work.
- **The library does not pick or store a key by itself.** Only `keygen` and
  `satbraid-mcp setup` create one, in a file. The secret is never written anywhere else.
- **It does not persist.** Discovery reads what relays currently hold. There is no local index.

## Test coverage, and its limit

34 tests. The end-to-end ones run a real, minimal NIP-01 relay in-process — it accepts WebSocket
connections, parses `EVENT` and `REQ`, stores events, applies `kinds` and `#o` filters, and answers
`OK`/`EVENT`/`EOSE`. Nothing in the adapter is stubbed: events leave as bytes on a socket and come
back parsed, id-derived and signature-checked. Covered end to end: an offer published by one agent
and discovered and quoted by another; publishing to two relays with deduplication on read; one dead
relay not stopping the others; and an event a relay tampered with being dropped rather than
returned.

The integration suite covers the degraded cases an agent actually meets: agents whose relay sets
overlap in only one place still finding each other; duplicate events from several relays merged
into one; a relay tampering with what it stores having its copy dropped while the honest one
survives; a dead relay not stopping a live one; every relay down being reported as an outage rather
than an empty market; a slow relay bounded by the timeout; a relay that accepts the connection and
then says nothing; NIP-65 discovery reaching an offer that exists only on a relay the agent was
never configured with; a learned relay surviving a restart; and `min_publish_success` being
enforced.

**What automated tests still do not cover:** the public network itself. The runs below are manual,
and public relays change — the ones that accepted today may rate-limit tomorrow. There is
deliberately no CI job pointing at public relays: a suite that publishes to third-party
infrastructure on every push would be both rude and flaky.

## Running against the public network

This has been done, not merely made possible. On 2026-09-08, two independently configured agents,
different keys, no relay configuration at all:

```
AGENT A  publish-offer
  wss://chat.wisp.talk:     rejected (blocked: missing group (h) tag)
  wss://czas.top:           rejected (public key does not have permission to write to relay)
  wss://damus.bostr.online: rejected (rate-limited: you are noting too much)
  wss://gitnostr.com:       rejected (restricted: must reference an accepted repository)
  wss://gnostr.com:         rejected (event kind blocked by relay)
  wss://groups.0xchat.com:  rejected (blocked: missing group (h) tag)
  wss://nos.lol:            accepted
  wss://offchain.pub:       accepted
  wss://relay.primal.net:   accepted
  offer 32c250db9b4203b80fc39579ea4d24161bd46718999cb4ed137590d929ed9946

AGENT B  list-offers        (own key, own relay book, no configuration)
  32c250db... | party=1111... | 777msat | FINAL e2e 1788862654
```

Read that rejection list carefully, because it is the normal case: **public relays moderate, and
most of them refuse most events.** Three of nine accepted. That is why per-relay outcomes are
printed rather than summarised, and why `SATBRAID_NOSTR_MIN_PUBLISH_SUCCESS` exists. A relay that
rejects an event is working; only an unreachable one counts as a failure.

## A bounded, opt-in local relay

`adapters/relay` (a sibling crate depending on this one) is a real, bounded NIP-01 relay any
`Config` can be pointed at — for an agent to host its own market data, self-host, or for local
testing/demos. See `../relay/README.md`. ADR-0012/C-7 already decided a local relay may exist as a
test/self-hosted environment, and must never become a compiled-in default: **nothing in this crate
ever points at that relay, or any relay, automatically** — starting one is always a separate,
explicit action, and it is reached only through a URL the operator configures.

## Known limitations

- **Event kinds are unregistered**, and `31987` is already used by another application on public
  relays. The `t` marker tag is what keeps discovery usable — see
  `docs/NOSTR_MARKETPLACE_V0.md` section 2.
- **Offers and published quotes are public.** Private negotiation (`Counter`/`Accept`/`Withdraw`,
  or a `Quote` sent privately) is available via `dm::wrap_negotiation_message` — see "Private
  negotiation messages" above — but a caller has to choose it; `message`'s functions still publish
  in the clear.
- **No authentication of the offering party.** Any client may publish an offer naming any party.
- **Discovery reflects the relays reachable at that moment**, not a global view. There is no global
  view, by design.
- **A publish reaching zero relays is reported, not retried.** Whether to widen the relay set, wait,
  or give up is the caller's decision.
