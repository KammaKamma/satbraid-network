# SatBraid over Nostr, v0

The wire format for SatBraid marketplace events on Nostr, written so somebody else can build an
interoperable client without reading the Rust. If this document and the code disagree, that is a
bug in one of them — say which.

Status: **provisional.** The event kinds are unregistered (see § 2). Everything else here is
implemented and exercised against public relays.

Related: [ADR-0012](ADR/0012-nostr-as-discovery-and-transport.md) for why Nostr and why no required
relay; [PROTOCOL_ENCODING_V0.md](PROTOCOL_ENCODING_V0.md) for the canonical encoding this builds
on; `adapters/nostr/README.md` for how to run it.

## 1. What travels, and why in that form

A marketplace object's **canonical SatBraid encoding, hex-encoded, in the event's `content`
field** — not a JSON re-description of it.

The reason is not aesthetic. An `OfferId` is `tagged_hash("satbraid/v0/offer-id",
canonical_bytes(offer_body))` (`PROTOCOL_ENCODING_V0.md` § 3.4). A receiver holding the exact bytes
recomputes that hash and checks the sender's claim. A JSON payload would force the receiver to
re-encode first, and any disagreement about how to re-encode — key order, integer width, string
escaping — would surface as an id mismatch that looks exactly like fraud.

Hex rather than base64: nothing else in the adapter needs base64, and offers are a few hundred
bytes.

## 2. Event kinds

| Kind | Carries | Range |
| --- | --- | --- |
| `31987` | `Offer` | addressable (30000–39999) |
| `31988` | `Quote` | addressable |
| `10002` | NIP-65 relay list | replaceable, standard |

**`31987` and `31988` are provisional and unregistered.** They are not claimed in any NIP, and
another application already publishes `31987` on public relays — observed directly against
`wss://relay.damus.io`. This is why § 3's marker tag exists: discovery must not depend on the kind
number alone.

Adopting NIP-99 (classified listings) instead is the obvious candidate and is deliberately not done
yet, because using a registered kind with a schema this project guessed at would be worse than
using an unregistered one honestly. `docs/EXTERNAL_TECH_STATUS.md` tracks the verification that
would unblock it.

Addressable is the right range: the `d` tag identifies the object, and a later event from the same
author with the same `d` replaces the earlier one — which is exactly how
`satbraid_market::OfferIndex::publish` already treats a republished offer.

## 3. Tags

### Offer, `kind:31987`

| Tag | Value | Meaning |
| --- | --- | --- |
| `t` | `satbraid` | marks this as a SatBraid marketplace event |
| `d` | offer id, 64 lowercase hex | the addressable identity; MUST equal the id in the payload |

### Quote, `kind:31988`

| Tag | Value | Meaning |
| --- | --- | --- |
| `t` | `satbraid` | as above |
| `d` | proposal id, 64 lowercase hex | MUST equal the id in the payload |
| `o` | offer id, 64 lowercase hex | the offer this quote responds to |

`t` and `o` are single-letter tags, which NIP-01 specifies relays index, so both can be filtered on
at the relay. **A client must not depend on that**: a relay may ignore any filter, so every
condition is re-checked locally. Filtering is an efficiency, never a guarantee.

The `d` tag disagreeing with the payload's own id is an error, not something to resolve in the
payload's favour: the tag is what relays address and deduplicate on, so such an event would be
stored under one identity and read as another.

## 4. Example

An offer event as it goes on the wire:

```json
{
  "id": "<32-byte event id, hex — NIP-01 derivation>",
  "pubkey": "<author's x-only key, hex>",
  "created_at": 1788862654,
  "kind": 31987,
  "tags": [
    ["t", "satbraid"],
    ["d", "32c250db9b4203b80fc39579ea4d24161bd46718999cb4ed137590d929ed9946"]
  ],
  "content": "<hex of canonical CBOR: {0: 0, 1: <offer id>, 2: {0: party, 1: description, 2: price}}>",
  "sig": "<BIP-340 signature over id>"
}
```

Note two distinct identifiers, which must not be confused:

- the **event id** is NIP-01's — `sha256` over `[0, pubkey, created_at, kind, tags, content]`;
- the **offer id** is SatBraid's — a tagged hash over the canonical offer body.

They are hashes of different things about different objects. Nothing in the economic kernel ever
sees an event id.

## 5. What a receiver must check

In this order. Each step is cheap relative to the next, and each is mandatory because relays are
untrusted (`EXTERNAL_TECH_STATUS.md`).

1. **Re-derive the event id** from the event's own contents and compare with the stated `id`.
   Accepting the stated id would make the signature meaningless, since it only covers the id.
2. **Verify the BIP-340 signature** against the event's own `pubkey`.
3. **Check the kind** is the one being asked for.
4. **Decode the content** as canonical CBOR and as the expected domain object. Non-canonical
   encodings are rejected, not repaired.
5. **Check the `d` tag** matches the payload's id.

What a receiver must **not** infer from any of this:

- that the offering party can deliver, or exists, or is honest (I-10, I-11);
- that the event's author is the `offering_party` named inside it — anyone may publish an offer
  naming anyone, exactly as in `adapters/mcp`, because § 2.2 of the encoding spec assigns no
  signing tag to an `Offer`;
- that several relays returning the same event confirms anything. One actor can run all of them.

Checking the offer's stated `OfferId` against its own body (`Offer::compute_id`) is the recipient's
decision and is deliberately *not* done inside the decoder, so that the check cannot be made true
by construction.

## 6. Discovery

Publish: send the event to every relay in the active set; collect a per-relay result. Public relays
moderate and several will refuse — `auth-required`, `rate-limited`, `event kind blocked`,
`missing group tag` are all real responses observed in one publish. A rejection is a relay working,
not a relay failing.

Read: `REQ` with `{"kinds": [31987], "#t": ["satbraid"], "limit": n}`, merge across relays,
deduplicate **by event id**. Deduplication by event id is safe precisely because that id is a hash
of the event's own contents: two relays returning the same event agree by construction, not by
being believed.

The same offer may legitimately appear more than once, published by different keys. NIP-01 replaces
per `(kind, pubkey, d)`, so a rebroadcast under another key is a separate event. Collapsing those
would discard which key published which; a consumer wanting one row per offer should deduplicate by
offer id at its own layer.

## 7. Versioning and compatibility

The payload's version is the canonical encoding's, not this document's — see
`PROTOCOL_ENCODING_V0.md` § 4, whose remaining open question (whether a version field belongs in
identifier-derivation bodies) is unresolved and deliberately untouched here.

Changes that would break interoperability, and how they must be handled:

| Change | Handling |
| --- | --- |
| New kind numbers (e.g. adopting NIP-99) | Publish both for a transition period; readers accept both |
| A new tag | Additive; readers ignore unknown tags |
| A changed payload encoding | Changes every derived id. Requires a new domain tag per § 2.2, not a silent edit |
| Removing the `t` marker | Would break discovery on public relays. Do not |

## 8. Known limitations

- **Kind numbers are unregistered** and shared with at least one other application (§ 2).
- **Offers and quotes are public**, price included. Private negotiation over NIP-17 is a later
  phase; NIP-44 is implemented and vector-tested but not wired in.
- **No authentication of the offering party.** Any client may publish an offer naming any party.
- **No expiry.** An offer stays until replaced or the relay drops it. NIP-40 expiration timestamps
  are not used yet.
- **No capability vocabulary.** `description` is free text; there is no machine-readable capability
  taxonomy, so matching is substring search at the consumer.
- **Discovery reflects reachable relays only**, which is a property of the network at that moment,
  not a global view. There is no global view, by design.
