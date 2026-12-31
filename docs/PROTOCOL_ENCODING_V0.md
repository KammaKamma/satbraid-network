# SatBraid Protocol Encoding v0

Normative specification for canonical bytes, identifiers, signatures and versioning.

Decision record: `ADR/0003-canonical-serialization.md`. Wire object definitions: `PROTOCOL.md`.

Keywords **MUST**, **MUST NOT**, **SHOULD**, **MAY** are normative and used as defined in
`PROTOCOL.md` § Normative language.

> **Status: specification and implementation.** The canonical CBOR profile (§ 1), domain-separated
> hashing (§ 2), identifier derivations (§ 3), whole-object canonical CBOR encodings for `Contract`,
> `Offer`, `Quote`, `Counter`, `Accept`, `Withdraw`, and evidence payloads (`Evidence<C, T>`), and
> BIP-340 signature verification (§ 6) are implemented in `crates/protocol::encoding` with byte-exact
> test vectors and property tests. Versioning (§ 4) and signature envelope policy (§ 6) remain open (§ 7).

---

## 1. Canonical encoding

The wire format is a **strict deterministic CBOR profile**. The profile is specified here in full;
an implementation MUST NOT rely on a library's default "canonical" mode without checking it against
these rules.

### 1.1 Encoding rules

An encoder MUST produce, and a decoder MUST require:

| # | Rule |
| --- | --- |
| E-1 | **Definite-length only.** Indefinite-length arrays, maps, byte strings and text strings MUST be rejected. |
| E-2 | **Minimal-length integers.** Every integer, and every length/count prefix, MUST use the shortest form that represents it. Non-minimal encodings MUST be rejected. |
| E-3 | **Sorted map keys.** Map keys MUST appear in ascending lexicographic order of their canonical encoded bytes. |
| E-4 | **No duplicate keys.** A map containing the same key twice MUST be rejected. |
| E-5 | **No floating point.** Half, single and double precision values MUST be rejected. All quantities are integers or strings. |
| E-6 | **No tags** other than those this document names. Currently: **none**. A tagged value MUST be rejected. |
| E-7 | **Text strings are UTF-8** and MUST be rejected if not well-formed. No normalization is applied; a decoder MUST NOT normalize. |
| E-8 | **No trailing data.** Bytes after the top-level item MUST be rejected. |
| E-9 | **Booleans and null** are permitted. `undefined` MUST be rejected. |

Consequence: **every value has exactly one valid encoding.** Two encoders that both satisfy these
rules produce identical bytes for identical values.

### 1.2 Rejection, never repair

> A decoder **MUST NOT** re-canonicalize. Non-canonical input is a **parse error**.

Re-encoding to canonical form would mean a signature covers different bytes than the sender signed.
That is a signature-forgery surface. Input is adversarial (I-5); a decoder that repairs input is
deciding what the sender meant.

### 1.3 Unknown fields

> A decoder **MUST** reject an object containing a field it does not know.

Ignoring unknown fields under a signature lets one signed message be read differently by two
verifiers — the sender shows different content to different parties with a single valid signature.
This is a security property, not a convenience trade-off.

Forward compatibility is handled by § 4 versioning. The cost — adding a field is a version bump —
is accepted deliberately.

### 1.4 Monetary values

Amounts MUST be encoded as unsigned integers, and the unit MUST be fixed by the field definition,
never carried alongside the value.

- Millisatoshi fields carry msat. Satoshi fields carry sat.
- An implementation MUST NOT accept a unit tag on the wire. A value whose unit is negotiable is a
  bug (`docs/security/CYBERSECURITY.md` § 4).
- Values MUST be range-checked on decode against the field's declared maximum before any
  arithmetic.

---

## 2. Domain-separated hashing

All hashing uses **SHA-256**.

### 2.1 Tagged hash

```
tagged_hash(tag, msg)  =  SHA256( SHA256(tag) || SHA256(tag) || msg )
```

where `tag` is the ASCII bytes of the domain tag and `||` is concatenation.

The doubled tag hash is the BIP-340 tagged-hash construction. It is used because prefixing a
fixed-length, domain-specific block makes it infeasible to construct a message valid under two
different tags. `NEEDS_EXTERNAL_VERIFICATION`: that this matches BIP-340 exactly. If it does not,
this document is authoritative for SatBraid and the discrepancy MUST be recorded rather than
silently aligned.

### 2.2 Domain tags

Every tag is namespaced and versioned. Tags are ASCII, lowercase, `/`-separated.

| Purpose | Tag |
| --- | --- |
| Contract identifier | `satbraid/v0/contract-id` |
| Event identifier | `satbraid/v0/event-id` |
| Offer identifier | `satbraid/v0/offer-id` |
| Proposal (quote) identifier | `satbraid/v0/proposal-id` |
| Counter-proposal identifier | `satbraid/v0/counter-id` |
| Content digest | `satbraid/v0/content` |
| Signature over a contract | `satbraid/v0/sig/contract` |
| Signature over an event | `satbraid/v0/sig/event` |
| Signature over an offer | `satbraid/v0/sig/offer` |
| Signature over an accept (ADR-0044) | `satbraid/v0/sig/accept` |
| Signature over a withdraw (ADR-0044) | `satbraid/v0/sig/withdraw` |
| Signature over a funding pledge (ADR-0043/0050) | `satbraid/v0/sig/pledge` |
| Signature over a seller invoice binding (ADR-0018, PAYMENT_BINDING_V0.md) | `satbraid/v0/sig/payment-binding` |

Rules:

- Every signed object type **MUST** have its own tag. A signature over one object type therefore
  cannot verify as a signature over another (I-21).
- A new object type **MUST NOT** reuse an existing tag.
- Tags **MUST** carry the protocol version, so a v1 signature cannot be replayed as v0.
- A tag may be registered here for a signed object defined **outside** `crates/protocol`. The
  pledge tag is the first: ADR-0050 places the pledge type in `crates/market`, because a pledge
  coordinates and never settles, while its *name* is registered here so no future object can
  silently take it. This table is a collision registry as much as a wire specification.

---

## 3. Identifiers

### 3.1 ContentDigest

```
ContentDigest  =  tagged_hash("satbraid/v0/content", content_bytes)
```

32 bytes. Over the raw artifact bytes, not over a canonical encoding — the artifact is arbitrary
content, not a protocol object. Content addressing is what allows storage to stay untrusted (I-15):
the recipient checks the digest, so who served the bytes does not matter.

### 3.2 ContractId

```
ContractId  =  tagged_hash("satbraid/v0/contract-id", canonical_bytes(contract_body))
```

32 bytes, where `contract_body` is the contract **excluding** its own id and excluding all
signatures. The id is therefore **self-certifying**: a recipient recomputes it and detects any
mutation.

- A recipient **MUST** recompute the id and **MUST** reject a contract whose stated id does not
  match.
- Two contracts with identical bodies have identical ids. If distinctness is required, the body
  **MUST** contain a distinguishing field (a nonce). Nonce policy is `OPEN` — see § 7.

### 3.3 EventId

```
EventId  =  tagged_hash("satbraid/v0/event-id", canonical_bytes(event_body))
```

32 bytes, where `event_body` excludes the id and signature and **MUST** include:

- the `ContractId` it applies to,
- a monotonically increasing `sequence` within that contract,
- the author's identity.

The `(ContractId, sequence)` pair is the replay key. See § 5.

An event's payload shape depends on its kind. Since **ADR-0047**, `MilestoneDelivered` carries
`[milestone id, delivered content digest]` — the same array shape `MilestoneVerified` already uses
— so a delivery commits to *what* was delivered, not only that something was. The digest is inside
the signed body: claiming different bytes is a different event. It identifies content and says
nothing about its quality, and no implementation may compare it against the milestone's own agreed
`DeliverableRef` as part of applying the delivery — that comparison is verification, which has its
own role and evidence-class gate.

### 3.4 OfferId

```
OfferId  =  tagged_hash("satbraid/v0/offer-id", canonical_bytes(offer_body))
```

32 bytes, where `offer_body` is the offer **excluding** its own id: `offering_party`,
`description`, `price`. Self-certifying, the same discipline as `ContractId` (§ 3.2). Two offers
with identical bodies derive identical ids; nonce policy is the same open question § 7 already
raises for `ContractId`, not a separate one.

### 3.5 ProposalId

```
ProposalId  =  tagged_hash("satbraid/v0/proposal-id", canonical_bytes(quote_body))
```

32 bytes, where `quote_body` is the quote **excluding** its own id: the `OfferId` it responds to,
`quoting_party`, `amount`.

### 3.6 CounterId

```
CounterId (a ProposalId)  =  tagged_hash("satbraid/v0/counter-id", canonical_bytes(counter_body))
```

32 bytes, where `counter_body` is a `Counter` (`crates/protocol::negotiation::Counter`) **excluding**
its own id: the `ProposalId` it responds to (a `Quote` or an earlier `Counter`), `countering_party`,
`amount`. Produces a value of the same `ProposalId` type § 3.5 defines — a `Counter` is a kind of
proposal, per the module docs on why the fourth named message type ("proposal") is `Quote` and a
`Counter` is a *response* to one — but under its own tag, distinct from § 3.5's, so that a
`Counter`'s id can never collide with a `Quote`'s over structurally similar fields (§ 2.2's "a new
object type MUST NOT reuse an existing tag" rule).

`Accept` and `Withdraw` carry no id of their own and are not self-certifying. Both now have a
reserved signature tag (§ 2.2, added by ADR-0044): a signature over either is over
`tagged_hash(<its tag>, canonical_bytes(message))`, § 6's ordinary composition. They remain
non-self-certifying — an id would have to commit to a body that has no distinguishing field, and
authentication, not an identifier, is what an accept needed.

### 3.7 Identity

`AgentId` is 32 bytes and is **not** derived here. The identity scheme, and its relationship to a
Nostr public key and a Lightning node id, is `OPEN` and requires its own ADR.

> These are **three separate identifiers**. An implementation **MUST NOT** conflate them. Doing so
> would let one role vouch for another — a relay identity attesting as a counterparty, for
> instance — which invariant I-11 forbids.

---

## 4. Versioning

### 4.1 Version field

Every signed object **MUST** carry a `v` field as its **first** map key, encoded as an unsigned
integer. The current value is `0`.

The version is **inside** the signed payload, so it is covered by the signature and cannot be
altered in transit.

### 4.2 Unknown versions

> A verifier that does not recognize the version **MUST** reject the object.

It **MUST NOT** attempt to interpret the fields it recognizes. A partially understood signed object
is an object whose meaning the verifier is guessing.

### 4.3 What requires a version bump

Adding a field, removing a field, changing a field's type or unit, changing a domain tag, or
changing any encoding rule in § 1. Because unknown fields are rejected (§ 1.3), there is no
in-version extension mechanism, by design.

---

## 5. Replay semantics

### 5.1 Event replay

The replay key is `(ContractId, sequence)`.

- A receiver **MUST** reject a second event with a `(ContractId, sequence)` pair it has already
  accepted, **even if** the signature is valid and the content is identical.
- Applying the same event twice **MUST** produce the same state as applying it once (idempotence,
  I-21). Rejecting the duplicate is the primary mechanism; idempotence is the safety net for the
  case where rejection fails.
- `sequence` **MUST** be strictly increasing within a contract. Gaps are permitted (messages may be
  lost); reordering is not accepted.

### 5.2 Authorization replay

Payment authorizations are **not** protocol events and are never transmitted. Their single-use
property is enforced locally by wallet policy — see `security/WALLET_SECURITY.md` § 2 and testable
invariant T-5.

### 5.3 What replay protection does not do

A rejected duplicate proves nothing about intent. A duplicate may be an honest retry after a lost
acknowledgement, and honest participants may be slow, offline or partitioned. A receiver
**MUST NOT** treat a duplicate as evidence of misconduct (I-9).

---

## 6. Signature envelope

A signed object is a two-field map:

```
{
  0: <canonical bytes of the object body>,     payload
  1: <64-byte signature>                       sig
}
```

- The signature is over `tagged_hash(<object-specific sig tag>, payload_bytes)`.
- The **payload is carried as opaque bytes**, not as a nested structure. A verifier therefore
  verifies over exactly the bytes it received, with no re-encoding step between verification and
  parsing. This eliminates the class of bug where an object is re-serialized differently than it
  arrived.
- A verifier **MUST** verify the signature **before** parsing the payload, and **MUST** treat
  parse failure after successful verification as a protocol violation by the signer.
- The signature scheme is **not fixed here** — it depends on the identity ADR. `OPEN`. The envelope
  shape is fixed and does not depend on the scheme.

---

## 7. Open points

These do **not** block T3, but each **MUST** be resolved before mainnet.

- **Signature scheme and identity binding.** Depends on the identity ADR. Whether an `AgentId` is a
  key, a commitment to a key, or a key-set identifier is undecided.
- **Nonce policy for ContractId distinctness** (§ 3.2). Contracts with identical bodies collide by
  construction; whether that is acceptable or a nonce is mandatory is undecided.
- **Deadline representation.** Deliberately absent. Wall-clock deadlines assume the parties agree
  on a clock, and timing observed through adversary-controlled infrastructure is not trustworthy
  input (I-17).
- **Maximum sizes.** The local `satbraid-protocol` value codec limits array/map nesting to 64
  containers on every path (a scalar has depth 0 and a top-level container depth 1); a byte or
  text string to 2^20 (1 MiB); and an array's element count or a map's entry count to 4096 — for
  both encoding and decoding. Exceeding any of these implementation resource limits is a typed
  error. None of these alter canonical bytes for accepted values, and none are a new wire-format
  version rule; peers may enforce a lower limit at their own trust boundary. These are locally
  chosen resource bounds, not a spec-level maximum-size *policy* for what a given protocol object
  should be allowed to contain (e.g. how long an offer description may be) — that remains a
  separate, still-undecided question.
- **Transport framing.** How canonical bytes are carried over Nostr or an HTTP adapter — base64,
  binary, or otherwise — is a transport concern and MUST NOT affect the signed bytes.

---

## 8. Conformance test requirements

Task T3 **MUST** produce committed byte-exact vectors for:

1. Each protocol object, minimal and maximal instance.
2. `ContentDigest`, `ContractId`, `EventId`, `OfferId`, `ProposalId` derivations, with inputs and
   expected 32-byte outputs.
3. Each domain tag's `tagged_hash` on a fixed message.
4. **Negative vectors** — each MUST be rejected: indefinite-length forms, non-minimal integers,
   unsorted map keys, duplicate keys, a float, a tag, trailing bytes, an unknown field, an unknown
   version, malformed UTF-8, a `(ContractId, sequence)` duplicate.
5. Round-trip property tests: `decode(encode(x)) = x`, and `encode(decode(b)) = b` for every `b`
   that decodes successfully — the second is the canonicity property and is the one that catches a
   decoder accepting non-canonical input.

Negative vectors are the point. A parser that accepts everything passes every positive test.
