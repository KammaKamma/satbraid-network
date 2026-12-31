# External technology status

Every external assumption that may change over time, what SatBraid assumes, and what breaks if the
assumption is wrong.

> The knowledge import of 2026-09-06 did not consult BIPs, BOLTs, NIPs, the MCP specification, or
> implementation docs — every row started `NEEDS_EXTERNAL_VERIFICATION`. As of 2026-09-07, all
> rows except **Bitcoin Core (general)** and **Lightning (general)** — too broad to check as a
> single claim rather than a whole ecosystem of specs, most of which are covered individually
> elsewhere in this table — have been checked directly against a primary source (a BIP, BOLT, NIP,
> or the implementation's own docs) and are `VERIFIED`, `PARTIALLY_VERIFIED`, or
> `IDENTIFIED, NOT ADOPTED` (A2A only — a spec was found, adopting it is a separate decision). A
> payments protocol should not inherit a factual error because a model was confident — every claim
> below is followed by what was actually fetched and read, not just a status label.
>
> Verification is a discrete follow-up task. Update the Status and Verified columns as each is
> checked, and record the source.

Classification tags: `TECHNICAL_KNOWLEDGE.md` § Classification.

---

## Status table

| Technology | SatBraid usage | Status | Verified (date / source) | Dependency critical? |
| --- | --- | --- | --- | --- |
| Bitcoin Core | reference consensus behavior; regtest/signet workflows | `NEEDS_EXTERNAL_VERIFICATION` | — | **Yes** |
| Lightning (general) | native settlement layer | `NEEDS_EXTERNAL_VERIFICATION` | — | **Yes** |
| BOLT11 | invoices for payments | `VERIFIED` (payment_hash/preimage relationship, expiry semantics — see below) | 2026-09-07 / [BOLT11](https://github.com/lightning/bolts/blob/master/11-payment-encoding.md) | **Yes** |
| BOLT12 | offers, invoice requests | `VERIFIED` (spec makes no universal-support claim; payer proofs differ from BOLT11 — see below) | 2026-09-07 / [BOLT12](https://github.com/lightning/bolts/blob/master/12-offer-encoding.md) | No — must not be required |
| Hold invoices | conditional payment holds | `PARTIALLY_VERIFIED` (mechanism confirmed; force-close timing risk not independently confirmed — see below) | 2026-09-07 / LND HTLC docs, BOLT #2 (truncated) | No — **not** escrow |
| LND | wallet adapter; macaroon auth | `VERIFIED` (macaroon caveat set — see below) | 2026-09-07 / [LND macaroons docs](https://docs.lightning.engineering/lightning-network-tools/lnd/macaroons) | No — one adapter |
| Core Lightning | wallet adapter; runes auth | `VERIFIED` (rune restriction set — see below) | 2026-09-07 / [`lightning-createrune`](https://docs.corelightning.org/reference/createrune.md) | No — one adapter |
| NWC / NIP-47 | attenuated wallet capability | `VERIFIED` (no protocol-level budget enforcement mechanism — see below) | 2026-09-07 / [NIP-47](https://github.com/nostr-protocol/nips/blob/master/47.md) | No — one adapter |
| Nostr (events, relays) | transport and discovery only | `VERIFIED` (NIP-01 event/id/filter semantics and NIP-65 relay lists, implemented and run against public relays) | 2026-09-08 / [NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md), [NIP-65](https://github.com/nostr-protocol/nips/blob/master/65.md) | No — transport |
| NIP-99 (classified listings) | candidate event kind for offers | `VERIFIED` (kind:30402 parameterized replaceable event, title/summary/published_at/price/t tags, .content payload — see below) | 2026-09-08 / [NIP-99](https://github.com/nostr-protocol/nips/blob/master/99.md) | No — replaces provisional kinds 31987/31988 |
| NIP-44 | encrypted payloads | `VERIFIED` (construction and explicit non-protections — see below) | 2026-09-07 / [NIP-44](https://github.com/nostr-protocol/nips/blob/master/44.md) | No |
| NIP-17 | private direct messages | `VERIFIED` (gift-wrap construction, metadata protection claim — see below) | 2026-09-07 / [NIP-17](https://github.com/nostr-protocol/nips/blob/master/17.md) | No |
| Taproot / P2TR | on-chain constructions, Schnorr | `VERIFIED` (active on mainnet since block 709632 — see below) | 2026-09-07 / [BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) | Not yet |
| Schnorr / BIP-340 | tagged hash construction, signature **verification** | `VERIFIED` (tagged-hash construction, and now verification itself — implemented in `crates/protocol::encoding::signature` using the reviewed `k256` crate, tested against two official BIP-340 test vectors fetched directly from `bitcoin/bips`; *signing* is not implemented anywhere and needs a key-management decision, separate from this row) | 2026-09-07 / [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki), [official test vectors](https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv) | **Yes** (tagged hash, verification) |
| PSBT | agent-to-signer transaction handoff | `VERIFIED` (v0 vs v2 difference — see below) | 2026-09-07 / [BIP-174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki), [BIP-370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki) | Not yet |
| Descriptors | wallet script description, recovery | `VERIFIED` (purpose — see below) | 2026-09-07 / [BIP-380](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki) | Not yet |
| Miniscript | analyzable spending conditions | `VERIFIED` (purpose — see below) | 2026-09-07 / [bitcoin.sipa.be/miniscript](https://bitcoin.sipa.be/miniscript/) | Not yet |
| MuSig2 | possible multi-party constructions | `VERIFIED` (purpose and privacy property — see below) | 2026-09-07 / [BIP-327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki) | No — never discussed |
| CBOR (deterministic profile) | canonical encoding (ADR-0003) | `VERIFIED` (spec-level: SatBraid's E-1..E-9 profile is a strict superset of RFC 8949 §4.2.1's core deterministic-encoding rules, closing every remaining degree of freedom — library-level strict validation is a separate, still-open implementation question, see below) | 2026-09-07 / [RFC 8949 §4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html) | **Yes** |
| SHA-256 | all hashing (ADR-0003) | `VERIFIED` (a single fixed, unparameterized algorithm — no ambiguity to resolve) | 2026-09-07 / [NIST FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.180-4.pdf) | **Yes** |
| MCP | agent integration surface | `VERIFIED` (spec version 2025-06-18; explicitly disclaims protocol-level enforcement — see below) | 2026-09-07 / [MCP spec](https://modelcontextprotocol.io/specification/2025-06-18) | No — untrusted |
| A2A | agent-to-agent integration | `IDENTIFIED, NOT ADOPTED` — a candidate spec exists (see below); whether SatBraid targets it is a separate, still-open decision | 2026-09-07 / [a2a-protocol.org](https://a2a-protocol.org/latest/specification/) | No — untrusted |
| Covenant proposals (CTV, CAT, VAULT…) | **none — must not be required** | `VERIFIED` (BIP document status only — see below; **none confirmed active on mainnet**) | 2026-09-07 / [BIPs README](https://github.com/bitcoin/bips/blob/master/README.mediawiki) | **Must remain No** (I-24) |

---

## What breaks if an assumption is wrong

Only the rows where being wrong costs something are listed. The rest are adapter-local.

### Bitcoin finality is probabilistic, not absolute

**Assumes:** confirmation depth reduces reorg probability but never eliminates it.
**If wrong (in the optimistic direction):** nothing — the design is already conservative.
**If wrong in the other direction** (reorgs deeper or more frequent than assumed): every
settlement-finality statement needs a larger depth, and any contract whose timeout is shorter than
that depth is unsafe. **No SatBraid statement of finality currently exists**, which is why nothing
breaks today. It must name a depth and a reorg-cost assumption when it is written.

### SHA-256 and the BIP-340 tagged-hash construction

**`VERIFIED` 2026-09-07**, `crates/protocol/src/encoding/hash.rs` (Task 2, part 1): fetched
`bitcoin/bips`' `bip-0340.mediawiki` directly and confirmed `hashname(x) = SHA256(SHA256(tag) ||
SHA256(tag) || x)` — an exact match to `PROTOCOL_ENCODING_V0.md` § 2.1's formula. Implemented
using the `sha2` crate (ADR-0007: reviewed libraries, not hand-rolled cryptography), with a test
that independently recomputes the formula from first principles rather than re-deriving the same
code path.

**`VERIFIED` 2026-09-07, continued**, `crates/protocol/src/encoding/signature.rs` (Task 2, part
6): the signature *scheme* itself (BIP-340 Schnorr over secp256k1, x-only 32-byte keys, 64-byte
signatures — already decided by `docs/ADR/0008-agent-identity-key-scheme.md` Decision 1, not
actually still open the way an earlier version of this file's own prose implied) is now
implemented for **verification** using the `k256` crate, and tested against two official BIP-340
test vectors. *Signing* is not implemented — it needs a private key, which belongs behind
`crates/payments`'s signer, and key generation/storage/rotation remains its own open question
(ADR-0008's "Open questions" section). Interoperability with external non-Rust BIP-340 tooling is
still not independently tested (no cross-implementation test exists in this workspace) — the
official test vectors establish this implementation agrees with the *specification*, not with any
specific other codebase.

**If domain separation is weaker than assumed:** a signature over one object type could verify as
another. This breaks replay protection (I-21) and is a **protocol-critical** failure — the tagged
-hash construction, verified above, is exactly what prevents this, given distinct tags per object
type (§ 2.2).

### Deterministic CBOR

**`VERIFIED` 2026-09-07** at the specification level, `crates/protocol/src/encoding/cbor.rs`
(Task 2, part 1): fetched RFC 8949 § 4.2.1 directly. Its three core deterministic-encoding rules
(minimal-length integers/lengths, no indefinite-length items, map keys sorted by bytewise
lexicographic order of their deterministic encodings) are a strict subset of
`PROTOCOL_ENCODING_V0.md` § 1.1's E-1 through E-9 — the SatBraid profile additionally forbids
duplicate keys, floats, tags, and trailing data, and requires well-formed UTF-8, closing every
further degree of freedom the CBOR data model leaves open beyond RFC 8949's baseline. Confirmed by
construction (not just by reading the spec): the implementation's own round-trip property tests
include `encode(decode(b)) == b` for every successfully-decoded `b` — the canonicity property that
would fail if the profile secretly admitted more than one encoding per value — and it passes.

**Still open, a separate question from spec correctness:** whether third-party CBOR libraries in
Rust, TypeScript and Python can be *driven* to produce and strictly validate this exact profile
out of the box. `crates/protocol`'s implementation does not depend on any such library succeeding
at that — it hand-writes the codec directly against the verified spec (ADR-0003's own fallback:
"the project writes its own validator... The decision does not depend on any library"). A
TypeScript/Python implementation still needs to either find a strictly-validating library or do
the same.
**If the profile does not actually admit exactly one encoding:** signatures become forgeable by
re-encoding. **Protocol-critical.** The negative test vectors in `PROTOCOL_ENCODING_V0.md` § 8 exist
to catch this and are the highest-value tests in the project.

### BOLT11 payment_hash / preimage and expiry

**`VERIFIED` 2026-09-07**, fetched `lightning/bolts`' `11-payment-encoding.md` directly.
`payment_hash = SHA256(payment_preimage)` exactly — the writer "MUST set `payment_hash` to the
SHA2 256-bit hash of the `payment_preimage`". This confirms the assumption `TECHNICAL_KNOWLEDGE.md`
and the evidence-class design already rely on: **a preimage cryptographically proves only that
the recipient received the funds — nothing about delivery or settlement of any off-chain service**
(I-2/I-3's "no automatic economic consequence from evidence incapable of supporting it" territory;
a preimage is `Objective` evidence of *payment*, never of milestone completion). `min_final_cltv_
expiry_delta` (default 18 blocks if unspecified) is the destination's own minimum acceptable
final-hop timelock, independent of routing fees. Invoice `expiry` (default 3600s) is enforced only
by convention — the spec uses "SHOULD NOT" for both payer and payee past `timestamp + expiry`,
**not** a protocol-level rule; SatBraid MUST NOT treat an unexpired invoice as any stronger a
guarantee than that.
**If wrong:** if `payment_hash` did not commit to `payment_preimage` the way assumed, presenting a
preimage would not prove payment at all — protocol-critical for any milestone gated on a Lightning
payment. Not currently a live risk in this codebase: `crates/payments::PaymentReceipt` is already
documented as an opaque, non-cryptographic placeholder (Task 7), so no code today relies on this
property yet — it matters once a real Lightning rail is implemented.

### Descriptors, Miniscript, MuSig2

**`VERIFIED` 2026-09-07** (purpose-level only, not deeply). **Descriptors (BIP-380)** exist because
"given just the private keys, it is not possible for restored wallets to know which kinds of
output scripts and addresses to produce," and because BIP-32 derivation paths are not uniformly
supported across wallets — relevant to `docs/ARCHITECTURE.md`'s still-UNRESOLVED persistence/
recovery question, should a real signer integration ever need one. **Miniscript** is "a language
for writing (a subset of) Bitcoin Scripts in a structured way, enabling analysis, composition,
generic signing and more" that compiles to Script and permits statically determining what a script
actually permits and its satisfaction cost — potentially relevant to expressing a contract's
spending conditions if an on-chain fallback is ever designed, though nothing in this codebase does
that today. **MuSig2 (BIP-327)** lets multiple signers cooperatively produce one aggregate Schnorr
signature such that "MuSig2 Taproot outputs are indistinguishable... from regular, single-signer
Taproot outputs" — the "no — never discussed" dependency status stands unchanged; this row exists
so a future multi-party signing design (e.g. buyer+seller+verifier co-signing) starts from a
correct primitive description rather than folk knowledge.

### PSBT v0 vs v2

**`VERIFIED` 2026-09-07**, fetched BIP-174 and BIP-370 directly. PSBT (BIP-174, "v0") exists so
"offline signers such as air-gapped wallets and hardware wallets [can] sign transactions without
needing direct access to the UTXO set" — matching the "agent-to-signer transaction handoff"
usage assumed here directly: the wallet-authorization boundary (`crates/wallet-policy`) is exactly
the kind of thing that would hand a PSBT to a signer rather than exposing a key. **v0's concrete
limitation, per BIP-370 itself**: "the fixed global unsigned transaction cannot be changed which
prevents any additional inputs or outputs to be added" once created. BIP-370 ("v2") removes that
fixed global transaction specifically so inputs/outputs can be added incrementally after creation
— relevant if SatBraid ever needs to build a transaction across multiple steps rather than
constructing it complete up front. No SatBraid code depends on either version yet (no signer
integration exists); this is groundwork for when one is designed.

### BOLT12 availability

**`VERIFIED` 2026-09-07**, fetched `lightning/bolts`' `12-offer-encoding.md` directly: the spec
itself makes **no claim of universal or mandatory support** — it states requirements for
"writers"/"readers" generically and names no specific node implementation as supporting or
lacking BOLT12. This confirms the assumption below rather than overturning it. Also notable:
BOLT12 invoices carry a payer-proof (signature by the requester's key) that BOLT11's plain
preimage does not — a BOLT11 proof-of-payment "can only demonstrate that an invoice was paid...
not who paid it," while BOLT12 lets the payer prove they specifically requested it. Both remain
**payment-negotiation facts only**: neither proves service delivery occurred (same limit as
BOLT11's preimage, see above).
**Assumes:** BOLT12 may not be available on a given node.
**If wrong (it is universally available):** an offer-based flow becomes simpler. No harm.
**Rule:** the protocol MUST NOT require BOLT12. Depending on it would make interoperability depend
on the counterparty node implementation.

### NWC / macaroon / rune attenuation

**`VERIFIED` 2026-09-07**, fetched `nostr-protocol/nips`' `47.md` directly: NIP-47 defines
`pay_invoice`/`make_invoice`/`lookup_invoice`/`get_balance`/`get_info` and mentions budgets only
as a design aspiration ("keys... have arbitrary constraints (eg. budgets)") — it does **not**
define how budget enforcement actually works, deferring that to unspecified "separate
specifications." A `QUOTA_EXCEEDED` error code exists with no defined mechanism behind it.
Similarly, "connection" expiry/revocation is not a protocol feature: only a per-*request*
`expiration` timestamp exists (a request past it "should be ignored" — advisory, like BOLT11's
expiry above), and revocation is just "generate a new key, let the old one stop working," not an
explicit protocol operation. **This directly confirms** — rather than merely assumes — the
"nothing" stance already taken below: NWC gives no protocol-level guarantee to delegate trust to
in the first place.
**Assumes:** **nothing.** Wallet policy enforces its own limits regardless of what the wallet
claims to enforce.
**If attenuation is weaker than it appears** (limits advisory, expiry unenforced, revocation
unavailable): SatBraid is unaffected, because the boundary was never delegated. This is the payoff
for defense in depth — the remote wallet is not in the trusted computing base either.
**If a connection secret leaks:** the exposure is whatever the wallet actually enforces, which is
why the secret-handling rules in `security/WALLET_SECURITY.md` § 5 are non-negotiable.

### LND macaroon vs. CLN rune caveat granularity

**`VERIFIED` 2026-09-07**, fetched LND's macaroons doc and CLN's `lightning-createrune` reference
directly. **The two are not equivalent, which is a real finding, not a formality:**
- **LND macaroons**: caveats documented are IP-address binding and custom
  name/condition pairs, plus permission granularity down to individual RPC methods (`bakemacaroon
  uri:/lnrpc.Lightning/GetInfo ...`) and read/write scoping. **No native amount or spend-limit
  caveat, and no native time-based expiration**, per this documentation.
- **CLN runes**: support method restriction (`method=`/`^`/`/`), parameter restriction including
  named/positional parameters, **invoice-field parsing for the `pay` command specifically**
  (`pnameamount_msat<100000001` caps the paid amount directly), **native time-based expiry**
  (`time<`), and native rate limiting (`per`/`rate`).
**Why this matters despite the "delegate nothing" rule below still standing:** it is not merely
that attenuation might be weaker than claimed (the general worry the rule already covers) — for
LND specifically, no amount cap exists in the caveat system to advisory-trust in the first place,
while CLN's rune system does support one natively. This is adapter-specific detail worth having on
record before `adapters/lnd` or `adapters/cln` is written, even though `wallet-policy`'s own limits
remain authoritative either way.

### Hold invoices

**`PARTIALLY_VERIFIED` 2026-09-07.** Confirmed from LND's HTLC documentation: an HTLC is "spent by
revealing a 'secret' together with a valid signature," i.e. it can be accepted by a receiving node
without immediately releasing the preimage — this is the actual mechanism "hold invoice" refers
to. **Not explicitly named or specified as a distinct feature in the BOLT specs themselves** in
what was fetched (LND's own docs don't characterize it as escrow either, matching the existing
assumption below), which is consistent with it being an implementation-specific extension on top
of the standard HTLC primitive rather than a protocol-level concept — but this workspace has not
independently confirmed that absence from the BOLT specs directly (only from LND's docs and a
truncated fetch of BOLT #2). **Not confirmed:** the specific force-close risk mechanics and any
recommended safety margin in blocks for how long an HTLC may be held before a peer is forced to
unilaterally close the channel — BOLT #2's relevant section (`cltv_expiry_delta` selection) was
referenced by the document's table of contents but the fetched excerpt did not include its body.
Treat the timing-risk half of this row as still open; do not cite a specific block count anywhere
in this codebase without fetching that section directly first.

### Nostr relays

**Assumes:** relays are untrusted, may censor, reorder, delay, and may be operated by a
counterparty. Relay independence by key is **not** economic independence (I-11).
**If wrong (relays behave better than assumed):** availability improves. No design change.
**Nothing in SatBraid may depend on relay honesty**, so there is no failure mode to state — which
is the intended property.

### NIP-01 and NIP-65

**`VERIFIED` 2026-09-08**, both fetched from `nostr-protocol/nips` and implemented in
`adapters/nostr`. **NIP-01**: an event id is `sha256` over the compact JSON array
`[0, pubkey, created_at, kind, tags, content]` — not over the event object, and not over any
SatBraid encoding; filter conditions are ANDed while the members of each condition are ORed, and an
absent condition matches everything while an empty list matches nothing; kind ranges carry meaning
(replaceable `10000-19999` plus `0`/`3`, ephemeral `20000-29999`, addressable `30000-39999`), with
ties on equal `created_at` broken towards the **lower** id. **NIP-65**: `kind:10002` with `r` tags,
where an **omitted** read/write marker means both — the case an implementation reading only explicit
markers silently drops, taking most real relay lists with it.

**Findings from running against public relays, not from reading:** kind `31987` is already in use by
another application, so a marker tag is required for usable discovery; a NIP-65 sweep returns a
large number of relays that are valid for their owner and unreachable from an ordinary connection
(`.onion`, `.i2p`, `.local`, loopback, LAN); and public relays commonly refuse events —
`auth-required`, `rate-limited`, `event kind blocked`, `missing group tag`, `no permission to write`
were all observed in a single publish across nine relays, of which three accepted. A rejection is a
relay working, not failing.

### NIP-99 (Classified Listings)

**`VERIFIED` 2026-09-08**, fetched `nostr-protocol/nips`' `99.md` directly.
- **Kinds**: `30402` (standard active listing) and `30403` (draft/inactive listing) in the addressable/parameterized-replaceable range (`30000-39999`).
- **Standardized Tags**: `["d", "<identifier>"]` (required for addressable events), `["title", "<title>"]`, `["summary", "<short description>"]`, `["published_at", "<unix timestamp>"]`, `["location", "<location>"]`, `["price", "<number>", "<currency>", "<frequency>"]`, `["t", "<tag>"]` (category/topic tags).
- **Payload (.content)**: Free-form text/markdown description. SatBraid embeds the canonical CBOR (hex-encoded) in `.content` for strict self-certification (`compute_id`) and interoperability with other SatBraid nodes while simultaneously exposing standard NIP-99 tags (`title`, `summary`, `price`, `published_at`, `t=satbraid`, `d=<offer_id>`) for standard Nostr client visibility and relay indexing.
- **Transition Strategy**: Adapters support publishing under `30402` with full NIP-99 tags, while accepting both `30402` and legacy provisional kind `31987` on reads for seamless backward compatibility.

### NIP-44 / NIP-17 construction and limits

**`VERIFIED` 2026-09-07**, fetched both NIPs directly. **NIP-44**: secp256k1 ECDH → HKDF-SHA256
conversation key → per-message HKDF-expand for a ChaCha20 (RFC 8439) key, nonce, and HMAC-SHA256
key; MAC computed before signing, checked in constant time. The spec is explicit about what it
does **not** provide — no deniability, no forward secrecy, no post-compromise security, no
post-quantum security, relay-visible IP address, public `created_at`, and only partial message-
length obscuring via padding. **NIP-17** (private DMs): a three-layer rumor→seal→gift-wrap
construction built entirely on NIP-44 encryption plus NIP-59 gift-wrapping, using a fresh
ephemeral keypair per wrap so relays cannot identify participants; the spec explicitly claims "No
Metadata Leak" for identities, timing, and event kind, while also naming its own scaling limit
(not recommended past ~10 participants) and dependence on NIP-59 for spam mitigation.
**Relevance to SatBraid, if either NIP is later used for negotiation transport:** NIP-44's named
gaps (no forward secrecy, no post-compromise security, relay-visible IP/timestamp) are the actual
threat surface to design around, not assumptions to take on faith — this matters most for
negotiation messages that reveal commercial intent (offers/counters) even if their content-hash
based `ContractId`/`EventId` derivation is unaffected either way, since neither NIP is used by the
canonical encoding or hashing layer itself.

### MCP and A2A

**`VERIFIED` 2026-09-07**, fetched the MCP specification (version `2025-06-18`) directly. The
spec's own § Security and Trust & Safety states outright: **"While MCP itself cannot enforce
these security principles at the protocol level"** — consent, data privacy, tool safety, and
sampling controls are all named as implementor **SHOULD**s, not protocol-enforced guarantees.
This is a direct, primary-source confirmation of ADR-0005's stance, not merely an assumption
holding up by luck.
**Assumes:** **no security property whatsoever.** They are untrusted integration surfaces
(ADR-0005).
**If an MCP authorization feature exists and is strong:** it may improve usability. It MUST NOT be
relied on to bypass any authorization stage.
**A2A was `OPEN`, now `IDENTIFIED, NOT ADOPTED` (2026-09-07):** the earlier import declined to
guess which specification was meant. A candidate now exists and is published: the Agent2Agent
("A2A") protocol at [a2a-protocol.org](https://a2a-protocol.org/latest/specification/), currently
at version 1.0.0, describing itself as enabling "communication and interoperability between
independent, potentially opaque AI agent systems" without requiring shared internal state or
tools. **This identifies a candidate, it does not adopt one** — whether SatBraid targets this
specific spec (versus another, or none) is a design decision this row does not make. Resolve
before writing an A2A adapter, same as before.

### Covenant proposals

**`VERIFIED` 2026-09-07**, fetched the `bitcoin/bips` README's status table directly: BIP-119
(`CHECKTEMPLATEVERIFY`/CTV) is `Draft`; BIP-345 (`OP_VAULT`) is `Closed`; BIP-347 (`OP_CAT` in
Tapscript) is `Complete`. **Important distinction this row draws explicitly: these are BIP-process
document statuses, not network-consensus activation statuses.** A BIP marked `Complete` means the
specification text is finalized, not that a soft fork deploying it has activated on mainnet — that
would need its own deployment/activation record, the same kind of record BIP-341/Taproot's own
"activated at height 709632" line above provides, which no covenant proposal BIP presented here.
**No covenant proposal is confirmed active on Bitcoin mainnet by this check.** This does not change
the rule below — I-24 already requires SatBraid work without any of them regardless of status.
**Assumes:** not activated, and **not required** (I-24).
**If activated:** new constructions become possible. This would be an opportunity, never a
migration — the core architecture must continue to work without them.
**If a design ever requires one:** that design is out of scope for the core, not a roadmap item.

---

## Verification checklist

In rough priority order, highest first, because the top three gate the encoding work.

1. **Deterministic CBOR profile** — does the § 1 rule set admit exactly one encoding? Which
   libraries validate strictly?
2. **BIP-340 tagged hash** — exact construction.
3. **SHA-256** usage conventions for content and identifier derivation.
4. ~~**BOLT11** field semantics, expiry, and what a preimage proves.~~ `VERIFIED` 2026-09-07.
5. ~~**BOLT12** availability across LND and CLN.~~ `VERIFIED` 2026-09-07 (spec makes no universal-
   support claim either way; per-implementation availability itself remains unchecked, but the
   protocol already does not depend on it — see the "Rule" above).
6. ~~**NIP-47** methods, budget semantics, expiry, revocation.~~ `VERIFIED` 2026-09-07 — no
   protocol-level budget/expiry/revocation guarantee exists to rely on, confirming the existing
   "delegate nothing" design.
7. ~~**LND macaroon** caveat granularity; **CLN rune** restrictions.~~ `VERIFIED` 2026-09-07 — LND
   has no native amount/expiry caveat; CLN runes support both natively. See above.
8. ~~**Hold invoice** support and limits per implementation.~~ `PARTIALLY_VERIFIED` 2026-09-07 —
   mechanism and non-escrow status confirmed; force-close timing risk still open, see above.
9. ~~**NIP-44 / NIP-17** construction and security properties.~~ `VERIFIED` 2026-09-07. See above.
10. ~~**Taproot** activation details; **PSBT** version differences.~~ `VERIFIED` 2026-09-07 —
    Taproot mainnet height 709632; PSBT v0 (BIP-174) vs v2 (BIP-370) difference. See above.
11. ~~**MCP** specification version and authorization model.~~ `VERIFIED` 2026-09-07 — spec
    explicitly disclaims protocol-level enforcement. See above.
12. ~~**A2A** — identify the specification.~~ `IDENTIFIED, NOT ADOPTED` 2026-09-07 — a candidate
    spec exists; adoption is a separate decision. See above.
13. ~~**Covenant proposal** activation status.~~ `VERIFIED` 2026-09-07 — none confirmed active on
    mainnet; distinguishes BIP-document status from network-activation status. See above.

Items 1–3 are prerequisites for task T3 (encoding implementation). The rest can proceed in
parallel with kernel work.
