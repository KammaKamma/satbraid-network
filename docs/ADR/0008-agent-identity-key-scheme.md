# ADR 0008: Agent identity is a BIP-340 x-only public key, distinct from Nostr and Lightning identity

- Status: Accepted
- Date: 2026-09-06

## Context

`AgentId` (`satbraid-primitives`) has been an opaque 32-byte value since Task 1: no key semantics,
no validation, "proves nothing at all" by design. `docs/PROTOCOL.md` and
`docs/PROTOCOL_ENCODING_V0.md` § 3.4 both flag the same open question: what an `AgentId` *is*, and
its relationship to a Nostr public key and a Lightning node identity — "three separate identifiers"
that "must not be silently conflated," because conflating any two "would let one role vouch for
another," which I-11 forbids.

This is not a green-field choice. Two decisions already on record constrain it:

- **ADR-0003** fixed the canonical encoding around SHA-256 and BIP-340 tagged hashes.
  `PROTOCOL_ENCODING_V0.md` § 2 already uses the BIP-340 tagged-hash construction for
  content-addressing, independent of any signature.
- **`PROTOCOL_ENCODING_V0.md` § 6** already fixes the signature envelope's `sig` field at exactly
  **64 bytes**, and `AgentId` is already fixed at exactly **32 bytes** (`AGENT_ID_LEN`). A 32-byte
  public key with a 64-byte signature is the BIP-340 Schnorr shape; it is also what Nostr identity
  keys already use (NIP-01: secp256k1, x-only, 32-byte pubkeys, Schnorr signatures). Leaving the
  *key type* undefined while its *byte lengths* were already fixed elsewhere would mean the project
  drifts onto a specific curve by incidental convergence rather than by a recorded decision — the
  exact failure mode this ADR process (ADR-0000) exists to prevent.

A Lightning node identity, by contrast, is a secp256k1 **compressed** public key — 33 bytes, a
different point encoding entirely (BOLT #7). This is load-bearing for the decision below: it is not
merely inconvenient to equate an `AgentId` with a Lightning node id, it is a type mismatch before
any policy argument is even needed.

Separately from format: I-10 and I-11 hold regardless of key type. Nothing about *which* keys are
used changes that one identity is not one economic actor, or that two ids are not independent
merely because they are different keys. This ADR fixes a *format and relationship* question; it
does not touch, weaken, or need to restate the Sybil-resistance question, which `R-4` in
`docs/security/REJECTED_MECHANISMS.md` ("identity-count-based independence") already covers and
this ADR must not re-litigate.

## Decision

**1. `AgentId` is defined as a BIP-340 x-only secp256k1 public key: 32 bytes, matching
`AGENT_ID_LEN` and the 64-byte signature slot already fixed in
`PROTOCOL_ENCODING_V0.md` § 6.**

This settles the *intended meaning* of the 32 bytes. It does **not** change today's code or its
guarantees: `AgentId::from_bytes` and `TryFrom<&[u8]>` remain infallible-by-construction and
perform no curve validation. Constructing an `AgentId` still proves nothing — not that the bytes
are a valid curve point, not that a signature has ever been produced with them, not that anyone
holds the corresponding private key. That is unchanged and is not weakened by naming the intended
key type; it is the same "a type name must never imply that something was checked" rule the crate
already states, applied to a now-named format instead of an unnamed one.

**2. Relationship to a Nostr public key: same key *format*, independent key *value* by default.**

Nostr identity keys are also 32-byte x-only secp256k1 public keys with BIP-340 Schnorr signatures
(NIP-01). The formats coincide. The values **MUST NOT** be assumed identical anywhere in the
economic kernel: no code in `crates/primitives` through `crates/core` may treat a Nostr event's
pubkey field as an `AgentId`, or vice versa, without an explicit, separately-signed statement
binding the two — and no such binding mechanism is defined by this ADR (see Open questions below).

Reasoning: Nostr is transport and discovery, not truth (I-16). A relay-observable key is
enumerable, spoofable-in-appearance (nothing stops an attacker from publishing events under any
public key), and outside this kernel's trust boundary by construction (`docs/ARCHITECTURE.md`
layer 5, no dependency edge into the kernel). If an `AgentId` *were* defined as "whatever pubkey
signed this Nostr event," the discovery layer would be silently promoted into an identity oracle
for the economic kernel — exactly the failure `docs/PROTOCOL.md` warns against, and a structural
violation of the same kind ADR-0005 closes for the LLM boundary, one layer over.

An implementation **MAY** choose, as a private operational convenience, to generate one keypair and
use it for both roles. This ADR neither requires nor forbids that operational choice. What it
forbids is the **protocol or kernel relying on or assuming** that reuse — every exposure check,
every contract-authorization check, every place `docs/security/SECURITY_INVARIANTS.md` requires an
`AgentId` must be written and reasoned about against `AgentId` alone, never inferred from a Nostr
event's signer.

**3. Relationship to a Lightning node identity: never the same value, never interchangeable.**

A Lightning node id is a 33-byte compressed secp256k1 public key; an `AgentId` is a 32-byte x-only
public key. They cannot be numerically equal — different length, different point encoding — so no
code may treat one as the other, cast between them, or store them in the same field.

Beyond the format mismatch, the cardinality argument from `docs/PROTOCOL.md`'s own framing applies
independently: many distinct agents commonly and legitimately share one Lightning node (a shared
routing node is normal infrastructure, not an anomaly), and a single agent may route payments
through several nodes over its lifetime. Neither "one node ⇒ one agent" nor "one agent ⇒ one node"
holds, so a Lightning node id could not stand in for an `AgentId` even if the byte formats
coincided. No exposure limit, no counterparty check, and no risk-engine logic (queue Task 5) may
key off a Lightning node id as if it identified an economic actor (I-10, I-11).

## Alternatives considered

- **Leave `AgentId`'s key type fully undefined indefinitely**, treating it as an opaque
  application-specific handle with no cryptographic meaning until some future signature-scheme ADR.
  Rejected: the byte lengths in `PROTOCOL_ENCODING_V0.md` § 6 (64-byte signature) and this crate
  (`AGENT_ID_LEN = 32`) already committed the project to *a* shape. Deferring the naming of that
  shape risks a second, disagreeing decision being made by accident later (e.g., someone assuming a
  32-byte compressed-but-truncated key, or a raw SHA-256 digest with no key meaning at all) with no
  record of why the encoding-layer byte lengths were chosen the way they were.
- **`AgentId := Nostr public key`, by type alias or documented equality.** Rejected for the I-16
  reasoning above: it would make agent identity — the thing risk and contract validation reason
  about — a function of a transport-layer, untrusted-by-design value.
- **`AgentId := Lightning node id`.** Rejected on format grounds alone (33 vs. 32 bytes), and
  independently on the cardinality grounds above (I-10, I-11).
- **A fourth, protocol-specific curve or key format**, unrelated to secp256k1. Rejected: nothing
  about agent identity needs to diverge from the curve ADR-0003 already committed the tagged-hash
  and signature-envelope design to. A second curve in the same signed-object model would add
  verification complexity (a verifier must know which curve applies to which field) for no stated
  benefit.

## Open questions — left `UNRESOLVED` by this ADR

- **Signature verification implementation.** This ADR names a key *format*; it does not choose a
  cryptography library, write verification code, or implement key generation. That remains gated by
  "do not invent cryptography" and by Task 2 (canonical encoding), which is itself blocked on
  `docs/EXTERNAL_TECH_STATUS.md` verification items 1–3.
- **Key generation, storage and rotation** for an `AgentId`'s corresponding private key. Not
  addressed here; belongs with `crates/wallet-policy` or a dedicated key-management ADR.
- **Whether and how a deployment may cryptographically bind an `AgentId` to a specific Nostr key or
  Lightning node**, for cases where that binding is a genuine, intentional protocol feature rather
  than an operational coincidence — and, if such a binding exists, how it is revoked or rotated.
  Left open rather than designed here: a binding mechanism has its own attack surface (a forged or
  stale binding) that deserves its own ADR, not a paragraph in this one.
- **Multi-device or multi-key handling** for a single logical agent holding more than one signing
  key concurrently. Not addressed; nothing in this ADR assumes one agent holds exactly one key,
  since I-10/I-11 already forbid drawing actor-count conclusions from key count in either direction.

## Consequences

- `crates/primitives/src/identity.rs`'s `AgentId` doc comment is updated to point at this ADR. No
  behavioral change: no new field, no validation, no change to `AGENT_ID_LEN`.
- `docs/PROTOCOL.md`'s "identity scheme" open question is marked resolved, pointing here — the same
  pattern ADR-0003's encoding decision used.
- Unblocks queue Task 4 (the contract event fold, ADR-0004): an event's "author identity" field can
  now be stated as a BIP-340 x-only public key structurally, without yet requiring the signature
  *verification* code that checks it.
- `docs/PROTOCOL_ENCODING_V0.md` § 3.4 still says the identity scheme "is `OPEN` and requires its
  own ADR" — this ADR is that ADR, but updating that file's own text is out of this task's allowed
  files and is left as a follow-up (recorded in `HANDOFF.md`) rather than done here.
- Encodes I-10, I-11, I-16. Does not touch, weaken, or attempt to resolve the Sybil-resistance
  question (I-10's "identity creation is free and unbounded" stands exactly as before) — see `R-4`
  in `docs/security/REJECTED_MECHANISMS.md`.
