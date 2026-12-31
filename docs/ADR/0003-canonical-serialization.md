# ADR 0003: Canonical serialization

- Status: Accepted
- Date: 2026-09-06
- Specification: `docs/PROTOCOL_ENCODING_V0.md`

## Context

Every signature, every identifier and every test vector in the protocol depends on how an object
becomes bytes. The choice fixes the signature format, the contract-id derivation, the content
digest and replay protection, and every independent implementation inherits it. Changing it later
is a protocol version break, not a refactor — it touches contracts, test vectors, Nostr transport,
A2A, signatures and interoperability simultaneously.

`crates/protocol` deliberately derives no `Serialize` so that this decision would not be made by
accident (ADR-0001, task T1).

Two constraints shape the choice. Independent implementations are a project goal, so an encoding
that only Rust gets right is a failure. And all input is adversarial (I-5), so the encoding must
make non-canonical input a **parse error**, not something to normalize.

## Decision

**A strict deterministic CBOR profile**, specified in full in `docs/PROTOCOL_ENCODING_V0.md` rather
than by reference to an external document, so that a conformance test does not depend on citing a
specification correctly.

The load-bearing choices:

1. **Deterministic subset.** Definite-length encoding only, minimal-length integers, canonical map
   key ordering, no floating point, no duplicate keys, no tags beyond those the spec names. Every
   value has exactly one valid encoding.
2. **Non-canonical input is rejected.** A decoder MUST NOT re-canonicalize. Re-encoding means a
   signature covers different bytes than the sender signed, which is a forgery surface, not a
   compatibility feature.
3. **Unknown fields are rejected.** Ignoring unknown fields under a signature lets a sender show
   different content to different verifiers — the same signed bytes read two ways. Forward
   compatibility is handled by explicit versioning instead.
4. **Explicit version inside the signed payload.** A verifier that does not know the version rejects
   the object rather than interpreting the part it recognizes.
5. **Domain-separated hashing.** Every signature and every identifier is computed over a tagged
   hash, so a signature over one object type can never be replayed as a signature over another.
6. **SHA-256** as the hash function throughout, for `ContentDigest`, `ContractId` and `EventId`.

## Alternatives considered

- **Canonical JSON (JCS-style).** Human-readable and native to Nostr transport, which is a genuine
  advantage. Rejected because number handling is a canonicalization hazard across languages —
  JavaScript's single numeric type makes exact integer round-tripping implementation-dependent
  above 2^53, and monetary values are exactly what must round-trip exactly. A JSON profile that
  forbids numbers and encodes amounts as strings would work, but at that point the readability
  argument is largely gone.
- **Custom TLV.** Maximum control and the smallest specification surface. Rejected because every
  independent implementation would need a hand-written codec with no library support, which
  maximizes the risk of divergent implementations — the exact failure mode the project cares about,
  since two honest implementations disagreeing is indistinguishable from cheating
  (`docs/math/COMPOSITE_HYPOTHESES.md` R-18, environmental divergence).
- **Protobuf / Cap'n Proto.** Mature tooling, but neither has a canonical byte-level encoding as a
  first-class guarantee; protobuf explicitly does not guarantee deterministic serialization across
  implementations. Unusable for signing.

CBOR is chosen because it has a specified deterministic profile, broad library support in Rust,
TypeScript and Python, and a compact binary form — and because the restricted subset is small
enough to specify exhaustively in one document.

**`NEEDS_EXTERNAL_VERIFICATION`:** that the named Rust, TypeScript and Python CBOR libraries can be
driven to produce and *strictly validate* this profile. If none can validate strictly, the project
writes its own validator over a standard decoder. The decision does not depend on any library.

## Consequences

- Task T3 implements the encoder/decoder with byte-exact test vectors, round-trip property tests,
  and negative tests: non-canonical encodings, unknown fields, duplicate keys, non-minimal integers
  and indefinite-length forms must all be **rejected**, and each needs a vector.
- `crates/protocol` may then derive or hand-write serialization. Whether `serde` is used at all is
  an implementation detail deferred to T3; the currently unused `serde` dependency should be
  removed if T3 does not need it.
- `ContentDigest` and `ContractId` in `crates/protocol` lose their UNRESOLVED markers.
- Strict rejection of unknown fields means adding a field is a version bump. That is the intended
  cost, chosen over silent divergence between verifiers.
- Depends on invariants I-5 (adversarial input) and I-21 (replay). Supports the domain separation
  that replay protection needs.

Deliberately **not** decided here: the identity scheme and its relationship to Nostr and Lightning
identifiers (separate ADR), and deadline representation (I-17).
