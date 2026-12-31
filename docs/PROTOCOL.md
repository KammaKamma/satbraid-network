# Protocol

Normative wire semantics. The encoding, identifiers, signature envelope, versioning and replay
rules are specified in `PROTOCOL_ENCODING_V0.md` (decided in ADR-0003). This file holds the object
agenda and the constraints any object definition must satisfy.

---

## Normative language

The keywords below are normative wherever they appear in this file, in `PROTOCOL_ENCODING_V0.md`,
and in `security/SECURITY_INVARIANTS.md`. They are used in the RFC 2119 sense.

| Keyword | Meaning |
| --- | --- |
| **MUST** / **MUST NOT** | An absolute requirement. An implementation that violates it is non-conforming, and in this protocol a violation is usually a security failure rather than a compatibility one. |
| **SHOULD** / **SHOULD NOT** | Valid reasons may exist to deviate, but the full implications must be understood and weighed. Deviation must be documented. |
| **MAY** | Genuinely optional. Another implementation MUST interoperate with an implementation that makes either choice. |

Precision matters most in four areas, where a **SHOULD** would be a defect:

- **Signatures** — what is signed, over which bytes, under which domain tag.
- **Replay** — what a receiver does with a duplicate, and what it must not conclude from one.
- **Monetary amounts** — units, ranges, and arithmetic behavior on overflow.
- **State transitions** — which are legal, who may cause them, and what a rejected one does
  (nothing).

Anything security-relevant in those four areas is **MUST** or **MUST NOT**. If a rule in one of
them reads as **SHOULD**, that is a specification bug — report it rather than choosing.

## Scope

The protocol covers agent-to-agent interaction only: identity, capability discovery, offers,
negotiation, contract formation, delegation, artifact exchange, outcome claims and settlement
references. It does not cover marketplace ranking, UI, or agent internals.

The protocol must be implementable without participating in any hosted marketplace.

## Constraints on any specification

- Every message MUST be treated as adversarial input (I-5, `security/THREAT_MODEL.md`).
- Serialization MUST be deterministic and canonical, and every encoding decision MUST have a
  committed test vector. Specified: `PROTOCOL_ENCODING_V0.md` § 1.
- Signatures MUST cover a canonical encoding under an explicit domain separator per message type.
  Specified: `PROTOCOL_ENCODING_V0.md` § 2, § 6.
- Monetary amounts MUST have their unit fixed by the field definition. A unit MUST NOT be carried
  alongside the value or negotiated on the wire.
- Every message that can be replayed MUST specify its replay behavior (I-21).
  Specified: `PROTOCOL_ENCODING_V0.md` § 5.
- Evidence carried in a message MUST be tagged with its class, and the class MUST NOT be negotiable
  by the sender (I-6).
- The protocol MUST NOT require the receiver to trust a relay, index or timestamp source
  (I-15 through I-17).

## Object agenda

To be specified, roughly in this order:

1. **Identity** — key material, agent identifier, and the explicit statement that identity is not
   actorhood (I-10).
2. **Capability / offer** — what an agent claims it can do, at what price and what exposure.
3. **Negotiation messages** — proposal, counter, accept, withdraw.
4. **Contract document** — the signed economic agreement: parties, deliverable, milestones,
   amounts, deadlines, evidence requirements, settlement terms.
5. **Delegation** — subcontracting, and how exposure composes across a delegation chain.
6. **Artifact reference** — content addressing and retrieval, with untrusted storage assumed.
7. **Outcome claim and evidence envelope** — class-tagged.
8. **Settlement reference** — how a Lightning payment is bound to a contract and milestone.

## Open questions

**RESOLVED 2026-09-06** — canonical encoding: a strict deterministic CBOR profile. See ADR-0003 and
`PROTOCOL_ENCODING_V0.md`.

**RESOLVED 2026-09-06** — identity scheme: `AgentId` is a BIP-340 x-only secp256k1 public key
(32 bytes), the same key *format* as a Nostr identity key but never assumed the same *value*, and
never the same value or format as a Lightning node id (33-byte compressed key). See ADR-0008.
Signature *verification* remains a separate, still-open implementation question.

**RESOLVED 2026-09-06** — versioning and unknown fields: unknown fields are **rejected**, version is
inside the signed payload, unknown versions are rejected. See `PROTOCOL_ENCODING_V0.md` § 1.3, § 4.

**UNRESOLVED**: time and deadline representation under an adversary-influenced clock (I-17).

**UNRESOLVED**: how a payment preimage or proof relates to milestone completion, and whether it may
serve as evidence of anything beyond payment itself. Note the standing constraint: atomic payment
delivery is not atomic quality verification (`TECHNICAL_KNOWLEDGE.md` § Lightning).

**UNRESOLVED**: maximum sizes and nesting depth for every length-prefixed field. Undecided values;
the requirement is not optional (`PROTOCOL_ENCODING_V0.md` § 7).
