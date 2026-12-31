# Seller invoice binding v0

Defined by ADR-0018. This document specifies seller nomination of an invoice, not buyer spending
authority. The binding body is strict canonical CBOR per PROTOCOL_ENCODING_V0.md.

The body is an eight-entry map, integer keys 0 through 7:

- 0: ContractId, 32-byte byte string.
- 1: contract document digest, 32-byte byte string: `content_digest(encode(contract_to_value(contract)))`.
- 2: MilestoneId, unsigned u32.
- 3: seller AgentId, 32-byte byte string.
- 4: exact recipient amount in millisatoshis, unsigned u64, nonzero.
- 5: invoice digest, 32-byte byte string: `content_digest(exact_invoice_utf8_bytes)`.
- 6: Lightning payment hash, 32-byte byte string (SHA-256 of payment preimage).
- 7: exclusive binding expiry in Unix seconds, unsigned u64.

The signature is 64-byte BIP-340 over
`tagged_hash("satbraid/v0/sig/payment-binding", canonical_body_bytes)`, checked against the
contract seller. No signature or invoice text is inside the body. `content_digest` is the existing
tagged content hash, **not** raw SHA-256. The Lightning payment hash remains raw SHA-256.

The full canonical contract includes its declared id, buyer, seller, verifier and milestone
definitions. A document with the same id and different content must not accept the signature.
Invoice validation checks the exact invoice content, its own signature and fields independently.
Effective expiry is the earlier of binding expiry and invoice expiry. At expiry, reject dispatch;
an already-dispatched payment's eventual result remains reconcilable afterward.

There is no automatic fee allowance in this object. The host supplies a fee ceiling and must
reserve recipient amount plus that ceiling before wallet execution. The seller binding cannot
authorize a fee, a second payment, an on-chain fallback or another milestone.

`PaymentBinding::signing_digest` provides the message for a separate trusted signer. Production
code in this library never generates keys or signs. Rust constructors and verification exist;
a transport decoder/envelope is not yet defined. Do not treat arbitrary CBOR as accepted wire input.
