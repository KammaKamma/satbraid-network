# Payment approval v0

This document fixes the canonical public envelope a trusted human-facing signer may use to
authorize one invoice payment above the locally configured human-approval threshold. It defines
no signer implementation and grants no authority by construction alone.

## Trust boundary

The hardened kernel host is configured with exactly one BIP-340 x-only public key. The request
does not carry or select that key. An agent may relay the body and signature, but the risk ledger
verifies them against the host-configured key inside its atomic check-and-reserve operation.
Transport authentication is independent and never substitutes for this signature.

## Canonical body

The body is deterministic CBOR using the repository's strict canonical codec. It is a map with
exactly these unsigned-integer keys in order; missing, duplicate, reordered, unknown and trailing
fields are refused.

| Key | Type | Meaning |
| --- | --- | --- |
| 0 | 32-byte byte string | contract id |
| 1 | 32-byte byte string | seller/counterparty AgentId |
| 2 | unsigned integer within `u32` | milestone id |
| 3 | 32-byte byte string | digest of exact invoice UTF-8 bytes |
| 4 | 32-byte byte string | Lightning payment hash |
| 5 | unsigned integer | exact recipient amount in msat |
| 6 | unsigned integer | maximum total debit in msat, including fees |
| 7 | unsigned integer | exclusive expiry in trusted Unix seconds |
| 8 | 32-byte byte string | nonzero signer-generated approval nonce |

The BIP-340 message is:

`tagged_hash("satbraid/v0/sig/payment-approval", canonical_body_bytes)`

The committed digest vector in `crates/risk/src/approval.rs` covers all nine fields and the domain
tag. It is independent from seller payment-binding and contract-event signatures.

## Admission and replay

The core compares every payment field to the authenticated seller binding and the host-fixed fee
ceiling. The risk ledger then verifies the configured approver, signature, nonzero nonce, exact
reservation scope and trusted expiry. Approval satisfies only the human-threshold gate; maximum
single-payment, contract, counterparty, global and rolling-daily limits remain mandatory in the
same locked reservation operation.

Approved admission has a new append-only journal record kind. Existing record bytes do not
change. Recovery reauthenticates the seller binding and approval at the original admission time,
restores the reservation, and retains the existing milestone/payment-hash replay latch. Reusing a
signature for another action fails cryptographically; repeating the same action cannot dispatch
again because admission is durable and rollback anchored before the first dispatch.
