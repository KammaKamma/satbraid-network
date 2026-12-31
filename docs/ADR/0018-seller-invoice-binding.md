# ADR 0018: Seller-authenticated invoice binding

- Status: Accepted
- Date: 2026-09-09
- Context: BTC/LN/payment completion goal, following ADR-0017

## Decision

Add a seller-signed payment binding in `satbraid-payments`, using existing protocol canonical
CBOR and BIP-340 verification. The binding nominates an exact invoice for an exact milestone;
it is not a wallet authorization. The seller signature authenticates the invoice destination
without equating an AgentId with a Lightning node key. The invoice's own signature is still checked.

Bind both ContractId and a content digest of the entire canonical Contract document. Current
constructors accept declared ids without requiring canonical derivation, so id equality alone
would permit reusing the binding for a different document carrying the same id. Bind milestone,
seller, exact recipient amount, exact invoice content digest, payment hash and expiration as well.
Use a new object-specific signature tag; do not change existing canonical contract/event forms.
The exact format is specified once in `../PAYMENT_BINDING_V0.md`.

An authenticated binding has private construction, accessible only after verification against
the supplied trusted contract and time. The Lightning adapter retains it on a validated invoice
and enforces both invoice and binding expiration. The trusted host independently chooses network,
description expectation and routing fee ceiling. The seller cannot widen local fee policy.

The digest covers exact invoice bytes (including case). A changed representation requires a fresh
binding even if it denotes the same BOLT11 invoice. This avoids ambiguous content normalization.

## Security limits and follow-ups

Authentication proves seller nomination, not acceptance, contractual validity, independent actors,
payment execution or buyer consent. The caller must supply the kernel's admitted contract rather
than an agent-provided substitute. Kernel contract state, risk admission, single-use wallet policy
and node execution remain necessary. Same-hash reuse across independently signed bindings needs
global durable tracking at execution; this stateless type does not promise replay protection.

No node I/O, production signing, mainnet execution, new evidence authority or dependency direction
change is introduced. Persistent binding storage, kernel integration and transport decoding remain
follow-ups; all current mock rail behavior is unchanged by this decision.

## Validation

Committed canonical vector; mutation of every field, forged/wrong-domain signatures, same-id
document substitution, mismatched invoices, unknown milestones, wrong amounts and expiry checked.
The adapter integration uses actual synthetic BOLT11 and BIP-340 signatures with distinct keys.
