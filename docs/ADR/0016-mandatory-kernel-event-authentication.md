# ADR-0016: Mandatory authentication at the economic kernel boundary

Date: 2026-09-09. Status: accepted. Resolves TASK_QUEUE C-6 under the owner's instruction to
finish all open tasks. No frozen dependency direction changes.

## Decision

1. Kernel::apply_event authenticates before any state lookup/insertion, transition, risk
   reservation, wallet authorization or rail call. Adapter authentication alone is insufficient.
   ContractLog remains a pure, role/sequence/state validator for simulation and deterministic
   folding. It cannot invoke a payment rail and is not an economic authority by itself.
2. All event kinds require a valid signature, including advisory/liveness events. Unsigned
   cancellation, timeout or delivery can influence subsequent payable transitions as well.
3. A SignedContractEvent envelope structurally carries the event and its 64-byte signature.
   Construction asserts nothing; the kernel verifies every submission. The envelope is separate
   from the canonical event body, so body encoding, EventId and the existing event signature tag
   remain unchanged. No unsigned apply method, feature flag or test-only kernel bypass exists.

Use the existing verify_event_signature implementation and its satbraid/v0/sig/event tag. It
covers contract reference, sequence, author and the entire event kind/payload. All malformed and
mismatching signatures are typed authentication refusals with no state/economic effect.
Signatures are authentic statements by keys, not objective proof of delivery, legality, independence
or uncompromised agents. Existing role/evidence/risk/wallet checks still run after authentication.

## Compatibility and remaining limits

This intentionally breaks the in-process Kernel API: callers must wrap an event and signature.
No on-disk migration exists because Kernel is in memory only. Legacy unsigned event logs cannot
be silently imported into an economic kernel; they need externally obtained authentic signatures.
The low-level raw ContractLog API remains available for non-authorizing validation only.
No production key/signing code is added; deterministic test keys are synthetic fixtures only.

Signature bytes stay outside identity derivation per PROTOCOL_ENCODING_V0 section 3.3. The
existing body/version-field discrepancy is not changed by this boundary fix and remains a
separate protocol-encoding task. This is not a new signed wire codec or a claim of full v0 wire
conformance. No duplicate envelope format or new domain tag is introduced.

A valid signature still needs sequence/role validation. In-process replay is rejected by the
existing contract log. Restored/duplicated kernels and forked histories require durable replay
state and remain UNRESOLVED. A signature on Opened authenticates its author; it does not establish
all parties' agreement signatures or resolve the separate signature-count policy.
