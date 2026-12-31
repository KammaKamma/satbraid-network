# ADR-0014: Local market-safety evaluation without settlement authority

Date: 2026-09-09. Status: accepted for the bounded implementation authorized by the owner briefs.

Keep activity, jurisdiction, baseline, authorization and performance separate. Implement a pure
adapter-side evaluator with a locally configured immutable constitution. Agent votes, reports,
classifier text and evidence digests cannot activate policy or establish facts. The trusted host
supplies evidence verification via a Rust trait; this is an explicit external trust boundary,
not a proof of law or ownership. Never expose this trait as an agent-supplied verdict endpoint.

The result is an admission/execution preflight, not an execution or payment capability. No wire
schema, kernel transitions, bonds or settlement behavior change. Existing contracts do not acquire
safety protection retroactively. A reviewed request is compared in full on execution preflight;
actual execution must eventually consume it atomically in a trusted executor.

No rollback-resistant storage exists in the repository. Keep denials monotone within a live
review, provide no deserialize/restore path for that review, and fail closed on missing review.
Cross-process/backup/clone protection is UNRESOLVED pending an independently anchored durable
single-writer authority store. No in-memory high-water mark is advertised as solving rollback.

No punitive API is provided: the repository has no safety collateral custody/reservation or
reproducible safety-offense verifier. Adding a pretend slash would violate R-6/R-7. No global
rule list or actual jurisdiction law is invented. Governance is the locally trusted operator
configuration, not identity counts. Global governance legitimacy remains UNRESOLVED.
