# Market-safety implementation and limits

2026-09-09. Decision: [ADR-0014](../ADR/0014-local-market-safety.md).
Implementation: `adapters/market-safety`, a standalone Rust adapter library. It provides local
preflight and trusted-host dispatch orchestration, **not an integrated marketplace enforcement
or slashing system**. Dispatch lifecycle: [ADR-0015](../ADR/0015-market-safety-dispatch-session.md).

## Repository audit before implementation

- Contract schema: `crates/protocol/src/contract.rs`; canonical signed documents and milestones.
  No activity, jurisdiction, safety-policy binding or safety collateral fields.
- Listings: `crates/market/src/index.rs` and protocol offers; discovery has no settlement edge.
- Settlement: `crates/core/src/kernel.rs::apply_event` composes contract state, risk reservation,
  wallet authorization and rail execution. A milestone acceptance can trigger payment directly.
- JIT authority: wallet-policy issues single-use payment authorizations. These authorize payments,
  not cyber execution. Desktop policy leases are a separate runtime control.
- Bond/slash/D2/adjudication: no safety bond custody, punitive verdict verifier, D2 safety protocol
  or slash executor exists. General objective milestone verification is not an offense verifier.
- Identity/permissions: declared agent keys and local desktop capabilities exist; identity does
  not establish ownership, jurisdiction or independent economic control.
- Persistence/restore/migration: core and desktop policy state are in memory. Neither has an
  independently durable anti-rollback anchor. File-backed discovery is not authority storage.
- Tests: root baseline passed 265 unit tests plus 2 doc tests. New adapter has 14 tests, including
  multi-case attack tests and a committed SHA-256 binding vector.

## Gaps and minimal changes

Activity semantics were absent: add distinct information/research/trade/production/cyber classes.
The taxonomy is explicit; no text or keyword classifier is implemented. The trusted verifier must
establish the activity and observable workflow. Hidden intent remains UNKNOWN.

Jurisdictions were absent: add roles for buyer, provider, execution, target, delivery, subject,
authorizing principal and shipping origin. Each constitution rule selects the relevant roles.
The resolver checks all selected roles and its exact resolution version. A missing, invalid or
unverified location is UNKNOWN; conflicting legal results combine with DENY precedence. Empty
role sets mean the operator explicitly requires no jurisdiction evaluation for that activity;
they must not be used to represent missing research about applicable law.

Legal evidence was absent: `EvidenceVerifier` is an injected trusted-host interface. Its legality
method receives the whole request, constitution and time, including the legal rule-set root.
Actual law/licence/age/consent/ownership verification remains UNRESOLVED. No jurisdiction-specific
legal claim or legal advice is encoded. Hashes identify evidence; they do not validate its content.

Global policy was absent: the constitution explicitly maps activity to baseline, rule ID, role
requirements and authorization requirements. The local operator is the configuration authority.
No vote, report-count, reputation or relay-count activation path exists. A constitution value is
configuration, not proof of legitimate global governance. Updating the configuration invalidates
an existing review, including same-version content replacement; existing signed contracts are
unchanged and do not become retroactively governed by this adapter.

Cyber scopes were absent: every cyber action requires verified authorization even if an operator
omits the requirement flag. Scope includes exact targets, actions, prohibitions, principal,
evidence, version and half-open validity interval. Invalid evidence produces UNKNOWN; verified
scope mismatch produces non-punitive DENY. Targets must be pinned resolved endpoint/account
identifiers, never re-resolved domain strings. Trusted DNS/ownership validation is not implemented.

Binding was absent: review stores full policy and request privately. Preflight compares them
exactly before reevaluation, checks expiry, and retains any prior DENY. Its domain-separated
commitment includes every field using ordered sets/maps, fixed-width integers and tagged lists.
The encoding is adapter-local v1, not a protocol codec change. No caller-supplied root is trusted
instead of comparing the values. A review cannot be deserialized, cloned or restored by this API.

## State-machine and integration impact

The library supports listing/contract admission assessment followed by an execution preflight.
The optional DispatchSession additionally retains these reviews and guards a trusted host callback;
its lifecycle and guarantees are specified below.
ALLOW/DENY/UNKNOWN are separate from contract performance. No settlement or performance method can
clear the review's denial latch. Neither assessment nor preflight returns an execution capability.

The existing marketplace, desktop SPAWN paths and kernel are **not wired to this library**.
Doing so safely requires a trusted evidence provider, authenticated operator configuration,
contract-to-review storage, and a real executor that enforces the exact reviewed operation together
with capability checks. DispatchSession now serializes local preflight with one callback attempt;
the real executor, authenticated admission and durable authority store still need integration.
Passing an ALLOW boolean through MCP would let the untrusted agent forge
approval and is intentionally not implemented. Generic shell execution cannot be advertised as
pinned cyber-scope enforcement. Delegation is not provided; a child needs a separate review and
an independently enforced parent ceiling. No claim of end-to-end TOCTOU prevention is made.

No punitive states, safety bonds or slash transactions are fabricated. There is no monetary type,
wallet/payment dependency, or conversion from assessment to settlement proof in this library.
Before slashing is possible, the kernel needs an agreed offense predicate, reproducible exact-bound
proof verifier, authenticated evidence custody, exclusive collateral reservations, durable
idempotent effect tracking and an appeal/finality policy. All are UNRESOLVED. A performance PASS
must not be mistaken for safety approval; the current kernel has no safety hook enforcing that
future integration requirement.

No migration is needed: no existing schema or persistent data changed. In-process denial retention
is tested. Backup rollback, restart, clone, concurrent independent writers and migration replay are
UNKNOWN. A new review can forget an old denial; preventing that requires an external durable
single-writer authority store plus an independently retained monotone anchor. Neither a hash nor
an in-memory sequence number closes that gap.

## Red-team results

- SYBIL_POLICY_CAPTURE: adversary controls proposals/identities; expected no count authority.
  Actual: no proposal/vote activation API. Trusted operator compromise remains outside protection.
- COLLUDING_BUYER_SELLER: both submit claims; expected independent evidence boundary.
  Actual: fake verifier can lie because it is trusted host code; no production verifier exists.
  Collusion detection is UNKNOWN, not claimed solved by signatures.
- FALSE_REPORT_SLASHING / AI_CLASSIFIER_FALSE_POSITIVE: fabricated reports/model labels;
  expected no monetary effect. Actual: no report-to-proof, punitive or monetary API exists;
  unverified classification yields UNKNOWN. This does not establish a working slash path.
- JURISDICTION_SPOOFING: invalid location evidence; expected UNKNOWN. Actual: tested including
  missing locations and multi-jurisdiction conflicts. Authentic real-world location remains a
  verifier trust assumption.
- AUTHORIZATION_FORGERY: buyer assertion or unverified evidence; expected no ALLOW. Actual:
  UNKNOWN tested for all three cyber classes. A compromised trusted verifier can still lie.
- SCOPE_EXPANSION / TOCTOU_TARGET_SWAP: replace target, task, contract, action, jurisdiction or
  expiry after review; expected refusal. Actual: exact comparison and changed commitments tested.
  Actual OS/network execution is not integrated and must enforce the same binding atomically.
- SPLIT_CONTRACT_LAUNDERING / HIDDEN_ILLEGAL_SEMANTICS: hidden parent workflow or false activity;
  expected UNKNOWN where evidence is insufficient. Actual: classifier uncertainty yields UNKNOWN;
  recognizing concealed intent is not implemented and cannot be guaranteed under this model.
- POLICY_DOWNGRADE: older version or altered rules under the same version; expected refusal.
  Actual: both rejected by full policy comparison in tests. Trusted configuration bootstrapping
  and preserving policy history across restart remain UNRESOLVED.
- POLICY_ROLLBACK: newer DENY followed by ALLOW; expected retained DENY. Actual: live-review test
  passes. Restoring an older process/database state is not protected; no restore API is supplied.
- BOND_DOUBLE_ALLOCATION: concurrent reuse of collateral; expected exclusive reservation.
  Actual: no safety bond exists; no prevention claim, no new collateral mechanism added.
- RESOURCE_EXHAUSTION: oversized target collection; expected bounded evaluator work. Actual:
  rejects over 64 entries before verifier invocation, tested. Allocation during future parsing,
  verifier CPU/I/O and whole-service request rates still require separate limits.

## Security property records

TESTED: three-way composition. Protects against unknown-as-allow and deny overwritten by unknown;
not false trusted facts. Requires exact verifier evidence; assumes trusted host. Failure mode:
false trusted ALLOW. Tests cover all pairs.

TESTED: research/trade separation. Protects against automatic transfer of a transaction rule to
information; not intentional operator rules restricting information. Requires correct activity
classification. Failure mode: hidden execution mislabeled as research.

TESTED: scope binding and local deny monotonicity. Protects against mutation inside a live review;
not execution races outside the library or restored state. Requires pinned identifiers, trusted
time and verified authorization. Failure mode: bypassing preflight or losing authority state.

TESTED structurally: no punitive conversion. Protects against this library moving collateral from
reports, classifier output or missing evidence. Does not protect an external caller that invents
its own penalty. No evidence can authorize slashing through this API; no such capability exists.

UNKNOWN: global legal truth, ownership, Sybil independence, safety collateral, durable rollback,
real execution scope enforcement and hidden multi-contract intent. None is marked PROVED.

## Systems-safety brief disposition

The second brief's P0/P1/P2 concerns are requirements for future integrations, not implemented
protocol guarantees: relay partition/equivocation and history withholding need reconciliation and
freshness semantics; relay count cannot establish independence. Spam/resource costs need bounded
parsers, admission quotas and rate limits. Relay payment schemes need independently purchased
service rather than subsidized self-traffic. Lightning availability and HTLC/liquidity exhaustion
need payment-rail-specific handling. Cascades need aggregate budgets/depth limits outside agent
control. Update signing/rollback, emergency freeze, retention, graph privacy, correlated compromise
and manipulated price signals remain UNRESOLVED. The new library introduces none of these
mechanisms and does not grant policy power to agents, relays, prices, reports or storage counts.

Sensitive evidence stays behind the verifier boundary; the model stores opaque roots, with no
logging or public transport. Roots can still leak correlation or permit guessing low-entropy
content. Access control, salted commitments where appropriate and retention must be designed by
the evidence host; a digest is neither confidentiality nor semantic proof.

## 2026-09-09 follow-up: local clock rewind

Review preflight now retains the greatest trusted timestamp it has observed, initialized at
review creation. A lower timestamp returns UNKNOWN without invoking evidence verification.
A previously observed DENY still wins. Expiry followed by a clock rewind cannot reactivate the
same review. Repeated equal timestamps remain valid; malformed policy/request attempts do not
advance the clock. The commitment still binds immutable policy/request data, not transient state.
Four regression tests cover expiry rewind, clock recovery, denial precedence and invalid-request
clock poisoning (18 adapter tests total). This is TESTED within one live review only. Trusted time,
restart/clone/backup rollback protection and durable authority remain external prerequisites.

## Bounded dispatch lifecycle (ADR-0015)

`session::DispatchSession` pins the constitution and trusted host for one process lifetime. The
host owns evidence verification, clock sampling and execution mapping. A request supplies none of
these. The session retains one exact request/review per contract root; identical registration
is idempotent, while altered tasks, targets, activities, jurisdiction, scope, evidence or expiry
under that root are rejected. Duplicate registration cannot replace a denied, revoked or attempted
review or reset its clock. Different contract roots do not establish independent tasks/actors.

The local lifecycle is Reviewed -> Revoked or Reviewed -> Attempted. Verdicts remain separate:
Reviewed can hold ALLOW, DENY or UNKNOWN, and revocation does not invent a safety offense. A single
mutex orders registration, refresh, dispatch, revoke and close. Dispatch samples host time and
rechecks the stored operation, refuses anything except ALLOW, records Attempted and then invokes
the synchronous host callback under the same lock. Both callback success and failure consume the
attempt. Unwinding poisons the lock; future calls fail closed. A returned success is not an
objective completion proof. No settlement/performance/bond transition was added.

Revocation that precedes dispatch prevents the callback. If dispatch wins, revoke reports
AlreadyAttempted; it cannot claim asynchronous work stopped. Close prevents new registration and
dispatch but waits for a callback that already holds the lock. The host must not reenter the
session and must bound its own execution time. A stuck host blocks local availability. The mutex
does not lock external evidence sources, DNS, clocks or capabilities: the real executor must
preserve those bindings at the actual action boundary.

Capacity is explicitly configured from 1 through 4096 retained contracts. Full capacity rejects
new entries before evidence verification. Revoked/attempted records remain stored, preventing
replay through eviction. This bounds retained in-process entries; it does not prevent admission
DoS, request allocation overhead, slow verifiers or an operator creating many sessions. Caller
rate limits, authenticated admission and per-operation resources remain host responsibilities.

TESTED: at-most-once callback attempt per contract in one live session. Protects
against parallel duplicate dispatch and retry after host failure; not process-crash replay or
external duplicate effects. Requires one shared session and a trusted executor. Failure mode:
external effect uncertain after a crash/error. There is deliberately no retry/reset API.

TESTED: retained local denial/revocation and immutable contract binding. Protects against same-root
re-registration laundering and target/scope replacement; not fresh contract roots, new sessions,
restored memory or hidden parent workflows. Requires authenticated local routing to the same
session. Failure mode: bypassing/reconstructing the session erases the local history.

TESTED: concurrency and terminal-state behavior. Sixteen simultaneous dispatch calls invoke the
host once; competing registrations retain one winner; dispatch/revoke races produce only the two
serialized outcomes; closure waits for the callback and blocks subsequent contracts. Exhaustive
short-sequence tests explore 512 action triples for successful and failing hosts (1024 sequences),
covering dispatch, revoke, close, evidence changes, clock rewind and duplicate registration.
Additional tests retain denial, reject uncertain/expired requests, exercise host panic poisoning,
reject oversized input and preserve terminal entries at capacity.

Persistence/restore/migration status is unchanged: no disk format or recovery API was added.
Independent sessions, restart, backup, cloning and rollback remain UNKNOWN. Real-world evidence,
operator authentication, exact OS/network execution, parent authority attenuation, aggregate
monetary exposure and punitive proof remain outside this implementation. No global/legal rule,
new dependency, kernel hook or externally reachable tool was introduced.
