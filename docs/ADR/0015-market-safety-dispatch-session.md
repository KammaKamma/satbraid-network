# ADR-0015: Bounded local market-safety dispatch sessions

Date: 2026-09-09. Status: accepted for the owner-authorized continuation.
Extends ADR-0014 with an optional local trusted-host orchestration API; does not change the
frozen kernel, protocol schema, settlement authority or existing execution paths.

## Problem

A caller that reconstructs a Review can forget a previous denial. Separate preflight and callback
calls also let concurrent callers pass the same review and dispatch an operation multiple times.
The adapter needs a bounded, testable integration primitive before a real executor can use it.

## Decision

A DispatchSession owns one immutable constitution and a trusted host providing evidence checks,
time and the executor callback. None can be replaced by request data. One mutex serializes
registration, reevaluation, revocation, closure and dispatch. One full request is bound per
contract root: changing any field requires a different contract; duplicate registration does
not replace the review, clear denial or reset the clock. This is a local reference invariant,
not proof that different contract roots represent independent tasks or economic actors.

Dispatch reevaluates the stored exact request under the lock and marks it Attempted before the
host callback. Callback success and failure both consume the attempt. An unwinding host panic
poisons the mutex and all later calls fail closed. No retry, removal, reopen, reset, clone or
restore API exists. Revoked reviews and attempted reviews occupy capacity permanently for the
session. A fixed upper bound limits retention. A closed session cannot dispatch or register.

Revocation/closure is serialized with dispatch: if it wins first no callback starts; if dispatch
wins first the callback is already attempted. These APIs do not terminate asynchronously spawned
work. The synchronous callback must be bounded and must not reenter the session. Unresponsive
trusted host code can block the session; it cannot be safely preempted by this pure Rust library.

## Limits

At-most-once callback invocation is NOT exactly-once external execution. A crash or callback error
can leave an external effect uncertain. No retry is authorized here. Multiple sessions, restarts,
clones and restored snapshots do not share state and are NOT replay/rollback protected. Durable
single-writer authority, recovery reconciliation and an independent anchor remain UNRESOLVED.
The production host must authenticate requests, enforce capabilities and map task/target roots
to immutable operations without mutable lookup/DNS substitution. An ALLOW does not grant new
capabilities, legal truth, settlement or punitive authority. No real host implementation is
included; synthetic hosts in tests demonstrate the boundary mechanics, not evidence validity.
