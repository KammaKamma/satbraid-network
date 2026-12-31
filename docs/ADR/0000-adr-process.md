# ADR 0000: ADR process

- Status: Accepted
- Date: 2026-09-06

## Context

The project spans multiple AI sessions and models with no shared conversational memory.
Architectural reasoning must survive in files or it is lost, and a decision that is re-litigated
every session is a decision the project does not actually have.

## Decision

One decision per file, named `NNNN-short-slug.md`, append-only. Status is one of Proposed,
Accepted, Rejected or Superseded. A decision that changes gets a new ADR that supersedes the old
one; the old file stays, with its status updated and a pointer forward. Rejected options are
recorded, because knowing what was refused and why is the point.

Each ADR states: context, the decision, alternatives considered, and consequences — including
which security invariants it depends on or affects.

Not everything needs an ADR. Write one when the choice is expensive to reverse, when it touches an
invariant in `SECURITY_INVARIANTS.md`, or when a future session would otherwise be tempted to
revisit it.

## Consequences

Slight overhead per decision, in exchange for handoffs that do not lose reasoning. `AI_CONTEXT.md`
carries only the summary of rejected patterns; the reasoning lives here.
