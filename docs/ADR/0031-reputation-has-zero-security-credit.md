# ADR 0031: Reputation has zero security credit

- Status: Accepted
- Date: 2026-09-13
- Scope: resolves C-2 for production; preserves the v0.1 architecture and I-13/I-14.

## Context

The owner requested resolution of C-2 and C-4. C-2 confuses a possible incentive with
recoverable backing. An honest-looking history is also available to a patient attacker.
Future business may discourage an exit, but the protocol cannot seize that future business,
pay a victim with it, or establish a positive lower bound on its value to every attacker.
An actor already planning to retire can value future rent at zero.

R-10's joint condition does not supply its own inputs. For example, two opportunities to
steal 60 sats each both pass a local comparison against an assumed 100-sat reputational
loss; the joint exit gains 120 sats while losing that asset only once. Even the 100-sat
assumption is unverified. Unknown controllers, external relationships and adaptive exit
timing prevent a local ledger from certifying the joint condition for the open network.

## Decision

Reputation, history, trade volume and estimated future rent receive **zero security credit**.
They MUST NOT raise configured limits, reduce a reservation, offset a liability, establish
independence, or authorize a payment or penalty. This applies at the configuration boundary
and in adapters as well as inside the risk ledger; moving a score calculation outside the
kernel does not make it admissible.

Reputation may inform discovery or display. A conditional behavioral model may discuss
rent to lose, but that model is neither collateral nor a production guarantee. The joint
condition in R-10 is a research obligation, not a runtime approval rule. No positive
guaranteed rent loss has been established; production takes its guaranteed contribution as zero.

Explicit owner budgets remain the source of local limits. All six checks still apply;
`H_global` bounds the aggregate for one protected ledger, not all independently configured
hosts or the entire network. Multiple hosts need a shared enforced budget or separately
allocated budgets whose sum the owner accepts. Repeated authorized spending remains a loss
possibility; an open-exposure ceiling is not a lifetime loss ceiling.

Actual funds would require a separate enforceability, exclusivity, custody and release analysis.
This decision introduces no collateral facility and permits no netting of future receipts.

## Alternatives considered

- Per-identity reputation credit: rejected by Sybil creation and joint exits (R-5, I-10–I-14).
- A discounted or capped score: a haircut does not establish a positive lower bound.
- Wait for a universal deterrence proof: unnecessary for bounded operation with zero credit.

## Consequences and verification

C-2 is resolved as policy, not as proof that reputation never affects human or agent behavior.
No kernel API or wire format changes are required. `crates/risk/src/tests.rs` already checks
history-independent limits (`t14_limits_are_a_pure_function_of_configuration_not_of_history`),
the public input shape and concurrent global reservations; `proptests.rs` exercises aggregate
limits under random and concurrent reservations. These establish local accounting properties,
not global economic independence or safety of arbitrary deployment configuration.
