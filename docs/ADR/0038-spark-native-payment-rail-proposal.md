# ADR 0038: Spark-native payment rail (decided)

- Status: **Accepted (owner decision, 2026-09-15): Option B, dual-rail.** The owner's instruction:
  "make both, then let people choose, customize" — build Lightning (`InvoiceRail`) and Spark
  (`SparkPaymentRail`) as two independent rails, both wireable into one `Kernel`/`HardenedKernel`
  instance simultaneously, with which rail a given payment uses being a caller-supplied/config
  choice rather than a single fixed-at-construction rail. This also resolves the "single-rail vs.
  dual-rail" sub-question this document originally left open: dual-rail, chosen. Standing project
  policy from the same instruction: when an engineering question has two or more viable designs,
  default to building the viable ones and making the choice configurable, rather than force one —
  apply this to future either/or calls in this area unless a specific case has a real reason not to
  (e.g. a security property only one option preserves).
- Date: 2026-09-15 (proposed); decided 2026-09-15
- Context: continuation of [ADR-0037](0037-breez-sdk-lightning-executor.md) (`adapters/breez`,
  Phase 1, Lightning-only). The owner's instruction was Ark, Spark *and* Lightning; this document
  is the design proposal for the Spark half.

## Why this needs a decision, not just code

`satbraid_payments::InvoiceRail` (ADR-0017) is BOLT11-shaped by construction:
`InvoiceAdapter::validate_scope` parses the "invoice" string as a `lightning_invoice::Bolt11Invoice`
and checks its embedded network/payee/amount/description-hash fields against trusted
`InvoiceTerms`. A bare Spark address is not a BOLT11 invoice — it carries none of that embedded
structure — so it cannot be validated by the existing code path, and `crates/payments` (where
`InvoiceRail` lives) is frozen: changing its trait shape needs a superseding ADR before code, per
`CLAUDE.md`. This document proposes that design rather than skip the process because the change
feels small.

## What a Spark-native payment actually is, concretely

Researched against `breez-sdk-spark` (the same SDK Phase 1 already integrates), not guessed:

- A bare Spark address carries no amount, hash or expiry of its own — those are supplied
  separately by the sender, unlike a BOLT11 invoice which encodes them.
- `SendPaymentOptions::SparkAddress { htlc_options: Option<SparkHtlcOptions> }` — when
  `htlc_options` is set (`SparkHtlcOptions { payment_hash: String, expiry_duration_secs: u64 }`),
  a Spark-native send becomes an **HTLC transfer**: the receiver must present the preimage to
  claim it, exactly the same payment_hash-commit / preimage-reveal shape this project already
  relies on for Lightning (`docs/security/WALLET_SECURITY.md` § 7's "atomic delivery" model).
  Without `htlc_options`, a Spark-native send is a plain, unconditional transfer — no atomicity,
  no preimage, nothing for this project's existing receipt-checking discipline to verify against.
- **Recommendation embedded in this proposal**: only the HTLC-carrying form should ever be used by
  this project's payment path. A plain Spark transfer gives up exactly the property
  (`InvoiceReceipt`'s preimage/amount cross-check) every other rail in this project is built
  around, for no offsetting benefit available here. This is not a decision that needs owner
  input — it follows directly from I-9/I-19 and every existing rail's own discipline — but is
  stated explicitly so a future session does not "simplify" it away.

## Two designs considered

**Option A — generalize `InvoiceRail`/`InvoiceAdapter` to a pluggable destination parser.**
Replace the hard-coded `Bolt11Invoice::parse` call in `validate_scope` with a small
`DestinationParser` trait (`fn parse(&self, destination: &str) -> Result<ParsedTerms, _>`),
implemented once for BOLT11 and once for Spark addresses; `InvoiceAdapter` becomes generic over
both the parser and the executor. Pro: one trait, one validation path, less duplication. Con:
`InvoiceRail`'s own method names (`validate_invoice`, `pay_invoice`) and its API surface
(`AuthenticatedPaymentBinding`, `PaymentPermit`) are named around "invoice" throughout
`crates/payments`/`crates/wallet-policy`; forcing a Spark address through that vocabulary is a
readability cost paid everywhere the trait is used, not just here.

**Option B — a new, parallel `SparkAddressRail` trait**, structurally mirroring `InvoiceRail`
(`validate_destination`/`pay`/`lookup`) but named and typed around Spark's actual terms (address,
payment_hash, expiry, amount — no embedded invoice fields to cross-check, since a bare address
carries none). Pro: no naming mismatch, no risk of subtly breaking the existing, already-reviewed
BOLT11 path while generalizing it. Con: a second trait family in `crates/payments`, and
`crates/core::Kernel`/`HardenedKernel` would need a second rail slot (today there is exactly one:
mock **or** invoice, chosen at construction — see `kernel.rs`'s `Rail` enum) or a decision about
how a contract's milestone selects which rail applies.

**This proposal's lean, not a decision:** Option B. The naming cost in Option A is paid by every
future reader of `crates/payments`/`crates/wallet-policy`, permanently; the structural cost in
Option B (one more enum arm, one more trait) is paid once, locally, by whoever wires it in. But
this is exactly the kind of judgment call `CLAUDE.md` reserves for the owner when it touches
frozen architecture — recorded as a lean, not asserted as settled.

## What Option B would concretely add (design only, not implemented)

- `crates/payments::spark`: `SparkPaymentRail` trait (`validate_destination`, `pay`,
  `lookup_payment` — same three-stage shape `InvoiceRail` already uses, same "no variant may
  imply misconduct" `PaymentError` discipline).
- `crates/core::Kernel`/`HardenedKernel`: a second optional rail slot, or a `Rail` enum arm
  (`Rail::Spark(Box<dyn SparkPaymentRail>)` beside today's `Rail::Mock`/invoice-mode fields) — the
  exact shape depends on whether a single kernel instance should ever hold both an invoice rail
  and a Spark rail simultaneously (letting one contract's milestone choose Lightning vs. Spark at
  payment time) or only one rail per kernel instance (simpler, matches today's one-rail-per-kernel
  shape, but means an operator running both needs two kernel instances). **This sub-question is
  also left open here, not decided.**
- `adapters/breez::SparkExecutor` (naming TBD): a sibling to `BreezExecutor` implementing
  `SparkPaymentRail` via `SendPaymentOptions::SparkAddress { htlc_options: Some(..) }` /
  `list_payments` filtered by `PaymentDetailsFilter::Spark`. Same trust-posture caveats as
  `BreezExecutor` (seed-based signing until external-signer mode lands), same regtest-only
  construction.

## Non-goals, unaffected by this proposal

Ark is untouched by this document — a different protocol, no relationship to Spark beyond both
being Bitcoin L2s, and explicitly out of scope here (see ADR-0037 item 2). Mainnet is unaffected —
`breez-sdk-spark`'s `Network` enum stays `Regtest`-only in whatever executor implements this.

## 2026-09-15 addendum: an adapter-only sub-slice landed, the trait design is still not decided

Owner instruction, same day: proceed with Spark-native support "as far as you can do soundly and
verifiably in one session." Read narrowly: this authorizes doing the engineering work this
proposal already scoped, not this document's own Status line — that line's condition ("the owner
accepts, rejects or amends this document") is specifically about `crates/payments`, which stays
frozen and untouched below.

What landed: `adapters/breez::BreezExecutor::send_spark_htlc`/`lookup_spark_htlc` — the executor
half of Option B's third bullet (`adapters/breez::SparkExecutor`), built directly against
`breez-sdk-spark`'s real `SendPaymentOptions::SparkAddress { htlc_options: Some(..) }` /
`PaymentDetails::Spark { htlc_details, .. }` / `PaymentDetailsFilter::Spark` types (confirmed
against the pinned SDK's actual source via the same Docker cargo-git-checkout volume Phase 1 used
— not guessed). Always sends with `htlc_options` set, per this document's non-negotiable
recommendation above; a completed payment is only accepted as a receipt if the *HTLC-level*
status is also `PreimageShared`, not just the outer payment status (a red-team addition beyond
what this proposal originally specified — an internally inconsistent record, e.g. `Completed`
outer status with a `Returned` HTLC status, is refused rather than trusted on one field alone).
The Lightning and Spark-HTLC send paths share one `BreezSdk` instance and therefore one flat
`idempotency_key` namespace in the SDK itself; the key derivation now folds in a per-method domain
tag so a payment hash reused across both methods cannot collide into the same idempotency key
(regression test: `idempotency_key_domain_separates_lightning_from_spark_htlc`). 7 new unit tests
added, all passing; `adapters/breez`'s fmt/clippy/test gate re-verified green afterward inside a
Linux container against the real pinned SDK.

What deliberately did **not** land, because it would cross the actual frozen boundary this
document exists to gate: no `SparkPaymentRail` trait, no `crates/payments` change, no
`crates/core::Kernel`/`HardenedKernel` rail-slot change, and therefore nothing in this repository
calls `send_spark_htlc`/`lookup_spark_htlc` yet — the same "adapter capability, not yet reachable
from a kernel" position `BreezExecutor`'s Lightning half was in before *its* wiring landed (see
ADR-0037's corresponding addendum). Option A vs. Option B, and the one-rail-vs-two-rail `Kernel`
question this document leaves open above, are both still genuinely undecided — an engineering
session choosing one under a broad "finish Spark support" instruction, without the owner reading
this document's own trade-off section first, is exactly the outcome this Status line exists to
prevent.
