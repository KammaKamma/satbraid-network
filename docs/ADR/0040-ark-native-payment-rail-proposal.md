# ADR 0040: Ark-native (vTXO) payment rail (proposal, not decided)

- Status: **Rejected 2026-09-20 by [ADR-0051](0051-no-ark-native-rail.md)**, which took this
  document's own Option 0 recommendation. Read this file as the design study that produced the
  refusal, not as a plan. The single reopen trigger is Option B below — a `bark-wallet` release
  exposing a user-to-user hash-conditioned VTXO policy — and nothing short of it.
- Superseded by: ADR-0051.
- Original status: **Proposed.** Nothing here is implemented, and nothing in this document authorises code.
  This is the "own design document" [ADR-0039](0039-ark-bark-integration-proposal.md) requires
  before Phase B. Owner decision required: accept, reject, or amend.
- Date: 2026-09-19
- Context: ADR-0039 Phase A (`adapters/ark::ArkExecutor`, Lightning interop, signet only) is
  built. Phase B is Ark-*native* value transfer. Under the owner's standing "build all viable
  options, make the choice configurable" policy this document exists so Phase B is designed
  rather than skipped — but the finding below is that the design question comes back *negative*
  for the obvious shape, which is exactly why it is written down before any code.

## What `bark-wallet` 0.7.1 actually offers (read from source, not assumed)

Ark-native value movement is `Wallet::send_arkoor_payment` (out-of-round, immediate VTXO-to-VTXO),
`board_amount`/`board_all` (on-chain to Ark; needs an on-chain wallet and pays on-chain fees),
`offboard_vtxos` (Ark to on-chain), round participation (`join_next_round`, `join_delegated_round`)
and unilateral-exit accounting (`estimate_emergency_exit_fee`, `recover_vtxos`, the `Exit` system).

`ark-lib`'s `VtxoPolicy` has exactly five shapes: `Pubkey`, `ServerHtlcSend`, `ServerHtlcRecv` and
two `_v0` legacy variants. The only hash-conditioned policies are the two **server-mediated**
Lightning-bridge HTLCs — already used by Phase A. There is **no user-to-user, hash-conditioned
Ark-native output**. An arkoor payment produces a plain `Pubkey` VTXO for the recipient.

## The central finding: an arkoor payment has no verifiable receipt

This is the same problem [ADR-0038](0038-spark-native-payment-rail-proposal.md) found for a plain
Spark transfer, and it is fatal for the same reason. Every rail in this project proves delivery
by an `InvoiceReceipt`: a preimage that hashes to the contract's `payment_hash`, plus exact
amount/debit bounds, re-derived by the kernel side (`InvoiceReceipt::check`). An arkoor payment
carries no payment hash and reveals no preimage. What the payer can show afterwards is a wallet
movement and a VTXO id; only the recipient (or the server) can attest that the VTXO exists and is
spendable, and the payer cannot verify either. Treating "the wallet says it sent" as settlement
proof would let an untrusted rail's claim widen into an objective settlement — precisely what
`SECURITY_INVARIANTS` forbids ("no automatic economic consequence from evidence incapable of
supporting it"). Absence of a receipt is also not proof of non-payment (R-7), so it cannot simply
be treated as failure either: it is `Uncertain` forever.

## Additional Ark-specific hazards with no parallel in the existing rails

- **vTXO expiry mid-contract.** VTXOs expire and must be refreshed or exited. A VTXO paid to a
  seller at milestone time can expire before the seller acts; who bears that, and does a risk
  reservation in `crates/risk` outlive the VTXO it was priced against? Unanswered.
- **Boarding/offboarding are background, on-chain-cost operations** outside any milestone. If
  boarding funds becomes an asynchronous operation, `crates/risk` exposure accounting has a
  reservation whose backing is neither spent nor spendable. Unanswered.
- **Unilateral exit is the security backstop**, with its own fee market and timing. Exit fee
  estimates change with mempool conditions; a payment whose economic value depends on a future
  exit cost is not a fixed-debit payment.
- **Change VTXOs degrade** ("more uneconomical to exit with each payment", per bark's own docs),
  so repeated arkoor sends have a hidden, growing cost the debit ceiling does not see.
- **Same maturity risk as Phase A.** ADR-0039's "may corrupt your wallet on update" applies
  unchanged, and the Phase B surface (rounds, exits, recovery) is larger and less exercised than
  Lightning send.

## Options

**Option 0 — do not build an Ark-native rail. Recommended.** Ark value reaches counterparties
through Phase A (Lightning), which already has hash-bound receipts. Ark remains a *funding source*
behind `InvoiceExecutor`, not a separate rail. Cost: a counterparty who only accepts Ark addresses
cannot be paid. That is a market-reach limit, not a safety gap.

**Option A — Ark-native as an *unverifiable, bounded* rail.** A `PaymentRail`-style trait whose
receipt is a distinct type that can never satisfy `InvoiceReceipt` (type-level separation, like
`crates/evidence`), so it can never close conservative exposure on its own. Settlement would need
an independent objective check (e.g. the recipient's own signed acknowledgement, which is a
*seller-controlled* claim — R-2/R-7 territory) or bounded exposure with no automatic consequence.
This spends design budget to obtain a rail that by construction cannot settle anything alone.
Not recommended unless an independent verification path is found.

**Option B — wait for a hash-conditioned Ark-native primitive.** If a future `bark-wallet` exposes
a user-to-user HTLC/PTLC output, Ark-native transfer could carry the same preimage-bound receipt
as Phase A and Spark-HTLC, and this ADR should be superseded by a design against that API. Until
then, revisit only on a `bark-wallet` release note that names such a policy.

## Recommendation

Option 0 now, Option B as the trigger to reopen. Configurability (the owner's standing policy) is
satisfied by the existing seams: the operator already chooses *which* `InvoiceExecutor` (CLN,
Breez, Ark) backs the invoice rail; no additional Ark-native switch is warranted while there is no
receipt-bearing Ark-native primitive.

## Non-goals

Not a decision to implement anything. Not a claim Ark-native payments are unsafe in general — a
statement that this project's settlement model needs a payer-verifiable receipt and this API does
not provide one. No mainnet path, ever, in any Ark work.
