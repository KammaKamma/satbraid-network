# ADR 0039: Ark (`bark-wallet`) integration (proposal, not decided)

- Status: **Accepted (owner decision, 2026-09-19): "Ark go".** Supersedes the 2026-09-15 hold. The
  owner accepts `bark-wallet`'s self-described wallet-corruption-on-update risk for signet/regtest
  use. Phase A (Lightning interop via `ArkExecutor: InvoiceExecutor` in `adapters/ark`, signet-only)
  is authorised; Phase B (Ark-native vTXO payments) still needs its own design document. No mainnet
  path, ever, in this work.
- Date: 2026-09-15
- Context: continuation of the owner's Ark/Spark/Lightning instruction. [ADR-0037](0037-breez-sdk-lightning-executor.md)
  covers Lightning (done, Phase 1), [ADR-0038](0038-spark-native-payment-rail-proposal.md) proposes
  the Spark-native design. This document is Ark.

## The risk `bark-wallet` names about itself

Checked directly against Bark's own docs and FAQ before proposing anything, per this project's
"research rather than guess" discipline this session has followed throughout:

> Bark is experimental software, and using it with real bitcoin is reckless and can result in loss
> of funds. Updating bark ... may corrupt your wallet — development prioritizes velocity over
> backward compatibility, and known bugs and vulnerabilities can still lead to loss of funds. Bark
> is currently in beta and should only be used on signet or testnet for testing purposes.

Multiple independent security audits have reportedly been completed, and — despite the beta
status — a Bark deployment is reportedly now live on Bitcoin mainnet elsewhere. Neither fact
weakens the wallet-corruption-on-update warning, which is a software-maturity risk this project's
existing "mock/regtest/signet before mainnet" discipline (`docs/security/WALLET_SECURITY.md` § 5,
I-26) does not fully cover: that discipline protects against a wrong *network*, not against a
dependency whose own maintainers describe routine upgrades as able to corrupt wallet state
regardless of network. **This is the actual decision to make first, before any trait design**:
does the owner want this project depending on software that describes itself this way at all
right now, even confined to signet/regtest? This proposal takes no position on that question — it
is stated here so it is decided deliberately rather than inherited by default from "well, it's not
mainnet, so it must be fine," which is not the same evaluation.

## What Ark actually is, and how it relates to Spark and Lightning

Unrelated to Spark beyond both being Bitcoin L2s: Ark pools users into a shared on-chain UTXO and
issues short-lived virtual UTXOs (vTXOs) coordinated by a server (an ASP — Ark Service Provider);
Spark is statechain-based (FROST threshold key rotation, no shared-UTXO tree). `bark-wallet`
(MIT, `Wallet` type, v0.7.1 as of this writing) is the reference Rust implementation, led by a
company called Second.

Two genuinely different integration shapes, found by reading `Wallet`'s actual public API rather
than assuming Ark support means one thing:

1. **Lightning interoperability** — `bark-wallet` can pay and receive standard BOLT11 invoices
   directly (`pay_lightning_invoice`, `bolt11_invoice`, `check_lightning_payment`,
   `try_claim_lightning_receive`), almost certainly via submarine swaps against the ASP,
   structurally the same shape `adapters/breez::BreezExecutor` already fills for Spark. **This
   could reuse the existing `satbraid_lightning::InvoiceExecutor` trait unchanged** — no new
   design needed, the same way Phase 1 needed none.
2. **Ark-native (vTXO) payments** — `send_arkoor_payment` (out-of-round, immediate Ark-to-Ark),
   `board_amount`/`board_all` (on-chain → Ark), `offboard_vtxos` (Ark → on-chain), round
   participation (`join_next_round`), unilateral-exit accounting (`estimate_emergency_exit_fee`,
   `recover_vtxos`). This has no BOLT11 or Spark-address analog at all — it is a materially
   different value-transfer model (shared UTXO trees, expiring vTXOs, round-based settlement,
   unilateral exit as the actual security backstop) needing its own design, more involved than
   ADR-0038's Spark-native proposal, not less: boarding/offboarding and exit accounting have no
   parallel in either existing rail today.

## What this proposal recommends, if the owner accepts doing this at all

**Phase A (small, decision-light beyond the risk question above): Lightning interoperability
only**, via a new `ArkExecutor: satbraid_lightning::InvoiceExecutor` in a new `adapters/ark` crate
— same trait, same `InvoiceAdapter<E>` validation boundary, same shape as
`adapters/breez::BreezExecutor`, so no `crates/payments` change and no new ADR needed for the
trait itself (this document is the ADR for the *dependency*, not a new trait). Signet-only by
construction (`bark-wallet`'s own guidance, stricter than this project's usual
regtest-or-better default given the corruption warning above), with the wallet-corruption risk
documented as prominently in the crate's own README as `adapters/breez`'s trust-posture section is.

**Phase B (large, needs its own design document when reached): Ark-native vTXO payments.** Not
scoped here beyond naming it — boarding, offboarding, round participation and exit accounting each
carry distinct economic and operational semantics (`docs/security/ECONOMIC_SECURITY.md`-adjacent
questions: what does a vTXO expiring mid-contract mean for an admitted risk reservation? what
happens to `crates/risk`'s exposure accounting if boarding funds becomes a background operation
outside any milestone?) that deserve their own careful pass, not a paragraph in this document.

## Non-goals

Not a decision to implement anything. Not a claim that Ark is unsafe in general — only a report of
what its own maintainers say about it, surfaced so the owner decides with that in front of them.
Unaffected by ADR-0037/0038's own open questions (external-signer mode, Spark-native trait design)
— those are independent decisions.

## Addendum 2026-09-19: Phase A implemented; Phase B design written

Phase A is built as `adapters/ark::ArkExecutor` (see its README): `bark-wallet` `=0.7.1`, signet
hard-coded, receipt re-derived from the wallet's movement history, never run against a live Ark
server. Two API facts found while reading `bark-wallet`'s source: its paid-invoice record holds only
the preimage (amount and fee come from the movement record), and `estimate_lightning_send_fee`
exists so the fee can be capped before dispatch. Phase B is designed in
[ADR-0040](0040-ark-native-payment-rail-proposal.md) (`Proposed`, recommends not building).
