# ADR 0064: A refund is a contract in the other direction

- Status: Accepted (owner decision, 2027-01-01 and 2027-01-02). Built in `crates/market::refund` and
  `satbraid-mcp`.
- Carries out stage 1c of [ADR-0060](0060-optional-two-of-three-escrow.md).
- Encoding, contract ids, the kernel and the payment path stay as they are.

## Context

A seller who was paid may want to give money back. Until now that was an unrelated payment: nothing
said what it was for. A new kind of payment would be a second way for money to leave a wallet, with
its own limits, replay protection and mistakes.

## Decision

1. A refund is an ordinary contract with the roles swapped. The original seller is its buyer and pays.
   The original buyer is its seller and receives.
2. Its description is exactly `refund [refund: <contract id>/<milestone>]`. Both signatures cover it.
3. It goes through the existing path: open, deliver, accept, pay. Every limit, approval and replay
   check of the payer applies. The original buyer's daily limit is not restored; otherwise two agents
   could pay and refund in circles past it.
4. The description has no reason and no other text. Both sides therefore write the same offer without
   exchanging it, and asking twice for the same amount gives the same contract id, which `satbraidd`
   opens and pays once.
5. `form_contract` and `open_contract` refuse an offer with this mark unless the original negotiation
   is given too and matches: the same contract id, the parties swapped, a milestone that exists, and
   at most its price. A text that only looks like a refund is refused as well.
6. A refund of a refund is refused.

## What it does not do

- **It does not show that the original was paid.** The payer's owner has to look that up. Somebody who
  never paid can ask for a refund in the correct form.
- **It does not add several refunds up.** Two different amounts for one milestone are two contracts.
  Only the payer's limits bound their sum. **UNRESOLVED**, because the kernel would have to read the
  description to know it.
- **`satbraidd` does not know that it is a refund.** It sees a digest. The comparison happens in
  `satbraid-mcp`, which an agent can go around. What holds then are the limits, as for any contract.
- **Nobody is owed a refund**, and one proves no fault. A promise of a refund is worth nothing as
  security (ADR-0060, rule 4).
- It needs a wallet that can pay on the original seller's side and one that can receive on the other.

## Alternatives rejected

- **A separate refund command in the kernel.** A second path for money, for something the first can do.
- **Giving the buyer's limit back.** See rule 3.
- **A reason in the text.** A stranger writes it, it changes the contract id, and with it the
  protection against paying twice. Reasons belong in private messages.

## Evidence

`adapters/mcp/tests/refund_payment.rs` drives the real kernel with a test wallet: paid once, not before
acceptance, not again with another invoice, not opened twice, and a second refund stopped by the daily
limit. A refund between two real wallets on regtest has not been run.
