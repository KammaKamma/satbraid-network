# ADR 0060: Complaints, redelivery and an optional two-of-three escrow (proposal)

- Status: **Proposed.** The direction is an owner decision (2027-01-01): check first, then pay, and an
  escrow for those who want one. Stages 1a ([ADR-0061](0061-redelivery-after-a-complaint.md)),
  1b ([ADR-0063](0063-terms-before-the-start.md)) and
  1c ([ADR-0064](0064-a-refund-is-a-contract-in-the-other-direction.md)) are built, **nothing else is**,
  and nothing here authorizes code that moves money. Each stage below needs its own review.
- Builds on: ADR-0011, ADR-0029, ADR-0030, ADR-0047, ADR-0059.
- Model: `python3 scripts/models/escrow_model.py`. It is small; read its header for what it leaves out.

## Context

What happens today when the work is wrong:

- The buyer has not paid yet, because payment needs acceptance. So the buyer needs no refund in the
  usual case. The seller carries the risk: the buyer already has the files.
- `MilestoneDisputed` was a dead end until ADR-0061: no second delivery, no later acceptance.
- There is no time limit for complaints, and a refund after payment does not exist.

Earlier research rejected every *automatic* compensation: witnesses who redo the work, a share of the
price when nobody is at fault, and random samples by the buyer. In each of them one side controlled
the number that decided the outcome (I-33, [REJECTED_MECHANISMS](../security/REJECTED_MECHANISMS.md)).
This proposal contains none of them: no bond, no penalty, no vote, no reputation.

## Stage 1: complaints without an escrow

1. **Terms before the start.** Both sides sign: the text that says what counts as a fault, the time to
   complain after delivery, and the highest number of redeliveries (0 to 3).
2. **Redelivery.** From `Disputed` the seller may deliver again until that number is reached, and the
   buyer may still accept. Without a maximum a buyer could demand free work for ever.
3. **Time limits change nothing by themselves.** The kernel has no clock it can trust (I-17). A passed
   limit is a fact both programs show. It pays nobody and blames nobody (I-9).
4. **A refund is a voluntary payment** from the seller that names the contract, the milestone and the
   original payment. It counts against the seller's limits like any payment. It does not give the
   buyer's daily limit back: otherwise two colluding agents could pay and refund in circles past it.
   A promise of a refund has zero security value.

## Stage 2: the escrow

One Bitcoin output per milestone, funded by the buyer before the work starts. It can be spent by:

| Path | Who | When |
| --- | --- | --- |
| release or refund by agreement | buyer and seller | always |
| decision for the seller | seller and arbiter | always |
| decision for the buyer | buyer and arbiter | always |
| timeout | buyer alone | `timeout` blocks after funding |

The arbiter never holds the money and cannot move it alone.

### Rules

1. **Both sides accept the arbiter.** Each owner keeps a list of arbiters they accept. If no name is on
   both lists, there is no escrow. An agent cannot add a name.
2. **The arbiter's fee is fixed in advance and the same for both decisions.** It is paid only for a
   decision. This removes a reason to prefer one side. It does not make the arbiter work well.
3. **The timeout is long enough**: agreed delivery time, plus complaint time, plus three times the
   longest absence, plus the time until a transaction is final. In the model one block less is enough
   for an honest seller to lose the pay.
4. **Everyone recomputes the address** from all keys and all paths before funding. The Taproot internal
   key must be provably unusable, otherwise its owner can take the money past all the rules.
5. **Keys are made for one milestone**, never the agent's Nostr or contract key. The identity key signs
   which escrow key belongs to it, under its own domain tag.
6. **The whole amount counts as exposure from funding** until a final spend, in every existing limit,
   plus a new limit per arbiter across all contracts.
7. **A milestone in escrow cannot be paid by invoice**, and the other way round.
8. **There is a smallest amount**, because funding and spending each cost a network fee. Below it, use
   small steps with `after-acceptance`.

### What it protects, and what it does not

With an honest arbiter who is reachable and judges correctly, the honest side loses at most the fee.

- **An arbiter who works with one side takes everything in that escrow.** Two of three keys always
  spend, and Bitcoin cannot restrict where the money goes without opcodes that are not active. Whether
  the arbiter and the other side are the same person cannot be found out (I-36). Bisq removed the
  arbitrator's key from its two-of-three in 2019 for this reason, among others
  ([Bisq](https://bisq.network/blog/trade-protocols/)). Only the amount limits the loss.
- **A limit per arbiter does not stop one arbiter with many names.** Only the total limit does.
- **If the arbiter disappears, a cheating buyer waits for the timeout** and gets the money and the work.
  Without a timeout the money could be stuck for ever. Somebody has to get it; the buyer paid it in.
- **The honest side pays the arbiter.** A cheat can therefore demand up to that fee for giving in.
- **The arbiter sees the work.** Repeated disputes can be used to read a seller's material (I-37).
- **An arbiter that is a language model can be talked into a decision** by text in the delivery.
- A decision is an opinion. It never becomes an `ObjectiveSettlementProof` and proves no fraud.

An escrow therefore replaces trust in the other side by trust in the arbiter. Programs must say this
before the owner turns it on.

### Why this is not a rejected mechanism

R-6 rejects automatic penalties from opinions. Here the amount, the arbiter and both outcomes were
agreed by both sides beforehand, nothing beyond that amount can be lost, and a person or program they
chose decides. R-4 rejects counting identities; the three keys are roles, not votes. R-7 rejects
timeouts as proof; this timeout returns a deposit and establishes nothing.

### Alternatives

- **Hold invoices on Lightning.** The money can wait only as long as the payment may stay open, it
  blocks the channels of everyone on the route, and whoever knows the preimage decides alone.
- **Two of two without an arbiter.** Nobody can be bribed, but each side can hold the money hostage.
- **Arbiters with a bond, or a panel of arbiters.** More keys from people nobody can tell apart.
- **Signing both possible payouts in advance** and letting the arbiter only choose between them. It
  limits the arbiter to outcomes both sides agreed on, and may be the better construction. With only
  two outcomes the worst case is the same. To be compared before stage 2 is built. **UNRESOLVED.**

## Order of work

| Stage | Content | Money at risk |
| --- | --- | --- |
| 1a | `Disputed` allows redelivery up to a maximum, and acceptance | none |
| 1b | Terms in the negotiation and in the contract; old contract ids stay the same | none |
| 1c | Voluntary refund linked to the original payment | regtest |
| 2a | Build and check the escrow output and its transactions, with test vectors for every path | none |
| 2b | Limits: exposure from funding, per arbiter, one method per milestone | none |
| 2c | The whole flow on regtest, including reorganisations and a missing arbiter | regtest |
| 3 | Outside review. Mainnet stays closed until [MAINNET_GATE](../security/MAINNET_GATE.md) is met | |

## UNRESOLVED

- How terms are negotiated. Terms written by one side alone are an attack surface (I-33).
- How long "longest absence" and "final" are on the real network. No number here is a recommendation.
- How a cheap complaint is prevented from costing the seller more than the milestone is worth.
