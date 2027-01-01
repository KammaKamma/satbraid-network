# ADR 0059: Settlement methods are an open list

- Status: Accepted (owner decision, 2027-01-01). The declaration is built; see "What is built".
- Supplements: ADR-0047 (acceptance stays a buyer act), ADR-0054 (metadata inside the description).
- No change to the architecture freeze or the frozen protocol codec.

## Context

Until now an offer could not say how a deal is settled. There was one way, and it was implied: the
buyer checks the work, accepts it, and pays over Lightning. People want others: an escrow, payment in
advance, meeting in person and handing over gold, or something nobody has thought of yet. This
project should not pick one for everybody, and it should not have to approve new ones.

## Decision

**An offer states the methods its author supports, and the list is open.**

1. The list stands at the end of the description: `translate a page [settlement: after-acceptance,
   in-person]`. The `OfferId` is a hash over the description, so nobody can change the list without
   changing the offer. A contract commits to the description, so it commits to the list too. Older
   versions show it as plain text.
2. A name is either one this project describes, or a name under a domain:
   `example.org/gold-handover`. Nobody has to ask for permission. A domain prevents accidental
   collisions; it does not prove who made the name up.
3. Each method has a *handling*: **automatic** (`satbraidd` carries it out), **planned** (designed,
   not built), or **by hand** (between the two parties). Programs show it. A name a version does not
   know is by hand, never automatic.
4. An offer without a list means `after-acceptance`, as before.
5. An offer that lists only methods SatBraid cannot carry out forms no contract through
   `satbraid-mcp`. Otherwise an agent would pay by Lightning for a deal meant to go through an escrow.

| Method | Handling | Meaning |
| --- | --- | --- |
| `after-acceptance` | automatic | The buyer checks the work first, then pays over Lightning |
| `escrow-2of3` | planned, [ADR-0060](0060-optional-two-of-three-escrow.md) | Bitcoin is locked first; any two of buyer, seller and arbiter release it |
| `upfront` | by hand | The buyer pays first and has to trust the seller |
| `in-person` | by hand | The parties meet and hand over what they agreed |

## Rules for anything that adds an automatic method

A new method may be as unusual as its author likes, as long as money that `satbraidd` controls obeys
these rules. They are the existing invariants, not new ones.

1. The owner turns it on. An agent, an offer or a counterparty cannot (I-33).
2. It never holds a key of the wallet and never raises a limit. The full amount counts against every
   limit from the moment it can be lost, not from the moment it is paid out (I-18, I-19, I-32).
3. One milestone is paid by one method. A milestone that is in an escrow is closed for invoices.
4. Silence, a timeout or a complaint proves nothing (I-9). It may end a deal. It may not punish.
5. It states in plain words what a person loses in the worst case.
6. It is an adapter. Nothing of it enters the kernel except an explicit, reviewed interface.

## What this does not decide

- **How a list becomes one choice.** An offer can list several methods, and `Quote` and `Counter`
  carry only an amount. Until that is solved, publish one offer per method when the choice matters.
  Solving it changes the encoding and needs its own ADR. **UNRESOLVED.**
- **Loading foreign code as a plugin.** A plugin that can move money is the most attractive target in
  the whole system. Today a new automatic method means a reviewed adapter. **UNRESOLVED.**
- **Stablecoins.** SatBraid counts in msat only. Somebody can offer another currency by hand under
  their own name. An issuer can freeze such a token, which is why this project builds nothing on one
  (compare ADR-0041).

## What is built

`crates/market::settlement`, `satbraid-nostr publish-offer --settlement`, `list-offers --settlement`,
`satbraid-nostr settlements`, the `settlement` argument of `publish_offer`, `publish_service_offer`
and `search_offers`, and a topic tag per method (`t=settlement-in-person`) for other Nostr clients.

`satbraidd` sees only the hash of the description, so rule 5 of the decision is enforced in
`satbraid-mcp` and not in the kernel. It protects an honest agent from a mistake. It does not stop a
hostile one; the owner's limits do that.

## Alternatives rejected

- **A fixed list.** Every new idea would need a release of this project.
- **A new field in `Offer`.** Breaks every older program for a text that is only a claim.
- **Nostr tags alone.** The `OfferId` does not cover them, and not every offer travels over Nostr.
