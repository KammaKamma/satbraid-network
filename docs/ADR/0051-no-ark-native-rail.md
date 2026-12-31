# ADR 0051: No Ark-native rail. Ark stays a funding source behind the invoice rail

- Status: Accepted
- Date: 2026-09-20
- Decides: **ADR-0040**, which was `Proposed` and said in its own first line "Owner decision
  required: accept, reject, or amend." This is the reject line. ADR-0040 moves to `Rejected`,
  superseded by this file.
- Under: ADR-0039 (Ark Phase A), I-1, I-6, R-2, R-7.

## Context

ADR-0040 designed the Ark-native (vTXO) rail that ADR-0039's Phase B would need, and its own
recommendation came back **negative**: Option 0, do not build it. It has sat `Proposed` since
2026-09-19 because deciding it was filed as an owner call.

Leaving it `Proposed` is not neutral. A design document that recommends against itself, left
undecided, is an open invitation for a later session to read the design and build it — which is
exactly the failure mode `REJECTED_MECHANISMS.md` exists to prevent, and exactly what happens when
a rejection is recorded as an unanswered question instead of as an answer.

## Decision

**Rejected. No Ark-native payment rail.** Ark remains what Phase A made it: a *funding source*
behind `InvoiceExecutor`, reaching counterparties over Lightning, which has hash-bound receipts.

The decisive reason is one sentence of ADR-0040's, and it is not a matter of taste:

> An arkoor payment carries no payment hash and reveals no preimage.

Every rail in this project proves delivery with an `InvoiceReceipt` — a preimage hashing to the
contract's `payment_hash`, with exact amount and debit bounds, **re-derived by the kernel side**.
What an arkoor payer can show afterwards is its own wallet's movement and a VTXO id. Only the
recipient or the server can attest the VTXO exists and is spendable, and the payer cannot verify
either. Accepting that as settlement would let an untrusted rail's own claim widen into an
objective settlement proof (I-1). The symmetric error is equally unavailable: a missing receipt is
not proof of non-payment (R-7), so it cannot be scored as failure either. An Ark-native payment is
therefore **`Uncertain` forever, by construction** — not because the code is immature, but because
the API carries nothing that could resolve it.

`ark-lib`'s `VtxoPolicy` has five shapes and the only hash-conditioned ones are the two
**server-mediated** Lightning bridge HTLCs Phase A already uses. There is no user-to-user
hash-conditioned Ark output to build against.

### Why not Option A (an unverifiable, type-separated bounded rail)

ADR-0040 offered it and did not recommend it. Declining it explicitly, because "bounded and
type-separated" is the shape this project reaches for elsewhere and someone will ask:

The separation would work — a receipt type that can never satisfy `InvoiceReceipt` is exactly the
`crates/evidence` pattern, and it would hold. The problem is what is left afterwards. A rail that
by construction cannot close exposure on its own needs an independent objective check to be worth
anything, and the only candidate ADR-0040 could name is the recipient's own signed acknowledgement
— a **seller-controlled claim about whether the seller was paid** (R-2). Building a whole rail
whose settlement step reduces to "the party who profits says it happened" is worse than not having
the rail, because the type separation makes it *look* disciplined.

## The reopen trigger, stated narrowly so it is testable

ADR-0040's Option B, and only that: **a `bark-wallet` release exposing a user-to-user,
hash-conditioned (HTLC/PTLC) VTXO policy.** Not "Ark matures", not "Ark gets popular" — a specific
primitive, checkable in a release note in about a minute. If it ships, supersede this ADR with a
design against that API; the rest of the rail machinery is already shaped to accept it.

Everything else in ADR-0040's hazard list — vTXO expiry mid-contract, boarding as an asynchronous
on-chain operation under a live risk reservation, exit fees that move with the mempool, change
VTXOs that degrade with each send — stays unanswered, and would still have to be answered even
after the trigger fires. Those are reasons this would be hard. The receipt is the reason it is
refused.

## Consequences

- **A counterparty who accepts only Ark addresses cannot be paid.** That is a market-reach limit,
  not a safety gap, and it is the entire cost of this decision.
- No code changes. `adapters/ark` is untouched and stays signet-only.
- The owner's standing "build viable options, make the choice configurable" policy is already
  satisfied at the seam that matters: an operator chooses which `InvoiceExecutor` (CLN, Breez,
  Ark) backs the invoice rail. A second Ark-native switch would be a configuration option for a
  thing that cannot settle.
- `adapters/ark` having never moved a satoshi (P3-1) is unaffected by this and stays open. This
  decision is about Phase B; Phase A still deserves a real signet run when a server is available.
