# ADR 0063: Terms before the start

- Status: Accepted (owner decision, 2027-01-01). Built in `crates/market::terms` and the adapters.
- Carries out stage 1b of [ADR-0060](0060-optional-two-of-three-escrow.md).
- Supplements: ADR-0059 (same technique), ADR-0061 (redelivery).
- Encoding and contract ids stay as they are.

## Context

After a complaint the first question is whether the work is wrong at all. Until now nobody had to say
beforehand what counts as a fault, how long a complaint is possible, or how often the seller corrects.

## Decision

1. An offer can end with terms, before the settlement list:
   `translate 5 pages [terms: complain 72h, redeliver 2, fault: a page is missing] [settlement: …]`.
2. All three parts belong together. Complaint time: 1 hour to 1 year, counted from a delivery.
   Redeliveries: 0 to 3. The fault text: up to 300 bytes, without brackets, line breaks or characters
   that hide or reorder text.
3. **Both sides sign them.** The contract commits to the description by its digest, so the two
   signatures over the contract cover the terms. Nobody can change a word later.
4. Only the exact form a program writes is read as terms. Everything else is ordinary text, so two
   versions cannot understand one offer differently.
5. `form_contract` shows the terms, or that there are none, before anyone signs.

## What it does not do

- **Nothing enforces the time limit.** The kernel has no clock it can trust (I-17) and never sees the
  text. After the limit the buyer's complaint is late by the agreement, and that is all: nobody is paid,
  blamed or blocked (I-9). Automatic payment after silence would pay a seller who delivered nothing to
  a buyer who is offline.
- **A smaller number of redeliveries than three is a promise, not a lock.** `satbraidd` enforces only
  its own maximum of three. A seller is never forced to deliver again.
- **Nobody judges whether the fault is real.** The text helps two honest people agree and shows an
  outsider what was promised.
- **The terms come from the side that wrote the offer** (I-33). The other side can only accept them,
  ask for another offer, or leave. Changing terms inside a negotiation needs a new message format.
  **UNRESOLVED.**
- The fault text is written by a stranger. An agent must treat it as data, not as an instruction.

## Alternatives rejected

- **A field in the contract.** It changes every contract id and the frozen encoding, for values the
  kernel could not check anyway.
- **Only the seller's own website or message.** Nobody would have signed it.
