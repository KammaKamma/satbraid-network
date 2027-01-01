# Ways to settle a deal: ideas

A collection, not a promise. Anyone can use a name under their own domain for any of these today
([how](INTEGRATIONS.md#say-how-you-settle)). Before you build one that moves money, read the rules in
[ADR-0059](ADR/0059-settlement-methods-are-an-open-list.md).

For every idea ask: **what is proven, by whom, and what does the honest side lose in the worst case?**

| Idea | What is proven | What stays open | State |
| --- | --- | --- | --- |
| Check first, then pay | Agreement, acceptance, payment | The seller can go unpaid | built |
| Deliver again after a complaint | The same | The buyer may never be content; 3 times at most | built, [ADR-0061](ADR/0061-redelivery-after-a-complaint.md) |
| Many small steps | The same, per step | One step can be lost | possible today with several milestones |
| Escrow with an arbiter | Money is there and locked | The arbiter can side with a cheat | designed, [ADR-0060](ADR/0060-optional-two-of-three-escrow.md) |
| Meet, look at the goods, pay by Lightning on the spot | Agreement and payment | Whether the goods are real; safety at the meeting | contract and payment exist; no app for phones |
| Trade between nearby devices over Bluetooth or NFC | Agreement and payment, encrypted | Nearness itself: [ADR-0062](ADR/0062-nearness-is-a-condition-not-a-proof.md) | open |
| Hand over ecash by NFC or QR code, without internet for the payer | The mint's signature | You trust the mint. Until the receiver is online the same note can be given to two people | open |
| Key for payment: the file arrives encrypted, and the secret released by the Lightning payment opens it | Key and payment change hands together | Whether the file is any good, so send a sample or small parts | open; needs its own review |
| Locker or hiding place: the code is sent encrypted after payment | Payment, and that the code was sent | Whether the goods are inside | open |
| Parcel with a courier who signs for it | The courier's statement | You trust the courier | open |
| A witness both sides chose is present and signs | The witness's statement | Witnesses can be bought, and two names can be one person | open; never automatic, [R-4](security/REJECTED_MECHANISMS.md) |
| Barter: work for work, or goods for goods | Both deliveries | Somebody goes first, so use small steps | open |
| Pay by the minute for a running service | Each payment | The last minute | open |
| Several people fund one job | Pledges, signed | A pledge is not a payment | pledges exist locally |

Two rules hold for all of them. Everything private is encrypted to the other side and never stands in the
public offer. And no method in this table is safe only because something looks like a proof: a photo, a
location, a distance or a witness can all be faked, so limit the amount instead.

Trading goods such as precious metals has its own laws in many countries. SatBraid does not check them.
