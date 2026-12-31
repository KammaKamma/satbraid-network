# Task queue

Open tasks moved to [ROADMAP.md](ROADMAP.md). This page keeps the short codes that older documents
and code comments refer to.

| Code | Question | Answer |
| --- | --- | --- |
| C-1 | Names of the evidence classes | [ADR-0010](ADR/0010-evidence-vocabulary-and-objective-settlement-proof.md) |
| C-2 | Is reputation collateral? | No. [ADR-0031](ADR/0031-reputation-has-zero-security-credit.md) |
| C-4 | Compensation for failed work | Not enabled. [ADR-0030](ADR/0030-failed-work-compensation-admission.md) |
| C-6 | Must every contract event be signed? | Yes. [ADR-0016](ADR/0016-mandatory-kernel-event-authentication.md). A signed envelope for `PaymentAuthorization` as a network message is still open |
| C-7 | May the code assume a relay? | No. [ADR-0012](ADR/0012-nostr-as-discovery-and-transport.md) |
| C-8 | Are negotiations private? | Yes, through gift wrap. [ADR-0012](ADR/0012-nostr-as-discovery-and-transport.md) |
