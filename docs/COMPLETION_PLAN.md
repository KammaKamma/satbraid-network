# Completion plan (closed)

The plan that led to version 0.1.0. What remains is in [ROADMAP.md](ROADMAP.md), what works is in
[STATUS.md](STATUS.md). This page keeps the codes that decisions and code comments refer to.

| Code | Item | Result |
| --- | --- | --- |
| P0-0 | CI did not run | Solved: GitHub-hosted runners since the first public version |
| P1-1 | Form a contract from a negotiation | Done, [ADR-0044](ADR/0044-contract-formation-from-an-accepted-negotiation.md) |
| P1-3, P1-4 | Anchors and the `satbraidd` program | Done, [ADR-0045](ADR/0045-file-backed-anchors-and-the-satbraidd-daemon.md). Only `none` and `cln` rails are selectable |
| P1-5 | Supported platform for the full stack | Linux, [ADR-0046](ADR/0046-linux-is-the-supported-full-stack-target.md) |
| P1-6 | Contract tools for agents | Done |
| P2-1, P2-2 | Deliveries carry a digest; acceptance stays with the buyer | Done, [ADR-0047](ADR/0047-deliveries-bind-an-artifact-digest-acceptance-stays-a-buyer-act.md) |
| P2-3 | A reachable verifier | Done for digests |
| P3-1 | A real payment | Done for Core Lightning on regtest, [REGTEST_CLN](testing/REGTEST_CLN.md). Open for Breez/Spark and Ark |
| P3-2 | External signer for Breez | Studied, not built, [ADR-0049](ADR/0049-breez-external-signer-moves-custody-not-authority.md) |
| P3-3 | Mainnet gate | Written, not satisfied, [MAINNET_GATE](security/MAINNET_GATE.md) |
| P4-1, P4-2 | SDKs; A2A, NWC and LND adapters | Not built, [ADR-0048](ADR/0048-no-sdks-and-no-a2a-nwc-lnd-adapters-for-now.md) |
| P4-3 | Desktop app reads the kernel | Done, [ADR-0057](ADR/0057-the-gui-reaches-the-kernel-through-a-process.md) |
| P4-4 | Costly relay queries | Done: indexes and a work budget |
| Phase 5 | Release | Version 0.1.0 |

Section numbers in older references: 1.1 was the missing link between negotiation and contracts
(P1-1), 1.3 the open decisions (ADR-0051 to ADR-0053), 2.6 the list of blocked work, now in the
roadmap.
