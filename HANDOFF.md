# Current state

Short and volatile: rewrite this file when the state changes, and put lasting facts elsewhere.

- **Version:** 0.3.0, 2027-01-01: people choose how they settle. Changes are in
  [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md).
- **New in it:** offers state settlement methods (ADR-0059), a seller can deliver again after
  a complaint (ADR-0061), offers state terms (ADR-0063). Designed only: escrow (ADR-0060; next is
  stage 2a) and trades between nearby devices (ADR-0062).
- **Since then, not released:** voluntary refunds as a contract in the other direction (ADR-0064).
- **What works and what does not:** [docs/STATUS.md](docs/STATUS.md).
- **What to build next:** [docs/ROADMAP.md](docs/ROADMAP.md).
- **Why things are the way they are:** [docs/ADR/](docs/ADR/), one decision per file.
- **Earlier reviews and defects:** [docs/security/AUDIT_HISTORY.md](docs/security/AUDIT_HISTORY.md).

## Changed for 0.1.0

- Ending a sandbox on Linux could kill every process of the user. The `kill` program of procps-ng
  4.0.4 reads `-12345` as process `-1`. Replaced with a direct system call and a regression test.
- Withdrawing an offer now reaches the network. It used to change only the local list.
- `satbraid-mcp` reports how many relays accepted an offer, refuses a broken Nostr configuration
  instead of silently running without it, and has an `agent_status` tool.
- The packaged relay configuration rejected private messages (kind 1059). It now accepts them.
- Key files (`satbraid-nostr keygen`), `--help` and `--version` everywhere, `print-config`.
- Installers, release builds with hashes and attestations, runnable examples.

The development history before this version is not public. Older documents and code comments mention
dated entries of this file and task numbers; those records were condensed into the pages above.
