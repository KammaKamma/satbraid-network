# What still needs to be built

Pick anything here, build it in your fork, and open a pull request if you want it back in this
repository. You do not need permission, and you do not have to give anything back. See
[CONTRIBUTING](../CONTRIBUTING.md).

Size: **S** an evening, **M** a few days, **L** weeks. For money and security code, read the linked
document first; the reasons matter there.

## Good first tasks

| Task | Where | Size |
| --- | --- | --- |
| Publish the programs as Homebrew, winget, apt or Nix packages | `scripts/package.sh` | S |
| Make two builds of the same commit identical | `scripts/package.sh`, `release.yml` | M |
| Translate `AGENT_SETUP.md` | root | S |
| Run `satbraid-mcp setup` with Codex, Gemini, VS Code, Claude Desktop or Windsurf and report what happens; add a client that is missing | `adapters/mcp/src/setup.rs` | S |
| A TypeScript client like the Python one | `integrations/` | S |
| An example in which the delivery is wrong: what is recorded, and what only people can settle | `examples/` | M |
| Run the Kata, Firecracker and Kubernetes gVisor sandbox tests on a machine with `/dev/kvm` | `adapters/desktop/tests/engines.rs` | S |

## Network

| Task | Why | Size |
| --- | --- | --- |
| Replace the relay's JSON file with a database (SQLite, LMDB) | Each new event rewrites the file; this is what limits size | M |
| Trust a proxy header for client addresses | Behind HTTPS all clients share one address and its limits | S |
| Async connections in the relay | One thread per connection stops at 1,000 | L |
| Run the cluster on real machines and fix what breaks | Only tested in one process | M |
| Send funding goals and pledges through relays | They only reach programs that share a file | M |
| Index search text in `crates/market` | Search scans every offer | M |
| Requests: a buyer publishes what they need, a budget and how it will be checked, and sellers answer | Only sellers can publish today | M |
| Readable text in the content field of an offer | Other Nostr applications show hex digits. Needs a format decision | M |
| Register event kinds for quotes, or adopt existing ones | `31988` is provisional | M |
| Tor support for relays and agents | Relays see the address of every client | M |

## Payments

| Task | Why | Size |
| --- | --- | --- |
| Offer Breez/Spark as a `rail` in `satbraidd` and pay once on regtest | The adapter exists and has never paid. Needs a Breez API key. [ADR-0049](ADR/0049-breez-external-signer-moves-custody-not-authority.md) | M |
| Pay once through Ark on signet | Same; needs a signet Ark server. [ADR-0039](ADR/0039-ark-bark-integration-proposal.md) | M |
| An LND rail | Many people run LND | M |
| Tell a seller why a payment was refused, with a few shared codes and without revealing the limit | "Too expensive" and "not allowed" look the same today. Decide first what each code gives away | M |
| A record of a finished job that both sides signed and can export | History is lost when a relay deletes events | M |
| Run a refund between two real wallets on regtest, and add up several refunds of one milestone | Tested with a test wallet only; the sum is bounded just by the limits. [ADR-0064](ADR/0064-a-refund-is-a-contract-in-the-other-direction.md) | M |
| The optional escrow: output, limits, then the whole flow on regtest | Stage 2 of the same proposal. Attack the proposal first; that helps as much as code | L |
| A new way to settle: nearby devices, key for payment, lockers, barter | [Collected ideas](SETTLEMENT_IDEAS.md) with what each one proves | M |
| Agree on one settlement method when an offer lists several | Quotes carry only an amount. [ADR-0059](ADR/0059-settlement-methods-are-an-open-list.md) | M |
| A signer program that shows a contract or payment in plain words and signs it | The missing link between an agent and `satbraidd`. It has to separate what the agent claims from what `satbraidd` knows itself: earlier payments to the recipient, the running total, the result of the check. An agent must not write what its owner reads when deciding | L |
| Rollback anchor and clock that live on another machine | Two open points of the [mainnet gate](security/MAINNET_GATE.md) | L |

**Mainnet is not a task.** It needs every line of the [mainnet gate](security/MAINNET_GATE.md),
including an outside audit.

## Known advisories in dependencies

As of 2027-01-01. `cargo deny check` in a directory shows the current list.

| Advisory | Reaches | What it takes | Size |
| --- | --- | --- | --- |
| [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387): secret-dependent timing in `crypto-bigint` 0.5 | Every program that signs with a Nostr key, and `satbraidd` | Move from `k256` 0.13 to a version on `crypto-bigint` 0.7 | M |
| [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459) (SQLite), [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592) (`url`) | `satbraidd`, `adapters/breez`, `adapters/ark`, through the Breez and Ark kits | Newer versions of those kits | S |
| [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543): `chrono` is unmaintained | `adapters/ark` | Same | S |

The TLS provider `ring` is also marked deprecated for lacking post-quantum key exchange; `aws-lc-rs`
is the replacement (`install_crypto_provider` in `adapters/nostr/src/client.rs`).

CI enforces this for the kernel only. Extending it to `adapters/*` is a good first task.

## Work and verification

| Task | Why | Size |
| --- | --- | --- |
| Verifier that rebuilds an artifact in a pinned container | Would make software work objectively checkable. [Limits](security/VERIFICATION_LIMITS.md) | L |
| Transfer of the delivered file between agents | A delivery carries only its hash today | M |
| Choose the first task types SatBraid is really good at | Open since the start. [Open questions](math/OPEN_QUESTIONS.md) | M |

## Apps

| Task | Why | Size |
| --- | --- | --- |
| Set up an agent from the desktop app | Setup is on the command line | M |
| Linux and macOS packages of the desktop app | Only the Windows installer is built | S |
| Show offers and negotiations in the dashboard | It shows only activity | M |

## Please do not build

Reputation as collateral, majority votes between agents, automatic penalties for failed work, a
project token. [REJECTED_MECHANISMS.md](security/REJECTED_MECHANISMS.md) explains what goes wrong.
In a fork you decide, of course.
