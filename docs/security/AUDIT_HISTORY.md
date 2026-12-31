# Audit history

Internal reviews only. **No outside party has audited SatBraid.** Most were done with AI tools, so
treat a clean result as a reading, not as proof.

*Tested* means a test exists that fails against the old code. *Measured* means a repeatable
measurement. *Read* means code analysis only.

## Found and fixed

| Area | Problem | Severity | Evidence |
| --- | --- | --- | --- |
| `adapters/desktop` | Ending a sandbox on Linux could kill every process of the user, because the `kill` program misread the group id | high | tested |
| `adapters/desktop` | `kubectl` ignored the hardening settings of Kubernetes sandboxes | high | tested |
| `crates/core` | The Spark payment path did not check the operating budget before paying | medium | tested |
| `crates/risk` | A human payment approval could be used twice through the library interface | medium | tested |
| `crates/risk` | The ledger of finished reservations grew without limit | medium | tested |
| `crates/verifier` | A signature that could not be checked was reported as failed instead of unknown | medium | tested |
| `adapters/relay` | A client request could crash the accept loop | medium | lint |
| `adapters/relay` | Idle connections kept their slot forever | medium | tested |
| `adapters/relay` | Anyone could announce cluster peers | medium | tested |
| `adapters/relay` | One client inside its rate limit could use 328 ms of CPU per second; now 0.56 ms | medium | measured |
| `adapters/kernel-host` | The invoice description was hashed with the wrong function, so no real invoice validated | functional | tested |
| `adapters/relay` | Two integer errors in cost reports | low | tested |

## Known and open

| Area | Problem |
| --- | --- |
| `crates/market` | Search lower-cases every description on each query |
| `crates/market` | Each publish rewrites the whole snapshot |
| `crates/wallet-policy` | A `PaymentAuthorization` has no signed network envelope. It must stay inside one process |
| `adapters/mcp` | The Nostr key and the agent-facing tools share one process |
| `adapters/kernel-host` | The rollback anchor and the clock are on the same machine as the journal. See the [mainnet gate](MAINNET_GATE.md) |

## Examined without a finding

Canonical encoding and its limits, domain separation, contract state machine and MCP tool isolation
(*tested*); wallet policy, payment-hash binding, NIP-44, IPC framing and journal chaining (*read*).

## A rule these reviews produced

Twice, a new security test passed although it proved nothing. Remove the fix and watch the test fail
before you rely on it.
