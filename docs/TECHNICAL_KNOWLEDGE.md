# Technical knowledge

Descriptive technical knowledge about the external technologies SatBraid builds on. Architecture
decisions live in `ARCHITECTURE.md` and the ADRs; security reasoning lives in `security/`.

---

## Import provenance and scope

**Read this before trusting anything in this file or its siblings.**

This file, everything under `security/` and `math/`, and `EXTERNAL_TECH_STATUS.md` were created in
a single knowledge-import session on **2026-09-06**.

The import was instructed to ingest an existing body of SatBraid research. **No research corpus was
found in any file**, on disk or in the repository. The corpus was subsequently supplied directly by
the project owner in the import briefings themselves, and is recorded in `security/` and `math/`.
The file search covered: every tracked and untracked file in the repository; the directories
`research/`, `notes/`, `specs/`, `threat-model/`, `security/`, `protocol/`, `architecture/`,
`ADR/`; every `.md` file in the tree; and a filename search for SatBraid, AgentPay and
AgentMarketplace material under the user's `Downloads`, `Documents`, `Desktop` and `Projekte`
directories. Nothing outside this repository was found, which is why every mathematical result
carries the `[briefing]` provenance tag rather than a file citation.

Three sources therefore exist, and every claim below is attributed to one of them:

| Provenance tag | Meaning |
| --- | --- |
| `[repo]` | Written into this repository during the initialization sessions of 2026-09-06. Traceable to a file and a commit. |
| `[briefing]` | Stated by the project owner in the session briefings of 2026-09-06 (the init prompt and the knowledge-import prompt). Normative owner intent, but the supporting derivation was not supplied. |
| `[model-knowledge]` | General technical knowledge supplied by the importing model. **Not verified against any authoritative source during the import.** Treat as a starting point for verification, never as a citation. |

A fourth marker appears where content is absent:

| Marker | Meaning |
| --- | --- |
| `NOT PRESENT` | The briefing named this topic, result or object, but no definition, derivation or data for it exists anywhere the import could reach. It was **not** reconstructed. |

Nothing in this import was invented to make a document look complete. Where the briefing named a
research object without supplying its content — see `math/RESULT_INDEX.md` —
the name is recorded and the content is left empty on purpose.

## Classification tags

Used across all knowledge documents. Never collapse two categories into one.

| Tag | Meaning |
| --- | --- |
| `ESTABLISHED` | A design decision, invariant or result accepted by the project. |
| `VERIFIED_EXTERNAL` | A claim about an external technology verified against authoritative documentation. **No claim currently carries this tag** — see below. |
| `DERIVED` | A mathematical or logical result derived during SatBraid analysis. |
| `ASSUMPTION` | A property assumed for a specific model or calculation. |
| `PLAUSIBLE` | A useful hypothesis, not established. |
| `OPEN` | An unresolved question. |
| `REJECTED` | Investigated and rejected. See `security/REJECTED_MECHANISMS.md`. |
| `NEEDS_EXTERNAL_VERIFICATION` | An external-technology claim that has not been checked against its specification. |

**No claim in this import is tagged `VERIFIED_EXTERNAL`.** The import session did not consult BIPs,
BOLTs, NIPs, the MCP specification or implementation documentation. Every external claim below is
`[model-knowledge]` and `NEEDS_EXTERNAL_VERIFICATION`, regardless of how well known it may appear.
That is deliberate: a payments protocol should not inherit a factual error because a model was
confident. `EXTERNAL_TECH_STATUS.md` tracks what must be verified and what breaks if a claim is
wrong.

---

## Bitcoin

All `[model-knowledge]`, all `NEEDS_EXTERNAL_VERIFICATION`, unless a `[repo]` tag says otherwise.

### Units

- 1 BTC = 100,000,000 satoshis. 1 satoshi = 1,000 millisatoshis (msat). Millisatoshis are a
  Lightning-layer unit; on-chain amounts are integer satoshis.
- Total supply is capped near 21,000,000 BTC, i.e. ~2.1e15 sat and ~2.1e18 msat. Both fit in `u64`.
- `[repo]` `crates/protocol/src/money.rs` implements `Sat` and `Msat` as distinct checked newtypes.
  Conversion sat→msat is fallible on overflow; msat→sat requires the caller to choose exact, floor
  or ceil. `ESTABLISHED`.

### UTXO model and transactions

- Bitcoin tracks unspent transaction outputs, not account balances. A transaction consumes UTXOs
  and creates new ones.
- A transaction id (txid) is a hash of the transaction. **Segregated Witness separates witness data
  from the txid**, which is what makes txid-based references usable despite signature malleability.
  The exact malleability guarantees and the distinction between `txid` and `wtxid` need
  verification before any protocol object references a transaction.
- Fees are the difference between input and output value; there is no explicit fee field. Fee rates
  fluctuate and are a market. Any design that assumes a bounded fee needs an explicit assumption.

### Finality

- Bitcoin confirmation is **probabilistic, not absolute**. Deeper confirmation means a more
  expensive reorganization, never an impossible one.
- Any SatBraid statement of the form "the payment is final" must name a confirmation depth and the
  reorg cost assumption behind it. `OPEN` — no such statement exists yet.

### Time

- Block timestamps are constrained but not accurate. A miner has meaningful latitude, and
  median-time-past rules govern what a consensus rule may rely on. Exact bounds
  `NEEDS_EXTERNAL_VERIFICATION`.
- Block height advances at a variable rate; the ten-minute average is a target, not a guarantee.
- `[repo]` Invariant I-17 says timing observed through adversary-influenced infrastructure is not
  trustworthy input to an economic decision. This is why `crates/protocol` has a `Deadline`
  placeholder rather than a timestamp. `ESTABLISHED`.

### Timelocks

- Absolute (`nLockTime`, `OP_CHECKLOCKTIMEVERIFY`) and relative (`nSequence`,
  `OP_CHECKSEQUENCEVERIFY`) timelocks exist and are deployed. Both can be expressed in block height
  or in time.
- Timelocks bound liveness, not truth. A timelock proves that a duration elapsed, never that a
  counterparty misbehaved. This is invariant I-9 applied to Bitcoin primitives.

### Script and key features

Deployed and usable today `[model-knowledge]`:

- P2PKH, P2SH, P2WPKH, P2WSH, and **P2TR (Taproot)**. Taproot activation is understood to have
  occurred in 2021; the date and block `NEEDS_EXTERNAL_VERIFICATION`.
- Taproot provides key-path and script-path spending, Schnorr signatures (BIP-340), and improved
  privacy for the cooperative case.
- **MuSig2** key aggregation for Schnorr — an interactive multi-signature protocol producing a
  single aggregate key and signature. Standardization and library maturity
  `NEEDS_EXTERNAL_VERIFICATION`. The briefing lists it as "if previously discussed"; no prior
  SatBraid discussion of it exists. `NOT PRESENT`.
- **Multisig** via `OP_CHECKMULTISIG` (legacy/SegWit) or Taproot script paths.
- **Descriptors** — a language for describing the set of scripts a wallet controls, enabling
  deterministic derivation and recovery. Support varies by implementation.
- **Miniscript** — a structured subset of Script with analyzable spending conditions and
  composable policy. Enables reasoning about satisfiability and worst-case witness size.
  Implementation maturity per wallet `NEEDS_EXTERNAL_VERIFICATION`.
- **PSBT** (Partially Signed Bitcoin Transaction) — the interchange format that lets an unsigned or
  partially signed transaction move between a constructor, a signer and a broadcaster. Directly
  relevant to SatBraid: PSBT is the natural boundary at which an agent process hands a transaction
  to a signer it does not control. Version differences (PSBTv0 vs PSBTv2)
  `NEEDS_EXTERNAL_VERIFICATION`.

**Proposed / not activated** — recorded as future possibilities only:

- Covenant proposals (the `OP_CTV`, `OP_CAT`-revival, `OP_VAULT` and similar families) are
  **not activated** as far as this import can establish, and their status
  `NEEDS_EXTERNAL_VERIFICATION`.
- `[repo]` Invariant I-24: the core architecture **must not require** future opcodes or unactivated
  covenant proposals. `ESTABLISHED`. A design that needs one is out of scope for the core, not a
  roadmap item.

### On-chain bonds, refunds and recovery

`[briefing]` names on-chain bonds, refund paths and recovery paths as topics with existing project
material. **`NOT PRESENT`** — no SatBraid analysis of bond construction, refund path design or
recovery exists in any reachable source. The concepts are listed in `math/OPEN_QUESTIONS.md` § Bitcoin.

What can be said without inventing: a bond is only security to the extent that (a) forfeiting it is
enforceable without trusting the counterparty, and (b) the bonded capital is not simultaneously
backing other obligations. Point (b) is the double-counting problem of invariant I-13 and applies to
capital exactly as it applies to reputation.

### Hashes and signatures

- SHA-256 and HASH256 (double SHA-256) in consensus; RIPEMD-160 in legacy address derivation;
  tagged hashes (BIP-340 style) in Taproot.
- ECDSA over secp256k1 (legacy) and Schnorr over secp256k1 (BIP-340, Taproot).
- `[repo]` The adversary model grants that standard cryptography is not breakable and private keys
  are not guessable (`security/THREAT_MODEL.md`). Everything else must be argued.

---

## Lightning

All `[model-knowledge]` and `NEEDS_EXTERNAL_VERIFICATION` unless tagged otherwise.

### Payment mechanics

- A Lightning payment is conditioned on a **payment hash**; releasing the **preimage** claims the
  payment along the route. Preimage release is what makes the payment atomic across hops.
- **BOLT11** — the invoice format. Encodes amount, payment hash, expiry, destination and routing
  hints; signed by the payee.
- **BOLT12** — offers, invoice requests and invoices. Enables reusable, static offers and
  recipient-initiated invoice generation. Deployment status differs sharply between implementations
  and is a real integration constraint. `NEEDS_EXTERNAL_VERIFICATION` — do not assume BOLT12 is
  available on a given node.
- **Hold invoices** (HODL invoices) — the receiver can withhold preimage release, keeping the
  payment in flight while a condition is evaluated. Supported by some implementations; specifics
  and limits `NEEDS_EXTERNAL_VERIFICATION`.
- Routing depends on liquidity in channels the sender does not control. Payment failure is normal
  and carries **little information**: a failure may mean no route, insufficient liquidity, a node
  offline, or a deliberate hold. This matters directly for invariant I-9 — a Lightning failure is
  not evidence of counterparty misconduct.

### The atomicity distinction — `ESTABLISHED`, load-bearing

`[briefing]`, and consistent with `[repo]` invariants I-1 and I-6:

> **Atomic payment delivery does not mean atomic quality verification.**

A payment-preimage exchange can make delivery of a *committed encrypted artifact* atomic: the buyer
learns the decryption key exactly when the seller gets paid. What that construction establishes is
that **the bytes the seller committed to were delivered**. It establishes nothing about whether
those bytes satisfy the task.

Consequences that must not be forgotten:

- Hold invoices are **not** universal trustless escrow, and must never be described as such. They
  move *when* a payment settles; they do not adjudicate *whether* it should.
- An atomic-delivery construction reduces one specific failure (payment without delivery). It does
  not touch the subjective-quality problem, which is bounded by exposure, not solved
  (see `security/ECONOMIC_SECURITY.md` § Bounded exposure).

### Implementations

- **LND** — authenticates via **macaroons** (bearer credentials with caveats) over gRPC/REST with
  TLS. Macaroon caveats support attenuation; the practical granularity
  `NEEDS_EXTERNAL_VERIFICATION`.
- **Core Lightning (CLN)** — plugin architecture, RPC over a unix socket, `runes` as an
  authorization mechanism. Details `NEEDS_EXTERNAL_VERIFICATION`.
- `[repo]` Both are adapters (`adapters/lnd`, `adapters/cln`), outside the economic kernel, behind
  wallet policy. Invariant I-25. `ESTABLISHED`. Neither exists yet.

### Receipts

- A preimage proves a payment was claimed. `PLAUSIBLE` as a settlement receipt primitive; whether a
  preimage plus invoice constitutes a receipt binding to a *specific contract and milestone* is
  `OPEN` and depends on the domain-separation decision (queue task T2).

---

## NWC (Nostr Wallet Connect) and wallet integration

`[model-knowledge]`, `NEEDS_EXTERNAL_VERIFICATION` throughout. No prior SatBraid analysis of NWC
exists — `NOT PRESENT`.

- **NIP-47 / Nostr Wallet Connect** — a protocol for an application to request wallet operations
  from a remote wallet service over Nostr, authorized by a connection secret. Supported methods,
  budget/limit semantics and expiry behavior all `NEEDS_EXTERNAL_VERIFICATION`.
- The attraction for SatBraid is that NWC is a **capability boundary**: the application holds a
  connection secret with attenuated permissions rather than a signing key. Whether the attenuation
  NIP-47 actually offers is strong enough to serve as the wallet-policy boundary is `OPEN`. It must
  not be assumed.

### Secret handling — `ESTABLISHED`, non-negotiable

`[briefing]` and `[repo]` (`SECURITY.md`, invariant I-26). The following must **never** reach LLM
prompts, agent-generated logs, repository fixtures, committed `.env` files, test vectors, or any
third-party marketplace service:

- wallet private keys and Bitcoin seed phrases
- NWC connection secrets
- LND macaroons and CLN runes
- TLS private keys
- Nostr private keys
- exchange and API credentials

See `security/WALLET_SECURITY.md` § 5 and `security/CYBERSECURITY.md` for the enforcement discussion.

---

## Nostr

`[model-knowledge]`, `NEEDS_EXTERNAL_VERIFICATION`.

- Events are signed by a secp256k1 keypair; the public key is the identity. Relays store and
  forward; clients read from multiple relays.
- **NIP-44** — a versioned encrypted-payload scheme, successor to the deprecated NIP-04. Exact
  construction and its security properties `NEEDS_EXTERNAL_VERIFICATION`.
- **NIP-17** — private direct messages, building on NIP-44 and gift-wrapping. `NEEDS_EXTERNAL_VERIFICATION`.
  The briefing lists it as "where previously researched"; no prior research exists. `NOT PRESENT`.
- **NIP-47** — see NWC above.
- Relays are trivially numerous and their operators are unaccountable.

### The role of Nostr in SatBraid — `ESTABLISHED`

`[repo]` invariants I-15, I-16, I-17:

> Nostr is a transport and discovery layer. It is **not a truth oracle**.

- A relay being distinct by public key **does not prove economic independence** from another relay,
  from a marketplace, or from a counterparty. This is invariant I-11 applied to infrastructure.
- Relay-observed ordering and timing are adversary-influenceable and are not trustworthy input to
  an economic decision (I-17).
- Marketplace indexers must not gain settlement authority by ranking, discovering or routing offers
  (I-15). `crates/market` is structurally prevented from it: it has no dependency edge to
  `wallet-policy` or `payments`.
- Relay redundancy improves **availability**. It does not create independent evidence, for the same
  reason more judges do not (I-12).

---

## MCP, A2A and agent-harness integration

`[model-knowledge]` for the protocol descriptions; `[repo]`/`[briefing]` for the architectural rule.

- **MCP (Model Context Protocol)** — a protocol by which a model host connects to servers exposing
  tools, resources and prompts. Version, transport options and authorization model
  `NEEDS_EXTERNAL_VERIFICATION`. Do not assume any specific MCP authorization feature exists.
- **A2A** — agent-to-agent communication. Specification identity and status
  `NEEDS_EXTERNAL_VERIFICATION`; the briefing names it without a reference, and this import will
  not guess which specification is meant. `OPEN`.
- **Harnesses** in scope per `[briefing]`: Claude Code, ChatGPT-style agents, Cursor, Gemini,
  Copilot, and custom autonomous runtimes. Skills and plugins are harness-specific extension
  mechanisms.

### The architectural rule — `ESTABLISHED`, load-bearing

`[briefing]`, consistent with `[repo]` invariant I-16:

> MCP, A2A, plugins and skills are **untrusted integration interfaces** to SatBraid Core. They are
> not part of the economic authorization boundary.

A malicious or prompt-injected MCP request must not be able to bypass contract validation, exposure
accounting, wallet policy or payment authorization. This is a structural requirement, not a
filtering requirement: the guarantee must not depend on recognizing the request as malicious.

An MCP tool call is an **EconomicIntent** at most. See `security/CYBERSECURITY.md` § The authorization
boundary.

---

## Cryptography relevant to SatBraid

- secp256k1 ECDSA and Schnorr (BIP-340); SHA-256; tagged hashing.
- **Domain separation** — a signature must be bound to what it is a signature *of*, so that a
  signature over one object cannot be replayed as a signature over another. This is a queue task T2
  deliverable and is currently `OPEN`; see `PROTOCOL.md`.
- **Canonical encoding** — deterministic serialization is a precondition for signing anything.
  Undecided (`OPEN`, task T2). `[repo]` `crates/protocol` deliberately derives no `Serialize` to
  avoid committing to a format by accident.
- Content addressing: a digest over bytes lets untrusted storage serve content without being
  trusted, because the recipient checks the digest. Which hash function `OPEN` (T2).

---

## See also

- Adversary model: `security/THREAT_MODEL.md` - trust boundaries: `security/WALLET_SECURITY.md`
- Economic reasoning and formulas: `security/ECONOMIC_SECURITY.md`
- What must be verified and what breaks if it changes: `EXTERNAL_TECH_STATUS.md`
- Unresolved questions: `math/OPEN_QUESTIONS.md`
