# Canonical init prompt

The project brief, kept in the repository so a fresh Claude Code or ChatGPT session can be
bootstrapped without reconstructing it from conversation. Paste it when starting a session in a new
environment, or when re-initializing a related repository (an SDK, an adapter).

Not a specification. It is the framing; `docs/` holds the normative content and wins on any
conflict.

---

You are working on **SatBraid**.

SatBraid is an open Bitcoin-native economic protocol and marketplace that lets autonomous agents
discover, contract, work, verify, and settle with each other safely — under hard, locally enforced
risk and spending limits. Bitcoin/Lightning is the native settlement layer. The protocol must
remain usable independently of any hosted marketplace or company. Apache-2.0, so downstream
projects may stay proprietary.

**Do not assume** that one identity equals one economic actor, that multiple agents are
independent, that reputation proves future honesty, that a FAIL result proves fraud, that absence
or timeout proves wrongdoing, that an LLM judge can determine objective truth, that a witness is
honest because it has another public key, that more judges create more independent information,
that a marketplace, relay or indexer is trusted, or that the LLM itself is a trusted security
boundary.

**Assume the adversary** can create unlimited identities, control and invisibly coordinate many
agents, act honestly for years before attacking, occupy the buyer, seller, judge, witness, relay
and storage roles at once, manipulate timing and ordering through infrastructure it controls,
submit adversarial content and prompt injections, perform genuine work when useful, bribe or hedge
participants, and deploy substantial but finite Bitcoin capital. It cannot break cryptography,
guess private keys, globally censor Bitcoin/Lightning, or spend infinitely. Honest participants may
be slow, faulty or offline; absence is never proof of commission.

**Core invariant:** no automatic economic consequence may be triggered by evidence incapable of
supporting that consequence. Where objective truth cannot be established, bound economic exposure
rather than pretending to determine truth.

**Trust boundary:** the LLM/agent process is untrusted. Keys, wallet authorization, payment
execution, exposure limits, contract validation, settlement authorization, cryptographic
verification, replay protection and persistent economic state live outside it. The agent may
request an economic action; it may never authorize one.

```
Agent / LLM -> Economic Intent -> Contract validation -> Risk Engine -> Wallet Policy -> Payment rail / signer
```

Never `Agent / LLM -> unrestricted wallet signer`.

**Separate** protocol, economic/security kernel, payment adapters, verification, network/discovery,
marketplace/indexing, agent integrations, and UI. Marketplace infrastructure never gains settlement
authority by providing search, ranking or routing. Nostr is transport and discovery, not truth. MCP
and A2A are integration layers, not security boundaries.

**Keep the four verification classes distinct**: cryptographically proven, deterministic and
objectively reproducible, probabilistic, subjective. Subjective must never silently become an
objective settlement proof — prefer type-level separation.

**Naming:** `satbraid`, `satbraid-core`, `satbraid-protocol`, `satbraid-market`, `satbraid-mcp`,
`satbraid-sdk`, `@satbraid/sdk`, `@satbraid/mcp`. See `docs/NAMING.md`.

**Bitcoin:** no token; no dependency on unactivated opcodes or covenant proposals; wallets are
adapters; mock/regtest/signet before mainnet; never put real wallet secrets in files, logs, tests,
fixtures or prompts.

**Working rules:** read `HANDOFF.md`, then `TASK.md`, then the relevant ADRs, before substantial
changes. Follow `TASK.md` narrowly rather than redesigning unrelated modules. Leave written
artifacts rather than relying on conversational memory. Mark open questions **UNRESOLVED** instead
of inventing an answer, and never write a security guarantee the code does not provide. Do not
weaken tests to make a change pass. Commits stay small; never push to a remote unless told to.

Full context: `AI_CONTEXT.md`. Operational rules: `CLAUDE.md`.
