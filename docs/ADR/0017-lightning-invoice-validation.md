# ADR 0017: Lightning invoice validation boundary

- Status: Accepted
- Date: 2026-09-09
- Scope: owner-requested BTC/LN/payment implementation

## Decision

Keep BOLT11 parsing in a standalone `adapters/lightning` crate. Use rust-lightning's
`lightning-invoice` and rust-bitcoin for invoice semantics and cryptography. No custom ECDSA
or Bech32 implementation. This preserves the frozen inward-only dependency graph.

For the first integration, require an exact nonzero invoice amount, configured non-mainnet
network, pinned compressed Lightning node key, payment hash, and expected description digest.
The trusted caller supplies these expectations and current Unix seconds. Reject future-dated
and expired invoices, unknown required features, excessive input size and debit overflow.
Routing fee limits are explicit millisatoshi values, included in maximum total debit.

Successful result checking requires SHA-256(preimage) equal to the pinned invoice hash,
the exact recipient amount, and total debit between amount and the fee-inclusive ceiling.
A valid preimage does not prove task quality or independently prove that this payer paid:
the receiver already knows it. Returned amount/debit remain node reports; the eventual executor
must enforce the same ceiling before dispatch. Never release risk based only on this check.

The validated invoice is immutable, but **not an authorization**. No signer or payment command
is exposed by this task. AgentId and Lightning node keys remain distinct. Seller authentication
of invoice bindings, kernel admission, durable single-use payment attempts and real node execution
are required follow-ups before this can form an operational payment path. This decision does not
make the current mock kernel hash a valid invoice hash or enable mainnet.

No on-chain fallback is followed automatically. On-chain spending needs its own transaction,
fee, destination and confirmation policy. No escrow, slashing or covenant mechanism is introduced.

## Sources and verification

Checked 2026-09-09: [BOLT11](https://github.com/lightning/bolts/blob/master/11-payment-encoding.md)
and [lightning-invoice API](https://docs.rs/lightning-invoice/0.34.1/lightning_invoice/).
Library source confirms semantic parsing validates signatures and required feature support.
However it skips malformed fixed-length p/h/s/n fields as unknown extensions when a valid
instance is present. The adapter rejects those preserved raw fields before semantic conversion,
as BOLT11 requires. A regression proves the library/adapter distinction for all four tags.
Tests use synthetic signed invoices and committed vectors; no external node or wallet secrets.

## Limits

The first supported networks are regtest, signet and testnet. Mainnet execution is deferred until
durability and process isolation are implemented and verified. The local 16 KiB invoice limit is
a resource bound, not a BOLT11 wire limit. Caller time must come from the trusted host; the parser
cannot establish trustworthy time or persistence across restart.
