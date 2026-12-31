# ADR 0023: Core Lightning non-mainnet RPC executor

- Status: Accepted
- Date: 2026-09-10
- Scope: first concrete Lightning node transport

## Context

The BOLT11 adapter validates invoices and consumes exact wallet permits, but until now delegated to
an abstract executor. The BTC/LN/payment goal needs a concrete node boundary that preserves the
kernel's fee, network, expiry and replay decisions. Current Core Lightning documentation deprecates
`pay` as of v26.06 and directs callers to `xpay`; `listpays` supports lookup by payment hash.

## Decision

Add `ClnRpcExecutor` to the standalone Lightning adapter. On Unix it connects directly to the local
Core Lightning JSON-RPC Unix socket, sends JSON-RPC 2.0 with named parameters, and reads the
documented double-newline response framing under a one MiB limit and host-configured read/write
timeout. It invokes no shell or CLI, does not expose an invoice in a process argument, and carries
no rune, password, macaroon or private key.

Every connection calls `getinfo` first and checks the configured regtest, signet or testnet network
on the same socket before issuing `xpay` or `listpays`. Mainnet is unrepresentable in the adapter's
network enum. `xpay` receives the exact invoice, absolute `maxfee` derived from the permit, and a
bounded route-search `retry_for`. This is one node operation for one already-consumed payment hash;
the kernel never calls it again after an uncertain outcome. The success parser requires a nonzero
successful-part count, preimage, recipient amount and total debit; the adapter and kernel then
independently recheck preimage hash, exact amount and fee ceiling.

Reconciliation uses only `listpays(payment_hash)`. A single valid complete entry becomes a receipt.
Pending, failed and empty results remain distinct non-success states, all conservative at the
kernel. Multiple complete entries, unknown statuses, wrong hashes, missing fields, malformed
amounts, oversized replies and mismatched response ids are refused.

`xpay` has no plaintext-description argument. This executor therefore supports BOLT11 invoices with
direct descriptions and refuses description-hash invoices before RPC. Supporting those invoices
requires a separately reviewed current RPC path; it never silently falls back to deprecated `pay`.
Non-Unix construction is a typed refusal because Core Lightning's local RPC transport is a Unix
domain socket.

## Sources verified 2026-09-10

- Core Lightning `lightningd-rpc`: JSON-RPC over a permission-protected Unix socket and two-newline
  response framing: <https://docs.corelightning.org/reference/lightningd-rpc>
- Core Lightning `xpay`: named `invstring`, `maxfee`, `retry_for` and success fields:
  <https://docs.corelightning.org/reference/xpay>
- Core Lightning `listpays`: payment-hash filtering and complete/pending/failed result fields:
  <https://docs.corelightning.org/reference/listpays>

## Consequences

This is a real node transport but remains non-mainnet. Actual settlement still requires a running
Bitcoin regtest and Core Lightning topology, funded channels and an end-to-end test. Filesystem
ownership of the socket and journal, trusted time, separate-process hosting and rollback anchoring
remain deployment requirements outside this adapter.
