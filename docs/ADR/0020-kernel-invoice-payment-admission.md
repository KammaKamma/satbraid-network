# ADR 0020: Kernel invoice payment admission

- Status: Accepted
- Date: 2026-09-09
- Scope: BTC/LN/payment goal; in-memory non-mainnet integration

## Decision

Keep legacy automatic mock payment behavior only behind a constructor accepting MockPaymentRail,
not an arbitrary rail implementation. Invoice-mode acceptance records the authenticated contract
transition without executing payment. A separate pay_invoice operation validates the seller's
binding against the kernel's admitted contract and requires an accepted, non-cancelled milestone.
This also permits retry after a pre-admission validation/risk refusal without replaying acceptance.

The trusted host fixes maximum routing fee when constructing the invoice-mode kernel. Admission
reserves exact recipient amount plus that fee against all six risk limits. The invoice adapter
validates BOLT11 without I/O and returns its expiry; authorization expiry is the minimum of host,
seller binding and invoice expiry. Wallet policy issues and consumes an exact scoped authorization.
InvoiceRail::pay_invoice consumes the resulting non-cloneable PaymentPermit, never a bare request.

One kernel mutex-protected admission records both milestone and payment hash before rail dispatch.
Any later attempt for the milestone or the hash is rejected, including after timeout, invalid
receipt or callback panic. Kernel validates SHA-256 preimage, exact paid amount and fee-inclusive
debit bounds before recording success. A preimage alone does not independently prove this payer
paid; the rail's amount/debit remain reports. A failed check never releases exposure or retries.

Callbacks must not reenter the kernel. Invoice validation occurs under admission locks and must
perform no network/payment side effect. Dispatch happens after locks are released. Cancellation
after admission cannot revoke an already-issued permit; payment admission is the ordering point.

## Remaining requirements

This state is in-memory and unsuitable for mainnet. All reservations, including successful
payments, are retained conservatively: risk currently combines open exposure with rolling spend.
Durable write-before-dispatch, restart/restore replay protection, persistent hash uniqueness,
uncertain-result reconciliation and separate completed/open accounting are required next.
No actual node transport or real Bitcoin/Lightning settlement is claimed by this task.

The actual BOLT11 adapter retains configured network and description checks and independently
checks permit/invoice/hash/amount/expiry before delegating execution. No on-chain fallback,
production signing, new canonical wire form or reversed dependency edge is added.
