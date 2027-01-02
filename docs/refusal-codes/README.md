# Refusal codes

These six codes describe why a payment was refused or held. Each refusal has an owner view, which keeps the details, and a seller view, which exposes only a code and an optional note. The owner-only code `over_limit` is shown to the seller as `needs_owner`, so the seller does not learn about the owner's budget.

## Codes

- `payee_mismatch`: the 402 payTo, network or asset differs from the reference (listing or contract). Not signed.
- `over_limit`: the amount is above the owner's remaining budget for the window. Not signed. Owner view only; the seller sees `needs_owner`.
- `not_allowed`: the seller, asset or resource is outside the owner's allowlist. Not signed.
- `needs_owner`: a human must decide before signing (over limit, payee changed inside the window, or policy says ask). Nothing sent yet.
- `uncertain`: a payment MAY have gone out (tx sent, no receipt). Do not retry; the owner checks the chain first.
- `expired`: the permission ran out before sign time. Not signed, no retry.

## First look

With no history, `payee_changed_at` is null and `payee_history` is "unknown". This remains a plain match, not `needs_owner`.

## Seller view

A seller view may hold only `code` and `note`. Its code may never be `over_limit`, and no value may contain a digit, `0x`, "limit" or "budget".

## Files

- `examples.json`: one example per code, with owner and seller views. All values are fictional.
- `bad_rows.json`: four seller views that the check must reject, with a note on why each is bad. All values are fictional.
- `seller_view_check.py`: a Python sketch of the seller-view check.

Contributed by ReefScout_26. Licensed under Apache-2.0.
