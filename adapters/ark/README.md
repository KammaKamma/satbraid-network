# SatBraid Ark adapter

Standalone adapter workspace. A third `satbraid_lightning::InvoiceExecutor` — alongside
`ClnRpcExecutor` and `adapters/breez::BreezExecutor` — backed by `bark-wallet` (Second's Rust
wallet for the Ark protocol). The same `satbraid_lightning::InvoiceAdapter<E>` does all
BOLT11/scope/fee validation on top of it; this crate supplies only `now`/`execute`/`lookup`. See
`adapters/lightning/README.md` for that shared contract and `docs/ADR/0039-ark-bark-integration-proposal.md`
for the decision.

**Signet only. Read the trust posture below before pointing this at anything.**

## Trust posture — two independent weaknesses

1. **Seed-based, in-process custody.** `ArkExecutor::connect` takes a raw BIP-39 mnemonic;
   `bark-wallet` derives every key from it and holds full signing authority **in this process**.
   This is materially weaker than `ClnRpcExecutor`, which never touches a key (it only relays RPC
   to a separately secured node). There is no external-signer mode here. Never place the mnemonic
   in files, fixtures, logs, prompts or a committed env file (`docs/security/WALLET_SECURITY.md`
   § 5).
2. **`bark-wallet` says, about itself, that it may corrupt your wallet.** Its own docs describe it
   as experimental beta software, say that "updating bark ... may corrupt your wallet"
   (development "prioritizes velocity over backward compatibility"), and say it "should only be
   used on signet or testnet". This project's signet-before-mainnet discipline guards against the
   wrong *network*; it does nothing about a dependency whose maintainers describe routine
   upgrades as capable of corrupting wallet state. The owner accepted this risk for signet use
   only (ADR-0039, Accepted 2026-09-19, "Ark go"). Consequences for anyone using this crate:
   - the dependency is pinned to an exact version (`=0.7.1`) — do not float or auto-update it;
   - treat the wallet data directory as **disposable across any `bark-wallet` upgrade**; keep the
     mnemonic (the recovery root) but expect to re-create state;
   - never hold more than throwaway signet coins in it.

## What this is (and is not)

- **Is:** ADR-0039 **Phase A** — Lightning interoperability. `ArkExecutor` pays a standard BOLT11
  invoice out of Ark vTXOs (`Wallet::pay_lightning_invoice`; the Ark server bridges to the
  Lightning Network). It is wired all the way through `as_invoice_rail` to
  `satbraid_core::HardenedKernel`, exactly like the Breez adapter's Lightning half.
- **Is not:** Ark-*native* value transfer — vTXO-to-vTXO payments, boarding, offboarding, round
  participation, unilateral exit. That is ADR-0039 **Phase B**, deliberately not built; a
  `Proposed` design is in `docs/ADR/0040-ark-native-payment-rail-proposal.md`.
- **Is not:** a receive rail. Only the payer-side `InvoiceExecutor` contract is implemented.
- **Is not** plugged into any production call site. There is no persistent server `main` that
  constructs an executor; like the other rails it is ready to compose, not yet composed.

## Network

`ArkExecutor::connect` hard-codes `bitcoin::Network::Signet` and exposes no parameter to choose
another; `as_invoice_rail` pins `satbraid_lightning::Network::Signet`; and `execute` independently
refuses any invoice whose network is not signet. There is no `Mainnet` path in this crate.
(`bark-wallet`'s own `Network` is a full `bitcoin::Network`, so the pin is ours, not the library's.)

## No hosted default

The Ark server and the esplora chain source are arguments the caller supplies. This crate defaults
to neither and names no operator's service, per `CLAUDE.md`'s mission and ADR-0034. Running or
depending on one is the operator's choice, never a default and never a trust signal.

## How a payment is executed (and what is re-derived)

The receipt is never taken at face value. `bark-wallet`'s paid record holds only the preimage, so
the amounts come from the wallet's own movement history and everything is cross-checked:

- `execute` re-parses the exact invoice bytes as BOLT11 (a BOLT12 invoice/offer is refused) and
  re-checks, independently of the `InvoiceAdapter` in front of it: signet; the scoped payment
  hash; the scoped amount **exactly** (`bark` pays whole sats, so a sub-satoshi, zero or amountless
  invoice is refused rather than rounded); and expiry as a **strict** boundary
  (`now >= expires_at` is expired — same for the permit's authorization window).
- The wait for settlement is bounded by the shortest of a 30 s cap, the remaining permit window and
  the remaining invoice lifetime; zero remaining time is a refusal, not "wait zero seconds".
- Fee is capped **before** dispatch: `bark` fixes the fee in its send checkpoint once a send
  starts, so `estimate_lightning_send_fee` is compared against `maximum_debit - recipient_amount`
  first (inclusive bound). Residual: the estimate and the real fee are computed separately by
  `bark`; the post-hoc `InvoiceReceipt::check` catches an overshoot as `InvalidReceipt`, i.e. it
  is detected, not prevented, in that narrow race.
- The receipt requires `sha256(preimage) == payment_hash`; `amount_paid` is the wallet's recorded
  recipient amount (later compared to the scope); `total_debit` is the **larger** of
  `amount + fee` and the wallet's actual balance decrease, so an under-reported fee cannot slide
  under the debit ceiling. Zero or more-than-one successful movement for a hash is
  `InvalidReceipt`, never guessed.
- **Idempotency:** everything is keyed on the payment hash. Before any dispatch the wallet's
  state for the hash is read: already paid returns the receipt with no dispatch; in flight is
  resumed (refused as `Uncertain` if its amount differs from the scope or its fixed fee exceeds
  the headroom); only an unknown hash is started, and `bark` itself refuses a second start for a
  paid hash and lock-guards concurrent ones.
- **Errors do not explain themselves** (`docs/security/WALLET_SECURITY.md` § 7, I-9). A wallet
  error before dispatch maps to one uninformative variant; an error from the dispatch call is
  resolved by asking the wallet what it recorded (nothing recorded: plain failure; something
  recorded: keep waiting); a send still in flight at the deadline is `Timeout` — not a failure and
  not evidence of anything. `lookup` never drives or starts anything.

## Requires

- `protoc` (Protocol Buffers compiler) on the build host (`apt-get install protobuf-compiler`) —
  `bark-server-rpc`'s build script needs it. `scripts/bootstrap.sh` checks for it.
- Rust >= 1.85 (`bark-wallet` is edition 2024). SQLite is compiled in (`sqlite-bundled`), so no
  system libsqlite3 is needed.

## Dependency review

`bark-wallet` 0.7.1 and its `ark-lib`/`bark-*` siblings: MIT, from crates.io, exact-pinned. Default
features are off (drops the `bitcoind-rpc` chain source and its `zeromq`/`bitcoind-async-client`
tree). The resolved production tree (~350 crates) is MIT, Apache-2.0, BSD-3-Clause, ISC, CC0-1.0,
Unicode-3.0, Zlib or similar permissive; **no GPL/LGPL/AGPL/MPL/CDDL/EPL**. Two entries are worth a
reviewer's eye and are recorded in `THIRD_PARTY_NOTICES.md`: `webpki-roots` (CDLA-Permissive-2.0,
CA data) and `hex_lit` (`MITNFA`, MIT with a no-false-attribution clause). Both permissive; neither
is Apache-2.0-incompatible; flagged rather than silently accepted.

## Gates

Run separately from the root kernel workspace, same as every other adapter:

```sh
cargo fmt --manifest-path adapters/ark/Cargo.toml --all -- --check
cargo clippy --manifest-path adapters/ark/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path adapters/ark/Cargo.toml
```

Verified 2026-09-19 inside a Linux container (`rust:1.98` + `protobuf-compiler`); `cargo test` also passes natively on Windows with `protoc` on PATH. 21 unit tests
cover the pure logic (invoice/scope cross-check incl. expiry and amount boundaries, completion
window, fee headroom, resume/start planning, receipt re-derivation, movement parsing).
Everything needing a live Ark server is **not** covered: no bark server is available in
development, so `tests/ark_signet_live.rs` is `#[ignore]`d and env-gated (`SATBRAID_ARK_*`,
never defaulted). A real pay-and-settle run has never been executed against this crate.
