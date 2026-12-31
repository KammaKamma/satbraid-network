# ADR 0049: A Breez external signer moves key custody, not spending authority

- Status: Accepted (design); implementation deliberately **not started**
- Date: 2026-09-20
- Decides: **ADR-0037 item 3**, which required studying
  `ExternalBreezSigner`/`ExternalSparkSigner` properly *before* any unilateral implementation, and
  scopes **P3-2** of [docs/COMPLETION_PLAN.md](../COMPLETION_PLAN.md).
- Under: ADR-0037 (Breez executor), ADR-0016, [WALLET_SECURITY](../security/WALLET_SECURITY.md),
  I-3 (the agent may request, never authorize).

## Context

`BreezExecutor::connect` hands a raw seed to the SDK. That is a real, documented weakening versus
`ClnRpcExecutor`, which never touches a key. ADR-0037 named external-signer mode as the remedy and
required the traits be studied first rather than assumed.

Studied, at the pinned revision (`spark-sdk` `5124531`,
`crates/breez-sdk/core/src/signer/external.rs`, integration at `sdk_builder.rs`
`new_with_signer` / `new_with_signing_signer`).

## What the trait actually is

`ExternalBreezSigner` is a **general-purpose key oracle**, not a policy boundary:

```rust
async fn derive_public_key(&self, path: String) -> Result<PublicKeyBytes, SignerError>;
async fn sign_ecdsa(&self, message: MessageBytes, path: String) -> …;
async fn sign_ecdsa_recoverable(&self, message: MessageBytes, path: String) -> …;
async fn sign_hash_schnorr(&self, hash: Vec<u8>, path: String) -> …;
async fn hmac_sha256(&self, message: Vec<u8>, path: String) -> …;
async fn encrypt_ecies(&self, message: Vec<u8>, path: String) -> …;
async fn decrypt_ecies(&self, message: Vec<u8>, path: String) -> …;
```

Every signing method takes **an opaque 32-byte digest and an arbitrary derivation path string**.
There is no amount, no destination, no invoice, no payment hash — nothing an implementation could
inspect to decide whether the thing being signed is a payment at all, let alone whether it is
within a limit.

`ExternalSigningSigner` is the narrower variant, for signers that cannot release key material for
local ECIES/HMAC (the SDK then keeps session tokens in plaintext and loses the features that need
them). It removes methods; it does not add context.

## Decision

**An external signer is worth building, and it must never be described as adding spending
control.**

1. **What it buys — custody.** The seed leaves the SatBraid process. A compromise of the agent
   host, the adapter, or the SDK's dependency tree no longer yields the key itself. That is a real
   and worthwhile reduction in blast radius, and it is the entire benefit.
2. **What it cannot buy — authorization.** A signer handed `(digest, path)` cannot enforce a limit,
   because it cannot see what it is signing. Any "limit" implemented inside such a signer would be
   a guess about which derivation paths correspond to spends — unauditable, silently wrong the
   first time the SDK changes a path, and worse than no control because it would *look* like one.
   **Spending authority stays exactly where it already is**: `crates/risk` bounds exposure,
   `crates/wallet-policy` issues one single-use scoped permit, and the kernel dispatches. Those
   run before the SDK is called at all, which is what makes them meaningful (I-3).
3. **So the signer is a custody boundary, and is documented as one**, in the same words wherever it
   appears. If a later reader finds "external signer" in a security argument standing in for
   "bounded spending", that argument is wrong.

### Why implementation is not started here

Writing an unverifiable signing implementation on a money path is the wrong trade. It needs:

- a separate process holding the seed, with its own transport and peer authentication — the
  `adapters/kernel-host` pattern, not a new invention;
- an exercise against the real SDK with real credentials, which this environment does not have
  (the `#[ignore]`d Breez tests have never run live either);
- a decision about the `ExternalSigningSigner` variant's feature loss, which needs a live run to
  evaluate rather than a reading.

The design above is the deliverable ADR-0037 item 3 asked for. The code waits for an environment
that can prove it works.

## Consequences

- P3-2 is scoped and unblocked, with its security claim fixed in advance so an implementation
  cannot quietly overstate it.
- `adapters/breez/README.md`'s trust-posture section and ADR-0037 remain accurate: seed-based
  signing is still what the code does today.
- Nothing about the Lightning side changes. `ClnRpcExecutor` still never touches a key, and is
  still the stronger posture of the two.
