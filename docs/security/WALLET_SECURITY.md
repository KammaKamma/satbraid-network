# Wallet security

The authorization boundary, secret handling, and the rules binding `crates/wallet-policy`,
`crates/payments` and the wallet adapters.

Technology details (NWC, LND, CLN, Lightning mechanics) are in `../TECHNICAL_KNOWLEDGE.md` and are
not repeated here.

---

## 1. The authorization boundary

`ESTABLISHED` — invariants I-2, I-3, I-4; ADR-0005. The single most important structural rule in
the project.

```
LLM / Agent
  →  EconomicIntent
  →  Contract Validation
  →  Risk Engine
  →  Wallet Policy
  →  PaymentAuthorization
  →  Payment Adapter
  →  Wallet / Signer
```

**Never** `LLM → unrestricted wallet signer`.

### What the two types mean

| Type | Who may produce it | What it carries |
| --- | --- | --- |
| `EconomicIntent` | the agent, an MCP call, any untrusted caller | a **request**. No authority whatsoever. |
| `PaymentAuthorization` | wallet policy only, after every prior stage passed | permission to move a **specific** amount, once. |

PaymentAuthorization exists in wallet-policy. EconomicIntent remains conceptual; the current
kernel accepts authenticated contract events. Scoped execution additionally returns a PaymentPermit
for the future trusted invoice executor (ADR-0019); it is permission, not a payment receipt.

### Properties the boundary must have

1. **Monotone narrowing.** Each stage may only reduce what the previous stage permitted. No stage
   may widen an intent, add a recipient, or raise an amount.
2. **Typed refusal.** A refusal is a value, not an exception the caller can swallow or retry into
   success. It must not be possible to convert a refusal into an authorization by retrying.
3. **No bypass path.** There must be no code path from an agent-supplied value to a signer that
   skips contract validation, the risk engine or wallet policy — including "internal", "test" and
   "admin" paths.
4. **Structural, not behavioral.** The guarantee must not depend on recognizing a request as
   malicious. A perfectly ordinary-looking intent from a fully compromised agent is bounded by the
   same limits as any other.

### Structural enforcement today

`crates/market` has no dependency edge to `crates/wallet-policy` or `crates/payments`, so a
marketplace or indexer is *incapable* of settlement authority rather than merely forbidden from it
(I-15). The same discipline holds for the standalone Lightning adapter: it receives only a
privately constructed, single-use scoped permit after the kernel has authenticated the contract
and seller binding, reserved fee-inclusive exposure, and synchronized the payment admission.

## 2. Authorization identity and single use

`ESTABLISHED`. In-memory wallet policy enforces single use, amount, recipient and expiry. Scoped
issuance additionally binds contract/milestone/invoice/hash and recipient amount; its total debit
ceiling includes fees. One reservation may issue once per policy instance. See ADR-0019 for exact
API semantics. ADR-0020 adds invoice-mode kernel admission and the BOLT11 adapter bridge. ADR-0022
adds durable admission, replay recovery, reconciliation and completed/open accounting. ADR-0023
adds the direct non-mainnet Core Lightning executor. Legacy automatic payment remains
concrete-mock-only, and mainnet remains unavailable under the unresolved controls listed in
`../ARCHITECTURE.md`.

ADR-0024's hardened persistent constructor additionally requires an externally implemented atomic
rollback anchor before a synchronized journal record becomes effective. This detects restoration
of an older valid journal only when the host keeps the anchor outside the journal's rollback domain
and scopes it exclusively to that journal. Anchor failure or mismatch is a refusal, never evidence
about whether a Lightning payment occurred.

ADR-0025 removes caller-owned timestamps from `HardenedKernel`. Its host-supplied source returns
authenticated Unix seconds, while a second independently durable compare-and-advance slot retains
the high-water value across restart. The hardened wrapper exposes no legacy kernel escape hatch,
observes time again after durable admission, and leaves the attempt uncertain and non-retryable if
that final check fails. The traits define trust contracts; this repository supplies no remote time
service or hardware implementation.

ADR-0026 places that hardened composition behind a Linux Unix-domain socket. The server checks an
expected peer UID and a fixed high-entropy capability before reading the economic frame, accepts
only strict bounded canonical requests, serializes operations, and returns no receipt preimage or
authority handle. Its fixed state directory must be server-owned mode 0700; journal and socket are
nonsymlink mode 0600 artifacts. A transport disconnect around payment remains uncertain and can
only be followed by status or non-dispatching reconciliation, never a blind retry.

Every `PaymentAuthorization` MUST:

- carry a unique **AuthorizationId**;
- be executable **at most once** — the same authorization MUST NOT execute twice;
- bind to a specific contract, milestone, recipient and amount;
- expire, so a stale authorization cannot be executed later.

Testable statements are in `SECURITY_INVARIANTS.md` § Testable invariants (T-4, T-5).

The replay surface is broader than the authorization itself and covers duplicate contract events,
duplicate payment intents, duplicate authorizations, replayed receipts, repeated settlement and
stale authorizations. Each operation's replay behavior MUST be **specified**, not assumed.

**Dependency:** replay protection over signed messages needs domain separation, which needs the
canonical encoding — `../PROTOCOL_ENCODING_V0.md` and ADR-0003. That is why encoding precedes
wallet policy in the task order.

## 3. Exposure limits enforced at the boundary

Enforcement lives in the risk engine; the wallet boundary is where it becomes irreversible. The six
limits (I-19) and their notation:

| Symbol | Limit |
| --- | --- |
| — | maximum single payment |
| `H_contract` | maximum contract exposure |
| `H_counterparty` | maximum counterparty exposure |
| `H_global` | maximum total open exposure |
| `H_daily` | maximum daily spending |
| — | human-approval threshold |

`H_global` is the one that actually binds against a Sybil: per-counterparty limits bound exposure
per *identity*, and identities are free (I-10). See `ECONOMIC_SECURITY.md` § Why the limits are a
set.

### Check and reserve must be atomic

The sharpest implementation hazard in the project. Splitting

```
check limit                    ...                    reserve exposure
```

across any window permits stale-state authorization: two concurrent intents observe the same
remaining budget and both pass, jointly exceeding the limit while each is individually valid.

An agent may issue many intents in parallel, and an adversary controlling the counterparty can
deliberately induce concurrency. **The risk engine MUST expose an atomic check-and-reserve
operation, not a read-only query.** A `check_limit() -> bool` API is the wrong shape and must not
be built.

## 4. Human approval

Above the approval threshold a person decides. The mechanism must satisfy:

- the agent **cannot forge** an approval;
- the agent **cannot replay** a previous approval for a new payment;
- the approval binds to the specific authorization, not to a session or a category.

`RESOLVED at the kernel interface` — ADR-0027 and `docs/PAYMENT_APPROVAL_V0.md`: a human-facing
signer outside the agent and payment-host processes signs one canonical exact-payment scope. The
hardened host fixes the sole accepted public key; risk verifies it inside atomic reservation, and
durable milestone/payment-hash admission prevents a second dispatch. Concrete signer UX and key
custody remain deployment responsibilities.

## 5. Secret handling

`ESTABLISHED`, non-negotiable — I-26.

The following MUST NEVER appear in LLM prompts, agent-generated logs, repository fixtures,
committed `.env` files, test vectors, or any third-party marketplace service:

- wallet private keys and Bitcoin seed phrases
- NWC connection secrets
- LND macaroons, CLN runes
- TLS private keys
- Nostr private keys
- exchange and API credentials

Additional rules:

- **Mainnet secrets MUST NOT be present in the Claude Code working environment at all.** Not in the
  repository, not in the working directory, not in environment variables of the development shell.
- Mock, regtest and signet workflows come before mainnet (I-26).
- If a secret reaches the repository, treat it as an incident: **rotate first**, then remove.
  Removal from a commit does not un-disclose it.

Repository hygiene in place: `.gitignore` excludes `*.pem`, `*.key`, `*.mnemonic`, `*.seed`,
`*.macaroon`, `.env*`, `secrets/`, `wallets/`, `*.wallet`, `data/`, `state/`, `*.sqlite`, `*.db`,
`.lnd/`, `.clightning/`, `regtest/`, `signet/`.

That is hygiene, **not enforcement**. No secret scanning, no runtime redaction and no context
isolation exists. `OPEN`.

## 6. Capability attenuation

`PLAUSIBLE`, unverified. The attraction of NWC (NIP-47), macaroon caveats and CLN runes is that the
agent-side process holds an **attenuated capability** rather than a signing key.

Open questions before relying on any of them:

- What attenuation does each mechanism actually support? (`NEEDS_EXTERNAL_VERIFICATION`, see
  `../EXTERNAL_TECH_STATUS.md`.)
- Are spending limits enforced by the wallet service, or advisory?
- Does session expiry exist, and is it enforced server-side?
- What happens on connection-secret compromise — is revocation possible and immediate?

**Do not assume any of these properties.** A capability that is advisory is not a boundary. Until
verified, wallet policy must enforce its own limits regardless of what the wallet claims to
enforce — defense in depth, because the remote wallet is not part of the trusted computing base
either.

## 7. Payment rail semantics

- Lightning payment failure carries **little information** — no route, insufficient liquidity, node
  offline, or deliberate hold all look similar. A failure is not evidence of counterparty
  misconduct (I-9).
- **Atomic payment delivery is not atomic quality verification.** Preimage exchange can make
  delivery of a committed artifact atomic; it establishes nothing about whether the artifact
  satisfies the task. Hold invoices are **not** universal trustless escrow and must never be
  described as such. See `../TECHNICAL_KNOWLEDGE.md` § Lightning.
- The mock rail (queue task T8) MUST include deliberate failure and timeout modes, so the layers
  above are tested against an unreliable rail rather than a cooperative one.

## 8. Testable statements

See `SECURITY_INVARIANTS.md` § Testable invariants. The wallet-relevant ones:

```
executed payment amount  ≤  authorized amount
total reserved exposure  ≤  H_global
the same PaymentAuthorization cannot execute twice
an invalid state transition has zero economic effect
```

---

## See also

- `SECURITY_INVARIANTS.md` — I-2…I-4, I-18…I-21, I-25, I-26 and the testable forms
- `CYBERSECURITY.md` — prompt injection, sandboxing, supply chain
- `../TECHNICAL_KNOWLEDGE.md` — NWC, LND, CLN, Lightning mechanics
- `../EXTERNAL_TECH_STATUS.md` — what is unverified and what breaks
- `../adr/` → `docs/ADR/0005-llm-outside-economic-authorization-boundary.md`
