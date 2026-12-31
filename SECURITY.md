# Security

## Status

Pre-alpha. The economic kernel crates have working implementations with property tests,
fuzz targets and CI gates, but there has been no independent third-party audit and no
security property should be assumed without reading the code and its invariants
(`docs/security/SECURITY_INVARIANTS.md`). Releases carry hashes and build attestations
but no code signature. Do not connect it to a mainnet wallet or to real funds.

## Reporting a vulnerability

**Never file publicly exploitable details in the issue tracker or a pull request.** A public issue
is the one channel that hands the exploit to everyone at once.

Report through **GitHub's private vulnerability reporting**: open the
[Security tab](https://github.com/KammaKamma/satbraid-network/security/advisories) and choose
*Report a vulnerability*. Only the maintainer can read it until an advisory is published.

What helps, in rough order of usefulness: the invariant you believe is violated (see
`docs/security/SECURITY_INVARIANTS.md`, which numbers them), the affected crate and commit, and a
reproduction — a failing test or fuzz input is ideal, since this repository already carries fuzz
targets for the codec, risk engine and wallet policy (`scripts/fuzz.sh`).

This is a pre-alpha project with one maintainer who has little time. A reply can take weeks, so if you
run a fork, fix it there first: there is no bounty, and no guaranteed remediation timeline. Say so in your
report if you intend to disclose publicly on a fixed schedule, so the timeline can be discussed
rather than discovered.

**Never send real wallet secrets, seed phrases or mainnet keys** in a report — the repository's own
rules forbid them in any file, log or message, and no report needs them. Use regtest or signet
material.

## Scope of the security model

The design assumptions, the adversary, and the invariants live in:

- `docs/security/THREAT_MODEL.md` — who the adversary is and what it can do.
- `docs/security/SECURITY_INVARIANTS.md` — the normative invariants, each with its enforcement point.
- `docs/ARCHITECTURE.md` — the trust boundaries the invariants rely on.

The core invariants that govern everything else:

1. No automatic economic consequence may be triggered by evidence incapable of supporting it.
2. The LLM/agent process is untrusted. It may request an economic action; it may never authorize one.
3. **Zero-Trust Autonomous Agent Posture**:
   - SATBRAID assumes that LLM-based agents will eventually be compromised by prompt injection or malicious external content (Nostr DMs, marketplace listings, tool outputs).
   - Security does not rely on the model following system prompts or instructions.
   - Authorization is strictly enforced outside the model context by deterministic policy engines and security control planes.
   - Authenticated input is still untrusted input.
   - A valid Nostr signature proves transport origin, never authorization.
   - **The agent may be compromised. The authority must remain uncompromised.**

## What this project does not claim

It does not claim to detect fraud, determine the truth of subjective outcomes, establish that two
identities are different actors, or make reputation meaningful as collateral. Where truth is not
establishable, the response is bounded exposure, not adjudication.

## Handling secrets

Real wallet secrets must never appear in repository files, logs, tests, fixtures or prompts. Use
mock, regtest and signet workflows. Report any secret that reaches the repository as an incident:
rotate the key first, then remove it.
