# ADR 0007: Dependency and license policy

- Status: Accepted
- Date: 2026-09-06

## Context

The kernel handles money against an adversary that supplies its inputs. Its dependency surface is
part of its attack surface, and its license surface determines whether downstream commercial
adopters can use it at all. Both need a rule before the first non-trivial dependency arrives,
because retrofitting either is painful.

## Decision

**Licensing.** Apache-2.0 for the project. Dependencies MUST be MIT, Apache-2.0, BSD or ISC, or
another license compatible with Apache-2.0 distribution **and** with proprietary downstream
integration. GPL and AGPL are excluded from anything shipped in the kernel or the SDKs. LGPL
requires explicit review, because static linking changes its reach.

**Cryptography.** Do not implement exotic cryptography. Use reviewed libraries. A hand-rolled
primitive in a payments protocol is a defect regardless of how correct it looks — and the project
adversary model grants unbreakability only for *standard* cryptography.

**Dependencies.** Prefer few, well-maintained crates. Every addition is recorded in
`THIRD_PARTY_NOTICES.md` with version and license at the time of addition. A dependency whose
license is uncertain is flagged in review rather than added and discussed afterwards.

**Verification.** `cargo-deny` (licenses, advisories, bans) and `cargo audit` belong in CI once CI
exists. Until then the check is manual, and the gap is stated rather than hidden —
`docs/security/CYBERSECURITY.md` § 3 records two of nine supply-chain requirements as met.

**Lockfile.** `Cargo.lock` is committed as a supply-chain control, not merely for build
reproducibility.

## Alternatives considered

- **MIT for the project.** Rejected: the explicit patent grant and patent-retaliation clause in
  Apache-2.0 matter for a payments protocol.
- **Copyleft.** Rejected: reciprocal terms defeat the proprietary-integration goal the protocol
  depends on for adoption.
- **Vendoring everything.** Premature. Revisit if reproducible builds become a requirement.

## Consequences

- Licenses verified once from `cargo metadata` on 2026-09-06. All current dependencies are
  `MIT OR Apache-2.0`, with `unicode-ident` carrying an additional conjunctive `Unicode-3.0` term
  that a distribution audit must carry through rather than collapse into the disjunction.
- No vulnerability scanning, SBOM, signed releases or secret scanning exists. This ADR states the
  requirement; it does not claim the practice.
- Detail: `docs/LICENSING.md`. Inventory: `THIRD_PARTY_NOTICES.md`.
