# Licensing

## The grant

Apache-2.0, uniformly across SatBraid Protocol, SatBraid Core, the SDKs, skills and integrations.
One licence for the whole surface, so a commercial adopter has one thing to review rather than a
patchwork.

Permitted: private use, commercial use, modification, redistribution, proprietary downstream
integration, forks, and independent implementations of the protocol. Downstream projects are never
required to open-source their own code.

Apache-2.0 was chosen over MIT for its explicit patent grant and its patent-retaliation clause —
relevant for a payments protocol — and over any copyleft licence because reciprocal terms would
defeat the proprietary-integration goal that the protocol depends on for adoption.

## Files

- `LICENSE` — canonical Apache-2.0 text.
- `NOTICE` — attribution notice. Apache-2.0 §4(d) requires redistributors to carry it, so keep it
  short and factual; it is not a place for marketing or extra terms.
- `THIRD_PARTY_NOTICES.md` — dependency inventory and the licence policy for adding one.

## Source headers

Not required on every file. The repository-level `LICENSE` and `NOTICE` are sufficient, and
per-file headers add churn without adding rights. Where a header is wanted — a file likely to be
copied out on its own, such as a protocol reference implementation — use the short form:

```rust
// Copyright 2026 The SatBraid Authors
// SPDX-License-Identifier: Apache-2.0
```

Prefer the SPDX identifier over the full boilerplate.

## Contributions

Inbound = outbound: contributions are licensed under Apache-2.0 (`CONTRIBUTING.md`).

**RESOLVED 2026-09-13: DCO, not a CLA.** Every commit must carry a `Signed-off-by:` line
certifying the [Developer Certificate of Origin 1.1](https://developercertificate.org/). Mechanics
for contributors are in `CONTRIBUTING.md`; a copy of the certificate text is in `DCO.txt`.

The reasoning, so it is not relitigated: a DCO is a statement by the contributor that they have the
right to submit the work, and it rides along in the commit trailer with no paperwork, no account,
and no rights assignment. A CLA buys exactly one thing a DCO does not — the ability to relicense
the project later without asking every contributor. That matters when a project intends to change
licence or offer proprietary terms; this one has no such intent, and inbound = outbound under
Apache-2.0 is the whole arrangement. Paying a real contribution-friction cost now for an option the
project does not want is the wrong trade.

Consequence worth stating plainly: **relicensing SatBraid later would require contacting every
contributor.** That is the accepted cost of this choice, not an oversight. Apache-2.0's patent
grant already covers the patent concern that otherwise pushes projects toward a CLA.

## Dependency policy

A dependency must be compatible with Apache-2.0 distribution *and* with proprietary downstream
integration. GPL and AGPL are excluded from anything shipped in the kernel or the SDKs; LGPL needs
explicit review because static linking changes its reach. Flag anything uncertain for review rather
than adding it and discussing later — see `THIRD_PARTY_NOTICES.md`.

Once a toolchain exists, enforce this mechanically with `cargo deny` in CI rather than by review
alone.

## Trademark

The licence covers the code, not the name. See `docs/NAMING.md`.
