# Contributing

**Fork this project and take it further.** That is the plan, not a fallback: the maintainer has
little time, so new features are more likely to happen in your fork than here. Apache-2.0 lets you
change it, run it commercially and publish it.

## Make it yours

1. Press *Fork* on GitHub, or `git clone https://github.com/KammaKamma/satbraid-network`.
2. Run `scripts/local-network.sh` to see it work, then `scripts/bootstrap.sh --root-only`.
3. Pick something from [docs/ROADMAP.md](docs/ROADMAP.md) or build what you need.
4. If you publish it, keep `LICENSE` and `NOTICE`, say what you changed, and give it your own name
   ("X, a fork of SatBraid"). Replace `KammaKamma/satbraid-network` in `install.sh`, `install.ps1`,
   `AGENT_SETUP.md` and `docs/`.
5. Push a tag such as `v0.2.0` in your fork: `release.yml` builds and hashes everything there too.
   For VirusTotal uploads, add a repository secret named `VT_API_KEY`.

Forks stay compatible as long as they keep the [encoding](docs/PROTOCOL_ENCODING_V0.md) and its test
vectors. Tell others about your fork by opening an issue here.

## Send something back

Small, tested pull requests have the best chance. There is no promise that they are reviewed soon or
at all. If you want to help maintain this repository, open an issue and say so.

Read `AI_CONTEXT.md` for the invariants first. `CLAUDE.md` holds the working rules, for people too.
`scripts/bootstrap.sh` runs all checks; it needs Rust and `protoc`.

## Licensing

Apache-2.0, across protocol, core, SDKs, skills and integrations. By contributing you agree your
contribution is licensed under it. Detail and dependency policy: `docs/LICENSING.md`.

Do not add a dependency under a restrictive or Apache-2.0-incompatible license. If you are unsure,
flag it in the pull request rather than adding it quietly, and record accepted dependencies in
`THIRD_PARTY_NOTICES.md`.

### Sign off your commits (DCO)

This project uses the **Developer Certificate of Origin**, not a CLA. Every commit must carry a
`Signed-off-by:` trailer:

```
Signed-off-by: Jane Doe <jane@example.com>
```

`git commit -s` adds it for you from your configured `user.name`/`user.email`; `git rebase
--signoff` fixes a branch that is missing it. A pseudonym you use
consistently is fine, and so is GitHub's `noreply` address: commits are public forever, so think
about what you put in them.

By signing off you certify the Developer Certificate of Origin 1.1, reproduced verbatim in
[`DCO.txt`](DCO.txt): in short, that you wrote the contribution or otherwise have the right to
submit it under Apache-2.0, and that your sign-off becomes part of a permanent public record.

There is no separate agreement to sign and no account to create. If you contribute on behalf of an
employer, make sure you actually have the right to do so before signing off — that is precisely
what clause (a) asks you to certify. Why a DCO rather than a CLA, and what the project gives up by
choosing it, is recorded in [`docs/LICENSING.md`](docs/LICENSING.md) § Contributions.

## Standards for kernel code

Everything under `crates/` is security-critical unless stated otherwise.

- Do not relax the crate lints. `unsafe`, `unwrap`, `expect`, `panic` and unchecked arithmetic are
  denied deliberately.
- Explicit error enums; no panic-driven control flow in reachable paths.
- Monetary values use the domain types, with checked arithmetic.
- Treat all external input as adversarial. Make state transitions explicit and specify replay
  behavior.
- Deterministic serialization needs committed test vectors.
- Do not weaken a test to make a change pass. If a test is wrong, fix the test in its own commit
  and say why.

## Changes that touch security

If a change affects anything in `docs/security/SECURITY_INVARIANTS.md`, say which invariant and how, in the
commit message. If it changes a decision that is expensive to reverse, write an ADR
(`docs/ADR/0000-adr-process.md`).

## Commits

Small and semantically meaningful. Do not reformat or restructure unrelated code. Never commit
secrets.

## Unresolved areas

Mark open questions `UNRESOLVED` in the relevant document. Do not invent an answer to fill a gap,
and do not write a security guarantee the code does not provide.
