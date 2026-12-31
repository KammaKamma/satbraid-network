# Local SatBraid laboratory

Optional local development infrastructure, never a required marketplace, default relay or
settlement authority. The owner requested local Windows/Docker simulation of Nostr, market,
failures, payments and eventually desktop and real-agent workflows.

## Commands

From the repository root, with Python 3.10+ and Docker Desktop Linux containers:

```powershell
.\scripts\lab.ps1 doctor
.\scripts\lab.ps1 up -Build
.\scripts\lab.ps1 test market
.\scripts\lab.ps1 test nostr
.\scripts\lab.ps1 test failures
.\scripts\lab.ps1 test load
.\scripts\lab.ps1 test payments
.\scripts\lab.ps1 test gates
.\scripts\lab.ps1 test desktop
.\scripts\lab.ps1 test ui
.\scripts\lab.ps1 report
.\scripts\lab.ps1 down
```

Portable equivalent: `python scripts/lab.py up --build`. Host gates also require Rust.
`test all` requests all suites. `-Seed 42` selects reproducible synthetic identities, not
deterministic encryption randomness or timestamps. `down` retains data; `reset` additionally
removes this Compose project's disposable volumes. Neither command should affect other projects.
After a forcibly interrupted command, verify no laboratory operation is running before removing
`.satbraid-lab/operation.lock`.

Two real relays publish only loopback ports 17447 and 17448. Agents run in separate containers
with separate stores, except the explicit shared-store scenario. Runtime networking is internal,
relay URLs are explicit, and relay discovery is disabled. Initial downloads require Internet.
No agent receives a Docker socket or wallet RPC volume. Payment infrastructure uses disposable
Bitcoin/Core Lightning regtest nodes, not real funds.

Reports and logs are gitignored under `.satbraid-lab/runs/<run-id>/`. JSON/HTML/JUnit distinguish
passed, failed, skipped and blocked. Exit codes: 0 no failures/blockers, 1 failed, 2 blocked.
Skipped or blocked checks are never evidence that the corresponding feature works.

## Historical evidence from this chat

These results date to 2026-09-12 and do not certify subsequent source changes:

- Initial image build and both relay readiness checks passed.
- Market run `20260912T164015Z-350a2443`: shared-store lifecycle, 12 concurrent publications
  across three clients with restart, and separate-store Nostr discovery passed.
- `market.nostr_withdrawal` failed: a remote buyer still found a locally withdrawn offer.
  Preserve this assertion rather than hiding it behind shared storage; recheck current code.
- Nostr run `20260912T164116Z-c1dad72e`: all five report entries passed, including private
  invite/quote/counter/accept/withdraw transport, recipient-only decryption, signatures/IDs,
  duplicate handling, replacement/ephemeral behavior and live subscription/CLOSE.
- Root baseline tests passed before implementation; affected Nostr Clippy and four Python
  orchestration tests passed. The four Python tests passed again at the September 13 checkpoint.

The generated reports record HEAD at execution, not a complete source/image provenance hash.
At the September 13 checkpoint both relays were stopped (exit 255) and no operation lock existed.
This is historical state; inspect Docker before resuming.

## Resume checklist — not a completed implementation

1. Read current HANDOFF.md and TASK.md; other sessions have advanced the repository. Preserve
   their active task and do not replace it with this historical laboratory scope.
2. Rebuild the image. The last image built in this chat predates the Dockerfile step copying
   `lab-cln` and `lab-approved-cln`. Those executables avoid Cargo writes on read-only runtime
   filesystems. Revalidate current source rather than relying on the old image.
3. Run market/Nostr, then failures/load/payments. The latter suites were implemented but not
   executed to completion by this chat. Diagnose harness defects before classifying product bugs.
4. Complete desktop and model tests: the original runner performs native Rust tests and reports
   missing economic/native-window integrations as blocked. UI Cargo gates are not GUI tests.
   Models default to skipped; even opt-in originally only checked availability and reported the
   missing provider harness as blocked. Do not claim an actual model/MCP workflow was tested.
5. Remaining planned work: delayed transport/hung clients, stronger timeout/crash cleanup,
   native Tauri interaction, optional live dashboard and provider-specific opt-in model harness.
   The six-tool catalog check covers market MCP tools only, not every daemon/HTTP/UI action.
   The load scenario is a smoke test, not a soak test or capacity guarantee.
6. Run required gates. Review manual lab CI coverage: the original job omitted market/load and
   could skip later suites after an early failed step.

For native GUI acceptance, record registration, pending request, owner approve/deny, bounded
execution, stop/revoke and restart in the real window. Launch/build success is insufficient.
Negotiation is not settlement; Linux containers do not verify native Windows/macOS sandboxing.
