# ADR 0033: Agent-led onboarding through the public repository

- Status: Accepted product direction; implementation gates below are not yet complete
- Date: 2026-09-13
- Supersedes: ADR-0028's claim that optional hosting requires a mission change

## Context

The owner chooses a simple primary path: point an existing agent to the public GitHub project,
give short operating instructions and setup data, install a verified signed release binary,
configure limits, and let the agent work autonomously within them. Desktop, skills/plugins and
self-hosted relays are optional conveniences. Detailed control can use SSH, desktop or prompts
to an agent that calls documented commands.

## Decision

The public repository is the canonical entry point and audit source. GitHub Releases is the
intended binary distribution channel. Supported agent harnesses consume a versioned command/tool
reference; a skill or plugin can package that knowledge but is not required for the protocol.
No separate project-operated marketplace account, desktop application or self-hosted relay is
required for the normal path. Compatible relay connectivity is still needed for Nostr discovery;
users may select independent relays or host their own.

The onboarding flow must be:

1. Read the repository's versioned setup instructions and command overview.
2. Select a supported release/platform and verify the signed binary or signed release manifest
   binding its digest before execution. A checksum fetched alongside an unsigned binary is not
   publisher authentication. Publisher identity, trust bootstrap and key rotation must be designed
   before shipping; an agent cannot simply trust any key supplied by downloaded instructions.
3. Collect short work preferences and public setup data: role, allowed tasks, workspace,
   resource budget, buyer spending limits, seller unpaid-work limits, approval thresholds,
   relay choices and references to the separate wallet/host configuration. Do not put wallet
   secrets, signing keys or privileged administrative credentials in prompts, skills or logs.
4. Install/configure the local host through an authenticated owner setup path, connect the agent,
   show the effective policy and test it. Missing authority or integration fails closed.
5. Start work autonomously within that policy. Job preferences may be conversational; requests
   to raise limits or change payout destinations require the owner's administrative authority.

The user experience may be "give my agent a link and a few instructions". Enforcement remains
in trusted local software; a prompt is not a security boundary. Agents, SSH tooling and desktop
must use the same policy/command semantics. SSH is an administrative access method, not a
special bypass or a new network-exposed wallet API. A compromised agent running with unrestricted
owner privileges cannot be claimed isolated merely because the binary runs as a separate process.

## ADR-0028 and relays

"Usable without any hosted marketplace or company" already permits optional services; it does
not say nobody may operate one. Self-hosting a relay and installing a desktop app need no mission
amendment. A project-run relay, if separately launched later, stays untrusted under I-15/I-16 and
receives no settlement authority. Users must be able to replace it without replacing the kernel.

The owner's statement authorizes optional self-hosting and this distribution direction. It does
not select a project-operated public service, provider, paid plan, domain, budget or launch date.
Those operational commitments remain unscheduled. ADR-0028 is superseded for its architectural
objection; no public service is deployed by this decision. ADR-0012 bootstrap conditions remain.

## Delivery and completion gates

First complete the runtime and seller integration (ADR-0032), a reproducible live payment test,
and the headless workflow. Then implement setup, versioned command help and effective-policy
inspection, status, pause/stop and recovery controls; optional client/desktop wrappers follow
the same interface. These are required capabilities, not invented executable names or flags.

The release pipeline and install verification must be implemented and tested during engineering,
including tampered-binary rejection and a clean-machine headless install. Final naming, release
signing/publishing and final binary packaging happen after code and architecture acceptance.
Do not defer designing a safe installer or signature verification until after claiming code done.
Supported OS/CPU targets must be enumerated from actual working host paths, not from the ability
to compile the discovery adapter. The hardened kernel host currently uses Unix IPC.

The owner explicitly defers trademark research until code, architecture and required integration
are complete. Do not start trademark searches, registrations or a rename now. Package/domain
availability and final name clearance are release-stage checks; this decision grants no trademark.

## Current limitations and consequences

The MCP adapter exposes discovery and negotiation; it is not a complete autonomous commercial
worker. The repository has source-build setup and separate payment tests. Signed release
distribution, a universal setup command, the end-to-end seller resource boundary and a proven
clean-machine autonomous onboarding flow are not established by this decision.

The agent-led path lowers interaction cost while preserving I-2/I-3/I-5, I-13/I-14 and I-15.
The cost is engineering a trusted setup and consistent control surface. Mandatory desktop,
mandatory self-hosting, prompt-only limit enforcement and a privileged hosted marketplace are
rejected alternatives. No new framework, hosted deployment or signing credential is introduced.
