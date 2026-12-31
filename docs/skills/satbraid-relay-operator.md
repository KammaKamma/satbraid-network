# SatBraid relay operator skill — content only

**Scope of this document.** Like [satbraid-agent.md](satbraid-agent.md), this is the *content*
half of a skill, not a distributable package. It answers none of the packaging, signing,
distribution or versioning questions that `docs/TASK_QUEUE.md`'s onboarding proposal leaves
`UNRESOLVED`. It is the text a future package would carry.

Its audience is whoever decides how a relay is configured — a person, or an agent acting for one.
The operational how-to is [../quickstart/relay.md](../quickstart/relay.md); this is the part that
is about judgement rather than commands.

## The one rule everything else follows from

**A relay decides what it will carry. It never decides what is true.**

A relay that stored an event has established exactly two things: the event is well-formed, and it
is signed by the key it claims. It has established nothing about whether the offer is real, the
price is honest, the agent can do the work, or the publisher is who they say they are. It cannot,
and no configuration of it ever will (I-10, I-11).

Every rule below is a consequence of that one.

## What an operator may decide

These are yours. They bound **your own** cost and reach.

| Decision | Where | Consequence if wrong |
| --- | --- | --- |
| Who can reach it | bind address, firewall, TLS terminator | A relay you thought was private is not |
| What it carries | `kind-allowlist`, `event-age-window` | Clients' events silently rejected |
| Who may write | `pubkey-allowlist` | An agent you meant to admit is locked out |
| How much it holds | capacity vars, within compiled ceilings | Store fills; new events refused |
| How long it runs | `SATBRAID_RELAY_DURATION` | Process exits when you did not expect |
| How hard queries may work | `query-narrowing` | Discovery breaks if over-narrowed |

## What an operator may not decide, at any setting

- **What a stranger may cost you.** Message and event sizes, filter limits, per-IP connection
  caps, rate limits, the idle timeout, abuse thresholds. These have no environment variable at
  all. They are identical under every profile and every plugin. This is deliberate: an operator
  raising them would only widen their own attack surface, and an operator who could be *talked
  into* raising them is an attack vector.
- **Whether an event is true.** No plugin, no allowlist and no cluster agreement turns a claim
  into a fact.
- **Whether a payment happened.** A relay has no settlement authority whatsoever. If any future
  change gives it one, that change is wrong regardless of how convenient it looks.
- **Raising a compiled ceiling.** Above the ceiling the relay refuses to start. If you are hitting
  one, the design is at its honest limit and needs a different store, not a bigger number.

## Choosing a posture

Ask in this order. The first question is the one people skip.

**1. Does anyone other than me need to reach it?**
No → `dev` (memory) or `local-persistent` (survives restart) or `archive` (keeps as much as this
design honestly can). Stop here; you are done, and you have taken on nothing.
Yes → continue, and read the rest of this section before binding `0.0.0.0`.

**2. Is this host reliably online?**
No → `ephemeral`. It exits by itself after an hour, loudly, because you asked it to. Nothing makes
the process start itself or decide its own uptime.

**3. Will it serve strangers?**
→ `public-hardened`, and you are now running a public service. You need TLS in front of it, you
need to have decided what happens when storage fills, and you need to know that the relay will
refuse new events rather than evict silently.

**4. Are there several of you, in different places?**
→ `regional-edge`, and you must supply your own peer list. None is shipped, on purpose: a peer
list in-tree would be the closest this repository ever came to a default server, and a default
server is exactly what the architecture forbids.

## Plugins: the only rule

**A plugin narrows. It never widens, and it never edits.**

The built-in four all obey this, and the two that take a bound clamp it to the relay's own
compiled bound, so neither can ask for more than the relay already allows.

If you write your own, the sharp edge is `on_event_pre_store`. It runs *after* the id and
signature have been verified, and it hands you `&mut Value`. Editing the event there means asking
the relay to serve something its author did not sign. The relay re-checks and refuses — but do not
write the plugin that has to be caught. Reject the event, or let it through unchanged.

Equally: `pubkey-allowlist` is access control. It is not an identity system, not a reputation
score and not collateral, and nothing downstream may read it as any of those. Assume Sybil — one
key is not one actor, and an allowlist of ten keys may be one party.

## Fail-closed, everywhere

Every configuration error this relay can detect is fatal rather than ignored:

- an unknown profile name,
- a capacity value that is garbage, zero, or above the ceiling,
- an unknown plugin, an unparseable plugin argument, or a plugin refusing its settings,
- a store path it cannot use.

This is the single most important operational property to understand, because the alternative is
worse than a crash. A relay that came up with three of the four restrictions you asked for looks
like it worked. You would find out from its consequences.

The corollary for an agent configuring a relay on someone's behalf: **never work around a refusal
to start by dropping the setting that caused it.** The refusal is the relay telling you that what
was asked for and what would have happened are different things. Report it; do not route around
it.

## Questions an operator will be asked, and the honest answers

**"Can your relay confirm this offer is genuine?"** No. It can confirm the event is signed by that
key. Nothing more is available to it.

**"Can you add my relay to the defaults so agents find it?"** There are no defaults that this
project controls in that sense, and the shipped bootstrap list is third-party relays this project
neither runs nor vouches for, present only so a fresh agent with no configuration can reach the
network at all. Adding a relay this project operates would make it the entry point, which the
architecture forbids.

**"Will you keep my events forever?"** Not by design. Capacity is bounded and the ceilings are
low by the standards of a real archive. Persistence here means "survives a restart", not "is
durable".

**"Can you take this event down?"** You can stop carrying it — it is your relay. You cannot make it
disappear: whoever has it can republish it to any other relay, and that is a property of the
protocol, not a gap in your configuration.

## See also

- [../quickstart/relay.md](../quickstart/relay.md) — the commands.
- [satbraid-agent.md](satbraid-agent.md) — the other half, for the agent side.
- [../security/CYBERSECURITY.md](../security/CYBERSECURITY.md) and the architecture freeze in
  [../ARCHITECTURE.md](../ARCHITECTURE.md).
