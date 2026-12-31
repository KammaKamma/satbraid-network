# ADR 0012: Nostr as the discovery and transport layer, with no required relay

- Status: Accepted
- Date: 2026-09-08

## Context

`docs/ARCHITECTURE.md` layer 5 has always named `adapters/nostr` as "network / discovery —
transport only", but how an agent actually reaches the network was open, and was recorded as C-7
and C-8 in `docs/TASK_QUEUE.md`. The concrete problem is narrower than it sounds:

> How does a freshly started agent, with no configuration, reach other agents — without this
> project's own server being the entry point?

That constraint is not a preference. `CLAUDE.md`'s mission requires the protocol stay usable with
no hosted marketplace and no company. A discovery mechanism that quietly depends on infrastructure
we run would satisfy every functional requirement and fail the project's purpose.

The tension is real: an agent with no relays cannot ask anyone for relays. Something has to be in
the binary, and whatever is in the binary risks becoming the thing everyone depends on.

## Decision

**1. Nostr is the discovery and transport layer.** Marketplace offers are public Nostr events on
public relays. No alternative relay protocol is invented, and no relay implementation is required
from us.

**2. There is no required relay, and no relay we operate may become one.** A shipped bootstrap list
is permitted, and exists (`config::DEFAULT_BOOTSTRAP_RELAYS`), under four conditions that are
implemented rather than promised:

- It is a last resort. Operator-configured relays win; a bootstrap override wins over the shipped
  list; the shipped list applies only when nothing else is set.
- It contains no relay this project operates. Adding one would make us the entry point.
- It is not trusted. A bootstrap relay is ranked and dropped exactly like any other.
- It is not load-bearing. After one discovery pass an agent typically knows relays nobody shipped
  it, and those persist. If every relay on the shipped list vanished, an agent that has run once
  keeps working.

**3. Relays are learned through NIP-65** (`kind:10002` relay list metadata), the mechanism the
Nostr ecosystem already uses. Four sources are distinguished — user, bootstrap, discovered,
marketplace — because the source decides what may be dropped: a user relay is an instruction and is
always tried, everything else is droppable.

**4. Relay health is tracked, relay trust is not.** Consecutive failures and last success order the
set. There is deliberately no weighted score: a relay that answers quickly and accepts everything
is exactly what a censoring relay looks like from outside, and a "relay quality" number invites the
inference that a well-behaved relay is a truthful one. Relay agreement is never evidence — one
actor can run all of them (I-11).

**5. A local relay is test infrastructure only.** `adapters/relay` exists so integration tests are
reproducible and so an operator can run their own. Nothing in `adapters/nostr` knows it exists.

**6. Offers are public; private negotiation is a later phase.** NIP-44 is implemented and tested
against the official vectors, but NIP-17 sealed negotiation is not wired in. Until it is, every
quote published through this adapter is public, price included.

## Consequences

**What this buys.** No inbound port, no static IP, no domain, no server on the user's side. Two
agents configured independently interoperate as long as their relay sets overlap anywhere, and
NIP-65 discovery makes overlap likely rather than a matter of luck. Anyone can run a competing
client, UI or agent against the same network.

**What it costs.** Discovery is only as good as the relays reachable at the time. Public relays
moderate: the first real publish met `auth-required`, `rate-limited`, `event kind blocked`,
`missing group tag` and `no permission to write` across nine relays — three accepted. That is
normal and is why per-relay outcomes are reported rather than summarised, and why
`min_publish_success` exists.

**What running it for real changed.** Four defects were found only by pointing the adapter at the
public network, and each is worth recording because none would have surfaced against a well-behaved
local relay:

- `wss://` did not work at all — rustls had no crypto provider — and the panic happened inside a
  worker thread whose result was discarded, so a total outage rendered as an empty marketplace.
  Both the cause and the swallowing are fixed.
- The provisional event kind is already used by another application on public relays. Rather than
  moving to another number that could collide equally, marketplace events now carry a `t` marker
  tag that relays index, so discovery narrows at the relay.
- NIP-65 discovery learned 168 relays, and the first ones tried were `.onion`, `.i2p`, `.local`,
  loopback and private addresses — valid for their owners, unreachable here, and each consuming a
  connection slot. Discovered relays are now filtered for routability, overridable for agents that
  genuinely have Tor, I2P or LAN reachability.
- The connection timeout bound nothing, because the operating system's own TCP connect timeout runs
  first (21 s on Windows, under an 8 s setting).

**What is deliberately not decided here.** The event kind numbers stay provisional and unregistered
until NIP-99 classified listings has been verified against its primary source; the `t` marker makes
that decision non-urgent rather than resolving it. Whether the signing key should be the agent's
economic identity remains the operator's choice (see `adapters/nostr/src/keys.rs`), because the
code is identical either way.

## Alternatives rejected

**Our own relay as the default entry point.** Simplest to make work, and it makes the project a
service. Rejected outright — this is the failure mode the mission names.

**No shipped list at all.** Defensible, and was the previous behaviour: an empty relay list was a
fatal error. It pushes an unsolvable problem onto a first-time user, who must find relay URLs
before the software does anything. The four conditions above give the same guarantee without the
cliff.

**A relay reputation score.** Rejected for the reason in decision 4, and because
`REJECTED_MECHANISMS` already refuses the general pattern of deriving security from observed good
behaviour.

**Requiring our own relay implementation.** `adapters/relay` exists but is test infrastructure and
a convenience for self-hosting. Making it required would reintroduce the dependency this ADR is
about.
