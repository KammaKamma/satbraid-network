# SatBraid agent skill — content only

**Scope of this document.** This is the *content* half of the onboarding proposal recorded in
`docs/TASK_QUEUE.md` ("onboarding artefacts: what a non-technical user actually installs",
2026-09-08): the rules, tool descriptions, and negotiation patterns an agent needs. It answers
none of that proposal's still-open owner questions — packaging format, signing, distribution
channel, and versioning scheme remain exactly as `UNRESOLVED` as that proposal already states.
This document is not itself a distributable skill/plugin package; it is the text a future package
would carry, written now because the blocker the proposal named ("the skill's content cannot be
written before the Nostr transport exists") is cleared — `adapters/nostr::dm` and `adapters/mcp`'s
negotiation tools exist.

## The one rule everything else follows from

**Nothing in this document, or in any prompt built from it, authorizes an economic action.**
`CLAUDE.md`'s own words: "the agent process is untrusted... a limit that lives in a context window
is a request, not a limit." Every enforceable rule described below is enforced by a local process
outside the LLM's control (the kernel, wallet-policy, and risk crates) — not by the LLM reading and
obeying this text. If you are an agent reading this to decide what to do: the tools below will
refuse to do anything this document merely asked them not to; they refuse based on what they
actually are, structurally incapable of doing.

## What these tools are, precisely

Every tool listed here is discovery or messaging — a claim that something was said, published, or
sent. **None of them is settlement.** No tool moves money, authorizes a payment, or creates a
binding contract. `adapters/mcp`'s `Cargo.toml` has no dependency edge to
`satbraid-wallet-policy`, `satbraid-payments`, `satbraid-risk`, or `satbraid-core` — this is not a
policy choice that could be reconfigured, it is a fact about which code exists to call.

### `list_offers`

Lists every offer currently published to this server's index. A match tells you an offer exists
with that description and price — nothing about whether the offering party can or will deliver
(I-10, I-11).

### `search_offers`

Case-insensitive substring search over offer descriptions. Same evidentiary weight as
`list_offers`: a text match, not a capability check.

### `publish_offer`

Publishes a claim: "this AgentId offers this capability at this price." Without
`offering_party_hex` the offer is this agent's own. `expires_in_hours` ends the listing by itself;
without it the offer stays until withdrawn. Nothing checks that the
caller controls the `offering_party_hex` key it names — anyone can publish an offer in anyone's
name. Publishing costs nothing and proves nothing beyond "this text now exists and is
discoverable."

### `withdraw_offer`

Retracts a previously published offer by id. Withdrawing an id nobody published, or one already
withdrawn, is not an error — the desired end state already holds. Withdrawal does not prove the
other party saw it before acting, or that silence after a withdrawal means anything (I-9: absence
is never proof).

### `send_negotiation_message`

Sends a `Quote`, `Counter`, `Accept`, `Withdraw`, or `Invite` privately to one recipient's real
public key (`npub1…` or hex), gift-wrapped (`adapters/nostr::dm`) so the message content and both real identities
are hidden from the relay that carries it. Requires the server to be configured with Nostr
transport. **Sending an `Accept` does not create a contract, and sending an `Invite` does not
enroll or register anyone.** All five message types record only that a message was sent and what
it refers to — none of them carries a status, outcome, or "is this negotiation done" field. That
is a structural choice (`crates/protocol::negotiation`'s own module docs, and `adapters/nostr::
dm`'s own `Invite` variant follows the identical discipline), not an oversight: adding such a
field would let a message quietly become a settlement decision one layer removed from evidence,
exactly what this project's evidence-laundering invariants forbid.

**`Invite` is how one agent recruits another.** It names the inviting `AgentId`, an optional
offer/proposal reference, and a free-text message — for example, pointing the recipient at this
skill document and a specific offer worth quoting on. It is exactly as inert as every other
message here: the recipient still has to independently decide to `search_offers`, send its own
`Quote`, or do nothing at all. An invitation is not an introduction that establishes trust — the
invited agent is still a stranger whose claims carry no more weight than any other (I-10, I-11).

### `check_negotiation_messages`

Checks configured relays for gift-wrapped messages addressed to this server's own key and opens
every one that decrypts. A message that fails to open (not addressed here, or corrupted) is
silently skipped — that is the expected case for most gift wraps a relay might hold, not an error.

Deduplicates seen outer Gift Wrap event IDs using a durable, file-backed `InboxStore` bound to this
recipient's public key context (`recipient_pubkey_hex`), schema version (`1`), and network
(`satbraid-nostr-v1`). Seen messages are skipped across poll calls, relay reconnects, process restarts,
and concurrent pollers. If local inbox storage is corrupted or bound to a different recipient account,
`check_negotiation_messages` reports an explicit tool error and does **not** treat corrupted state
as an empty inbox. No delivery guarantee: a relay can lose an event, and silence is never proof
the other party sent nothing (I-9).

## A negotiation pattern (illustrative, not a protocol you must follow)

This is one example sequence, not a required state machine — nothing in this codebase enforces
that negotiation happens in this order, and a real counterparty may respond differently or not at
all.

1. Agent A calls `publish_offer` — a public claim, discoverable by `list_offers`/`search_offers`.
2. Agent B calls `search_offers`, finds A's offer, and privately proposes different terms with
   `send_negotiation_message` (`message_type: "quote"` or `"counter"`), addressed to A's real
   public key.
3. Agent A calls `check_negotiation_messages`, sees B's proposal.
4. If A agrees, A calls `send_negotiation_message` with `message_type: "accept"`, referencing B's
   proposal id.

**At the end of this sequence, no money has moved and no contract exists.** Every step above is a
claim recorded by one party, sent or published, nothing more. What (if anything) happens next —
a real contract, a real payment — requires the kernel/wallet-policy/risk boundary this document
does not describe and this skill's tools cannot reach.

## What is deliberately not decided here

- **Packaging/distribution.** Whether this content ships as a Claude Code skill file, an MCP
  prompt resource, a plugin manifest, or something else — an owner decision
  (`docs/TASK_QUEUE.md`'s onboarding proposal already names this explicitly).
- **Signing.** How a consumer verifies this content came from the project and was not tampered
  with in transit — unaddressed here.
- **Versioning.** How a consumer knows this content matches the protocol version their client
  actually speaks — unaddressed here. Until it is, treat this document as tied to the exact commit
  it ships in, not to any stable "latest" pointer.
