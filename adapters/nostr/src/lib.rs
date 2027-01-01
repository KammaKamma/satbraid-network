//! Nostr adapter: SatBraid offer discovery and quoting over public relays.
//!
//! # Where this sits
//!
//! `docs/ARCHITECTURE.md` layer 5, "Network / discovery — transport only". This crate carries
//! bytes between agents and holds no economic authority of any kind: no keys that move money, no
//! limits, no contract validation, no settlement. Verify that structurally rather than by reading
//! the code — `Cargo.toml` depends on `satbraid-protocol` and nothing else from the workspace, so
//! there is no path from here to `wallet-policy`, `risk`, `payments` or `core` (I-15).
//!
//! # What this crate deliberately does not do
//!
//! - **It does not authenticate offers.** Any client may publish an offer naming any party, the
//!   same property `adapters/mcp` has and documents. An offer is a claim (I-10, I-11), and
//!   `PROTOCOL_ENCODING_V0.md` § 2.2 assigns no signing tag to an `Offer`, so there is no economic
//!   signature to check even in principle yet. The Nostr signature covers the transport envelope,
//!   not the truth of its contents — see [`event`].
//! - **It does not trust relays.** Every event is re-derived and signature-checked locally, filters
//!   are re-applied locally, and relay agreement is never treated as confirmation (I-11). See
//!   [`client`].
//! - **It assumes no relay.** There is no default relay address anywhere in this crate, and an
//!   empty relay list is a fatal configuration error rather than a cue to pick one. See [`config`]
//!   for why that is load-bearing rather than pedantic. `adapters/relay` (a sibling crate) is a
//!   real, bounded, opt-in relay an agent can run for its own testing or self-hosting
//!   (ADR-0012/C-7) — nothing here ever points at it automatically; starting it is always a
//!   separate, explicit action, and it depends on this crate, never the reverse.
//! - **Offers stay public; negotiation can be private.** Offers/quotes published via [`message`]
//!   are public events, which is what makes them discoverable. A quote sent privately, or a
//!   counter/accept/withdraw, can instead go through [`dm`]'s NIP-17-style gift wrap — but that is
//!   an explicit choice per message, not a default; nothing in this crate encrypts a published
//!   event, and a caller that uses [`message`] instead of [`dm`] still gets a fully public price.
//! - **It does not generate or store keys.** The signing key arrives from configuration as hex.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod client;
pub mod config;
pub mod discovery;
pub mod dm;
pub mod event;
pub mod hex;
pub mod keys;
pub mod message;
pub mod nip19;
pub mod nip44;
pub mod nip65;
pub mod node_profile;
pub mod profile;
pub mod relay;
pub mod signer_broker;
