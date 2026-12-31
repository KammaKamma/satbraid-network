//! SatBraid primitives.
//!
//! The bottom layer of the frozen architecture (`docs/ARCHITECTURE.md` § Architecture freeze).
//! Strongly typed money, identity and content-digest values with no I/O, no policy, no clock, no
//! randomness, and no dependency on any other workspace crate.
//!
//! # What this crate is not
//!
//! It holds no policy and takes no decisions. Constructing any type here asserts nothing about the
//! value being valid, agreed, funded or true — validation is `satbraid-contracts`, limits are
//! `satbraid-risk`, and authorization is `satbraid-wallet-policy`. Every value in this crate may
//! have arrived from an adversary.
//!
//! # Load-bearing choices
//!
//! - [`money`] — [`Sat`](money::Sat) and [`Msat`](money::Msat) are distinct types with checked
//!   arithmetic. Overflow is a typed refusal, never a wrap or a panic (I-20).
//! - [`identity`] — an [`AgentId`](identity::AgentId) names an identity, not an economic actor.
//!   One adversary may hold unlimited ids (I-10, I-11).
//! - [`digest`] — a [`ContentDigest`](digest::ContentDigest) is an opaque 32-byte value; which hash
//!   function produces it is UNRESOLVED (see the module docs).
//!
//! # Not yet decided
//!
//! No canonical encoding is chosen, so no type here derives `Serialize` or `Deserialize`. That
//! decision belongs to the canonical-encoding task (`docs/PROTOCOL_ENCODING_V0.md`, ADR-0003) and
//! must not be made by accident here.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

pub mod digest;
pub mod identity;
pub mod money;

pub use digest::{ContentDigest, DigestError, DIGEST_LEN};
pub use identity::{AgentId, IdentityError, AGENT_ID_LEN};
pub use money::{MoneyError, Msat, Sat, MSATS_PER_SAT};
