//! Agent identity.
//!
//! # Identity is not actorhood
//!
//! An [`AgentId`] names a public identity, nothing more. It does **not** establish that:
//!
//! - a distinct id is a distinct economic actor (invariant I-10) — identity creation is free and
//!   unbounded, so one adversary may hold an arbitrary number of them;
//! - two ids are independent (I-11) — a counterparty, a witness and a judge may be the same actor
//!   wearing three ids;
//! - the holder is honest, solvent, or the same party that used the id yesterday.
//!
//! Code that reasons about "how many parties agree" is reasoning about ids, not about actors, and
//! must not be written as if the two were the same.

use core::fmt;

use thiserror::Error;

/// Length of an [`AgentId`] in bytes.
pub const AGENT_ID_LEN: usize = 32;

/// Failure to construct an identity value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum IdentityError {
    /// The input was not exactly [`AGENT_ID_LEN`] bytes.
    #[error("agent id must be {expected} bytes, got {actual}")]
    InvalidLength {
        /// Required length.
        expected: usize,
        /// Length actually supplied.
        actual: usize,
    },
}

/// The public identity of an agent.
///
/// An opaque 32-byte value. This crate deliberately performs no key handling: it does not check
/// that the bytes form a valid public key on any curve, does not verify signatures, and attaches
/// no key semantics at the type level. Constructing an `AgentId` therefore proves nothing at all —
/// see the module docs.
///
/// Per ADR-0008, the 32 bytes are intended to hold a BIP-340 x-only secp256k1 public key — the
/// same key *format* a Nostr identity key uses, but never assumed the same *value*, and never the
/// same format or value as a 33-byte Lightning node id. That ADR fixes the intended meaning of the
/// bytes only; it changes nothing here. This type still performs no validation.
///
/// UNRESOLVED (ADR-0008 § Open questions): the actual signature verification implementation, key
/// generation/rotation, and whether/how an `AgentId` may ever be cryptographically bound to a
/// Nostr key or Lightning node id for deployments that want one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgentId([u8; AGENT_ID_LEN]);

impl AgentId {
    /// Wraps raw identity bytes.
    ///
    /// Infallible by construction, and meaningful precisely because it validates nothing.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; AGENT_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; AGENT_ID_LEN] {
        &self.0
    }
}

impl TryFrom<&[u8]> for AgentId {
    type Error = IdentityError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        match <[u8; AGENT_ID_LEN]>::try_from(value) {
            Ok(bytes) => Ok(Self(bytes)),
            Err(_) => Err(IdentityError::InvalidLength {
                expected: AGENT_ID_LEN,
                actual: value.len(),
            }),
        }
    }
}

impl fmt::Display for AgentId {
    /// Renders the first four bytes as hex, for logs.
    ///
    /// Abbreviated on purpose: an abbreviated id is obviously not a value to compare against, and
    /// identity comparison must happen on the full bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, ..] = self.0;
        write!(f, "agent:{a:02x}{b:02x}{c:02x}{d:02x}...")
    }
}

#[cfg(test)]
mod tests {
    use super::{AgentId, IdentityError, AGENT_ID_LEN};

    #[test]
    fn accepts_exactly_the_required_length() {
        let bytes = [7_u8; AGENT_ID_LEN];
        assert_eq!(
            AgentId::try_from(bytes.as_slice()),
            Ok(AgentId::from_bytes(bytes))
        );
    }

    #[test]
    fn rejects_wrong_lengths_at_the_boundaries() {
        const BELOW: usize = AGENT_ID_LEN - 1;
        const ABOVE: usize = AGENT_ID_LEN + 1;

        for actual in [0_usize, BELOW, ABOVE] {
            let input = vec![0_u8; actual];
            assert_eq!(
                AgentId::try_from(input.as_slice()),
                Err(IdentityError::InvalidLength {
                    expected: AGENT_ID_LEN,
                    actual,
                })
            );
        }
    }

    #[test]
    fn all_zero_and_all_max_bytes_are_accepted() {
        // Neither is special. Rejecting them here would imply this type validates keys, and it
        // does not.
        assert_eq!(
            AgentId::from_bytes([0; AGENT_ID_LEN]).as_bytes(),
            &[0; AGENT_ID_LEN]
        );
        assert_eq!(
            AgentId::from_bytes([0xff; AGENT_ID_LEN]).as_bytes(),
            &[0xff; AGENT_ID_LEN]
        );
    }

    #[test]
    fn distinct_ids_compare_unequal() {
        // Says nothing about whether they are distinct actors. See the module docs.
        let one = AgentId::from_bytes([1; AGENT_ID_LEN]);
        let two = AgentId::from_bytes([2; AGENT_ID_LEN]);
        assert_ne!(one, two);
    }

    #[test]
    fn display_is_abbreviated() {
        let id = AgentId::from_bytes([0xab; AGENT_ID_LEN]);
        assert_eq!(id.to_string(), "agent:abababab...");
    }
}
