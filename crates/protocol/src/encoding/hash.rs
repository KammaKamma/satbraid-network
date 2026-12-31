//! Domain-separated hashing: the BIP-340 tagged-hash construction, per
//! `docs/PROTOCOL_ENCODING_V0.md` § 2.
//!
//! **Verified this session** (`docs/EXTERNAL_TECH_STATUS.md`): the formula below matches
//! `bitcoin/bips` `bip-0340.mediawiki`'s definition of `hashname(x) = SHA256(SHA256(tag) ||
//! SHA256(tag) || x)` exactly. Uses the `sha2` crate for the hash itself — ADR-0007: "do not
//! implement exotic cryptography, use reviewed libraries." SHA-256 is not exotic, but it is still
//! cryptography; hand-rolling it would be exactly the defect that rule exists to prevent.

use satbraid_primitives::digest::ContentDigest;
use sha2::{Digest, Sha256};

/// The domain tag `docs/PROTOCOL_ENCODING_V0.md` § 3.1 assigns to [`content_digest`].
const CONTENT_DIGEST_TAG: &[u8] = b"satbraid/v0/content";

/// Computes the BIP-340 tagged hash of `msg` under `tag`.
///
/// `tagged_hash(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)`. Domain separation via a
/// distinct tag per object type is what makes a signature (or digest) over one object type unable
/// to verify as one over another (I-21) — see `docs/PROTOCOL_ENCODING_V0.md` § 2.2.
#[must_use]
pub fn tagged_hash(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(msg);
    hasher.finalize().into()
}

/// Computes the content digest of `bytes`: `tagged_hash("satbraid/v0/content", bytes)`.
///
/// Closes [`ContentDigest`]'s own UNRESOLVED note ("which hash function") for this specific case —
/// `ContentDigest` itself stays a bare 32-byte wrapper in `satbraid-primitives` (which has no
/// dependency on hashing or encoding); this function is the one place that actually computes one,
/// living in `satbraid-protocol` where the encoding decision lives.
#[must_use]
pub fn content_digest(bytes: &[u8]) -> ContentDigest {
    ContentDigest::from_bytes(tagged_hash(CONTENT_DIGEST_TAG, bytes))
}

#[cfg(test)]
mod tests {
    use super::{content_digest, tagged_hash};
    use sha2::{Digest, Sha256};

    #[test]
    fn tagged_hash_matches_the_bip_340_formula_computed_independently() {
        // Independently reproduces the formula from first principles (not by calling the same
        // code path under test) for a small, fixed example.
        let tag = b"satbraid/v0/content";
        let msg = b"hello";

        let tag_hash = Sha256::digest(tag);
        let mut expected_input = Vec::new();
        expected_input.extend_from_slice(&tag_hash);
        expected_input.extend_from_slice(&tag_hash);
        expected_input.extend_from_slice(msg);
        let expected: [u8; 32] = Sha256::digest(&expected_input).into();

        assert_eq!(tagged_hash(tag, msg), expected);
    }

    #[test]
    fn different_tags_produce_different_hashes_for_the_same_message() {
        // The whole point of domain separation (I-21): the same bytes under two tags must not
        // collide.
        let msg = b"same payload bytes";
        let a = tagged_hash(b"satbraid/v0/sig/contract", msg);
        let b = tagged_hash(b"satbraid/v0/sig/event", msg);
        assert_ne!(a, b);
    }

    #[test]
    fn tagged_hash_is_deterministic() {
        let tag = b"satbraid/v0/content";
        let msg = b"deterministic";
        assert_eq!(tagged_hash(tag, msg), tagged_hash(tag, msg));
    }

    #[test]
    fn content_digest_uses_the_content_tag() {
        let bytes = b"some content bytes";
        assert_eq!(
            content_digest(bytes).as_bytes(),
            &tagged_hash(b"satbraid/v0/content", bytes)
        );
    }

    #[test]
    fn content_digest_differs_for_different_content() {
        assert_ne!(content_digest(b"a"), content_digest(b"b"));
    }
}
