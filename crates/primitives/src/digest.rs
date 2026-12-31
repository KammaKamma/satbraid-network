//! Content digests.
//!
//! A digest is an opaque fixed-length value. This module performs no hashing and no I/O; it only
//! wraps and validates the length of bytes supplied by the caller.

use thiserror::Error;

/// Length of a [`ContentDigest`] in bytes.
pub const DIGEST_LEN: usize = 32;

/// Failure to construct a digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DigestError {
    /// The input was not exactly [`DIGEST_LEN`] bytes.
    #[error("content digest must be {expected} bytes, got {actual}")]
    InvalidLength {
        /// Required length.
        expected: usize,
        /// Length actually supplied.
        actual: usize,
    },
}

/// A 32-byte content digest.
///
/// UNRESOLVED: which hash function. The length is fixed at 32 bytes because every candidate
/// produces that, but the choice itself belongs with the canonical-encoding decision (queue task
/// T2, `docs/PROTOCOL.md`) — the digest and the encoding have to be decided together or signatures
/// will not be reproducible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentDigest([u8; DIGEST_LEN]);

impl ContentDigest {
    /// Wraps raw digest bytes. Validates nothing; a digest is only as good as its source.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }
}

impl TryFrom<&[u8]> for ContentDigest {
    type Error = DigestError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        match <[u8; DIGEST_LEN]>::try_from(value) {
            Ok(bytes) => Ok(Self(bytes)),
            Err(_) => Err(DigestError::InvalidLength {
                expected: DIGEST_LEN,
                actual: value.len(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ContentDigest, DigestError, DIGEST_LEN};

    #[test]
    fn digest_rejects_wrong_lengths() {
        const BELOW: usize = DIGEST_LEN - 1;
        const ABOVE: usize = DIGEST_LEN + 1;

        for actual in [0_usize, BELOW, ABOVE] {
            let input = vec![0_u8; actual];
            assert_eq!(
                ContentDigest::try_from(input.as_slice()),
                Err(DigestError::InvalidLength {
                    expected: DIGEST_LEN,
                    actual,
                })
            );
        }

        let exact = [3_u8; DIGEST_LEN];
        assert_eq!(
            ContentDigest::try_from(exact.as_slice()),
            Ok(ContentDigest::from_bytes(exact))
        );
    }

    #[test]
    fn all_zero_and_all_max_bytes_are_accepted() {
        // Neither is special: this type validates nothing about the bytes' origin.
        assert_eq!(
            ContentDigest::from_bytes([0; DIGEST_LEN]).as_bytes(),
            &[0; DIGEST_LEN]
        );
        assert_eq!(
            ContentDigest::from_bytes([0xff; DIGEST_LEN]).as_bytes(),
            &[0xff; DIGEST_LEN]
        );
    }
}
