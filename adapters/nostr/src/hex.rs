//! Lowercase hex, hand-written.
//!
//! Nostr puts ids, keys and signatures on the wire as lowercase hex, and this adapter also carries
//! canonical CBOR payloads that way. Hand-written rather than pulled in as a dependency: the whole
//! job is forty lines, and `docs/ADR/0007-dependency-and-license-policy.md` asks for a reason
//! before each new dependency, not after.
//!
//! Decoding is strict — uppercase is rejected, not normalised. Nostr specifies lowercase, and an
//! encoder that accepts both would let the same event be written two ways, which for an id derived
//! by hashing is exactly the kind of second spelling that breaks canonicity.

/// Why a hex string could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HexError {
    /// The string had an odd number of characters, or not the length required.
    WrongLength {
        /// Characters expected.
        expected: usize,
        /// Characters seen.
        actual: usize,
    },
    /// A character was not a lowercase hex digit.
    NotLowercaseHex,
}

impl core::fmt::Display for HexError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongLength { expected, actual } => {
                write!(f, "expected {expected} hex characters, got {actual}")
            }
            Self::NotLowercaseHex => write!(f, "not a lowercase hex string"),
        }
    }
}

impl std::error::Error for HexError {}

/// Encodes bytes as lowercase hex.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(nibble(byte >> 4));
        out.push(nibble(byte & 0x0f));
    }
    out
}

const fn nibble(value: u8) -> char {
    // A lookup rather than arithmetic on `b'0'`/`b'a'`: the crate denies
    // `clippy::arithmetic_side_effects`, and a table is both exhaustive and impossible to get
    // off-by-one.
    const DIGITS: [u8; 16] = *b"0123456789abcdef";
    match value {
        0..=15 => DIGITS[value as usize] as char,
        // Unreachable: every caller masks to four bits. Mapped rather than asserted, since the
        // crate forbids panicking paths.
        _ => '0',
    }
}

/// Decodes a lowercase hex string of any even length.
///
/// # Errors
///
/// See [`HexError`].
pub fn decode_hex(text: &str) -> Result<Vec<u8>, HexError> {
    if text.len() % 2 != 0 {
        return Err(HexError::WrongLength {
            expected: text.len().saturating_add(1),
            actual: text.len(),
        });
    }
    let raw = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in raw.chunks_exact(2) {
        let (Some(high), Some(low)) = (pair.first(), pair.get(1)) else {
            return Err(HexError::NotLowercaseHex);
        };
        let high = value_of(*high)?;
        let low = value_of(*low)?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

/// Decodes exactly 64 lowercase hex characters into 32 bytes.
///
/// # Errors
///
/// See [`HexError`].
pub fn decode_hex_32(text: &str) -> Result<[u8; 32], HexError> {
    if text.len() != 64 {
        return Err(HexError::WrongLength {
            expected: 64,
            actual: text.len(),
        });
    }
    let bytes = decode_hex(text)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| HexError::WrongLength {
        expected: 64,
        actual: text.len(),
    })
}

const fn value_of(character: u8) -> Result<u8, HexError> {
    match character {
        b'0'..=b'9' => Ok(character.saturating_sub(b'0')),
        b'a'..=b'f' => Ok(character.saturating_sub(b'a').saturating_add(10)),
        _ => Err(HexError::NotLowercaseHex),
    }
}

#[cfg(test)]
mod nibble_tests {
    use super::nibble;

    #[test]
    fn every_nibble_maps_to_its_lowercase_hex_digit() {
        let expected = "0123456789abcdef";
        for (value, want) in expected.chars().enumerate() {
            let Ok(value) = u8::try_from(value) else {
                continue;
            };
            assert_eq!(nibble(value), want);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_arbitrary_bytes() {
        let bytes: Vec<u8> = (0..=255u8).collect();
        assert_eq!(decode_hex(&encode_hex(&bytes)).unwrap(), bytes);
    }

    #[test]
    fn encodes_lowercase() {
        assert_eq!(encode_hex(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    #[test]
    fn uppercase_is_rejected_not_normalised() {
        // Nostr specifies lowercase. Accepting both spellings would let one event be written two
        // ways, and an id is a hash over exactly those bytes.
        assert_eq!(decode_hex("DEADBEEF"), Err(HexError::NotLowercaseHex));
    }

    #[test]
    fn odd_length_and_non_hex_are_rejected() {
        assert!(matches!(
            decode_hex("abc"),
            Err(HexError::WrongLength { .. })
        ));
        assert_eq!(decode_hex("zz"), Err(HexError::NotLowercaseHex));
    }

    #[test]
    fn decode_hex_32_requires_exactly_64_characters() {
        assert!(decode_hex_32(&"a".repeat(64)).is_ok());
        assert!(matches!(
            decode_hex_32(&"a".repeat(62)),
            Err(HexError::WrongLength {
                expected: 64,
                actual: 62
            })
        ));
    }
}
