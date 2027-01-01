//! NIP-19 `npub`/`nsec`: the form in which every other Nostr application shows a key.
//!
//! SatBraid's own objects carry keys as raw bytes and its interfaces speak hex. People do not:
//! a key copied out of any Nostr client starts with `npub1`. This module is the one place where
//! text a person or an agent typed becomes a public key, so that every front end accepts the same
//! spellings and rejects the same mistakes.
//!
//! The checksum is the point. One wrong character in 64 hex digits is a valid, different key;
//! one wrong character in an `npub` is an error.

use crate::hex::decode_hex_32;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// NIP-19 advises limiting length; an `nprofile` with a few relays stays far below this.
const MAX_LEN: usize = 1024;
const CHECKSUM_LEN: usize = 6;

/// Why text could not be read as a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyTextError {
    /// Neither 64 hex characters nor an `npub1…`/`nprofile1…`.
    NotAPublicKey,
    /// It has the right prefix but the checksum or the encoding is wrong: a typing or copying
    /// mistake.
    BadChecksum,
    /// Somebody pasted a secret key where a public one belongs.
    SecretKeyGiven,
}

impl core::fmt::Display for KeyTextError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // None of these repeat the input: in the last case it is a secret.
        f.write_str(match self {
            Self::NotAPublicKey => "expected a public key as 64 hex characters or npub1…",
            Self::BadChecksum => "the key has a typing or copying mistake (checksum mismatch)",
            Self::SecretKeyGiven => {
                "that is a SECRET key (nsec). Never share it; give the npub instead. If it was \
                 sent to anyone or written to a log, stop using that key"
            }
        })
    }
}

impl std::error::Error for KeyTextError {}

/// Writes a public key as `npub1…`.
#[must_use]
pub fn npub(public: &[u8; 32]) -> String {
    encode("npub", public)
}

/// Reads a public key written as 64 hex characters, `npub1…` or `nprofile1…`, with or without a
/// `nostr:` prefix (NIP-21). Relay hints inside an `nprofile` are ignored: following them would
/// let whoever wrote the text choose where this agent connects.
///
/// # Errors
///
/// See [`KeyTextError`].
pub fn parse_public_key(text: &str) -> Result<[u8; 32], KeyTextError> {
    let text = text.trim();
    let text = text.strip_prefix("nostr:").unwrap_or(text);
    // Whoever types a key may use capitals; only Nostr events themselves must not.
    if let Ok(bytes) = decode_hex_32(&text.to_ascii_lowercase()) {
        return Ok(bytes);
    }
    let lower = text.get(..9).unwrap_or(text).to_ascii_lowercase();
    if lower.starts_with("nsec1") {
        return Err(KeyTextError::SecretKeyGiven);
    }
    if !lower.starts_with("npub1") && !lower.starts_with("nprofile1") {
        return Err(KeyTextError::NotAPublicKey);
    }
    match decode(text) {
        Some((prefix, data)) if prefix == "npub" => {
            <[u8; 32]>::try_from(data.as_slice()).map_err(|_| KeyTextError::BadChecksum)
        }
        Some((prefix, data)) if prefix == "nprofile" => {
            public_key_in_tlv(&data).ok_or(KeyTextError::BadChecksum)
        }
        _ => Err(KeyTextError::BadChecksum),
    }
}

/// Reads a secret written as `nsec1…`. `None` for anything else, including hex.
pub(crate) fn parse_nsec(text: &str) -> Option<[u8; 32]> {
    let (prefix, data) = decode(text.trim())?;
    (prefix == "nsec").then_some(())?;
    data.as_slice().try_into().ok()
}

/// The type-0 entry of an `nprofile`.
fn public_key_in_tlv(mut data: &[u8]) -> Option<[u8; 32]> {
    while let [kind, len, rest @ ..] = data {
        let len = usize::from(*len);
        let value = rest.get(..len)?;
        if *kind == 0 {
            return value.try_into().ok();
        }
        data = rest.get(len..)?;
    }
    None
}

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GENERATOR: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    values.fold(1u32, |checksum, value| {
        let top = checksum >> 25;
        let next = ((checksum & 0x01ff_ffff) << 5) ^ u32::from(value);
        GENERATOR
            .iter()
            .enumerate()
            .filter(|(bit, _)| (top >> bit) & 1 == 1)
            .fold(next, |sum, (_, generator)| sum ^ generator)
    })
}

fn expand_prefix(prefix: &str) -> impl Iterator<Item = u8> + '_ {
    prefix
        .bytes()
        .map(|byte| byte >> 5)
        .chain(std::iter::once(0))
        .chain(prefix.bytes().map(|byte| byte & 31))
}

/// Regroups bits from `from`-bit to `to`-bit values. `None` if unpadding finds leftover bits that
/// are not zero padding, which would let one key be written in two ways.
fn regroup(data: impl Iterator<Item = u8>, from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mask = (1u32 << to).checked_sub(1)?;
    let mut held = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for value in data {
        held = ((held << from) | u32::from(value)) & 0xffff;
        bits = bits.checked_add(from)?;
        while bits >= to {
            bits = bits.checked_sub(to)?;
            out.push(u8::try_from((held >> bits) & mask).ok()?);
        }
    }
    let padding = (held << to.checked_sub(bits)?) & mask;
    if pad {
        if bits > 0 {
            out.push(u8::try_from(padding).ok()?);
        }
    } else if bits >= from || padding != 0 {
        return None;
    }
    Some(out)
}

fn encode(prefix: &str, data: &[u8; 32]) -> String {
    let values = regroup(data.iter().copied(), 8, 5, true).unwrap_or_default();
    let checksum = polymod(
        expand_prefix(prefix)
            .chain(values.iter().copied())
            .chain([0u8; CHECKSUM_LEN]),
    ) ^ 1;
    let checksum = [25u32, 20, 15, 10, 5, 0]
        .iter()
        .map(|shift| u8::try_from((checksum >> shift) & 31).unwrap_or(0));
    let mut text = format!("{prefix}1");
    text.extend(
        values
            .iter()
            .copied()
            .chain(checksum)
            .filter_map(|value| CHARSET.get(usize::from(value)))
            .map(|byte| char::from(*byte)),
    );
    text
}

fn decode(text: &str) -> Option<(String, Vec<u8>)> {
    if text.len() > MAX_LEN || !text.is_ascii() {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    // BIP-173 forbids mixing cases.
    if text != lower && text != text.to_ascii_uppercase() {
        return None;
    }
    let (prefix, body) = lower.rsplit_once('1')?;
    let values = body
        .bytes()
        .map(|byte| {
            CHARSET
                .iter()
                .position(|known| *known == byte)
                .and_then(|value| u8::try_from(value).ok())
        })
        .collect::<Option<Vec<u8>>>()?;
    if polymod(expand_prefix(prefix).chain(values.iter().copied())) != 1 {
        return None;
    }
    let data = values.get(..values.len().checked_sub(CHECKSUM_LEN)?)?;
    Some((
        prefix.to_owned(),
        regroup(data.iter().copied(), 5, 8, false)?,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::hex::encode_hex;

    // The examples printed in NIP-19 itself.
    const HEX: &str = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";
    const NPUB: &str = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";
    const NSEC: &str = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5";
    const NSEC_HEX: &str = "67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa";
    const NPROFILE: &str = "nprofile1qqsrhuxx8l9ex335q7he0f09aej04zpazpl0ne2cgukyawd24mayt8gpp4mhxue69uhhytnc9e3k7mgpz4mhxue69uhkg6nzv9ejuumpv34kytnrdaksjlyr9p";
    const NPROFILE_HEX: &str = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";

    #[test]
    fn the_examples_in_the_specification_round_trip() {
        assert_eq!(npub(&decode_hex_32(HEX).unwrap()), NPUB);
        assert_eq!(encode_hex(&parse_public_key(NPUB).unwrap()), HEX);
        assert_eq!(encode_hex(&parse_nsec(NSEC).unwrap()), NSEC_HEX);
        assert_eq!(
            encode_hex(&parse_public_key(NPROFILE).unwrap()),
            NPROFILE_HEX
        );
    }

    #[test]
    fn every_accepted_spelling_gives_the_same_key() {
        let expected = decode_hex_32(HEX).unwrap();
        for text in [
            HEX.to_owned(),
            HEX.to_ascii_uppercase(),
            NPUB.to_ascii_uppercase(),
            format!("nostr:{NPUB}"),
            format!("  {NPUB}\n"),
        ] {
            assert_eq!(parse_public_key(&text), Ok(expected), "{text}");
        }
    }

    #[test]
    fn any_single_wrong_character_is_caught() {
        for position in 5..NPUB.len() {
            let mut bytes = NPUB.as_bytes().to_vec();
            bytes[position] = if bytes[position] == b'q' { b'p' } else { b'q' };
            let text = String::from_utf8(bytes).unwrap();
            assert_eq!(
                parse_public_key(&text),
                Err(KeyTextError::BadChecksum),
                "{text}"
            );
        }
    }

    #[test]
    fn a_secret_key_is_named_as_such_and_never_repeated() {
        for text in [NSEC.to_owned(), format!("nostr:{NSEC}")] {
            let err = parse_public_key(&text).unwrap_err();
            assert_eq!(err, KeyTextError::SecretKeyGiven);
            assert!(!err.to_string().contains("vl029"));
        }
    }

    #[test]
    fn hostile_text_is_an_error_not_a_panic() {
        for text in [
            "",
            "npub1",
            "npub1qqqqqq",
            "nprofile1",
            "1",
            "ü",
            "npub1ü",
            "aaaaaaaaü",
            "Npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg",
            &"npub1".repeat(5000),
            &HEX[..63],
        ] {
            assert!(parse_public_key(text).is_err(), "{text:.20}");
            assert!(parse_nsec(text).is_none());
        }
        assert!(public_key_in_tlv(&[0, 32, 1]).is_none());
        assert!(public_key_in_tlv(&[1, 0, 2]).is_none());
    }
}
