//! NIP-44 version 2 encrypted payloads.
//!
//! Implemented against the specification fetched from `nostr-protocol/nips` on 2026-09-08, and
//! tested against the official vector file whose SHA-256 the NIP itself publishes
//! (`269ed0f6…25040`) — the checksum was verified before the vectors were used, so the chain from
//! spec to test data is closed. Testing only against itself would prove internal consistency and
//! nothing about interoperability, which is the whole point of a wire format.
//!
//! # The construction
//!
//! 1. **Conversation key**: ECDH between one party's secret and the other's public key, taking the
//!    *unhashed* 32-byte x coordinate, then `HKDF-extract(sha256, IKM = shared_x,
//!    salt = "nip44-v2")`. Symmetric in the two parties by construction.
//! 2. **Message keys**: `HKDF-expand(sha256, PRK = conversation_key, info = nonce, L = 76)`, split
//!    into a 32-byte ChaCha20 key, a 12-byte ChaCha20 nonce, and a 32-byte HMAC key.
//! 3. **Padding** to a power-of-two-derived length with a big-endian length prefix, so a payload's
//!    size leaks only a coarse bucket rather than the exact message length.
//! 4. **ChaCha20** over the padded plaintext.
//! 5. **HMAC-SHA256 over `nonce || ciphertext`** — the nonce is additional authenticated data, not
//!    just an input to the key schedule. A MAC over the ciphertext alone would leave the nonce
//!    unauthenticated.
//! 6. `base64(version || nonce || ciphertext || mac)`.
//!
//! # What NIP-44 does not give you
//!
//! Taken from the specification's own list, not inferred: **no forward secrecy, no
//! post-compromise security, no deniability, no post-quantum security**, the relay still sees the
//! IP address and the public `created_at`, and padding only coarsens the length rather than hiding
//! it. For an agent that trades for years under one key this matters concretely: anyone who
//! records traffic today and later obtains that key can read every past message. That is a
//! property to design around, not a footnote.
//!
//! The primitives themselves (`hkdf`, `hmac`, `chacha20`, `sha2`, `k256`) are reviewed RustCrypto
//! implementations, per ADR-0007. What is written here is the *composition* — which is exactly the
//! part that gets silently wrong, and exactly why the official vectors are used.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hkdf::Hkdf;
use hmac::{Mac, SimpleHmac};
use k256::{PublicKey, SecretKey};
use sha2::Sha256;

/// The HKDF salt NIP-44 v2 fixes.
const SALT: &[u8] = b"nip44-v2";
/// Version byte of this payload format.
const VERSION: u8 = 2;
/// Smallest permitted plaintext, in bytes.
const MIN_PLAINTEXT: usize = 1;
/// Largest permitted plaintext, in bytes.
const MAX_PLAINTEXT: usize = 0xffff_ffff;
/// Plaintext length at or above which the 6-byte extended prefix is used.
const EXTENDED_PREFIX_THRESHOLD: usize = 0x0001_0000;
/// Shortest decodable payload, in decoded bytes: version + nonce + minimum ciphertext + mac.
const MIN_DECODED: usize = 99;
/// Shortest decodable payload, in base64 characters.
const MIN_BASE64: usize = 132;

/// Why a NIP-44 operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Nip44Error {
    /// A public key was not a valid secp256k1 point, or a secret key was out of range.
    InvalidKey,
    /// The plaintext was empty or longer than the format permits.
    InvalidPlaintextLength,
    /// The payload used an encoding or version this implementation does not support.
    UnsupportedVersion,
    /// The payload was not decodable base64, or was too short to be well-formed.
    MalformedPayload,
    /// The MAC did not match. The payload was altered, or the wrong key was used.
    ///
    /// Deliberately one variant for both: distinguishing them would tell an attacker which of the
    /// two they got wrong.
    AuthenticationFailed,
    /// The decrypted padding did not describe a well-formed plaintext.
    MalformedPadding,
}

impl core::fmt::Display for Nip44Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match self {
            Self::InvalidKey => "invalid secp256k1 key",
            Self::InvalidPlaintextLength => "plaintext length is outside the permitted range",
            Self::UnsupportedVersion => "unsupported payload version",
            Self::MalformedPayload => "payload is malformed",
            Self::AuthenticationFailed => "payload failed authentication",
            Self::MalformedPadding => "decrypted padding is malformed",
        };
        f.write_str(text)
    }
}

impl std::error::Error for Nip44Error {}

/// The three per-message keys HKDF-expand produces: ChaCha20 key, ChaCha20 nonce, HMAC key.
pub type MessageKeys = ([u8; 32], [u8; 12], [u8; 32]);

/// A conversation key: the shared secret between two parties, identical whichever side derives it.
///
/// No `Debug` or `Clone` — a key that formats itself reaches a log eventually.
pub struct ConversationKey([u8; 32]);

impl ConversationKey {
    /// Derives the conversation key from one party's secret and the other's x-only public key.
    ///
    /// # Errors
    ///
    /// [`Nip44Error::InvalidKey`] if either key is not a valid secp256k1 value.
    pub fn derive(secret: &[u8; 32], public_x_only: &[u8; 32]) -> Result<Self, Nip44Error> {
        let secret = SecretKey::from_slice(secret).map_err(|_| Nip44Error::InvalidKey)?;
        // A Nostr public key is x-only. Lift it to a full point with even y, which is BIP-340's
        // convention and therefore the point the counterparty's own secret corresponds to.
        let mut compressed = [0u8; 33];
        compressed[0] = 0x02;
        compressed
            .get_mut(1..)
            .ok_or(Nip44Error::InvalidKey)?
            .copy_from_slice(public_x_only);
        let public = PublicKey::from_sec1_bytes(&compressed).map_err(|_| Nip44Error::InvalidKey)?;

        let shared = k256::elliptic_curve::ecdh::diffie_hellman(
            secret.to_nonzero_scalar(),
            public.as_affine(),
        );
        // The x coordinate, unhashed — NIP-44 is explicit that this is not the hashed ECDH output
        // some libraries return by default.
        let shared_x = shared.raw_secret_bytes();
        // HKDF-extract's output is the PRK, which NIP-44 uses directly as the conversation key.
        let shared_x_bytes: &[u8] = shared_x.as_ref();
        let (prk, _) = Hkdf::<Sha256>::extract(Some(SALT), shared_x_bytes);
        let mut key = [0u8; 32];
        let prk_bytes: &[u8] = prk.as_ref();
        key.copy_from_slice(prk_bytes);
        Ok(Self(key))
    }

    /// Builds a conversation key from raw bytes. For tests and for callers that already hold one.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives the per-message keys for `nonce`: ChaCha20 key, ChaCha20 nonce, and HMAC key.
    ///
    /// # Errors
    ///
    /// [`Nip44Error::InvalidKey`] if HKDF rejects the length, which cannot happen for L = 76.
    pub fn message_keys(&self, nonce: &[u8; 32]) -> Result<MessageKeys, Nip44Error> {
        let hk = Hkdf::<Sha256>::from_prk(&self.0).map_err(|_| Nip44Error::InvalidKey)?;
        let mut output = [0u8; 76];
        hk.expand(nonce, &mut output)
            .map_err(|_| Nip44Error::InvalidKey)?;
        let mut chacha_key = [0u8; 32];
        let mut chacha_nonce = [0u8; 12];
        let mut hmac_key = [0u8; 32];
        chacha_key.copy_from_slice(output.get(0..32).ok_or(Nip44Error::InvalidKey)?);
        chacha_nonce.copy_from_slice(output.get(32..44).ok_or(Nip44Error::InvalidKey)?);
        hmac_key.copy_from_slice(output.get(44..76).ok_or(Nip44Error::InvalidKey)?);
        Ok((chacha_key, chacha_nonce, hmac_key))
    }
}

/// The padded length NIP-44 specifies for a plaintext of `unpadded_len` bytes.
///
/// Uses 64-bit arithmetic throughout, as the specification requires: the result can reach 2^32,
/// which does not fit a `u32`.
#[must_use]
pub fn calc_padded_len(unpadded_len: usize) -> usize {
    let unpadded = unpadded_len as u64;
    if unpadded <= 32 {
        return 32;
    }
    // next_power = 1 << (floor(log2(unpadded - 1)) + 1)
    let previous = unpadded.saturating_sub(1);
    let log2_floor = 63u32.saturating_sub(previous.leading_zeros());
    let next_power = 1u64 << log2_floor.saturating_add(1);
    let chunk = if next_power <= 256 {
        32
    } else {
        next_power / 8
    };
    let chunks = previous.checked_div(chunk).unwrap_or(0).saturating_add(1);
    (chunk.saturating_mul(chunks)) as usize
}

fn pad(plaintext: &[u8]) -> Result<Vec<u8>, Nip44Error> {
    let len = plaintext.len();
    if !(MIN_PLAINTEXT..=MAX_PLAINTEXT).contains(&len) {
        return Err(Nip44Error::InvalidPlaintextLength);
    }
    let mut padded = Vec::new();
    if len >= EXTENDED_PREFIX_THRESHOLD {
        let len32 = u32::try_from(len).map_err(|_| Nip44Error::InvalidPlaintextLength)?;
        padded.extend_from_slice(&[0, 0]);
        padded.extend_from_slice(&len32.to_be_bytes());
    } else {
        let len16 = u16::try_from(len).map_err(|_| Nip44Error::InvalidPlaintextLength)?;
        padded.extend_from_slice(&len16.to_be_bytes());
    }
    padded.extend_from_slice(plaintext);
    let zeros = calc_padded_len(len).saturating_sub(len);
    padded.resize(padded.len().saturating_add(zeros), 0);
    Ok(padded)
}

fn unpad(padded: &[u8]) -> Result<Vec<u8>, Nip44Error> {
    let first = padded.get(0..2).ok_or(Nip44Error::MalformedPadding)?;
    let short_len = u16::from_be_bytes([
        *first.first().ok_or(Nip44Error::MalformedPadding)?,
        *first.get(1).ok_or(Nip44Error::MalformedPadding)?,
    ]);
    let (len, prefix) = if short_len == 0 {
        let extended = padded.get(2..6).ok_or(Nip44Error::MalformedPadding)?;
        let bytes = <[u8; 4]>::try_from(extended).map_err(|_| Nip44Error::MalformedPadding)?;
        (u32::from_be_bytes(bytes) as usize, 6usize)
    } else {
        (short_len as usize, 2usize)
    };
    if len < MIN_PLAINTEXT {
        return Err(Nip44Error::MalformedPadding);
    }
    let end = prefix
        .checked_add(len)
        .ok_or(Nip44Error::MalformedPadding)?;
    let plaintext = padded
        .get(prefix..end)
        .ok_or(Nip44Error::MalformedPadding)?
        .to_vec();
    // The total length must be exactly what the padding rule produces for this plaintext: a
    // payload padded to any other length is malformed, not merely unusual.
    let expected = prefix.saturating_add(calc_padded_len(len));
    if padded.len() != expected {
        return Err(Nip44Error::MalformedPadding);
    }
    Ok(plaintext)
}

fn mac(hmac_key: &[u8; 32], nonce: &[u8; 32], ciphertext: &[u8]) -> Result<[u8; 32], Nip44Error> {
    let mut hmac =
        SimpleHmac::<Sha256>::new_from_slice(hmac_key).map_err(|_| Nip44Error::InvalidKey)?;
    // AAD: the MAC covers nonce || ciphertext, not the ciphertext alone.
    hmac.update(nonce);
    hmac.update(ciphertext);
    let tag = hmac.finalize().into_bytes();
    let tag_bytes: &[u8] = tag.as_ref();
    <[u8; 32]>::try_from(tag_bytes).map_err(|_| Nip44Error::InvalidKey)
}

/// Encrypts `plaintext` under `key` with an explicit `nonce`.
///
/// Exposed separately from [`encrypt`] so the official test vectors, which fix the nonce, can be
/// checked. **Production callers must use [`encrypt`]**: reusing a nonce under one conversation key
/// makes both messages decryptable.
///
/// # Errors
///
/// See [`Nip44Error`].
pub fn encrypt_with_nonce(
    key: &ConversationKey,
    nonce: &[u8; 32],
    plaintext: &str,
) -> Result<String, Nip44Error> {
    let (chacha_key, chacha_nonce, hmac_key) = key.message_keys(nonce)?;
    let mut buffer = pad(plaintext.as_bytes())?;
    let mut cipher = ChaCha20::new(&chacha_key.into(), &chacha_nonce.into());
    cipher.apply_keystream(&mut buffer);
    let tag = mac(&hmac_key, nonce, &buffer)?;

    let mut payload = Vec::with_capacity(buffer.len().saturating_add(65));
    payload.push(VERSION);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&buffer);
    payload.extend_from_slice(&tag);
    Ok(STANDARD.encode(payload))
}

/// Encrypts `plaintext` under `key` with a fresh random nonce.
///
/// # Errors
///
/// See [`Nip44Error`]. Fails if the system CSPRNG is unavailable, rather than falling back to a
/// weaker source.
pub fn encrypt(key: &ConversationKey, plaintext: &str) -> Result<String, Nip44Error> {
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|_| Nip44Error::InvalidKey)?;
    encrypt_with_nonce(key, &nonce, plaintext)
}

/// Decrypts a NIP-44 payload under `key`.
///
/// # Errors
///
/// See [`Nip44Error`].
pub fn decrypt(key: &ConversationKey, payload: &str) -> Result<String, Nip44Error> {
    // A leading `#` is the specification's future-proof flag for a non-base64 encoding, and must
    // be reported as an unsupported version rather than as invalid base64.
    if payload.starts_with('#') {
        return Err(Nip44Error::UnsupportedVersion);
    }
    if payload.len() < MIN_BASE64 {
        return Err(Nip44Error::MalformedPayload);
    }
    let decoded = STANDARD
        .decode(payload)
        .map_err(|_| Nip44Error::MalformedPayload)?;
    if decoded.len() < MIN_DECODED {
        return Err(Nip44Error::MalformedPayload);
    }
    if decoded.first() != Some(&VERSION) {
        return Err(Nip44Error::UnsupportedVersion);
    }
    let nonce_bytes = decoded.get(1..33).ok_or(Nip44Error::MalformedPayload)?;
    let nonce = <[u8; 32]>::try_from(nonce_bytes).map_err(|_| Nip44Error::MalformedPayload)?;
    let mac_start = decoded.len().saturating_sub(32);
    let ciphertext = decoded
        .get(33..mac_start)
        .ok_or(Nip44Error::MalformedPayload)?
        .to_vec();
    let stated_mac = decoded
        .get(mac_start..)
        .ok_or(Nip44Error::MalformedPayload)?;

    let (chacha_key, chacha_nonce, hmac_key) = key.message_keys(&nonce)?;
    let computed = mac(&hmac_key, &nonce, &ciphertext)?;
    // Constant-time comparison: a byte-by-byte early exit would leak the tag one byte at a time.
    if !constant_time_eq(&computed, stated_mac) {
        return Err(Nip44Error::AuthenticationFailed);
    }

    let mut buffer = ciphertext;
    let mut cipher = ChaCha20::new(&chacha_key.into(), &chacha_nonce.into());
    cipher.apply_keystream(&mut buffer);
    let plaintext = unpad(&buffer)?;
    String::from_utf8(plaintext).map_err(|_| Nip44Error::MalformedPadding)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_conversation_key_is_the_same_from_either_side() {
        // The property the whole scheme rests on: conv(a, B) == conv(b, A).
        let secret_a = [1u8; 32];
        let secret_b = [2u8; 32];
        let public_a = public_of(&secret_a);
        let public_b = public_of(&secret_b);
        let from_a = ConversationKey::derive(&secret_a, &public_b).unwrap();
        let from_b = ConversationKey::derive(&secret_b, &public_a).unwrap();
        assert_eq!(from_a.as_bytes(), from_b.as_bytes());
    }

    fn public_of(secret: &[u8; 32]) -> [u8; 32] {
        let key = k256::schnorr::SigningKey::from_bytes(secret).unwrap();
        key.verifying_key().to_bytes().into()
    }

    #[test]
    fn round_trips_with_a_random_nonce() {
        let key = ConversationKey::from_bytes([7u8; 32]);
        let payload = encrypt(&key, "a quote of 900 msat").unwrap();
        assert_eq!(decrypt(&key, &payload).unwrap(), "a quote of 900 msat");
    }

    #[test]
    fn a_wrong_key_fails_authentication_rather_than_producing_garbage() {
        let key = ConversationKey::from_bytes([7u8; 32]);
        let other = ConversationKey::from_bytes([8u8; 32]);
        let payload = encrypt(&key, "secret").unwrap();
        assert_eq!(
            decrypt(&other, &payload),
            Err(Nip44Error::AuthenticationFailed)
        );
    }

    #[test]
    fn a_tampered_payload_fails_authentication() {
        let key = ConversationKey::from_bytes([7u8; 32]);
        let payload = encrypt(&key, "nine hundred").unwrap();
        let mut raw = STANDARD.decode(&payload).unwrap();
        let last = raw.len().saturating_sub(40);
        raw[last] ^= 0x01;
        let tampered = STANDARD.encode(raw);
        assert_eq!(
            decrypt(&key, &tampered),
            Err(Nip44Error::AuthenticationFailed)
        );
    }

    #[test]
    fn an_empty_plaintext_is_rejected() {
        let key = ConversationKey::from_bytes([7u8; 32]);
        assert_eq!(encrypt(&key, ""), Err(Nip44Error::InvalidPlaintextLength));
    }

    #[test]
    fn a_hash_prefixed_payload_is_an_unsupported_version_not_bad_base64() {
        let key = ConversationKey::from_bytes([7u8; 32]);
        assert_eq!(
            decrypt(&key, &format!("#{}", "a".repeat(200))),
            Err(Nip44Error::UnsupportedVersion)
        );
    }

    #[test]
    fn a_short_payload_is_rejected_before_base64_decoding() {
        let key = ConversationKey::from_bytes([7u8; 32]);
        assert_eq!(decrypt(&key, "AAAA"), Err(Nip44Error::MalformedPayload));
    }
}
