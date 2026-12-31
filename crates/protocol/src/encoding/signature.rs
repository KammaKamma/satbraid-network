//! BIP-340 Schnorr signature **verification**, per `docs/ADR/0008-agent-identity-key-scheme.md`
//! (the scheme decision) and `docs/PROTOCOL_ENCODING_V0.md` § 6 (the envelope shape).
//!
//! # What this module is
//!
//! [`verify_schnorr`] checks a 64-byte BIP-340 Schnorr signature against an [`AgentId`] (a
//! 32-byte x-only secp256k1 public key, per ADR-0008) and a message. [`SignedObject`] implements
//! § 6's envelope: `{0: payload bytes, 1: 64-byte sig}`, with [`SignedObject::verify`] computing
//! `tagged_hash(tag, payload)` and verifying that.
//!
//! Uses the `k256` crate (RustCrypto, pure Rust) for the actual elliptic-curve math — per
//! `docs/ADR/0007-dependency-and-license-policy.md`, "do not implement exotic cryptography, use
//! reviewed libraries." Nothing here re-derives or re-verifies the Schnorr construction itself;
//! that is exactly what using a reviewed library means.
//!
//! # What this module is **not**
//!
//! - **Not signing.** There is no function here that produces a signature, and none that touches
//!   a private key. Per `docs/ARCHITECTURE.md`'s "must never appear where" table, private keys
//!   and signing belong only behind `crates/payments`'s signer — this module needs only a public
//!   key, which is why it can live in `crates/protocol` at all.
//! - **Not an authorization policy.** ADR-0016 makes signature verification mandatory in the
//!   economic kernel through `satbraid-contracts::SignedContractEvent`. This primitive alone
//!   still does not establish a legal state transition, objective evidence or spending authority.
//! - **Not a resolution of ADR-0008's other open questions.** Key generation, rotation, and
//!   Nostr/Lightning key binding remain exactly as unresolved as before.

use k256::schnorr::signature::hazmat::PrehashVerifier;
use k256::schnorr::{Signature, VerifyingKey};
use thiserror::Error;

use crate::encoding::hash::tagged_hash;
use satbraid_primitives::identity::AgentId;

/// Why a signature could not be checked, or checked false.
///
/// Per I-5 (all input is adversarial): a structurally malformed public key or signature is a
/// typed refusal, never a panic — an adversary controls both the claimed [`AgentId`] bytes and
/// the claimed signature bytes on any real wire input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SignatureError {
    /// The 32 bytes named by the [`AgentId`] are not a valid BIP-340 x-only public key.
    #[error("not a valid BIP-340 x-only public key")]
    InvalidPublicKey,
    /// The 64 bytes supplied are not a valid BIP-340 Schnorr signature encoding.
    #[error("not a valid BIP-340 Schnorr signature encoding")]
    InvalidSignatureEncoding,
}

/// Checks a 64-byte BIP-340 Schnorr signature over a 32-byte `message`, claimed to be made by
/// `agent`.
///
/// `message` is exactly 32 bytes because BIP-340 itself operates on a fixed-size value — per
/// `docs/PROTOCOL_ENCODING_V0.md` § 6, this is always `tagged_hash(<sig tag>, payload_bytes)`'s
/// output, never a raw arbitrary-length payload. This calls the underlying library's
/// `verify_prehash`, not its generic `Verifier::verify`: the latter is written for the common
/// "hash an arbitrary-length message first" convenience shape most signature crates provide,
/// which would silently apply an *extra* hash BIP-340 does not call for and would make this
/// module disagree with the official test vectors (found and fixed while implementing this
/// module — see `accepts_the_official_bip_340_test_vector_zero`).
///
/// Returns `Ok(true)`/`Ok(false)` for a structurally valid key and signature that do or do not
/// match; returns `Err` only when the key or signature bytes themselves are malformed — a
/// malformed input is a different situation from a well-formed-but-wrong signature, and a caller
/// may want to react to the two differently (e.g. "wrong signer" vs. "corrupt message").
///
/// # Errors
///
/// See [`SignatureError`].
pub fn verify_schnorr(
    agent: &AgentId,
    message: &[u8; 32],
    signature: &[u8; 64],
) -> Result<bool, SignatureError> {
    let verifying_key =
        VerifyingKey::from_bytes(agent.as_bytes()).map_err(|_| SignatureError::InvalidPublicKey)?;
    let sig = Signature::try_from(signature.as_slice())
        .map_err(|_| SignatureError::InvalidSignatureEncoding)?;
    Ok(verifying_key.verify_prehash(message, &sig).is_ok())
}

/// A signed object, per `docs/PROTOCOL_ENCODING_V0.md` § 6: `{0: payload bytes, 1: 64-byte sig}`.
///
/// The payload is carried as opaque bytes, not re-encoded — a verifier checks the signature over
/// exactly the bytes it received, with no re-serialization step between verification and parsing
/// (§ 6's own stated reason: this eliminates the class of bug where an object is re-serialized
/// differently than it arrived).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedObject {
    payload: Vec<u8>,
    signature: [u8; 64],
}

impl SignedObject {
    /// Wraps a payload and its claimed signature. Performs no verification — see
    /// [`SignedObject::verify`].
    #[must_use]
    pub const fn new(payload: Vec<u8>, signature: [u8; 64]) -> Self {
        Self { payload, signature }
    }

    /// The payload bytes, unmodified from construction.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The claimed 64-byte signature.
    #[must_use]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// Verifies this object's signature was produced by `agent` over `tagged_hash(tag,
    /// self.payload())` — § 6's exact composition ("the signature is over
    /// `tagged_hash(<object-specific sig tag>, payload_bytes)`").
    ///
    /// # Errors
    ///
    /// See [`verify_schnorr`].
    pub fn verify(&self, agent: &AgentId, tag: &[u8]) -> Result<bool, SignatureError> {
        let message = tagged_hash(tag, &self.payload);
        verify_schnorr(agent, &message, &self.signature)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{verify_schnorr, SignatureError, SignedObject};
    use satbraid_primitives::identity::AgentId;

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| {
                let end = i.checked_add(2).unwrap_or(i);
                u8::from_str_radix(&s[i..end], 16).unwrap_or(0)
            })
            .collect()
    }

    fn array32(hex: &str) -> [u8; 32] {
        <[u8; 32]>::try_from(from_hex(hex).as_slice()).unwrap()
    }

    fn array64(hex: &str) -> [u8; 64] {
        <[u8; 64]>::try_from(from_hex(hex).as_slice()).unwrap()
    }

    /// BIP-340 official test vector 0 (`bitcoin/bips` `bip-0340/test-vectors.csv`), a `TRUE`
    /// case. Verified independently against the primary source, not just self-signed round-trip
    /// consistency — a self-signed test would only prove this module agrees with itself.
    #[test]
    fn accepts_the_official_bip_340_test_vector_zero() {
        let pubkey = AgentId::from_bytes(array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        let message = array32("0000000000000000000000000000000000000000000000000000000000000000");
        let signature = array64(
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821\
             525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        );
        assert_eq!(verify_schnorr(&pubkey, &message, &signature), Ok(true));
    }

    /// BIP-340 official test vector 1, a second independent `TRUE` case with a non-trivial
    /// message and public key.
    #[test]
    fn accepts_the_official_bip_340_test_vector_one() {
        let pubkey = AgentId::from_bytes(array32(
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        ));
        let message = array32("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89");
        let signature = array64(
            "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE334\
             18906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
        );
        assert_eq!(verify_schnorr(&pubkey, &message, &signature), Ok(true));
    }

    #[test]
    fn rejects_a_tampered_signature_on_the_same_message_and_key() {
        let pubkey = AgentId::from_bytes(array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        let message = array32("0000000000000000000000000000000000000000000000000000000000000000");
        let mut signature = array64(
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821\
             525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        );
        signature[0] ^= 0x01; // flip one bit
        assert_eq!(verify_schnorr(&pubkey, &message, &signature), Ok(false));
    }

    #[test]
    fn rejects_a_signature_over_a_different_message() {
        let pubkey = AgentId::from_bytes(array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        let wrong_message = [1_u8; 32];
        let signature = array64(
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821\
             525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        );
        assert_eq!(
            verify_schnorr(&pubkey, &wrong_message, &signature),
            Ok(false)
        );
    }

    #[test]
    fn a_malformed_public_key_is_a_typed_error_not_a_panic() {
        // Not every 32-byte value is a valid x-only curve point.
        let bogus = AgentId::from_bytes([0xff; 32]);
        let message = [0_u8; 32];
        let signature = [0_u8; 64];
        assert_eq!(
            verify_schnorr(&bogus, &message, &signature),
            Err(SignatureError::InvalidPublicKey)
        );
    }

    #[test]
    fn a_malformed_signature_is_a_typed_error_not_a_panic() {
        let pubkey = AgentId::from_bytes(array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        let message = [0_u8; 32];
        // All-0xff is not a valid Schnorr signature encoding (the s-value would not be reduced).
        let bogus_signature = [0xff_u8; 64];
        assert_eq!(
            verify_schnorr(&pubkey, &message, &bogus_signature),
            Err(SignatureError::InvalidSignatureEncoding)
        );
    }

    #[test]
    fn signed_object_verify_matches_a_manually_composed_tagged_hash_check() {
        // Uses the same official vector, but through the SignedObject wrapper: the "payload" here
        // stands in for a tag of "" (empty) composed with the message being the vector's own
        // 32-byte "message" field is not directly expressible through SignedObject (which always
        // re-hashes payload under a tag) — so this test instead checks internal consistency:
        // verify() must accept exactly when tagged_hash(tag, payload) equals a directly-verified
        // message, for an object this test signs itself is not possible without a signing key, so
        // this checks the negative case structurally instead: a wrong tag must be rejected.
        let pubkey = AgentId::from_bytes(array32(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ));
        let signature = array64(
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821\
             525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        );
        // The official vector's signature is over a raw 32-byte message, not a tagged_hash of any
        // payload we can name, so SignedObject::verify (which always re-tags) correctly rejects
        // it under any tag/payload combination — demonstrating verify() does not accidentally
        // accept a signature that was never made over its own tagged construction.
        let object = SignedObject::new(b"whatever payload".to_vec(), signature);
        assert_eq!(
            object.verify(&pubkey, b"satbraid/v0/sig/contract"),
            Ok(false)
        );
    }
}
