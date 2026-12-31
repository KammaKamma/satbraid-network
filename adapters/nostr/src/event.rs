//! A Nostr event: its canonical id derivation, its signature, and its JSON form.
//!
//! Hand-written against NIP-01 rather than taken from a Nostr SDK, the same discipline
//! `crates/protocol` applies to CBOR and `adapters/mcp` applies to JSON-RPC: the id is a hash over
//! a serialization, so a library that serialized it even slightly differently would produce ids
//! that no relay agrees with, and the failure would be silent.
//!
//! # The id
//!
//! NIP-01 derives an event's id as `sha256` over the UTF-8 JSON array
//! `[0, pubkey, created_at, kind, tags, content]` — no whitespace, keys in that exact order.
//! This is **not** the SatBraid canonical CBOR encoding and must never be confused with it: it is
//! the transport's own identifier, computed the transport's way. A SatBraid `OfferId` travels
//! *inside* such an event and is derived quite separately
//! (`PROTOCOL_ENCODING_V0.md` § 3.4), so an event id and an offer id are different things about
//! different objects. Nothing in the kernel ever sees an event id.
//!
//! # What a valid signature does and does not establish
//!
//! [`SignedEvent::verify`] answers exactly one question: was this event's id signed by the key in
//! its own `pubkey` field. That is authenticity of the *transport envelope* — it says the holder
//! of that key published these bytes. It says nothing about whether the claim inside is true,
//! whether the publisher can deliver, or whether the key belongs to whoever the payload names
//! (I-10, I-11). A relay that returns a well-signed event has not vouched for it, and neither has
//! this module.

use k256::schnorr::signature::hazmat::{PrehashSigner, PrehashVerifier};
use k256::schnorr::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::hex::{decode_hex, decode_hex_32, encode_hex, HexError};
use crate::keys::TransportKey;

/// Why an event could not be read back from JSON, or failed its own checks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventError {
    /// A field was missing or had the wrong JSON type.
    MalformedField(&'static str),
    /// A hex field was not decodable. See [`HexError`].
    Hex(HexError),
    /// The event's stated id is not the id its own contents derive to. Checked before the
    /// signature, since a signature over a wrong id proves nothing useful.
    IdMismatch,
    /// The signature is not a valid BIP-340 signature by the event's own `pubkey` over its id.
    BadSignature,
}

impl core::fmt::Display for EventError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MalformedField(name) => write!(f, "field `{name}` is missing or malformed"),
            Self::Hex(err) => write!(f, "hex field could not be decoded: {err}"),
            Self::IdMismatch => write!(f, "event id does not match the event's own contents"),
            Self::BadSignature => write!(f, "signature is not valid for this event's author"),
        }
    }
}

impl std::error::Error for EventError {}

/// An event's contents, before it has an id or a signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedEvent {
    /// The author's x-only public key.
    pub pubkey: [u8; 32],
    /// Seconds since the Unix epoch, as the publisher states them.
    ///
    /// Supplied by the caller rather than read from a clock here: `created_at` is a claim by the
    /// author, relays are free to disbelieve it, and nothing in SatBraid may depend on it being
    /// truthful. Keeping the clock out of this module also keeps the id derivation deterministic
    /// and therefore testable.
    pub created_at: u64,
    /// The event kind. See [`crate::message`] for the kinds this adapter uses.
    pub kind: u32,
    /// Tags, each a non-empty list of strings, in the order they will be serialized.
    pub tags: Vec<Vec<String>>,
    /// The event's content string.
    pub content: String,
}

impl UnsignedEvent {
    /// Serializes this event the way NIP-01 requires for id derivation:
    /// `[0, pubkey, created_at, kind, tags, content]`, compact JSON, in that order.
    #[must_use]
    pub fn id_preimage(&self) -> String {
        let value = serde_json::json!([
            0,
            encode_hex(&self.pubkey),
            self.created_at,
            self.kind,
            self.tags,
            self.content,
        ]);
        value.to_string()
    }

    /// Derives this event's id: `sha256(id_preimage)`.
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.id_preimage().as_bytes());
        hasher.finalize().into()
    }

    /// Signs this event, producing a [`SignedEvent`] a relay will accept.
    ///
    /// BIP-340 over the event id, exactly as NIP-01 specifies. `sign_prehash` is used rather than
    /// a generic `sign`, which would hash the input a second time — the same trap
    /// `crates/protocol::encoding::signature` documents hitting against the official BIP-340
    /// vectors.
    ///
    /// # Errors
    ///
    /// Returns [`EventError::BadSignature`] only if the signer rejects the digest, which for a
    /// valid key and a 32-byte digest does not occur in practice; propagated rather than asserted
    /// away.
    pub fn sign(self, key: &TransportKey) -> Result<SignedEvent, EventError> {
        let id = self.id();
        let signature: Signature = key
            .signing_key()
            .sign_prehash(&id)
            .map_err(|_| EventError::BadSignature)?;
        Ok(SignedEvent {
            event: self,
            id,
            signature: signature.to_bytes(),
        })
    }
}

/// An event carrying its derived id and a signature over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEvent {
    event: UnsignedEvent,
    id: [u8; 32],
    signature: [u8; 64],
}

impl SignedEvent {
    /// The event's contents.
    #[must_use]
    pub const fn event(&self) -> &UnsignedEvent {
        &self.event
    }

    /// The event's id.
    #[must_use]
    pub const fn id(&self) -> &[u8; 32] {
        &self.id
    }

    /// The author's x-only public key — the key that signed, which is not necessarily the party
    /// named inside the payload. See [`crate::keys::author_matches`].
    #[must_use]
    pub const fn author(&self) -> &[u8; 32] {
        &self.event.pubkey
    }

    /// The event as the JSON object a relay expects.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": encode_hex(&self.id),
            "pubkey": encode_hex(&self.event.pubkey),
            "created_at": self.event.created_at,
            "kind": self.event.kind,
            "tags": self.event.tags,
            "content": self.event.content,
            "sig": encode_hex(&self.signature),
        })
    }

    /// Reads an event from a relay's JSON and checks it fully: the stated id must equal the id the
    /// contents derive to, and the signature must be valid for the stated author.
    ///
    /// Both checks are mandatory and in that order. A relay is untrusted
    /// (`docs/EXTERNAL_TECH_STATUS.md`) and may hand back anything at all, including an event
    /// whose id was recomputed to cover altered content. Accepting a stated id without deriving it
    /// would make the signature meaningless, since it only ever covers the id.
    ///
    /// # Errors
    ///
    /// See [`EventError`].
    pub fn from_json(value: &serde_json::Value) -> Result<Self, EventError> {
        let pubkey = hex32_field(value, "pubkey")?;
        let created_at = value
            .get("created_at")
            .and_then(serde_json::Value::as_u64)
            .ok_or(EventError::MalformedField("created_at"))?;
        let kind = value
            .get("kind")
            .and_then(serde_json::Value::as_u64)
            .and_then(|kind| u32::try_from(kind).ok())
            .ok_or(EventError::MalformedField("kind"))?;
        let content = value
            .get("content")
            .and_then(serde_json::Value::as_str)
            .ok_or(EventError::MalformedField("content"))?
            .to_owned();
        let tags_value = value
            .get("tags")
            .and_then(serde_json::Value::as_array)
            .ok_or(EventError::MalformedField("tags"))?;
        let mut tags = Vec::with_capacity(tags_value.len());
        for tag in tags_value {
            let items = tag
                .as_array()
                .ok_or(EventError::MalformedField("tags"))?
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_owned)
                        .ok_or(EventError::MalformedField("tags"))
                })
                .collect::<Result<Vec<String>, EventError>>()?;
            tags.push(items);
        }
        let stated_id = hex32_field(value, "id")?;
        let signature_hex = value
            .get("sig")
            .and_then(serde_json::Value::as_str)
            .ok_or(EventError::MalformedField("sig"))?;
        let signature_bytes = decode_hex(signature_hex).map_err(EventError::Hex)?;
        let signature = <[u8; 64]>::try_from(signature_bytes.as_slice()).map_err(|_| {
            EventError::Hex(HexError::WrongLength {
                expected: 128,
                actual: signature_hex.len(),
            })
        })?;

        let event = UnsignedEvent {
            pubkey,
            created_at,
            kind,
            tags,
            content,
        };
        let derived = event.id();
        if derived != stated_id {
            return Err(EventError::IdMismatch);
        }
        let signed = Self {
            event,
            id: derived,
            signature,
        };
        if signed.verify() {
            Ok(signed)
        } else {
            Err(EventError::BadSignature)
        }
    }

    /// Whether the signature is a valid BIP-340 signature by this event's own author over its id.
    ///
    /// See the module docs on what a `true` here does *not* establish.
    #[must_use]
    pub fn verify(&self) -> bool {
        let Ok(verifying) = VerifyingKey::from_bytes(&self.event.pubkey) else {
            return false;
        };
        let Ok(signature) = Signature::try_from(self.signature.as_slice()) else {
            return false;
        };
        verifying.verify_prehash(&self.id, &signature).is_ok()
    }
}

fn hex32_field(value: &serde_json::Value, name: &'static str) -> Result<[u8; 32], EventError> {
    let text = value
        .get(name)
        .and_then(serde_json::Value::as_str)
        .ok_or(EventError::MalformedField(name))?;
    decode_hex_32(text).map_err(EventError::Hex)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    fn sample() -> UnsignedEvent {
        UnsignedEvent {
            pubkey: *TransportKey::from_hex(SECRET).unwrap().public_key(),
            created_at: 1_700_000_000,
            kind: 1,
            tags: vec![vec!["d".to_owned(), "abc".to_owned()]],
            content: "hello".to_owned(),
        }
    }

    #[test]
    fn the_id_preimage_has_the_shape_nip01_specifies() {
        // Order and compactness are the whole of the id: a differently shaped preimage would
        // produce ids no relay agrees with, and nothing would report the disagreement.
        let preimage = sample().id_preimage();
        assert!(preimage.starts_with("[0,\""));
        assert!(!preimage.contains(' '));
        assert!(preimage.ends_with("\"hello\"]"));
    }

    #[test]
    fn the_id_is_deterministic_and_content_dependent() {
        let a = sample();
        let mut b = sample();
        b.content = "hello!".to_owned();
        assert_eq!(a.id(), sample().id());
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn a_signed_event_verifies_and_survives_json() {
        let key = TransportKey::from_hex(SECRET).unwrap();
        let signed = sample().sign(&key).unwrap();
        assert!(signed.verify());
        let parsed = SignedEvent::from_json(&signed.to_json()).unwrap();
        assert_eq!(parsed, signed);
    }

    #[test]
    fn altered_content_with_the_original_id_is_rejected() {
        // Exactly what a hostile relay would hand back. The id is re-derived, so the swap shows
        // up before the signature is even consulted.
        let key = TransportKey::from_hex(SECRET).unwrap();
        let signed = sample().sign(&key).unwrap();
        let mut json = signed.to_json();
        json["content"] = serde_json::json!("tampered");
        assert_eq!(SignedEvent::from_json(&json), Err(EventError::IdMismatch));
    }

    #[test]
    fn a_recomputed_id_over_altered_content_fails_on_the_signature() {
        // The subtler forgery: alter the content *and* fix up the id so it derives correctly.
        // Now only the signature catches it.
        let key = TransportKey::from_hex(SECRET).unwrap();
        let signed = sample().sign(&key).unwrap();
        let mut altered = sample();
        altered.content = "tampered".to_owned();
        let mut json = signed.to_json();
        json["content"] = serde_json::json!("tampered");
        json["id"] = serde_json::json!(crate::hex::encode_hex(&altered.id()));
        assert_eq!(SignedEvent::from_json(&json), Err(EventError::BadSignature));
    }

    #[test]
    fn a_signature_by_a_different_key_is_rejected() {
        let other = TransportKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000002",
        )
        .unwrap();
        let mut event = sample();
        // Claim one author, sign with another.
        let signed = event.clone().sign(&other).unwrap();
        event.pubkey = *TransportKey::from_hex(SECRET).unwrap().public_key();
        let mut json = signed.to_json();
        json["pubkey"] = serde_json::json!(crate::hex::encode_hex(&event.pubkey));
        assert!(SignedEvent::from_json(&json).is_err());
    }

    #[test]
    fn malformed_json_is_rejected_field_by_field() {
        let key = TransportKey::from_hex(SECRET).unwrap();
        let signed = sample().sign(&key).unwrap();
        for field in [
            "id",
            "pubkey",
            "created_at",
            "kind",
            "tags",
            "content",
            "sig",
        ] {
            let mut json = signed.to_json();
            if let Some(object) = json.as_object_mut() {
                object.remove(field);
            }
            assert!(
                SignedEvent::from_json(&json).is_err(),
                "removing `{field}` must be rejected"
            );
        }
    }
}
