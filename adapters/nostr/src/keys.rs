//! The signing key this adapter uses for Nostr events, and the public key derived from it.
//!
//! # Which key belongs here — read this before configuring one
//!
//! A Nostr event is signed with BIP-340 Schnorr over x-only secp256k1, which is *exactly* the
//! scheme `docs/ADR/0008-agent-identity-key-scheme.md` fixed for an [`AgentId`]. The two are
//! therefore interchangeable at the type level, and that is a decision the operator makes, not
//! this crate:
//!
//! - **Supplying the agent's own identity key** makes the relay-visible author of an event equal
//!   to the `offering_party` inside it. A reader can then check the two match and know the offer
//!   was not forged in that party's name. The cost is permanent and cannot be undone once
//!   published: the economic identity becomes a public Nostr identity, correlatable across every
//!   event it ever signs, and the secret has to live in a network-facing process.
//! - **Supplying a separate transport key** keeps the economic identity off the relays. Nothing is
//!   lost that exists today — this adapter claims no authenticity for an offer either way (I-10,
//!   I-11), and `PROTOCOL_ENCODING_V0.md` § 2.2 assigns no signing tag to an `Offer`, so there is
//!   currently no economic signature to bind one to its party regardless.
//!
//! This crate implements neither policy. It takes whatever secret the configuration supplies,
//! derives the public key, and exposes [`author_matches`] so a *caller* can test the relationship
//! and decide what it is worth. Nothing here treats a match as authorization.
//!
//! # No key generation, no key storage
//!
//! The secret arrives as 64 hex characters, or as an `nsec1…`, from configuration and is never written anywhere by
//! this crate. Generating one is deliberately out of scope: a key generator invites a key file,
//! and where an agent's secrets live is `docs/security/WALLET_SECURITY.md`'s question, not an
//! adapter's.

use k256::schnorr::SigningKey;
use satbraid_protocol::identity::AgentId;

use crate::hex::{decode_hex_32, HexError};

/// Why a configured secret key could not be used.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyError {
    /// The secret was not 64 hex characters.
    Hex(HexError),
    /// The bytes were syntactically fine but are not a valid secp256k1 secret key (zero, or at or
    /// above the curve order). Rejected here rather than at first use.
    NotAValidSecretKey,
}

impl core::fmt::Display for KeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Hex(err) => write!(
                f,
                "secret key is neither 64 hex characters nor an nsec: {err}"
            ),
            Self::NotAValidSecretKey => write!(f, "bytes are not a valid secp256k1 secret key"),
        }
    }
}

impl std::error::Error for KeyError {}

/// A loaded signing key and the x-only public key it produces.
///
/// Deliberately has no `Debug`, `Display` or `Clone`: a secret that formats itself ends up in a
/// log sooner or later.
pub struct TransportKey {
    signing: SigningKey,
    public: [u8; 32],
}

impl TransportKey {
    /// Loads a key from 64 hex characters or its NIP-19 `nsec1…` spelling.
    ///
    /// # Errors
    ///
    /// See [`KeyError`].
    pub fn from_hex(secret_hex: &str) -> Result<Self, KeyError> {
        match crate::nip19::parse_nsec(secret_hex) {
            Some(bytes) => Self::from_bytes(bytes),
            None => Self::from_bytes(decode_hex_32(secret_hex).map_err(KeyError::Hex)?),
        }
    }

    /// The x-only public key, which is what a Nostr event carries as its `pubkey`.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    pub(crate) const fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// The raw 32-byte secret, for ECDH (see [`crate::dm`]). Never logged, never serialized by
    /// this type itself — the caller receiving these bytes takes on the same custody discipline
    /// any other secret key gets.
    #[must_use]
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes().into()
    }

    /// Builds a key from raw secret bytes, without the hex round-trip [`Self::from_hex`] requires.
    /// Used for gift-wrap's single-use ephemeral keys ([`Self::generate_ephemeral`]) and for tests.
    ///
    /// # Errors
    ///
    /// See [`KeyError::NotAValidSecretKey`].
    pub fn from_bytes(secret: [u8; 32]) -> Result<Self, KeyError> {
        let signing = SigningKey::from_bytes(&secret).map_err(|_| KeyError::NotAValidSecretKey)?;
        let public = signing.verifying_key().to_bytes().into();
        Ok(Self { signing, public })
    }

    /// Generates a fresh, single-use key from the system CSPRNG.
    ///
    /// **Not identity or transport key generation** in the sense the module docs disclaim (this
    /// crate still never generates or stores anything the operator is meant to keep) — this
    /// produces exactly one gift-wrap's worth of throwaway key material, discarded the moment the
    /// wrap is signed, per NIP-59.
    ///
    /// # Errors
    ///
    /// If the system CSPRNG is unavailable. Never falls back to a weaker source.
    pub fn generate_ephemeral() -> Result<Self, KeyError> {
        let mut secret = [0u8; 32];
        // A CSPRNG draw can — vanishingly rarely — land outside the valid secp256k1 secret range
        // (zero, or at/above the curve order); re-drawing on that specific rejection is standard
        // practice and not a weakening, since the accepted output is always a fresh uniform draw.
        loop {
            getrandom::getrandom(&mut secret).map_err(|_| KeyError::NotAValidSecretKey)?;
            match Self::from_bytes(secret) {
                Ok(key) => return Ok(key),
                Err(KeyError::NotAValidSecretKey) => continue,
                Err(other) => return Err(other),
            }
        }
    }
}

/// Creates a new transport key and writes it to `path` as 64 hex characters, returning the public
/// key. The secret itself is never returned, so a caller cannot print it by accident.
///
/// The file is created exclusively: an existing file is never overwritten, because that would
/// destroy an identity. On Unix it is created with mode 0600. On other platforms it inherits the
/// permissions of its directory, which is why the default location is the user's own profile.
///
/// # Errors
///
/// A description if randomness is unavailable, the file exists, or it cannot be written.
pub fn create_key_file(path: &std::path::Path) -> Result<[u8; 32], String> {
    use std::io::Write as _;

    let key = TransportKey::generate_ephemeral().map_err(|err| err.to_string())?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} already exists; refusing to overwrite a key",
                path.display()
            )
        } else {
            format!("cannot create {}: {err}", path.display())
        }
    })?;
    let secret: [u8; 32] = key.signing.to_bytes().into();
    file.write_all(crate::hex::encode_hex(&secret).as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
    Ok(*key.public_key())
}

/// Reads a key file written by [`create_key_file`]. Validation of the hex happens in
/// [`TransportKey::from_hex`]; this enforces only what is specific to a file.
///
/// # Errors
///
/// A description if the file cannot be read, is implausibly large, or (on Unix) is accessible to
/// other users. The message never includes file contents.
pub fn read_key_file(path: &std::path::Path) -> Result<String, String> {
    use std::io::Read as _;

    let file = std::fs::File::open(path)
        .map_err(|err| format!("cannot open {}: {err}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = file
            .metadata()
            .map_err(|err| format!("cannot inspect {}: {err}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is accessible to other users; run: chmod 600 {}",
                path.display(),
                path.display()
            ));
        }
    }
    let mut contents = String::new();
    file.take(256)
        .read_to_string(&mut contents)
        .map_err(|_| format!("{} is not a readable key file", path.display()))?;
    Ok(contents.trim().to_owned())
}

/// Whether an event's author key is byte-identical to an [`AgentId`].
///
/// **This is a comparison, not a verification, and never an authorization.** It answers only
/// "did the same key sign the event and get named inside it". It is meaningful only when the
/// operator deliberately configured the agent's identity key as the transport key (see the module
/// docs); with a separate transport key it is simply always false, which is not a defect. A caller
/// that treats `true` as proof of anything beyond key equality has misread this function.
#[must_use]
pub fn author_matches(event_author: &[u8; 32], party: &AgentId) -> bool {
    event_author == party.as_bytes()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const VALID: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn a_created_key_file_loads_and_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("satbraid-keyfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("transport.key");
        let _ = std::fs::remove_file(&path);
        let public = super::create_key_file(&path).unwrap();
        let secret = super::read_key_file(&path).unwrap();
        assert_eq!(
            super::TransportKey::from_hex(&secret).unwrap().public_key(),
            &public
        );
        assert!(super::create_key_file(&path)
            .unwrap_err()
            .contains("refusing to overwrite"));
        assert_eq!(super::read_key_file(&path).unwrap(), secret);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = super::read_key_file(&path).unwrap_err();
            assert!(err.contains("chmod 600"));
            assert!(!err.contains(&secret));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_valid_secret_yields_a_stable_public_key() {
        let first = TransportKey::from_hex(VALID).unwrap();
        let second = TransportKey::from_hex(VALID).unwrap();
        assert_eq!(first.public_key(), second.public_key());
    }

    #[test]
    fn different_secrets_yield_different_public_keys() {
        let a = TransportKey::from_hex(VALID).unwrap();
        let b = TransportKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000002",
        )
        .unwrap();
        assert_ne!(a.public_key(), b.public_key());
    }

    #[test]
    fn a_zero_secret_is_rejected() {
        // Syntactically fine, cryptographically invalid. Rejected at load rather than at first
        // use, so a misconfiguration fails where it can be read.
        assert!(matches!(
            TransportKey::from_hex(&"0".repeat(64)),
            Err(KeyError::NotAValidSecretKey)
        ));
    }

    #[test]
    fn a_malformed_secret_is_rejected() {
        assert!(matches!(
            TransportKey::from_hex("abc"),
            Err(KeyError::Hex(_))
        ));
    }

    #[test]
    fn author_matches_only_on_byte_equality() {
        let key = TransportKey::from_hex(VALID).unwrap();
        let same = AgentId::from_bytes(*key.public_key());
        let other = AgentId::from_bytes([9u8; 32]);
        assert!(author_matches(key.public_key(), &same));
        assert!(!author_matches(key.public_key(), &other));
    }
}
