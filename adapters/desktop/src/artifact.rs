//! A local, content-addressed **Artifact Store** (architecture plan §32, from the owner's
//! interoperability appendix): large tool results and files live outside model context by
//! default, referenced by a content-addressed identifier (`ArtifactRef`) rather than transmitted
//! as a payload.
//!
//! # Hash Algorithm Choice
//!
//! **SHA-256** is chosen as the content-addressing hash algorithm. This choice directly matches
//! the fixed 32-byte digest choice used in the repository's kernel crates
//! ([`crates/primitives::digest::ContentDigest`] and `crates/protocol::encoding::hash`).
//! Reasoning for SHA-256:
//! 1. Ubiquitous, standard 256-bit cryptographic digest providing collision and preimage resistance.
//! 2. Matches the 32-byte content digest precedent established across kernel and adapter crates.
//! 3. Implemented via reviewed RustCrypto libraries (`sha2` crate, per ADR-0007).
//! 4. Formats cleanly into a 64-character lowercase hex string (`content_hash_hex`).
//!
//! # Filesystem Layout & Deduplication
//!
//! [`FsArtifactStore`] stores artifacts in a root directory named by their 64-character SHA-256
//! hex digest (`<hash_hex>`). Storing identical content multiple times is idempotent and
//! deduplicated: if an artifact with the calculated content hash already exists on disk, writing
//! is skipped and no second file is created.
//!
//! # Access Control & Capability Leases
//!
//! Retrieval and storage in [`FsArtifactStore`] do not enforce [`crate::capability::LeaseId`] checks
//! directly in this slice. Capability-lease integration with [`crate::policy::PolicyEngine`] is
//! a documented follow-up (pending a dedicated `ResourceKind::Artifact` variant and policy rules in
//! `crate::policy`). Access control is deliberately not fabricated here to avoid contradicting
//! existing policy decisions in `crate::policy`.

use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::path::{Path, PathBuf};

/// A reference to a stored artifact, never the artifact's content itself. A model or agent
/// receives this instead of a raw payload; retrieving the actual bytes is a separate, explicit
/// operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    /// Content hash of the artifact, hex-encoded (lowercase 64-character SHA-256 digest).
    /// SHA-256 is chosen to match `crates/primitives::digest::ContentDigest`.
    pub content_hash_hex: String,
    /// A short, human-readable type tag (e.g. `"text/diff"`, `"application/json"`), for display
    /// purposes only — never used for access control.
    pub media_type: String,
    /// Size in bytes, for display and for a caller to decide whether to request a slice rather
    /// than the whole artifact.
    pub size_bytes: u64,
}

/// A minimal read view over a stored artifact, one of the "views" the architecture plan's
/// tool-result-reducer section (§32) describes. Only `Summary` and `Raw` are modeled here;
/// `Compact`/`Structured`/`Slice`/`Diff` are deferred until a real reducer exists to produce them
/// meaningfully.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactView {
    /// A short, human/model-readable summary — the default a caller should ask for.
    Summary,
    /// The complete, unreduced content — an explicit request, never the default.
    Raw,
}

/// Failure modes for [`FsArtifactStore`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactError {
    /// The requested artifact hash was not found in the store.
    NotFound(String),
    /// The provided content hash string is invalid (must be 64 hexadecimal characters).
    InvalidHash(String),
    /// The stored artifact file is corrupted or tampered on disk (hash or size mismatch).
    Corrupted {
        /// The expected SHA-256 hash string.
        expected_hash: String,
        /// The actual computed SHA-256 hash string from disk bytes.
        actual_hash: String,
    },
    /// An I/O error occurred during storage or retrieval.
    Io(String),
}

impl std::fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(hash) => write!(f, "artifact not found for hash: {hash}"),
            Self::InvalidHash(hash) => write!(f, "invalid content hash format: {hash}"),
            Self::Corrupted {
                expected_hash,
                actual_hash,
            } => {
                write!(
                    f,
                    "artifact corrupted: expected hash {expected_hash}, got {actual_hash}"
                )
            }
            Self::Io(msg) => write!(f, "artifact store I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ArtifactError {}

/// A content-addressed local store for artifacts.
pub trait ArtifactStore {
    /// The error type a concrete store implementation returns.
    type Error;

    /// Stores `content`, returning a reference to it. Storing the same content twice is
    /// idempotent and deduplicated by content hash.
    ///
    /// # Errors
    ///
    /// Implementation-defined; see [`FsArtifactStore::put`].
    fn put(&self, content: &[u8], media_type: &str) -> Result<ArtifactRef, Self::Error>;

    /// Retrieves a view of a previously stored artifact.
    ///
    /// # Errors
    ///
    /// Implementation-defined; see [`FsArtifactStore::get`].
    fn get(&self, reference: &ArtifactRef, view: ArtifactView) -> Result<Vec<u8>, Self::Error>;
}

/// A filesystem-backed content-addressed store for artifacts.
///
/// Artifacts are stored under `root_dir` named by their 64-character hex SHA-256 digest.
/// Storing identical content multiple times is idempotent and deduplicated: if a file for
/// the calculated hash already exists, writing is skipped.
#[derive(Debug, Clone)]
pub struct FsArtifactStore {
    root_dir: PathBuf,
}

impl FsArtifactStore {
    /// Constructs a new filesystem-backed artifact store rooted at `root_dir`.
    ///
    /// Creates `root_dir` if it does not already exist.
    ///
    /// # Errors
    ///
    /// Returns [`ArtifactError::Io`] if creating `root_dir` fails.
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self, ArtifactError> {
        let root_dir = root_dir.into();
        if !root_dir.exists() {
            std::fs::create_dir_all(&root_dir).map_err(|e| ArtifactError::Io(e.to_string()))?;
        }
        Ok(Self { root_dir })
    }

    /// Returns the root directory path of this store.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Computes the SHA-256 hash of `content` as a 64-character lowercase hex string.
    #[must_use]
    pub fn compute_hash(content: &[u8]) -> String {
        let mut hasher = sha2::Sha256::new();
        hasher.update(content);
        let result = hasher.finalize();
        format!("{result:x}")
    }

    /// Stores `content` with the specified `media_type`.
    ///
    /// Deduplicates identical content: if an artifact with the same content hash already exists,
    /// writing is skipped and no additional file is created on disk.
    ///
    /// # Errors
    ///
    /// Returns [`ArtifactError::Io`] if directory creation or file writing fails.
    pub fn put(&self, content: &[u8], media_type: &str) -> Result<ArtifactRef, ArtifactError> {
        if !self.root_dir.exists() {
            std::fs::create_dir_all(&self.root_dir)
                .map_err(|e| ArtifactError::Io(e.to_string()))?;
        }
        let hash_hex = Self::compute_hash(content);
        let file_path = self.root_dir.join(&hash_hex);

        if !file_path.exists() {
            let temp_name = format!(".tmp_{hash_hex}");
            let temp_path = self.root_dir.join(&temp_name);
            std::fs::write(&temp_path, content).map_err(|e| ArtifactError::Io(e.to_string()))?;
            if let Err(e) = std::fs::rename(&temp_path, &file_path) {
                let _ = std::fs::remove_file(&temp_path);
                if !file_path.exists() {
                    return Err(ArtifactError::Io(e.to_string()));
                }
            }
        }

        let size_bytes =
            u64::try_from(content.len()).map_err(|e| ArtifactError::Io(e.to_string()))?;

        Ok(ArtifactRef {
            content_hash_hex: hash_hex,
            media_type: media_type.to_string(),
            size_bytes,
        })
    }

    /// Retrieves the raw bytes for a stored artifact by its content hash hex string.
    ///
    /// Re-verifies content integrity (SHA-256 digest) upon reading from disk.
    ///
    /// # Errors
    ///
    /// - [`ArtifactError::InvalidHash`] if `hash_hex` is not 64 hex characters.
    /// - [`ArtifactError::NotFound`] if no file exists for `hash_hex`.
    /// - [`ArtifactError::Corrupted`] if the file on disk does not match `hash_hex`.
    /// - [`ArtifactError::Io`] if reading from disk fails.
    pub fn get_by_hash(&self, hash_hex: &str) -> Result<Vec<u8>, ArtifactError> {
        validate_hash_hex(hash_hex)?;
        let file_path = self.root_dir.join(hash_hex);
        if !file_path.exists() {
            return Err(ArtifactError::NotFound(hash_hex.to_string()));
        }

        let content = std::fs::read(&file_path).map_err(|e| ArtifactError::Io(e.to_string()))?;
        let actual_hash = Self::compute_hash(&content);
        if actual_hash != hash_hex {
            return Err(ArtifactError::Corrupted {
                expected_hash: hash_hex.to_string(),
                actual_hash,
            });
        }

        Ok(content)
    }

    /// Retrieves a view of a previously stored artifact given an [`ArtifactRef`].
    ///
    /// Re-verifies content integrity and size upon reading.
    ///
    /// # Errors
    ///
    /// See [`FsArtifactStore::get_by_hash`] for details.
    pub fn get(
        &self,
        reference: &ArtifactRef,
        view: ArtifactView,
    ) -> Result<Vec<u8>, ArtifactError> {
        let raw_bytes = self.get_by_hash(&reference.content_hash_hex)?;
        if u64::try_from(raw_bytes.len()).map_err(|e| ArtifactError::Io(e.to_string()))?
            != reference.size_bytes
        {
            let actual_hash = Self::compute_hash(&raw_bytes);
            return Err(ArtifactError::Corrupted {
                expected_hash: reference.content_hash_hex.clone(),
                actual_hash,
            });
        }

        match view {
            ArtifactView::Raw => Ok(raw_bytes),
            ArtifactView::Summary => {
                let summary = format!(
                    "[Artifact: media_type={}, size_bytes={}, content_hash_hex={}]",
                    reference.media_type, reference.size_bytes, reference.content_hash_hex
                );
                Ok(summary.into_bytes())
            }
        }
    }
}

impl ArtifactStore for FsArtifactStore {
    type Error = ArtifactError;

    fn put(&self, content: &[u8], media_type: &str) -> Result<ArtifactRef, Self::Error> {
        self.put(content, media_type)
    }

    fn get(&self, reference: &ArtifactRef, view: ArtifactView) -> Result<Vec<u8>, Self::Error> {
        self.get(reference, view)
    }
}

fn validate_hash_hex(hash_hex: &str) -> Result<(), ArtifactError> {
    if hash_hex.len() != 64 || !hash_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Err(ArtifactError::InvalidHash(hash_hex.to_string()))
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_store_dir(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "satbraid_desktop_artifact_test_{}_{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn put_then_get_round_trips_exact_bytes() {
        let dir = temp_store_dir("round_trip");
        let store = FsArtifactStore::new(&dir).unwrap();

        let content = b"Hello SatBraid Artifact Store!";
        let media_type = "text/plain";

        let artifact_ref = store.put(content, media_type).unwrap();
        assert_eq!(artifact_ref.media_type, media_type);
        assert_eq!(artifact_ref.size_bytes, content.len() as u64);
        assert_eq!(artifact_ref.content_hash_hex.len(), 64);

        // Get via ArtifactRef (Raw view)
        let retrieved_raw = store.get(&artifact_ref, ArtifactView::Raw).unwrap();
        assert_eq!(retrieved_raw, content);

        // Get via ArtifactRef (Summary view)
        let summary_bytes = store.get(&artifact_ref, ArtifactView::Summary).unwrap();
        let summary_str = String::from_utf8(summary_bytes).unwrap();
        assert!(summary_str.contains("text/plain"));
        assert!(summary_str.contains(&artifact_ref.content_hash_hex));

        // Get via hash directly
        let retrieved_by_hash = store.get_by_hash(&artifact_ref.content_hash_hex).unwrap();
        assert_eq!(retrieved_by_hash, content);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn putting_same_bytes_twice_deduplicates_file_on_disk() {
        let dir = temp_store_dir("dedup");
        let store = FsArtifactStore::new(&dir).unwrap();

        let content = b"Deduplicated content bytes";
        let media_type1 = "text/plain";
        let media_type2 = "application/octet-stream";

        let ref1 = store.put(content, media_type1).unwrap();
        let ref2 = store.put(content, media_type2).unwrap();

        // Same content hash both times
        assert_eq!(ref1.content_hash_hex, ref2.content_hash_hex);

        // Check directory contents directly: must contain exactly 1 file
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
            .collect();

        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].file_name().to_string_lossy(),
            ref1.content_hash_hex
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn get_unknown_hash_returns_not_found() {
        let dir = temp_store_dir("unknown_hash");
        let store = FsArtifactStore::new(&dir).unwrap();

        let unknown_hash = "0".repeat(64);
        let err = store.get_by_hash(&unknown_hash).unwrap_err();
        assert_eq!(err, ArtifactError::NotFound(unknown_hash.clone()));

        let dummy_ref = ArtifactRef {
            content_hash_hex: unknown_hash.clone(),
            media_type: "text/plain".to_string(),
            size_bytes: 10,
        };
        let err_ref = store.get(&dummy_ref, ArtifactView::Raw).unwrap_err();
        assert_eq!(err_ref, ArtifactError::NotFound(unknown_hash));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupted_truncated_file_is_detected() {
        let dir = temp_store_dir("corrupted");
        let store = FsArtifactStore::new(&dir).unwrap();

        let content = b"This file will be corrupted on disk after writing.";
        let artifact_ref = store.put(content, "text/plain").unwrap();

        // Corrupt the file on disk by truncating it
        let file_path = dir.join(&artifact_ref.content_hash_hex);
        fs::write(&file_path, b"This file will be corrupted").unwrap();

        // Reading now detects the hash or size mismatch and returns ArtifactError::Corrupted
        let err = store
            .get_by_hash(&artifact_ref.content_hash_hex)
            .unwrap_err();
        match err {
            ArtifactError::Corrupted {
                expected_hash,
                actual_hash,
            } => {
                assert_eq!(expected_hash, artifact_ref.content_hash_hex);
                assert_ne!(actual_hash, expected_hash);
            }
            other => panic!("expected ArtifactError::Corrupted, got {other:?}"),
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_directory_auto_created() {
        let dir = temp_store_dir("missing_dir_nested/inner/store");
        assert!(!dir.exists());

        let store = FsArtifactStore::new(&dir).unwrap();
        assert!(dir.exists());

        let content = b"Test in auto-created nested directory";
        let artifact_ref = store.put(content, "text/plain").unwrap();
        assert_eq!(
            store.get_by_hash(&artifact_ref.content_hash_hex).unwrap(),
            content
        );

        let root_parent = temp_store_dir("missing_dir_nested");
        let _ = fs::remove_dir_all(root_parent);
    }

    #[test]
    fn invalid_hash_hex_returns_error() {
        let dir = temp_store_dir("invalid_hash");
        let store = FsArtifactStore::new(&dir).unwrap();

        let bad_hash_short = "12345";
        assert_eq!(
            store.get_by_hash(bad_hash_short).unwrap_err(),
            ArtifactError::InvalidHash(bad_hash_short.to_string())
        );

        let bad_hash_non_hex = "g".repeat(64);
        assert_eq!(
            store.get_by_hash(&bad_hash_non_hex).unwrap_err(),
            ArtifactError::InvalidHash(bad_hash_non_hex)
        );

        let _ = fs::remove_dir_all(dir);
    }
}
