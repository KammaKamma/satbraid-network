//! Durable, file-backed InboxStore for tracking seen negotiation message IDs across process restarts,
//! relay reconnects, and concurrent pollers.
//!
//! # Delivery Semantics & Idempotency
//!
//! - **Transport Deduplication**: Tracks outer Gift Wrap event IDs (32-byte hex) in a local,
//!   file-backed deduplication index bound to a specific recipient account context
//!   (`recipient_pubkey_hex`), schema version, and network identifier.
//! - **Multi-Process Safety**: Read-modify-write operations serialize cleanly using OS-level
//!   advisory file locking ([`fd_lock::RwLock`]) on a sibling lockfile (`<path>.lock`).
//! - **Atomic Replacement**: Atomic write-to-temp-then-rename prevents torn reads or partial writes.
//! - **Typed Failure**: Corruption, truncation, schema version mismatch, or account context mismatch
//!   returns explicit typed errors ([`InboxError`]). Corrupted or mismatched state is **never**
//!   interpreted as an empty inbox.
//! - **Resource Bounds**: Seen records are bounded by retention age (30 days) and maximum count
//!   limit (10,000 entries), using checked arithmetic and deterministic FIFO eviction for records
//!   exceeding capacity limits.
//! - **Privacy**: The inbox store records **no** decrypted plaintext, free-text invite content, or
//!   secret keys — only outer event metadata (event ID, timestamp, sender, message type).
//!
//! # Rollback Protection Caveat
//!
//! Ordinary local file persistence does **not** provide hardware or cryptographic rollback
//! protection against operating system snapshot restores or filesystem rollbacks (I-3, ADR-0024).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use fd_lock::RwLock;
use serde::{Deserialize, Serialize};

/// Keeps temporary file names apart when the clock is coarser than a nanosecond, as on macOS:
/// without it, two stores in one folder could rename each other's file into place.
static TEMP_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Environment variable specifying the inbox store file path.
pub const INBOX_PATH_ENV: &str = "SATBRAID_MCP_INBOX";

/// Current schema version for inbox snapshot state.
pub const SCHEMA_VERSION: u32 = 1;

/// Network identifier bound to inbox snapshot state.
pub const NETWORK_ID: &str = "satbraid-nostr-v1";

/// Maximum number of seen records retained in the inbox index.
pub const MAX_RETAINED_SEEN_IDS: usize = 10_000;

/// Retention horizon for seen records in seconds (30 days = 30 * 86,400).
pub const RETENTION_HORIZON_SECS: u64 = 30 * 86_400;

/// Record of one seen Gift Wrap event ID in the inbox store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InboxRecord {
    /// 64 lowercase hex characters representing the 32-byte outer Gift Wrap event ID.
    pub event_id_hex: String,
    /// Unix timestamp (seconds) when this record was logged locally.
    pub received_at: u64,
    /// Unix timestamp (seconds) from the outer event's `created_at`.
    pub created_at: u64,
    /// 64 lowercase hex characters representing the sender's real public key.
    pub sender_hex: String,
    /// Negotiation message type ("quote", "counter", "accept", "withdraw", "invite").
    pub message_type: String,
}

/// Persistent snapshot of seen negotiation event IDs bound to a recipient context.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InboxSnapshot {
    /// Schema version (must equal [`SCHEMA_VERSION`]).
    pub version: u32,
    /// Network identifier (must equal [`NETWORK_ID`]).
    pub network: String,
    /// 64 lowercase hex characters representing the bound recipient public key.
    pub recipient_pubkey_hex: String,
    /// List of seen event records.
    pub records: Vec<InboxRecord>,
}

impl InboxSnapshot {
    /// Creates a new empty inbox snapshot for `recipient_pubkey_hex`.
    #[must_use]
    pub fn new(recipient_pubkey_hex: String) -> Self {
        Self {
            version: SCHEMA_VERSION,
            network: NETWORK_ID.to_owned(),
            recipient_pubkey_hex,
            records: Vec::new(),
        }
    }

    /// Checks if `event_id_hex` has already been recorded in this snapshot.
    #[must_use]
    pub fn is_seen(&self, event_id_hex: &str) -> bool {
        self.records
            .iter()
            .any(|r| r.event_id_hex.eq_ignore_ascii_case(event_id_hex))
    }
}

/// Durable inbox store for tracking seen negotiation message IDs.
#[derive(Debug, Clone)]
pub struct InboxStore {
    path: Option<PathBuf>,
}

impl InboxStore {
    /// Reads [`INBOX_PATH_ENV`] from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            path: std::env::var_os(INBOX_PATH_ENV).map(PathBuf::from),
        }
    }

    /// Creates an inbox store with no persistent file (process-local memory only).
    #[must_use]
    pub const fn none() -> Self {
        Self { path: None }
    }

    /// Creates an inbox store at an explicit path.
    #[must_use]
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
        }
    }

    /// Returns `true` if this store persists to a file path.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.path.is_some()
    }

    /// Helper to open or create the lockfile (`<path>.lock`).
    fn lockfile_handle(&self) -> Result<Option<RwLock<fs::File>>, InboxError> {
        let Some(path) = &self.path else {
            return Ok(None);
        };
        let lock_path = lockfile_path(path);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(InboxError::Io)?;
        Ok(Some(RwLock::new(file)))
    }

    /// Loads the inbox snapshot for `expected_recipient_hex`.
    ///
    /// # Errors
    ///
    /// Returns [`InboxError`] if reading fails, JSON is invalid or malformed, or if version,
    /// network, or recipient account context mismatches.
    pub fn load(&self, expected_recipient_hex: &str) -> Result<InboxSnapshot, InboxError> {
        let Some(path) = &self.path else {
            return Ok(InboxSnapshot::new(expected_recipient_hex.to_owned()));
        };

        let mut lock_file = self.lockfile_handle()?;
        let _guard = match lock_file.as_mut() {
            Some(lock) => Some(lock.read().map_err(InboxError::Io)?),
            None => None,
        };

        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(InboxSnapshot::new(expected_recipient_hex.to_owned()))
            }
            Err(err) => return Err(InboxError::Io(err)),
        };

        let snapshot: InboxSnapshot = serde_json::from_slice(&bytes)?;
        validate_snapshot(&snapshot, expected_recipient_hex)?;
        Ok(snapshot)
    }

    /// Executes an atomic Read-Modify-Write cycle under an exclusive advisory file lock.
    ///
    /// `f` receives a mutable [`InboxSnapshot`] bound to `expected_recipient_hex`. Upon completion
    /// of `f`, eviction rules (retention age and max entry count) are deterministically applied,
    /// and the snapshot is written to disk via atomic write-to-temp-then-rename before releasing
    /// the lock.
    ///
    /// # Errors
    ///
    /// Returns [`InboxError`] if locking, loading, validating, or saving fails, or passes through
    /// any custom error returned by `f`.
    pub fn modify<F, R, E>(&self, expected_recipient_hex: &str, f: F) -> Result<R, E>
    where
        F: FnOnce(&mut InboxSnapshot) -> Result<R, E>,
        E: From<InboxError>,
    {
        let Some(path) = &self.path else {
            let mut snapshot = InboxSnapshot::new(expected_recipient_hex.to_owned());
            return f(&mut snapshot);
        };

        let mut lock_file = self.lockfile_handle().map_err(E::from)?;
        let _guard = match lock_file.as_mut() {
            Some(lock) => Some(lock.write().map_err(|err| E::from(InboxError::Io(err)))?),
            None => None,
        };

        let file_exists = match fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(E::from(InboxError::Io(err))),
        };

        let mut snapshot = match file_exists {
            None => InboxSnapshot::new(expected_recipient_hex.to_owned()),
            Some(bytes) => {
                let snap: InboxSnapshot =
                    serde_json::from_slice(&bytes).map_err(|err| E::from(InboxError::Json(err)))?;
                validate_snapshot(&snap, expected_recipient_hex).map_err(E::from)?;
                snap
            }
        };

        let result = f(&mut snapshot)?;

        // Apply retention horizon and max count bounds
        let now = current_unix_time();
        let cutoff = now.saturating_sub(RETENTION_HORIZON_SECS);
        snapshot
            .records
            .retain(|r| r.created_at >= cutoff || r.received_at >= cutoff);

        if snapshot.records.len() > MAX_RETAINED_SEEN_IDS {
            let overflow = snapshot.records.len().saturating_sub(MAX_RETAINED_SEEN_IDS);
            snapshot.records.drain(0..overflow);
        }

        self.save_unlocked(path, &snapshot).map_err(E::from)?;
        Ok(result)
    }

    /// Internal helper to save snapshot atomically without re-acquiring lock.
    fn save_unlocked(&self, path: &Path, snapshot: &InboxSnapshot) -> Result<(), InboxError> {
        let bytes = serde_json::to_vec_pretty(snapshot)?;

        let parent = path.parent().ok_or_else(|| {
            InboxError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inbox store path has no parent directory",
            ))
        })?;

        let temp_path = parent.join(format!(
            ".satbraid-mcp-inbox-temp-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));

        fs::write(&temp_path, &bytes).map_err(InboxError::Io)?;
        fs::rename(&temp_path, path).map_err(InboxError::Io)
    }
}

/// Errors that can occur during inbox store operations.
#[derive(Debug)]
pub enum InboxError {
    /// Filesystem error.
    Io(io::Error),
    /// Invalid JSON syntax.
    Json(serde_json::Error),
    /// Unexpected JSON shape or contents.
    Shape(String),
    /// Schema version mismatch.
    VersionMismatch {
        /// Version found in stored state.
        found: u32,
        /// Expected schema version.
        expected: u32,
    },
    /// Network identifier mismatch.
    NetworkMismatch {
        /// Network found in stored state.
        found: String,
        /// Expected network identifier.
        expected: String,
    },
    /// Recipient account context mismatch.
    AccountMismatch {
        /// Recipient public key found in stored state.
        found: String,
        /// Expected recipient public key.
        expected: String,
    },
}

impl core::fmt::Display for InboxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "inbox I/O error: {err}"),
            Self::Json(err) => write!(f, "inbox file is not valid JSON: {err}"),
            Self::Shape(msg) => write!(f, "inbox file has an unexpected shape: {msg}"),
            Self::VersionMismatch { found, expected } => {
                write!(
                    f,
                    "inbox version mismatch: found {found}, expected {expected}"
                )
            }
            Self::NetworkMismatch { found, expected } => write!(
                f,
                "inbox network mismatch: found '{found}', expected '{expected}'"
            ),
            Self::AccountMismatch { found, expected } => write!(
                f,
                "inbox account context mismatch: found '{found}', expected '{expected}'"
            ),
        }
    }
}

impl std::error::Error for InboxError {}

impl From<io::Error> for InboxError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for InboxError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

fn lockfile_path(path: &Path) -> PathBuf {
    let mut lock_path = path.to_path_buf().into_os_string();
    lock_path.push(".lock");
    PathBuf::from(lock_path)
}

fn validate_snapshot(
    snapshot: &InboxSnapshot,
    expected_recipient_hex: &str,
) -> Result<(), InboxError> {
    if snapshot.version != SCHEMA_VERSION {
        return Err(InboxError::VersionMismatch {
            found: snapshot.version,
            expected: SCHEMA_VERSION,
        });
    }
    if snapshot.network != NETWORK_ID {
        return Err(InboxError::NetworkMismatch {
            found: snapshot.network.clone(),
            expected: NETWORK_ID.to_owned(),
        });
    }
    if !snapshot
        .recipient_pubkey_hex
        .eq_ignore_ascii_case(expected_recipient_hex)
    {
        return Err(InboxError::AccountMismatch {
            found: snapshot.recipient_pubkey_hex.clone(),
            expected: expected_recipient_hex.to_owned(),
        });
    }
    Ok(())
}

fn current_unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn scratch_inbox_path(label: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "satbraid-mcp-test-inbox-{label}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
        ));
        path
    }

    fn sample_recipient() -> String {
        "11".repeat(32)
    }

    #[test]
    fn in_memory_inbox_store_does_not_touch_filesystem() {
        let store = InboxStore::none();
        assert!(!store.is_active());
        let recipient = sample_recipient();
        let snap = store.load(&recipient).unwrap();
        assert_eq!(snap.recipient_pubkey_hex, recipient);
        assert!(snap.records.is_empty());
    }

    #[test]
    fn round_trip_save_and_load() {
        let path = scratch_inbox_path("round-trip");
        let store = InboxStore::at(&path);
        let recipient = sample_recipient();
        let now = current_unix_time();

        let record = InboxRecord {
            event_id_hex: "aa".repeat(32),
            received_at: now,
            created_at: now,
            sender_hex: "22".repeat(32),
            message_type: "counter".to_owned(),
        };

        store
            .modify::<_, _, InboxError>(&recipient, |snap| {
                snap.records.push(record.clone());
                Ok(())
            })
            .unwrap();

        let loaded = store.load(&recipient).unwrap();
        assert_eq!(loaded.records.len(), 1);
        assert_eq!(loaded.records[0], record);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lockfile_path(&path));
    }

    #[test]
    fn account_mismatch_returns_typed_error() {
        let path = scratch_inbox_path("account-mismatch");
        let store = InboxStore::at(&path);
        let recipient1 = "11".repeat(32);
        let recipient2 = "22".repeat(32);
        let now = current_unix_time();

        store
            .modify::<_, _, InboxError>(&recipient1, |snap| {
                snap.records.push(InboxRecord {
                    event_id_hex: "33".repeat(32),
                    received_at: now,
                    created_at: now,
                    sender_hex: "44".repeat(32),
                    message_type: "quote".to_owned(),
                });
                Ok(())
            })
            .unwrap();

        let err = store.load(&recipient2).unwrap_err();
        assert!(matches!(err, InboxError::AccountMismatch { .. }));

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lockfile_path(&path));
    }

    #[test]
    fn corrupted_json_returns_typed_error() {
        let path = scratch_inbox_path("corrupt-json");
        fs::write(&path, b"not json").unwrap();
        let store = InboxStore::at(&path);
        let recipient = sample_recipient();

        let err = store.load(&recipient).unwrap_err();
        assert!(matches!(err, InboxError::Json(_)));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn version_mismatch_returns_typed_error() {
        let path = scratch_inbox_path("version-mismatch");
        let recipient = sample_recipient();
        let json = serde_json::json!({
            "version": 999,
            "network": NETWORK_ID,
            "recipient_pubkey_hex": recipient,
            "records": []
        });
        fs::write(&path, json.to_string()).unwrap();

        let store = InboxStore::at(&path);
        let err = store.load(&recipient).unwrap_err();
        assert!(matches!(
            err,
            InboxError::VersionMismatch {
                found: 999,
                expected: 1
            }
        ));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn network_mismatch_returns_typed_error() {
        let path = scratch_inbox_path("network-mismatch");
        let recipient = sample_recipient();
        let json = serde_json::json!({
            "version": 1,
            "network": "wrong-network",
            "recipient_pubkey_hex": recipient,
            "records": []
        });
        fs::write(&path, json.to_string()).unwrap();

        let store = InboxStore::at(&path);
        let err = store.load(&recipient).unwrap_err();
        assert!(matches!(err, InboxError::NetworkMismatch { .. }));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn capacity_overflow_evicts_oldest_records() {
        let path = scratch_inbox_path("capacity-overflow");
        let store = InboxStore::at(&path);
        let recipient = sample_recipient();
        let now = current_unix_time();

        store
            .modify::<_, _, InboxError>(&recipient, |snap| {
                for i in 0..(MAX_RETAINED_SEEN_IDS + 10) {
                    snap.records.push(InboxRecord {
                        event_id_hex: format!("{i:064x}"),
                        received_at: now,
                        created_at: now,
                        sender_hex: "22".repeat(32),
                        message_type: "invite".to_owned(),
                    });
                }
                Ok(())
            })
            .unwrap();

        let snap = store.load(&recipient).unwrap();
        assert_eq!(snap.records.len(), MAX_RETAINED_SEEN_IDS);
        // The first 10 records (0..10) should have been evicted.
        assert_eq!(snap.records[0].event_id_hex, format!("{:064x}", 10));

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lockfile_path(&path));
    }

    #[test]
    fn retention_horizon_evicts_stale_records() {
        let path = scratch_inbox_path("retention-horizon");
        let store = InboxStore::at(&path);
        let recipient = sample_recipient();
        let now = current_unix_time();
        let stale_time = now.saturating_sub(RETENTION_HORIZON_SECS + 100);

        store
            .modify::<_, _, InboxError>(&recipient, |snap| {
                snap.records.push(InboxRecord {
                    event_id_hex: "stale".repeat(16),
                    received_at: stale_time,
                    created_at: stale_time,
                    sender_hex: "22".repeat(32),
                    message_type: "quote".to_owned(),
                });
                snap.records.push(InboxRecord {
                    event_id_hex: "fresh".repeat(16),
                    received_at: now,
                    created_at: now,
                    sender_hex: "22".repeat(32),
                    message_type: "quote".to_owned(),
                });
                Ok(())
            })
            .unwrap();

        let snap = store.load(&recipient).unwrap();
        assert_eq!(snap.records.len(), 1);
        assert_eq!(snap.records[0].event_id_hex, "fresh".repeat(16));

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lockfile_path(&path));
    }

    #[test]
    fn concurrent_inbox_writers_serialize_cleanly() {
        use std::sync::Arc;
        use std::thread;

        let path = scratch_inbox_path("concurrent-inbox");
        let store = Arc::new(InboxStore::at(&path));
        let recipient = sample_recipient();

        let num_threads = 4;
        let writes_per_thread = 25;
        let total_expected = num_threads * writes_per_thread;

        let mut handles = Vec::new();

        for t in 0..num_threads {
            let store_clone = Arc::clone(&store);
            let recipient_clone = recipient.clone();
            handles.push(thread::spawn(move || {
                let now = current_unix_time();
                for i in 0..writes_per_thread {
                    let id_num = t * writes_per_thread + i;
                    let record = InboxRecord {
                        event_id_hex: format!("{id_num:064x}"),
                        received_at: now,
                        created_at: now,
                        sender_hex: "22".repeat(32),
                        message_type: "counter".to_owned(),
                    };
                    store_clone
                        .modify::<_, _, InboxError>(&recipient_clone, |snap| {
                            snap.records.push(record);
                            Ok(())
                        })
                        .unwrap();
                }
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }

        let snap = store.load(&recipient).unwrap();
        assert_eq!(snap.records.len(), total_expected);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lockfile_path(&path));
    }
}
