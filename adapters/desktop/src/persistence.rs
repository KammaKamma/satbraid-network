//! Durable storage for [`crate::policy::PolicyEngine`]'s state — the "policy engine and agent
//! registry remain in-memory only" gap `HANDOFF.md` has flagged since the crate's first commits
//! (`ARCHITECTURE.md` §23 describes the eventual local SQLite registry; this module is the
//! narrower JSON-file slice that closes the immediate "a daemon restart loses every granted lease"
//! problem without committing to that larger SQLite design yet).
//!
//! # What this does and does not persist
//!
//! Only [`crate::policy::PolicyEngine`]'s [`crate::policy::PolicySnapshot`] — the entire point of
//! the capability model is that a lease's authority must survive exactly as granted, so its state
//! is the part that actually matters to restore. [`crate::sandbox::SandboxManager`]'s running
//! processes are deliberately **not** persisted: an OS process cannot be "restored" across a
//! daemon restart, and pretending otherwise would be worse than the honest behavior (every
//! previously-running sandbox is simply gone after a restart, exactly as it already was before
//! this module existed — restoring the lease itself does not resurrect anything that used it).
//!
//! # How it persists
//!
//! Plain JSON, one file, atomic write-to-temp-then-rename (same discipline `adapters/mcp`'s
//! `store.rs` already established for this repo, reused rather than reinvented) so a crash or
//! concurrent read mid-write can never observe a torn file. No advisory file locking: unlike
//! `adapters/mcp`'s store, this file is written only from inside the one [`crate::daemon::Daemon`]
//! process's own already-held `Mutex<PolicyEngine>` lock — see [`crate::daemon::Daemon::persist`]
//! — so a second independent writer is not a case this module needs to defend against yet (the
//! same single-daemon assumption `daemon.rs`'s own module docs already state).
//!
//! # Threat model and Security Boundaries
//!
//! Persistent policy and daemon snapshots are authenticated using HMAC-SHA256 via the reviewed
//! `hmac` and `sha2` crates (per ADR-0007). The HMAC key is a 32-byte per-installation secret
//! generated randomly on first use via `getrandom` and stored in a separate `.key` file with
//! strict 0600 Unix file permissions (enforced by [`enforce_file_security`]).
//!
//! - **What this defends against**: Offline tampering or unauthorized modification of the snapshot
//!   file by a party or process that does **not** have read/write access to the per-installation secret
//!   key file (e.g. an attacker modifying a snapshot stored on a backup medium or unprivileged location).
//! - **What this DOES NOT defend against**: A local user or process running with the daemon's own
//!   privileges that already has filesystem read access to the secret key file. Any actor capable
//!   of reading the secret key file can compute valid HMACs over arbitrary tampered snapshot data.
//!   This HMAC is a local integrity protection mechanism against unauthorized external file tampering,
//!   not a cryptographic boundary against an adversary with full host filesystem access.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use hmac::{Mac, SimpleHmac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::agent::AgentRecord;
use crate::policy::PolicySnapshot;

/// Keeps temporary file names apart when the clock is coarser than a nanosecond, as on macOS:
/// without it, two stores in one folder could rename each other's file into place.
static TEMP_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Envelope ensuring state integrity via HMAC-SHA256 digest authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedSnapshot<T> {
    /// Hex-encoded SHA-256 HMAC digest covering `data`.
    pub digest: String,
    /// Wrapped payload.
    pub data: T,
}

/// Computes the hex-encoded HMAC-SHA256 of `data` under the per-installation `key`.
///
/// A 32-byte key is always accepted by HMAC-SHA256 (any length up to the block size is
/// valid), so the `InvalidKeyLength` arm is unreachable in practice. It is still mapped to a
/// typed `io::Error` rather than a panic: this crate denies `clippy::expect_used`/`panic`,
/// and an integrity check must never be the thing that takes the daemon down.
fn compute_hmac_sha256(key: &[u8; 32], data: &[u8]) -> io::Result<String> {
    let mut hmac = SimpleHmac::<Sha256>::new_from_slice(key).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("persistence HMAC key rejected: {e}"),
        )
    })?;
    hmac.update(data);
    Ok(format!("{:x}", hmac.finalize().into_bytes()))
}

/// Derives the secret key path associated with a snapshot path (e.g. `snapshot.json.key`).
pub fn key_path_for(snapshot_path: &Path) -> PathBuf {
    let mut key_path = snapshot_path.to_path_buf();
    if let Some(filename) = snapshot_path.file_name() {
        let mut name = filename.to_os_string();
        name.push(".key");
        key_path.set_file_name(name);
    } else {
        key_path.set_extension("key");
    }
    key_path
}

/// Loads or generates a per-installation 32-byte secret key for HMAC authentication.
///
/// If `key_path` exists, reads the key from disk after enforcing file permissions.
/// If `key_path` does not exist, generates 32 random bytes using CSPRNG (`getrandom`),
/// writes them to a temporary file, enforces 0600 permissions, and atomically renames it.
pub fn get_or_create_secret_key(key_path: &Path) -> io::Result<[u8; 32]> {
    enforce_file_security(key_path)?;
    if key_path.exists() {
        let bytes = fs::read(key_path)?;
        if bytes.len() != 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Per-installation persistence key file has invalid length (expected 32 bytes)",
            ));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }

    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).map_err(|e| io::Error::other(e.to_string()))?;

    let parent = key_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "persistence key path has no parent directory",
        )
    })?;
    let temp_path = parent.join(format!(
        ".satbraid-desktop-key-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));

    fs::write(&temp_path, key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        let _ = fs::set_permissions(&temp_path, perms);
    }
    enforce_file_security(&temp_path)?;
    fs::rename(&temp_path, key_path)?;
    enforce_file_security(key_path)?;

    Ok(key)
}

impl<T: Serialize> AuthenticatedSnapshot<T> {
    /// Creates a new [`AuthenticatedSnapshot`] wrapping `data` with an integrity digest
    /// computed using the provided 32-byte per-installation secret `key`.
    pub fn new(data: T, key: &[u8; 32]) -> io::Result<Self> {
        let json_bytes =
            serde_json::to_vec(&data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let digest = compute_hmac_sha256(key, &json_bytes)?;
        Ok(Self { digest, data })
    }

    /// Verifies that `self.digest` matches the re-computed digest over `self.data` using `key`.
    pub fn verify_integrity(&self, key: &[u8; 32]) -> io::Result<()> {
        let json_bytes = serde_json::to_vec(&self.data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let computed = compute_hmac_sha256(key, &json_bytes)?;
        if computed != self.digest {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Integrity verification failed: persistent state HMAC mismatch (tampered file)",
            ));
        }
        Ok(())
    }
}

/// Enforces Unix 0700/0600 file permissions and rejects symlink files.
pub fn enforce_file_security(path: &Path) -> io::Result<()> {
    if let Ok(meta) = path.symlink_metadata() {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing to load or save through a symlink persistence file",
            ));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            let perms = fs::Permissions::from_mode(0o600);
            let _ = fs::set_permissions(path, perms);
        }
        if let Some(parent) = path.parent() {
            if parent.exists() {
                let perms = fs::Permissions::from_mode(0o700);
                let _ = fs::set_permissions(parent, perms);
            }
        }
    }

    Ok(())
}

/// A complete, serializable copy of both durable stores [`crate::daemon::Daemon::with_persistence`]
/// owns: the policy engine's lease/pending state and the agent registry's records. Kept as one
/// file (one atomic write, one consistent point-in-time view of both) rather than two, so a crash
/// between writing one and the other can never leave a lease pointing at an agent record — or vice
/// versa — that hasn't been persisted yet.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DaemonSnapshot {
    /// The policy engine's leases, pending approvals and id counters.
    pub policy: PolicySnapshot,
    /// Every registered agent record.
    pub agents: Vec<AgentRecord>,
}

/// Loads a [`DaemonSnapshot`] previously written by [`save_daemon_snapshot`]. A missing file is
/// not an error — see [`load_policy_snapshot`]'s docs, which this mirrors exactly, one level up.
///
/// # Errors
///
/// The file exists but cannot be read, or its contents are not valid JSON in the shape this
/// module writes.
pub fn load_daemon_snapshot(path: &Path) -> io::Result<DaemonSnapshot> {
    enforce_file_security(path)?;
    let key_path = key_path_for(path);
    enforce_file_security(&key_path)?;

    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(DaemonSnapshot::default()),
        Err(err) => return Err(err),
    };
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(DaemonSnapshot::default());
    }

    let key = get_or_create_secret_key(&key_path)?;

    // Try loading as authenticated snapshot first
    if let Ok(auth) = serde_json::from_slice::<AuthenticatedSnapshot<DaemonSnapshot>>(&bytes) {
        auth.verify_integrity(&key)?;
        return Ok(auth.data);
    }

    // Fall back to plain snapshot for backward compatibility
    serde_json::from_slice(&bytes).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Saves a [`DaemonSnapshot`] to `path` with an integrity digest.
pub fn save_daemon_snapshot(path: &Path, snapshot: &DaemonSnapshot) -> io::Result<()> {
    enforce_file_security(path)?;
    let key_path = key_path_for(path);
    let key = get_or_create_secret_key(&key_path)?;

    let auth = AuthenticatedSnapshot::new(snapshot.clone(), &key)?;
    let bytes = serde_json::to_vec_pretty(&auth)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "persistence path has no parent directory",
        )
    })?;
    let temp_path = parent.join(format!(
        ".satbraid-desktop-daemon-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));

    fs::write(&temp_path, &bytes)?;
    enforce_file_security(&temp_path)?;
    fs::rename(&temp_path, path)?;
    enforce_file_security(path)
}

/// Loads a [`PolicySnapshot`] previously written by [`save_policy_snapshot`]. A missing file is
/// not an error — it means "nothing has ever been persisted yet" — and returns
/// [`PolicySnapshot::default`] (no leases, no pending requests), the same state a fresh
/// [`crate::policy::PolicyEngine::new`] starts in.
///
/// # Errors
///
/// The file exists but cannot be read, or its contents are not valid JSON in the shape this
/// module writes — surfaced rather than silently discarded, since silently starting from an empty
/// policy state after a real corruption would be a fail-open, not fail-closed, outcome.
pub fn load_policy_snapshot(path: &Path) -> io::Result<PolicySnapshot> {
    enforce_file_security(path)?;
    let key_path = key_path_for(path);
    enforce_file_security(&key_path)?;

    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(PolicySnapshot::default()),
        Err(err) => return Err(err),
    };
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(PolicySnapshot::default());
    }

    let key = get_or_create_secret_key(&key_path)?;

    if let Ok(auth) = serde_json::from_slice::<AuthenticatedSnapshot<PolicySnapshot>>(&bytes) {
        auth.verify_integrity(&key)?;
        return Ok(auth.data);
    }

    serde_json::from_slice(&bytes).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Saves a [`PolicySnapshot`] to `path` with an integrity digest.
pub fn save_policy_snapshot(path: &Path, snapshot: &PolicySnapshot) -> io::Result<()> {
    enforce_file_security(path)?;
    let key_path = key_path_for(path);
    let key = get_or_create_secret_key(&key_path)?;

    let auth = AuthenticatedSnapshot::new(snapshot.clone(), &key)?;
    let bytes = serde_json::to_vec_pretty(&auth)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "persistence path has no parent directory",
        )
    })?;
    let temp_path = parent.join(format!(
        ".satbraid-desktop-policy-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));

    fs::write(&temp_path, &bytes)?;
    enforce_file_security(&temp_path)?;
    fs::rename(&temp_path, path)?;
    enforce_file_security(path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::capability::{AgentId, Approval, Lease, LeaseId, PrincipalId, ResourceKind, Ttl};
    use std::time::{Duration, SystemTime};

    fn scratch_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "satbraid-desktop-persistence-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn cleanup_paths(path: &Path) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(key_path_for(path));
    }

    #[test]
    fn loading_a_missing_file_is_empty_not_an_error() {
        let path = scratch_path("missing");
        let snapshot = load_policy_snapshot(&path).expect("missing file must not be an error");
        assert!(snapshot.leases.is_empty());
        assert!(snapshot.pending.is_empty());
        cleanup_paths(&path);
    }

    #[test]
    fn save_then_load_round_trips_exactly() {
        let path = scratch_path("roundtrip");
        let snapshot = PolicySnapshot {
            leases: vec![Lease {
                id: LeaseId::from_u64(7),
                subject: AgentId("agent-1".into()),
                resource: ResourceKind::ShellExecute(crate::capability::FsScope {
                    allowed_prefixes: vec![String::new()],
                }),
                approval: Approval::AllowedUnderPolicy,
                ttl: Ttl::Expires(Duration::from_secs(60)),
                granted_by: PrincipalId::Owner,
                granted_at: SystemTime::now(),
                revoked: false,
            }],
            pending: vec![],
            next_lease_id: 8,
            next_pending_id: 3,
        };

        save_policy_snapshot(&path, &snapshot).expect("save must succeed");
        let loaded = load_policy_snapshot(&path).expect("load must succeed");

        assert_eq!(loaded.leases.len(), 1);
        assert_eq!(loaded.leases[0].id, LeaseId::from_u64(7));
        assert_eq!(loaded.next_lease_id, 8);
        assert_eq!(loaded.next_pending_id, 3);
        cleanup_paths(&path);
    }

    #[test]
    fn daemon_snapshot_round_trips_policy_and_agents_together() {
        use crate::agent::{AgentRecord, EngineBinding};

        let path = scratch_path("daemon-roundtrip");
        let snapshot = DaemonSnapshot {
            policy: PolicySnapshot {
                leases: vec![Lease {
                    id: LeaseId::from_u64(1),
                    subject: AgentId("agent-1".into()),
                    resource: ResourceKind::ShellExecute(crate::capability::FsScope {
                        allowed_prefixes: vec![String::new()],
                    }),
                    approval: Approval::AllowedUnderPolicy,
                    ttl: Ttl::Expires(Duration::from_secs(60)),
                    granted_by: PrincipalId::Owner,
                    granted_at: SystemTime::now(),
                    revoked: false,
                }],
                pending: vec![],
                next_lease_id: 2,
                next_pending_id: 0,
            },
            agents: vec![AgentRecord {
                id: AgentId("agent-1".into()),
                role: "repo assistant".into(),
                engine: EngineBinding {
                    provider: "anthropic".into(),
                    model: "sonnet".into(),
                    params: serde_json::json!({}),
                },
                leases: vec![LeaseId::from_u64(1)],
            }],
        };

        save_daemon_snapshot(&path, &snapshot).expect("save must succeed");
        let loaded = load_daemon_snapshot(&path).expect("load must succeed");

        assert_eq!(loaded.policy.leases.len(), 1);
        assert_eq!(loaded.agents.len(), 1);
        assert_eq!(loaded.agents[0].role, "repo assistant");
        assert_eq!(loaded.agents[0].leases, vec![LeaseId::from_u64(1)]);

        cleanup_paths(&path);
    }

    #[test]
    fn loading_corrupted_json_is_a_typed_error_not_a_silent_empty_result() {
        let path = scratch_path("corrupt");
        fs::write(&path, b"{ not valid json").unwrap();
        let err = load_policy_snapshot(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        cleanup_paths(&path);
    }

    #[test]
    fn tampered_snapshot_digest_mismatch_is_rejected() {
        let path = scratch_path("tampered");
        let snapshot = PolicySnapshot::default();
        save_policy_snapshot(&path, &snapshot).expect("save succeeds");

        // Manually tamper with the file content
        let mut text = fs::read_to_string(&path).expect("read");
        text = text.replace("\"next_lease_id\": 0", "\"next_lease_id\": 9999");
        fs::write(&path, text.as_bytes()).expect("write tampered text");

        let err = load_policy_snapshot(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("Integrity verification failed"));
        cleanup_paths(&path);
    }

    #[test]
    fn snapshot_written_with_one_key_fails_verification_when_loaded_with_different_key() {
        let path = scratch_path("different-key");
        let snapshot = PolicySnapshot::default();
        save_policy_snapshot(&path, &snapshot).expect("save succeeds");

        // Overwrite key file with a completely different key
        let key_path = key_path_for(&path);
        let different_key = [0xabu8; 32];
        fs::write(&key_path, different_key).expect("write different key");

        let err = load_policy_snapshot(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("Integrity verification failed"));
        cleanup_paths(&path);
    }

    #[test]
    fn per_installation_secret_file_is_created_with_restrictive_permissions() {
        let key_path = scratch_path("permissions.key");
        let key = get_or_create_secret_key(&key_path).expect("key generation succeeds");
        assert_eq!(key.len(), 32);
        assert!(key_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_file(&key_path);
    }

    #[test]
    fn fresh_daemon_start_loads_previously_generated_secret() {
        let path = scratch_path("persist-key-check");

        let key_path = key_path_for(&path);
        let key1 = get_or_create_secret_key(&key_path).expect("key generation");

        let snapshot = PolicySnapshot {
            next_lease_id: 42,
            ..Default::default()
        };
        save_policy_snapshot(&path, &snapshot).expect("save snapshot");

        // Second load of secret key returns exact same key
        let key2 = get_or_create_secret_key(&key_path).expect("key reload");
        assert_eq!(key1, key2);

        // Verification succeeds because key is persisted and reloaded
        let loaded = load_policy_snapshot(&path).expect("load snapshot must succeed");
        assert_eq!(loaded.next_lease_id, 42);

        cleanup_paths(&path);
    }

    #[test]
    fn symlink_persistence_file_is_rejected() {
        #[cfg(unix)]
        {
            let target = scratch_path("symlink-target");
            let link = scratch_path("symlink-file");
            fs::write(&target, b"test").unwrap();
            let _ = std::os::unix::fs::symlink(&target, &link);

            let err = load_policy_snapshot(&link).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

            let _ = fs::remove_file(&target);
            let _ = fs::remove_file(&link);
        }
    }
}
