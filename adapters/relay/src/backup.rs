//! Automated backup module for `satbraid-relay`.
//!
//! Provides point-in-time snapshot creation, SHA-256 checksum verification,
//! backup history listing, and automated retention pruning.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::store::Store;

/// Metadata describing a relay backup snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupSnapshot {
    pub snapshot_id: String,
    pub timestamp_secs: u64,
    pub event_count: usize,
    pub total_bytes: usize,
    pub checksum_sha256: String,
    pub file_path: String,
}

/// Configuration for automated backups.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    pub backup_dir: PathBuf,
    pub max_backups: usize,
    pub auto_backup_interval_secs: u64,
    pub enabled: bool,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            backup_dir: PathBuf::from("backups"),
            max_backups: 10,
            auto_backup_interval_secs: 3600,
            enabled: true,
        }
    }
}

/// Manages creation, verification, listing, and pruning of backup snapshots.
#[derive(Debug)]
pub struct BackupManager {
    config: BackupConfig,
    snapshots: Mutex<Vec<BackupSnapshot>>,
    total_backups_created: AtomicU64,
}

impl BackupManager {
    /// Creates a new `BackupManager` with the specified configuration.
    pub fn new(config: BackupConfig) -> Self {
        if config.enabled {
            let _ = fs::create_dir_all(&config.backup_dir);
        }
        let manager = Self {
            config,
            snapshots: Mutex::new(Vec::new()),
            total_backups_created: AtomicU64::new(0),
        };
        let _ = manager.scan_existing_backups();
        manager
    }

    /// Scans the backup directory to index pre-existing backup files.
    pub fn scan_existing_backups(&self) -> Result<usize, io::Error> {
        if !self.config.backup_dir.exists() {
            return Ok(0);
        }
        let entries = fs::read_dir(&self.config.backup_dir)?;
        let mut loaded = Vec::new();

        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json")
                && path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.starts_with("relay-backup-"))
            {
                if let Ok(meta_path) = Self::metadata_path_for(&path) {
                    if meta_path.exists() {
                        if let Ok(meta_bytes) = fs::read(&meta_path) {
                            if let Ok(snapshot) =
                                serde_json::from_slice::<BackupSnapshot>(&meta_bytes)
                            {
                                loaded.push(snapshot);
                            }
                        }
                    }
                }
            }
        }

        loaded.sort_by_key(|s| s.timestamp_secs);
        let count = loaded.len();
        let mut guard = self.snapshots.lock().unwrap_or_else(|p| p.into_inner());
        *guard = loaded;
        Ok(count)
    }

    fn metadata_path_for(backup_path: &Path) -> Result<PathBuf, io::Error> {
        let mut meta = backup_path.to_path_buf();
        let stem = backup_path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file stem"))?;
        meta.set_file_name(format!("{stem}.meta.json"));
        Ok(meta)
    }

    /// Creates a new point-in-time backup snapshot from the given `Store`.
    pub fn create_snapshot(&self, store: &Store) -> Result<BackupSnapshot, io::Error> {
        if !self.config.backup_dir.exists() {
            fs::create_dir_all(&self.config.backup_dir)?;
        }

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let snapshot_id = format!(
            "backup-{now_secs}-{}",
            self.total_backups_created
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1)
        );
        let backup_filename = format!("relay-backup-{snapshot_id}.json");
        let backup_path = self.config.backup_dir.join(&backup_filename);

        // Export events from store via filter matching everything
        let events = store.query_filters(&[crate::filter::Filter::default()]);
        let bytes = serde_json::to_vec_pretty(&events)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let checksum = format!("{:x}", hasher.finalize());

        fs::write(&backup_path, &bytes)?;

        let snapshot = BackupSnapshot {
            snapshot_id: snapshot_id.clone(),
            timestamp_secs: now_secs,
            event_count: events.len(),
            total_bytes: bytes.len(),
            checksum_sha256: checksum,
            file_path: backup_path.to_string_lossy().into_owned(),
        };

        let meta_path = Self::metadata_path_for(&backup_path)?;
        let meta_bytes = serde_json::to_vec_pretty(&snapshot)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        fs::write(&meta_path, &meta_bytes)?;

        {
            let mut guard = self.snapshots.lock().unwrap_or_else(|p| p.into_inner());
            guard.push(snapshot.clone());
        }

        let _ = self.prune_old_snapshots();
        Ok(snapshot)
    }

    /// Verifies the SHA-256 checksum and validity of a snapshot.
    pub fn verify_snapshot(&self, snapshot_id: &str) -> Result<bool, io::Error> {
        let snapshot = self.get_snapshot(snapshot_id).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "snapshot not found in index")
        })?;

        let path = Path::new(&snapshot.file_path);
        if !path.exists() {
            return Ok(false);
        }

        let bytes = fs::read(path)?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let computed_checksum = format!("{:x}", hasher.finalize());

        if computed_checksum != snapshot.checksum_sha256 {
            return Ok(false);
        }

        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            return Ok(false);
        };
        Ok(value.is_array())
    }

    /// Loads the stored events from a backup snapshot.
    pub fn load_snapshot_events(&self, snapshot_id: &str) -> Result<Vec<Value>, io::Error> {
        let snapshot = self.get_snapshot(snapshot_id).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "snapshot not found in index")
        })?;

        if !self.verify_snapshot(snapshot_id)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup checksum verification failed or file corrupted",
            ));
        }

        let bytes = fs::read(&snapshot.file_path)?;
        let events: Vec<Value> = serde_json::from_slice(&bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        Ok(events)
    }

    /// Returns a list of all current backup snapshots.
    pub fn list_snapshots(&self) -> Vec<BackupSnapshot> {
        let guard = self.snapshots.lock().unwrap_or_else(|p| p.into_inner());
        guard.clone()
    }

    /// Gets metadata for a specific snapshot by ID.
    pub fn get_snapshot(&self, snapshot_id: &str) -> Option<BackupSnapshot> {
        let guard = self.snapshots.lock().unwrap_or_else(|p| p.into_inner());
        guard.iter().find(|s| s.snapshot_id == snapshot_id).cloned()
    }

    /// Returns the latest backup snapshot if any exist.
    pub fn latest_snapshot(&self) -> Option<BackupSnapshot> {
        let guard = self.snapshots.lock().unwrap_or_else(|p| p.into_inner());
        guard.last().cloned()
    }

    /// Prunes older backup snapshots to enforce `max_backups` retention limit.
    pub fn prune_old_snapshots(&self) -> Result<usize, io::Error> {
        let mut guard = self.snapshots.lock().unwrap_or_else(|p| p.into_inner());
        if guard.len() <= self.config.max_backups {
            return Ok(0);
        }

        // The early return above establishes `len > max_backups`; saturating regardless, so the
        // guard and the subtraction cannot drift apart.
        let to_remove_count = guard.len().saturating_sub(self.config.max_backups);
        let mut pruned = 0usize;

        for snapshot in guard.drain(0..to_remove_count) {
            let backup_path = Path::new(&snapshot.file_path);
            if backup_path.exists() {
                let _ = fs::remove_file(backup_path);
            }
            if let Ok(meta_path) = Self::metadata_path_for(backup_path) {
                if meta_path.exists() {
                    let _ = fs::remove_file(meta_path);
                }
            }
            pruned = pruned.saturating_add(1);
        }

        Ok(pruned)
    }

    pub fn config(&self) -> &BackupConfig {
        &self.config
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_event(id: &str) -> Value {
        json!({
            "id": id,
            "pubkey": "1111111111111111111111111111111111111111111111111111111111111111",
            "kind": 1,
            "created_at": 1000,
            "tags": [],
            "content": "backup test"
        })
    }

    #[test]
    fn test_backup_creation_verification_and_loading() {
        let dir = std::env::temp_dir().join(format!("relay-backup-test-{}", std::process::id()));
        let config = BackupConfig {
            backup_dir: dir.clone(),
            max_backups: 5,
            auto_backup_interval_secs: 3600,
            enabled: true,
        };

        let manager = BackupManager::new(config);
        let mut store = Store::in_memory();
        store.insert(sample_event("e1"));
        store.insert(sample_event("e2"));

        let snapshot = manager.create_snapshot(&store).unwrap();
        assert_eq!(snapshot.event_count, 2);
        assert!(manager.verify_snapshot(&snapshot.snapshot_id).unwrap());

        let loaded = manager.load_snapshot_events(&snapshot.snapshot_id).unwrap();
        assert_eq!(loaded.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_backup_pruning_retention() {
        let dir = std::env::temp_dir().join(format!("relay-prune-test-{}", std::process::id()));
        let config = BackupConfig {
            backup_dir: dir.clone(),
            max_backups: 2,
            auto_backup_interval_secs: 3600,
            enabled: true,
        };

        let manager = BackupManager::new(config);
        let store = Store::in_memory();

        let s1 = manager.create_snapshot(&store).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        let s2 = manager.create_snapshot(&store).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        let s3 = manager.create_snapshot(&store).unwrap();

        let snapshots = manager.list_snapshots();
        assert_eq!(snapshots.len(), 2);
        assert_eq!(snapshots[0].snapshot_id, s2.snapshot_id);
        assert_eq!(snapshots[1].snapshot_id, s3.snapshot_id);
        assert!(manager.get_snapshot(&s1.snapshot_id).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
