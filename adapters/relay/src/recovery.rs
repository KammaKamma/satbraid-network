//! Disaster recovery engine for `satbraid-relay`.
//!
//! Provides point-in-time recovery (PITR), snapshot restoration, safe state rollback,
//! and emergency recovery verification procedures.

use std::io;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::backup::{BackupManager, BackupSnapshot};
use crate::store::Store;

/// Result summary of a disaster recovery operation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryReport {
    pub snapshot_id: String,
    pub timestamp_secs: u64,
    pub restored_events: usize,
    pub duplicates_skipped: usize,
    pub pre_recovery_snapshot_id: Option<String>,
    pub duration_millis: u64,
}

/// Disaster Recovery Engine supporting PITR and emergency restoration.
pub struct DisasterRecoveryEngine {
    backup_manager: Arc<BackupManager>,
}

impl DisasterRecoveryEngine {
    /// Creates a new `DisasterRecoveryEngine` attached to a `BackupManager`.
    pub fn new(backup_manager: Arc<BackupManager>) -> Self {
        Self { backup_manager }
    }

    /// Performs point-in-time recovery (PITR) restoring the store state to a specific snapshot ID.
    /// Creates a safety pre-recovery backup snapshot before overwriting target store state.
    pub fn restore_snapshot(
        &self,
        snapshot_id: &str,
        target_store: &mut Store,
        create_safety_snapshot: bool,
    ) -> Result<RecoveryReport, io::Error> {
        let start = std::time::Instant::now();

        let snapshot = self
            .backup_manager
            .get_snapshot(snapshot_id)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("snapshot '{snapshot_id}' not found"),
                )
            })?;

        // Verify checksum integrity before proceeding
        if !self.backup_manager.verify_snapshot(snapshot_id)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("snapshot '{snapshot_id}' checksum verification failed"),
            ));
        }

        // Optional safety pre-recovery snapshot
        let safety_snapshot_id = if create_safety_snapshot {
            let safety = self.backup_manager.create_snapshot(target_store)?;
            Some(safety.snapshot_id)
        } else {
            None
        };

        let events = self.backup_manager.load_snapshot_events(snapshot_id)?;

        // Re-verify event structure and BIP-340 signature for every event before restoring
        for event in &events {
            satbraid_nostr::event::SignedEvent::from_json(event).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("snapshot event verification failed: {err}"),
                )
            })?;
        }

        // Clear target store and re-populate from snapshot events
        *target_store = Store::in_memory();

        let mut restored = 0usize;
        let mut duplicates = 0usize;

        for event in events {
            match target_store.insert(event) {
                crate::store::Accepted::Stored => restored = restored.saturating_add(1),
                crate::store::Accepted::Duplicate => duplicates = duplicates.saturating_add(1),
                _ => {}
            }
        }

        let _ = target_store.persist();

        Ok(RecoveryReport {
            snapshot_id: snapshot.snapshot_id,
            timestamp_secs: snapshot.timestamp_secs,
            restored_events: restored,
            duplicates_skipped: duplicates,
            pre_recovery_snapshot_id: safety_snapshot_id,
            duration_millis: start.elapsed().as_millis() as u64,
        })
    }

    /// Restores store state from the latest available valid backup snapshot.
    pub fn restore_latest(
        &self,
        target_store: &mut Store,
        create_safety_snapshot: bool,
    ) -> Result<RecoveryReport, io::Error> {
        let latest = self.backup_manager.latest_snapshot().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no backup snapshots available for recovery",
            )
        })?;
        self.restore_snapshot(&latest.snapshot_id, target_store, create_safety_snapshot)
    }

    /// Finds the closest backup snapshot prior to `target_timestamp_secs` for PITR.
    pub fn find_pitr_snapshot(&self, target_timestamp_secs: u64) -> Option<BackupSnapshot> {
        let snapshots = self.backup_manager.list_snapshots();
        snapshots
            .into_iter()
            .filter(|s| s.timestamp_secs <= target_timestamp_secs)
            .max_by_key(|s| s.timestamp_secs)
    }

    /// Restores store state to the closest backup prior to `target_timestamp_secs`.
    pub fn restore_point_in_time(
        &self,
        target_timestamp_secs: u64,
        target_store: &mut Store,
        create_safety_snapshot: bool,
    ) -> Result<RecoveryReport, io::Error> {
        let snapshot = self
            .find_pitr_snapshot(target_timestamp_secs)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no snapshot found before timestamp {target_timestamp_secs}"),
                )
            })?;
        self.restore_snapshot(&snapshot.snapshot_id, target_store, create_safety_snapshot)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::backup::BackupConfig;
    use std::fs;

    fn sample_event(id: &str) -> serde_json::Value {
        use satbraid_nostr::event::UnsignedEvent;
        use satbraid_nostr::keys::TransportKey;

        let secret = "1111111111111111111111111111111111111111111111111111111111111111";
        let key = TransportKey::from_hex(secret).unwrap();
        let unsigned = UnsignedEvent {
            pubkey: *key.public_key(),
            created_at: 1000,
            kind: 1,
            tags: vec![],
            content: format!("recovery test {id}"),
        };
        unsigned.sign(&key).unwrap().to_json()
    }

    #[test]
    fn test_disaster_recovery_restore_and_pitr() {
        let dir = std::env::temp_dir().join(format!("relay-recovery-test-{}", std::process::id()));
        let backup_config = BackupConfig {
            backup_dir: dir.clone(),
            max_backups: 5,
            auto_backup_interval_secs: 3600,
            enabled: true,
        };

        let backup_manager = Arc::new(BackupManager::new(backup_config));
        let recovery_engine = DisasterRecoveryEngine::new(backup_manager.clone());

        let mut store = Store::in_memory();
        store.insert(sample_event("e1"));
        let snap1 = backup_manager.create_snapshot(&store).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(20));

        store.insert(sample_event("e2"));
        let _snap2 = backup_manager.create_snapshot(&store).unwrap();

        // Mutate store state further (simulate corruption or data loss)
        store.insert(sample_event("e3_bad"));

        // Restore to snap1 (PITR)
        let report = recovery_engine
            .restore_snapshot(&snap1.snapshot_id, &mut store, true)
            .unwrap();

        assert_eq!(report.restored_events, 1);
        assert_eq!(store.len(), 1);
        assert!(report.pre_recovery_snapshot_id.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
