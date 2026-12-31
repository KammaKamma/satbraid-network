//! Integration tests for relay backup, failover, migration, and disaster recovery capabilities.

use std::fs;
use std::sync::Arc;

use satbraid_relay::backup::{BackupConfig, BackupManager};
use satbraid_relay::failover::{FailoverConfig, FailoverManager, NodeRole, PrimaryHeartbeat};
use satbraid_relay::migration::{DataMigrator, MigrationOptions};
use satbraid_relay::recovery::DisasterRecoveryEngine;
use satbraid_relay::store::Store;

fn create_valid_signed_event(id: &str, kind: u64, created_at: u64) -> serde_json::Value {
    use satbraid_nostr::event::UnsignedEvent;
    use satbraid_nostr::keys::TransportKey;

    let secret = "1111111111111111111111111111111111111111111111111111111111111111";
    let key = TransportKey::from_hex(secret).unwrap();
    let unsigned = UnsignedEvent {
        pubkey: *key.public_key(),
        created_at,
        kind: u32::try_from(kind).unwrap_or_default(),
        tags: vec![],
        content: format!("integration test event {id}"),
    };
    unsigned.sign(&key).unwrap().to_json()
}

#[test]
fn test_end_to_end_backup_and_disaster_recovery_restoration() {
    let test_dir = std::env::temp_dir().join(format!("relay-dr-e2e-{}", std::process::id()));
    let backup_dir = test_dir.join("backups");
    let store_path = test_dir.join("events.json");

    let backup_config = BackupConfig {
        backup_dir,
        max_backups: 5,
        auto_backup_interval_secs: 3600,
        enabled: true,
    };

    let backup_manager = Arc::new(BackupManager::new(backup_config));
    let recovery_engine = DisasterRecoveryEngine::new(backup_manager.clone());

    let mut store = Store::at(&store_path).unwrap();

    let e1 = create_valid_signed_event("1", 1, 1000);
    let e2 = create_valid_signed_event("2", 1, 1005);
    store.insert(e1);
    store.insert(e2);
    store.persist().unwrap();

    // Create initial snapshot
    let snap1 = backup_manager.create_snapshot(&store).unwrap();
    assert_eq!(snap1.event_count, 2);

    // Add another event and create second snapshot
    let e3 = create_valid_signed_event("3", 1, 1010);
    store.insert(e3);
    store.persist().unwrap();

    let snap2 = backup_manager.create_snapshot(&store).unwrap();
    assert_eq!(snap2.event_count, 3);

    // Simulate corruption / accidental event deletion
    let mut corrupt_store = Store::in_memory();
    corrupt_store.insert(create_valid_signed_event("corrupt", 1, 2000));

    // Restore to snap1 (PITR)
    let report = recovery_engine
        .restore_snapshot(&snap1.snapshot_id, &mut corrupt_store, false)
        .unwrap();

    assert_eq!(report.restored_events, 2);
    assert_eq!(corrupt_store.len(), 2);

    // Restore to snap2
    let report_latest = recovery_engine
        .restore_snapshot(&snap2.snapshot_id, &mut corrupt_store, false)
        .unwrap();
    assert_eq!(report_latest.restored_events, 3);
    assert_eq!(corrupt_store.len(), 3);

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_failover_heartbeat_and_replica_promotion() {
    let config = FailoverConfig {
        self_node_id: "replica-node-1".to_owned(),
        primary_node_id: "primary-node-0".to_owned(),
        heartbeat_interval_secs: 1,
        heartbeat_timeout_secs: 1,
        auto_failover_enabled: true,
        initial_role: NodeRole::Replica,
    };

    let manager = FailoverManager::new(config);
    assert_eq!(manager.role(), NodeRole::Replica);
    assert!(!manager.is_primary());

    // Record heartbeat from primary
    let hb = PrimaryHeartbeat {
        primary_node_id: "primary-node-0".to_owned(),
        timestamp_secs: 100,
        active_connections: 10,
        stored_events_count: 500,
    };
    manager.record_primary_heartbeat(hb);

    // Promote to primary
    let promoted = manager.promote_to_primary("Simulated failure in test");
    assert!(promoted);
    assert_eq!(manager.role(), NodeRole::Primary);
    assert!(manager.is_primary());
    assert_eq!(manager.primary_node_id(), "replica-node-1");
}

#[test]
fn test_data_migration_export_import_and_filtering() {
    let test_dir = std::env::temp_dir().join(format!("relay-migration-e2e-{}", std::process::id()));
    let export_path = test_dir.join("exported_events.json");

    let mut source_store = Store::in_memory();
    source_store.insert(create_valid_signed_event("k1_1", 1, 100));
    source_store.insert(create_valid_signed_event("k1_2", 1, 200));
    source_store.insert(create_valid_signed_event("k3_1", 3, 300));

    let options = MigrationOptions {
        kinds: Some(vec![1]),
        ..Default::default()
    };

    let exported = DataMigrator::export_to_file(&source_store, &export_path, &options).unwrap();
    assert_eq!(exported, 2);

    let mut target_store = Store::in_memory();
    let report = DataMigrator::import_from_file(&mut target_store, &export_path).unwrap();

    assert_eq!(report.total_read, 2);
    assert_eq!(report.stored, 2);
    assert_eq!(target_store.len(), 2);

    let _ = fs::remove_dir_all(&test_dir);
}
