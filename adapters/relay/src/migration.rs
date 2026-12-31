//! Data migration tools for `satbraid-relay`.
//!
//! Provides data export, import, filtering, and cross-store data migration.

use std::fs;
use std::io;
use std::path::Path;

use satbraid_nostr::event::SignedEvent;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::filter::Filter;
use crate::store::{Accepted, Store};

/// Options for filtering data during export or migration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrationOptions {
    pub kinds: Option<Vec<u64>>,
    pub authors: Option<Vec<String>>,
    pub since: Option<u64>,
    pub until: Option<u64>,
    pub limit: Option<usize>,
}

impl MigrationOptions {
    /// Converts migration options into a Nostr `Filter`.
    pub fn to_filter(&self) -> Filter {
        let mut filter_json = serde_json::Map::new();

        if let Some(ref kinds) = self.kinds {
            filter_json.insert("kinds".to_string(), serde_json::json!(kinds));
        }
        if let Some(ref authors) = self.authors {
            filter_json.insert("authors".to_string(), serde_json::json!(authors));
        }
        if let Some(since) = self.since {
            filter_json.insert("since".to_string(), serde_json::json!(since));
        }
        if let Some(until) = self.until {
            filter_json.insert("until".to_string(), serde_json::json!(until));
        }
        if let Some(limit) = self.limit {
            filter_json.insert("limit".to_string(), serde_json::json!(limit));
        }

        Filter::from_json(&Value::Object(filter_json))
    }
}

/// Detailed report resulting from a migration or batch import.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationReport {
    pub total_read: usize,
    pub stored: usize,
    pub duplicates: usize,
    pub outdated: usize,
    pub invalid_signature: usize,
    pub rejected_store_full: usize,
    pub duration_millis: u64,
}

/// Data migration engine for export, import, and relay-to-relay data sync.
pub struct DataMigrator;

impl DataMigrator {
    /// Exports events matching `options` from `store` to a file as JSON array.
    pub fn export_to_file(
        store: &Store,
        output_path: impl AsRef<Path>,
        options: &MigrationOptions,
    ) -> Result<usize, io::Error> {
        let filter = options.to_filter();
        let events = store.query_filters(&[filter]);
        let count = events.len();

        let bytes = serde_json::to_vec_pretty(&events)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

        if let Some(parent) = output_path.as_ref().parent() {
            fs::create_dir_all(parent)?;
        }

        fs::write(output_path, &bytes)?;
        Ok(count)
    }

    /// Imports events from a JSON file into `target_store`.
    ///
    /// The file is externally supplied data and is treated as adversarial: every event's id and
    /// BIP-340 signature is verified before it is offered to the store, and an event that fails is
    /// counted in `invalid_signature` and dropped. `Store::insert` documents that it assumes its
    /// caller has already verified — this is that caller, so the check is not optional. It was
    /// previously a `validate_signatures: bool` parameter, which let an import bypass the check
    /// that the live ingest path in `server::handle` always applies.
    pub fn import_from_file(
        target_store: &mut Store,
        input_path: impl AsRef<Path>,
    ) -> Result<MigrationReport, io::Error> {
        let start = std::time::Instant::now();
        let bytes = fs::read(input_path)?;
        let items: Vec<Value> = serde_json::from_slice(&bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

        let mut report = MigrationReport {
            total_read: items.len(),
            stored: 0,
            duplicates: 0,
            outdated: 0,
            invalid_signature: 0,
            rejected_store_full: 0,
            duration_millis: 0,
        };

        for event in items {
            if SignedEvent::from_json(&event).is_err() {
                report.invalid_signature = report.invalid_signature.saturating_add(1);
                continue;
            }

            match target_store.insert(event) {
                Accepted::Stored => report.stored = report.stored.saturating_add(1),
                Accepted::Duplicate => report.duplicates = report.duplicates.saturating_add(1),
                Accepted::Outdated => report.outdated = report.outdated.saturating_add(1),
                Accepted::RejectedStoreFull => {
                    report.rejected_store_full = report.rejected_store_full.saturating_add(1);
                }
                Accepted::NotStoredEphemeral => {}
            }
        }

        report.duration_millis = start.elapsed().as_millis() as u64;
        Ok(report)
    }

    /// Directly migrates data from `source_store` to `target_store` applying `options`.
    pub fn migrate_between_stores(
        source_store: &Store,
        target_store: &mut Store,
        options: &MigrationOptions,
    ) -> MigrationReport {
        let start = std::time::Instant::now();
        let filter = options.to_filter();
        let events = source_store.query_filters(&[filter]);

        let mut report = MigrationReport {
            total_read: events.len(),
            stored: 0,
            duplicates: 0,
            outdated: 0,
            invalid_signature: 0,
            rejected_store_full: 0,
            duration_millis: 0,
        };

        for event in events {
            match target_store.insert(event) {
                Accepted::Stored => report.stored = report.stored.saturating_add(1),
                Accepted::Duplicate => report.duplicates = report.duplicates.saturating_add(1),
                Accepted::Outdated => report.outdated = report.outdated.saturating_add(1),
                Accepted::RejectedStoreFull => {
                    report.rejected_store_full = report.rejected_store_full.saturating_add(1);
                }
                Accepted::NotStoredEphemeral => {}
            }
        }

        report.duration_millis = start.elapsed().as_millis() as u64;
        report
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn valid_event(id: &str, kind: u64, created_at: u64) -> Value {
        use satbraid_nostr::event::UnsignedEvent;
        use satbraid_nostr::keys::TransportKey;

        let secret = "1111111111111111111111111111111111111111111111111111111111111111";
        let key = TransportKey::from_hex(secret).unwrap();
        let unsigned = UnsignedEvent {
            pubkey: *key.public_key(),
            created_at,
            kind: u32::try_from(kind).unwrap_or_default(),
            tags: vec![],
            content: format!("event {id}"),
        };
        unsigned.sign(&key).unwrap().to_json()
    }

    #[test]
    fn test_export_and_import_workflow() {
        let temp_dir =
            std::env::temp_dir().join(format!("relay-migration-test-{}", std::process::id()));
        let export_file = temp_dir.join("export.json");

        let mut source_store = Store::in_memory();
        let e1 = valid_event("1", 1, 100);
        let e2 = valid_event("2", 1, 200);
        let e3 = valid_event("3", 2, 300);

        source_store.insert(e1);
        source_store.insert(e2);
        source_store.insert(e3);

        let options = MigrationOptions {
            kinds: Some(vec![1]),
            ..Default::default()
        };

        let exported_count =
            DataMigrator::export_to_file(&source_store, &export_file, &options).unwrap();
        assert_eq!(exported_count, 2);

        let mut target_store = Store::in_memory();
        let report = DataMigrator::import_from_file(&mut target_store, &export_file).unwrap();

        assert_eq!(report.total_read, 2);
        assert_eq!(report.stored, 2);
        assert_eq!(target_store.len(), 2);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_direct_store_to_store_migration() {
        let mut source_store = Store::in_memory();
        source_store.insert(valid_event("1", 1, 100));
        source_store.insert(valid_event("2", 1, 200));

        let mut target_store = Store::in_memory();
        target_store.insert(valid_event("1", 1, 100)); // already in target

        let report = DataMigrator::migrate_between_stores(
            &source_store,
            &mut target_store,
            &MigrationOptions::default(),
        );

        assert_eq!(report.total_read, 2);
        assert_eq!(report.stored, 1);
        assert_eq!(report.duplicates, 1);
        assert_eq!(target_store.len(), 2);
    }
}
