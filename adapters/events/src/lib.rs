//! Local-first, append-only business event log for SatBraid adapters.
//!
//! # What this is
//!
//! A convenience log for a human operator running one or more SatBraid adapters locally: "what
//! has my agent been doing". It is **not** the kernel's own event system
//! (`crates/contracts::ContractEvent`) — that type is kernel-internal, carries settlement
//! semantics, and per `docs/ARCHITECTURE.md`'s architecture freeze must never be reused outside
//! `primitives` through `core`. This crate has no dependency on any kernel crate and asserts
//! nothing about settlement, contract validity, or verification. It is purely a record of "an
//! adapter observed this happen", for a local dashboard to read.
//!
//! # Public vs. local — the boundary that matters
//!
//! Everything written here is **100% local operator data**. It is never published to Nostr, never
//! sent to a relay, never part of any wire protocol, and never read by any kernel crate. An
//! [`Offer`]-shaped event only ever repeats information already made public by
//! `adapters/mcp`'s own tools (an offer id, its price, its publishing party) — never a private
//! key, seed, prompt, or anything not already visible through those tools. See
//! `crate::forbidden_field_substrings` and the `no_forbidden_fields_in_a_sample_event` test below
//! for the enforcement of that boundary.
//!
//! # Format
//!
//! [`EventLog`] is a single append-only [JSON Lines](https://jsonlines.org/) file: one
//! [`BusinessEvent`], serialized as one JSON object, per line. Appending is a single
//! `O_APPEND`-opened write of one line plus a trailing newline, so concurrent single-line appends
//! are far cheaper (and, unlike `adapters/mcp`'s whole-file-rewrite `Store`, far less prone to
//! losing unrelated history) than a rewrite-the-whole-file model — see [`EventLog::append`] and
//! [`EventLog::read_all`] for exactly what guarantee this does and does not provide.
//!
//! # Path
//!
//! Resolved from the [`EVENTS_LOG_PATH_ENV`] environment variable. If unset, [`EventLog::from_env`]
//! returns `None` — callers must treat a missing env var as "event emission is a no-op", not
//! silently default to a path inside the repository. See this crate's `README.md` for the exact
//! default-path convention adapters are expected to use when they do choose to default (under the
//! OS temp directory, never inside a git-tracked directory).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(missing_docs)]

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use fd_lock::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Environment variable naming the shared event log file. Unset means "no log configured" —
/// callers must treat that as event emission being a documented no-op, not fall back to a
/// default path inside the repository.
pub const EVENTS_LOG_PATH_ENV: &str = "SATBRAID_EVENTS_LOG";

/// One business-relevant thing an adapter observed.
///
/// Every field beyond `timestamp`, `agent_id`, and `event_type` is optional: not every event type
/// has a meaningful offer id, peer, amount, or status, and a field left `None` is omitted from
/// the serialized JSON rather than written as `null`, keeping the log compact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BusinessEvent {
    /// RFC 3339 UTC timestamp of when the event was observed, e.g. `2026-09-08T12:34:56Z`.
    pub timestamp: String,
    /// The local identifier of the agent this event is about. For adapters/mcp today this is the
    /// offering party's hex-encoded `AgentId` — the closest thing to an agent identity already
    /// present there; this crate does not invent a separate global agent-id concept.
    pub agent_id: String,
    /// What kind of event this is.
    pub event_type: EventType,
    /// Optional caller-supplied id correlating this event with others in the same logical
    /// operation (e.g. a negotiation or a task run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Optional offer id this event concerns, hex-encoded, matching `adapters/mcp`'s convention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer_id: Option<String>,
    /// Optional counterparty identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    /// Optional amount in millisatoshis, for events that quote a price without it necessarily
    /// being a cost or revenue yet (e.g. an offer's price at publish time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_msat: Option<u64>,
    /// Optional cost incurred, in millisatoshis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_msat: Option<u64>,
    /// Optional revenue earned, in millisatoshis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revenue_msat: Option<u64>,
    /// Optional free-form status string (e.g. `"ok"`, `"timeout"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Optional additional structured metadata. Callers must not put secrets here — see the
    /// module-level "Public vs. local" section.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub metadata: Value,
}

/// What kind of business event occurred.
///
/// Serialized as a lowercase snake_case string tag (`"offer_published"`, `"task_failed"`, ...).
///
/// # Which variants are actually emitted today
///
/// Only `OfferPublished`, `OfferWithdrawn`, `OfferDiscovered`, `AgentStarted`, and `AgentError`
/// have a real emitter today, wired into `adapters/mcp`. Every other variant exists so the model
/// is forward-compatible with adapters not yet built (negotiation, task execution, payments,
/// resource allocation, relay lifecycle) — adding a *new* variant later would be a breaking change
/// to anything matching exhaustively on this enum, so the full expected surface is declared now
/// even though most of it is currently unused. `OfferDiscovered` itself is declared but
/// deliberately not emitted by `adapters/mcp`'s `list_offers`/`search_offers` today — see
/// `adapters/mcp`'s `HANDOFF.md` entry for why (one event per successful discovery call was judged
/// too noisy relative to the value, for a read-only operation with no side effect to record).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// An offer was found by a search or list operation. Not currently emitted — see the enum
    /// docs above.
    OfferDiscovered,
    /// An offer was published.
    OfferPublished,
    /// An offer was withdrawn.
    OfferWithdrawn,
    /// A negotiation began. Not currently emitted — no adapter negotiates yet.
    NegotiationStarted,
    /// A counter-offer was sent. Not currently emitted.
    CounterOfferSent,
    /// A counter-offer was received. Not currently emitted.
    CounterOfferReceived,
    /// A deal was accepted. Not currently emitted.
    DealAccepted,
    /// A deal was rejected. Not currently emitted.
    DealRejected,
    /// A deal was cancelled. Not currently emitted.
    DealCancelled,
    /// A task began execution. Not currently emitted.
    TaskStarted,
    /// A task completed successfully. Not currently emitted.
    TaskCompleted,
    /// A task failed. Not currently emitted.
    TaskFailed,
    /// A payment was requested. Not currently emitted.
    PaymentRequested,
    /// A payment was sent. Not currently emitted.
    PaymentSent,
    /// A payment was received. Not currently emitted.
    PaymentReceived,
    /// A resource was allocated. Not currently emitted.
    ResourceAllocated,
    /// A resource was released. Not currently emitted.
    ResourceReleased,
    /// An adapter process started.
    AgentStarted,
    /// An adapter process stopped. Not currently emitted (no graceful-shutdown hook exists yet
    /// in `adapters/mcp`'s stdio loop to emit it from).
    AgentStopped,
    /// A relay connection was established. Not currently emitted — no relay-based adapter emits
    /// events through this crate yet.
    RelayConnected,
    /// A relay connection was lost. Not currently emitted.
    RelayDisconnected,
    /// An adapter observed an error worth recording. Message must be sanitized by the caller —
    /// no stack trace, no secret.
    AgentError,
}

/// What went wrong opening, appending to, or reading an [`EventLog`].
#[derive(Debug, thiserror::Error)]
pub enum EventLogError {
    /// The filesystem operation itself failed.
    #[error("event log I/O error: {0}")]
    Io(#[from] io::Error),
    /// The event being appended could not be serialized to JSON. Should not happen for a
    /// well-formed [`BusinessEvent`], but is a typed error rather than a panic if it ever does.
    #[error("failed to serialize event: {0}")]
    Serialize(serde_json::Error),
}

/// An append-only JSON Lines event log at a fixed path.
///
/// # Concurrency
///
/// **Concurrent-append safety across multiple processes is guaranteed via OS-level advisory file locking (`fd-lock`).**
/// Each [`EventLog::append`] call acquires an exclusive lock on `<path>.lock` while opening,
/// writing, and flushing the line. Readers ([`EventLog::read_all`]) acquire a shared lock during reads.
/// If an uncooperative or crashing process produces a torn line, [`EventLog::read_all`]
/// tolerates it by skipping invalid JSON lines and recording a warning rather than failing the read.
#[derive(Debug, Clone)]
pub struct EventLog {
    path: PathBuf,
}

impl EventLog {
    /// Opens (without creating) an event log at `path`. The path is not touched until
    /// [`append`](Self::append) or [`read_all`](Self::read_all) is called — a nonexistent file is
    /// valid and behaves as an empty log until the first append creates it.
    pub fn open(path: &Path) -> Result<Self, EventLogError> {
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    /// Reads [`EVENTS_LOG_PATH_ENV`] from the process environment. Returns `None` if it is unset
    /// — callers must treat that as "event emission is a no-op", not fall back to a default path.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        std::env::var_os(EVENTS_LOG_PATH_ENV).map(|value| Self {
            path: PathBuf::from(value),
        })
    }

    /// The path this log reads and writes.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Helper to open or create the lockfile for this event log path (`<path>.lock`).
    fn lockfile_handle(&self) -> Result<RwLock<File>, EventLogError> {
        let lock_path = lockfile_path(&self.path);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        Ok(RwLock::new(file))
    }

    /// Appends one event as a single JSON line, creating the file (and not any missing parent
    /// directory) if it does not already exist. Flushes after writing.
    ///
    /// Acquires an exclusive advisory lock (`<path>.lock`) during the append.
    ///
    /// # Errors
    ///
    /// The event cannot be serialized (should not happen for a well-formed [`BusinessEvent`]), or
    /// the file cannot be opened or written (permissions, missing parent directory, disk full).
    pub fn append(&self, event: &BusinessEvent) -> Result<(), EventLogError> {
        let mut line = serde_json::to_string(event).map_err(EventLogError::Serialize)?;
        line.push('\n');

        let mut lock_file = self.lockfile_handle()?;
        let _guard = lock_file.write().map_err(EventLogError::Io)?;

        let mut file: File = OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        Ok(())
    }

    /// Reads every event currently in the log, in file order (oldest first). A missing file is
    /// `Ok((vec![], vec![]))`, not an error, matching `adapters/mcp::store::Store::load`'s
    /// convention for "nothing written yet".
    ///
    /// Acquires a shared advisory lock (`<path>.lock`) during the read.
    ///
    /// A line that is present but fails to parse as a [`BusinessEvent`] (a torn write from a
    /// process crash mid-write, or a hand-corrupted file) is **skipped**, not treated as a fatal
    /// error for the whole read: its 1-based line number is recorded in the returned warnings
    /// list.
    ///
    /// # Errors
    ///
    /// The file exists but cannot be read (permissions, or an I/O error other than "not found").
    pub fn read_all(&self) -> Result<(Vec<BusinessEvent>, Vec<String>), EventLogError> {
        let lock_file = match self.lockfile_handle() {
            Ok(handle) => handle,
            Err(EventLogError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
                return Ok((Vec::new(), Vec::new()))
            }
            Err(err) => return Err(err),
        };
        let _guard = lock_file.read().map_err(EventLogError::Io)?;

        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok((Vec::new(), Vec::new()))
            }
            Err(err) => return Err(EventLogError::Io(err)),
        };
        let reader = BufReader::new(file);

        let mut events = Vec::new();
        let mut warnings = Vec::new();
        for (index, line) in reader.lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<BusinessEvent>(&line) {
                Ok(event) => events.push(event),
                Err(err) => warnings.push(format!("line {}: {err}", index.saturating_add(1))),
            }
        }
        Ok((events, warnings))
    }
}

fn lockfile_path(path: &Path) -> PathBuf {
    let mut lock_path = path.to_path_buf().into_os_string();
    lock_path.push(".lock");
    PathBuf::from(lock_path)
}

/// Substrings that must never appear as a field name on [`BusinessEvent`] or in its serialized
/// output's top-level keys — see the `no_forbidden_fields_in_a_sample_event` test.
#[must_use]
pub fn forbidden_field_substrings() -> &'static [&'static str] {
    &["secret", "private_key", "seed", "prompt"]
}

/// The current time as an RFC 3339 UTC timestamp with a trailing `Z`, e.g.
/// `2026-09-08T12:34:56Z`. No fractional seconds.
///
/// Implemented from [`std::time::SystemTime`] with a small civil-calendar conversion (the
/// standard days-since-epoch algorithm) rather than adding a `chrono`/`time` dependency, matching
/// this repository's general "no new frameworks unless necessary" convention. A clock read that
/// fails (before the Unix epoch) falls back to the epoch itself rather than panicking.
#[must_use]
pub fn now_rfc3339() -> String {
    let unix_seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    rfc3339_from_unix_seconds(unix_seconds)
}

/// Converts a Unix timestamp (seconds since the epoch, UTC) to an RFC 3339 string with a trailing
/// `Z`. Uses Howard Hinnant's `civil_from_days` algorithm, valid for the entire range this crate
/// cares about (no dependency on a calendar library).
fn rfc3339_from_unix_seconds(unix_seconds: u64) -> String {
    let days = unix_seconds / 86_400;
    let time_of_day = unix_seconds % 86_400;
    let hour = time_of_day / 3600;
    let minute = (time_of_day % 3600) / 60;
    let second = time_of_day % 60;

    let (year, month, day) = civil_from_days(i64::try_from(days).unwrap_or(i64::MAX));
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Days-since-1970-01-01 to (year, month, day), UTC, proleptic Gregorian. Public-domain algorithm
/// by Howard Hinnant: <https://howardhinnant.github.io/date_algorithms.html#civil_from_days>.
#[allow(clippy::arithmetic_side_effects)]
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn scratch_path(label: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "satbraid-events-test-{label}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
        ));
        path
    }

    fn sample_event(event_type: EventType) -> BusinessEvent {
        BusinessEvent {
            timestamp: "2026-09-08T12:00:00Z".to_owned(),
            agent_id: "11".repeat(32),
            event_type,
            correlation_id: None,
            offer_id: Some("22".repeat(32)),
            peer_id: None,
            amount_msat: Some(1000),
            cost_msat: None,
            revenue_msat: None,
            status: None,
            metadata: Value::Null,
        }
    }

    #[test]
    fn append_then_read_all_round_trips() {
        let path = scratch_path("roundtrip");
        let log = EventLog::open(&path).unwrap();
        let events = vec![
            sample_event(EventType::OfferPublished),
            sample_event(EventType::OfferWithdrawn),
        ];
        for event in &events {
            log.append(event).unwrap();
        }
        let (read, warnings) = log.read_all().unwrap();
        assert_eq!(read, events);
        assert!(warnings.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_file_behaves_as_empty_log() {
        let path = scratch_path("missing");
        let log = EventLog::open(&path).unwrap();
        let (read, warnings) = log.read_all().unwrap();
        assert!(read.is_empty());
        assert!(warnings.is_empty());
    }

    #[test]
    fn a_malformed_line_is_skipped_with_a_warning_recorded_not_a_hard_failure() {
        let path = scratch_path("malformed");
        let log = EventLog::open(&path).unwrap();
        log.append(&sample_event(EventType::AgentStarted)).unwrap();
        // Append a torn/garbage line directly, simulating a corrupted or torn write.
        {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            writeln!(file, "not valid json at all").unwrap();
        }
        log.append(&sample_event(EventType::AgentError)).unwrap();

        let (read, warnings) = log.read_all().unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("line 2"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn blank_lines_are_skipped_silently_not_treated_as_malformed() {
        let path = scratch_path("blank-lines");
        std::fs::write(&path, "\n\n").unwrap();
        let log = EventLog::open(&path).unwrap();
        let (read, warnings) = log.read_all().unwrap();
        assert!(read.is_empty());
        assert!(warnings.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn event_type_serializes_as_lowercase_snake_case() {
        let value = serde_json::to_value(EventType::OfferPublished).unwrap();
        assert_eq!(value, Value::String("offer_published".to_owned()));
        let value = serde_json::to_value(EventType::TaskFailed).unwrap();
        assert_eq!(value, Value::String("task_failed".to_owned()));
        let value = serde_json::to_value(EventType::AgentError).unwrap();
        assert_eq!(value, Value::String("agent_error".to_owned()));
    }

    #[test]
    fn no_forbidden_fields_in_a_sample_event() {
        let mut event = sample_event(EventType::PaymentSent);
        event.metadata = serde_json::json!({ "note": "ordinary metadata, nothing sensitive" });
        let value = serde_json::to_value(&event).unwrap();
        let object = value.as_object().unwrap();

        for forbidden in forbidden_field_substrings() {
            for key in object.keys() {
                assert!(
                    !key.to_lowercase().contains(forbidden),
                    "field {key:?} contains forbidden substring {forbidden:?}"
                );
            }
        }
    }

    #[test]
    fn rfc3339_from_unix_seconds_matches_known_instants() {
        assert_eq!(rfc3339_from_unix_seconds(0), "1970-01-01T00:00:00Z");
        // 2026-09-08T12:34:56Z, computed independently and cross-checked.
        assert_eq!(
            rfc3339_from_unix_seconds(1_788_870_896),
            "2026-09-08T12:34:56Z"
        );
    }

    #[test]
    fn now_rfc3339_has_the_expected_shape() {
        let value = now_rfc3339();
        assert_eq!(value.len(), 20);
        assert!(value.ends_with('Z'));
        assert_eq!(value.as_bytes()[4], b'-');
        assert_eq!(value.as_bytes()[10], b'T');
    }

    #[test]
    fn optional_none_fields_are_omitted_from_serialized_json_not_written_as_null() {
        let event = BusinessEvent {
            timestamp: "2026-09-08T00:00:00Z".to_owned(),
            agent_id: "aa".repeat(32),
            event_type: EventType::AgentStarted,
            correlation_id: None,
            offer_id: None,
            peer_id: None,
            amount_msat: None,
            cost_msat: None,
            revenue_msat: None,
            status: None,
            metadata: Value::Null,
        };
        let value = serde_json::to_value(&event).unwrap();
        let object = value.as_object().unwrap();
        for absent in [
            "correlation_id",
            "offer_id",
            "peer_id",
            "amount_msat",
            "cost_msat",
            "revenue_msat",
            "status",
            "metadata",
        ] {
            assert!(!object.contains_key(absent), "expected {absent} omitted");
        }
    }

    #[test]
    fn read_all_tolerates_torn_trailing_line_simulating_crash_mid_append() {
        let path = scratch_path("crash-mid-append");
        let log = EventLog::open(&path).unwrap();

        let event1 = sample_event(EventType::AgentStarted);
        log.append(&event1).unwrap();

        // Simulate a crash mid-append by writing a partially truncated JSON line directly to the file
        {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            write!(
                file,
                "{{\"timestamp\":\"2026-09-08T12:00:00Z\",\"agent_id\":\"1111"
            )
            .unwrap();
            // Note: no newline, truncated JSON
        }

        let (read_events, warnings) = log.read_all().unwrap();
        assert_eq!(read_events.len(), 1);
        assert_eq!(read_events[0], event1);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("line 2"));

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(lockfile_path(&path));
    }

    #[test]
    fn concurrent_append_stress_test() {
        use std::sync::Arc;
        use std::thread;

        let path = scratch_path("concurrent-append-stress");
        let log = Arc::new(EventLog::open(&path).unwrap());

        let num_threads = 8;
        let appends_per_thread = 50;
        let total_expected = num_threads * appends_per_thread;

        let mut handles = Vec::new();

        for t in 0..num_threads {
            let log_clone = Arc::clone(&log);
            let handle = thread::spawn(move || {
                for i in 0..appends_per_thread {
                    let agent_id = format!("{:02x}", t).repeat(32);
                    let mut event = sample_event(EventType::OfferPublished);
                    event.agent_id = agent_id;
                    event.correlation_id = Some(format!("thread-{t}-item-{i}"));
                    event.amount_msat = Some((t * appends_per_thread + i) as u64);
                    log_clone.append(&event).unwrap();
                }
            });
            handles.push(handle);
        }

        for handle in handles {
            handle.join().unwrap();
        }

        let (read_events, warnings) = log.read_all().unwrap();
        assert!(
            warnings.is_empty(),
            "Expected 0 warnings/corruptions under concurrent appends, got: {:?}",
            warnings
        );
        assert_eq!(
            read_events.len(),
            total_expected,
            "100% of concurrent appends should be present and valid"
        );

        // Confirm all expected correlation IDs are present with no interleaving corruption
        let mut found_items = std::collections::HashSet::new();
        for event in read_events {
            let has_cid = event.correlation_id.is_some();
            assert!(has_cid, "correlation_id should be present");
            if let Some(cid) = event.correlation_id {
                assert!(
                    found_items.insert(cid.clone()),
                    "Duplicate correlation_id found: {cid}"
                );
            }
        }
        assert_eq!(found_items.len(), total_expected);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(lockfile_path(&path));
    }
}
