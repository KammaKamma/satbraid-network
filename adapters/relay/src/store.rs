//! Event storage, with the replacement rules NIP-01 defines and optional persistence.
//!
//! # Kind ranges
//!
//! NIP-01 gives kind numbers meaning, and a relay that ignores it stores the wrong thing:
//!
//! | Range | Behaviour |
//! | --- | --- |
//! | `10000..20000`, plus `0` and `3` | **Replaceable** — only the newest per `(pubkey, kind)` is kept |
//! | `20000..30000` | **Ephemeral** — never stored, only forwarded to live subscribers |
//! | `30000..40000` | **Addressable** — only the newest per `(pubkey, kind, d tag)` is kept |
//! | everything else | Regular — every event is kept |
//!
//! Ties are broken the way NIP-01 requires: on equal `created_at`, the event with the **lower** id
//! wins. Without that rule two relays handed the same pair could disagree about which survives,
//! and a client would see an offer flip depending on which relay it asked.
//!
//! # Persistence
//!
//! Optional, and simple on purpose: the whole event set is written back as one JSON array using an
//! atomic write-to-temp-then-rename pattern so readers never observe partially written or
//! malformed JSON files. That is adequate for a local or small self-hosted relay and honest about
//! what it is — it is not a database, it rewrites the file on every stored event, and two relay
//! processes must not share one file. A relay carrying load needs a real store; this one is for
//! running the protocol, not for scale.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use satbraid_nostr::event::SignedEvent;
use serde_json::Value;

use crate::config::{MAX_STORE_BYTES, MAX_STORE_EVENTS};
use crate::filter::Filter;

/// Keeps temporary file names apart when the clock is coarser than a nanosecond, as on macOS:
/// without it, two stores in one folder could rename each other's file into place.
static TEMP_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Where a kind sits in NIP-01's ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KindClass {
    /// Every event is kept.
    Regular,
    /// Newest per `(pubkey, kind)`.
    Replaceable,
    /// Never stored.
    Ephemeral,
    /// Newest per `(pubkey, kind, d)`.
    Addressable,
}

/// Classifies a kind number per NIP-01.
#[must_use]
pub const fn classify(kind: u64) -> KindClass {
    match kind {
        0 | 3 => KindClass::Replaceable,
        10_000..=19_999 => KindClass::Replaceable,
        20_000..=29_999 => KindClass::Ephemeral,
        30_000..=39_999 => KindClass::Addressable,
        _ => KindClass::Regular,
    }
}

/// The stored events.
///
/// Capacity is per instance: `in_memory` / `at` use the compiled defaults from
/// `config`, `with_limits` / `at_with_limits` use operator-resolved values (already
/// validated against the hard ceiling by `config::resolve_capacity_limit`).
#[derive(Debug)]
pub struct Store {
    /// Every retained event, keyed by its id.
    events: HashMap<String, Value>,
    /// Every retained event's `(created_at, id)`, in ascending order.
    ///
    /// This is what makes a query bounded rather than merely limited. Before it, `query_filters`
    /// scanned the whole store and sorted the entire matched set before truncating, so the
    /// cheapest message to send (a filter matching nothing) was the most expensive to serve.
    /// Iterating this index in reverse yields newest-first directly — no sort — and lets the scan
    /// stop as soon as the limit is filled.
    order: BTreeSet<(u64, String)>,
    /// `author pubkey -> (created_at, id)` for every retained event.
    ///
    /// Lets a filter naming authors be answered by lookup instead of by scanning everything and
    /// discarding almost all of it. Together with the id map, it means the *selective* filters —
    /// the ones a real client sends — cost what they return.
    by_author: HashMap<String, BTreeSet<(u64, String)>>,
    /// Which id currently occupies a replaceable or addressable slot.
    slots: HashMap<String, String>,
    path: Option<PathBuf>,
    total_bytes: usize,
    max_events: usize,
    max_bytes: usize,
    /// When expired events were last swept out, in Unix seconds.
    last_sweep: u64,
}

impl Default for Store {
    fn default() -> Self {
        Self::with_limits(MAX_STORE_EVENTS, MAX_STORE_BYTES)
    }
}

/// What happened to an event offered to the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// Stored, and any event it replaced was removed.
    Stored,
    /// Valid but deliberately not stored, because its kind is ephemeral. Still forwarded live.
    NotStoredEphemeral,
    /// Already present; storing it again changes nothing.
    Duplicate,
    /// Superseded by an event already held in the same replaceable or addressable slot.
    Outdated,
    /// Rejected because maximum store event count or total bytes limit was reached.
    RejectedStoreFull,
}

/// An event's `created_at`, or `0` when it has none.
///
/// A missing or non-numeric `created_at` sorts oldest rather than being rejected here: this store
/// is given events the caller already verified, and an ordering key is not the place to introduce
/// a second, weaker validation path.
fn created_at_of(event: &Value) -> u64 {
    event.get("created_at").and_then(Value::as_u64).unwrap_or(0)
}

/// An event's author pubkey, if it has one.
fn author_of(event: &Value) -> Option<String> {
    event
        .get("pubkey")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Whether a NIP-40 `expiration` has passed. An event without one, or with an unreadable one,
/// never expires.
#[must_use]
pub fn is_expired(event: &Value, now: u64) -> bool {
    event
        .get("tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|tag| tag.get(0).and_then(Value::as_str) == Some("expiration"))
        .and_then(|tag| tag.get(1))
        .and_then(Value::as_str)
        .and_then(|at| at.parse::<u64>().ok())
        .is_some_and(|at| at <= now)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Shortest time between two sweeps for expired events. A sweep reads every event, so a full
/// store must not run one for each event it is about to refuse.
const SWEEP_INTERVAL_SECS: u64 = 60;

impl Store {
    /// An in-memory store with no persistence, using the compiled default limits.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::with_limits(MAX_STORE_EVENTS, MAX_STORE_BYTES)
    }

    /// An in-memory store with explicit operator-resolved limits.
    ///
    /// The caller is expected to have validated the values against the hard
    /// ceiling (`config::resolve_capacity_limit`); this constructor stores them
    /// verbatim so tests can exercise small limits directly.
    #[must_use]
    pub fn with_limits(max_events: usize, max_bytes: usize) -> Self {
        Self {
            events: HashMap::new(),
            order: BTreeSet::new(),
            by_author: HashMap::new(),
            slots: HashMap::new(),
            path: None,
            total_bytes: 0,
            max_events,
            max_bytes,
            last_sweep: 0,
        }
    }

    /// A store backed by `path`, loading whatever is already there.
    ///
    /// # Errors
    ///
    /// Returns an error if the file exists but cannot be read or is not a JSON array. A missing or
    /// empty file is not an error — it means "nothing stored yet", the same way
    /// `adapters/mcp`'s store treats it.
    pub fn at(path: impl AsRef<Path>) -> Result<Self, io::Error> {
        Self::at_with_limits(path, MAX_STORE_EVENTS, MAX_STORE_BYTES)
    }

    /// A store backed by `path` with explicit operator-resolved limits.
    ///
    /// # Errors
    ///
    /// Same as `at`, plus: a pre-existing file larger than `max_bytes` is refused
    /// rather than half-loaded.
    pub fn at_with_limits(
        path: impl AsRef<Path>,
        max_events: usize,
        max_bytes: usize,
    ) -> Result<Self, io::Error> {
        let path = path.as_ref().to_path_buf();
        let mut store = Self {
            events: HashMap::new(),
            order: BTreeSet::new(),
            by_author: HashMap::new(),
            slots: HashMap::new(),
            path: Some(path.clone()),
            total_bytes: 0,
            max_events,
            max_bytes,
            last_sweep: 0,
        };
        let metadata = match fs::metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(store),
            Err(err) => return Err(err),
        };
        if metadata.len() > max_bytes as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "stored file size ({}) exceeds max_bytes ({})",
                    metadata.len(),
                    max_bytes
                ),
            ));
        }
        let bytes = fs::read(&path)?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(store);
        }
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let items = value.as_array().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "stored value is not an array")
        })?;
        for event in items {
            // Re-verify event signature and validity on load.
            SignedEvent::from_json(event).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("stored event signature/format invalid: {err}"),
                )
            })?;
            // Replay through the same acceptance path, so a file written by an older version
            // cannot smuggle in an event the current rules would reject.
            let outcome = store.insert(event.clone());
            if matches!(outcome, Accepted::RejectedStoreFull) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stored file exceeds capacity limits on load",
                ));
            }
        }
        Ok(store)
    }

    /// Number of retained events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Configured event-count capacity of this instance.
    #[must_use]
    pub fn max_events(&self) -> usize {
        self.max_events
    }

    /// Configured byte capacity of this instance.
    #[must_use]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Total size in bytes of retained events.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Whether nothing is retained.
    #[must_use]
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Offers an event to the store, applying NIP-01's replacement rules.
    ///
    /// The event is assumed already verified — id derived and signature checked by the caller.
    /// This function decides only what to keep.
    pub fn insert(&mut self, event: Value) -> Accepted {
        let Some(id) = event.get("id").and_then(Value::as_str).map(str::to_owned) else {
            return Accepted::Duplicate;
        };
        let kind = event.get("kind").and_then(Value::as_u64).unwrap_or(0);
        if classify(kind) == KindClass::Ephemeral {
            return Accepted::NotStoredEphemeral;
        }
        if self.events.contains_key(&id) {
            return Accepted::Duplicate;
        }
        let event_bytes = event.to_string().len();
        if self.events.len() >= self.max_events
            || self.total_bytes.saturating_add(event_bytes) > self.max_bytes
        {
            self.sweep_expired(unix_now());
        }

        let Some(slot) = slot_key(&event, kind) else {
            if self.events.len() >= self.max_events
                || self.total_bytes.saturating_add(event_bytes) > self.max_bytes
            {
                return Accepted::RejectedStoreFull;
            }
            self.total_bytes = self.total_bytes.saturating_add(event_bytes);
            self.index(&id, &event);
            self.events.insert(id, event);
            return Accepted::Stored;
        };

        let mut replaced_bytes = 0;
        if let Some(current_id) = self.slots.get(&slot) {
            if let Some(current) = self.events.get(current_id) {
                if !supersedes(&event, current) {
                    return Accepted::Outdated;
                }
                replaced_bytes = current.to_string().len();
            }
            let previous = current_id.clone();
            if let Some(removed) = self.events.remove(&previous) {
                // Every index must lose exactly what the map lost, or a later query would iterate
                // a key with no event behind it.
                self.unindex(&previous, &removed);
            }
            self.total_bytes = self.total_bytes.saturating_sub(replaced_bytes);
        } else if self.events.len() >= self.max_events
            || self.total_bytes.saturating_add(event_bytes) > self.max_bytes
        {
            return Accepted::RejectedStoreFull;
        }

        self.total_bytes = self.total_bytes.saturating_add(event_bytes);
        self.slots.insert(slot, id.clone());
        self.index(&id, &event);
        self.events.insert(id, event);
        Accepted::Stored
    }

    /// Frees the room taken by expired events, at most once per [`SWEEP_INTERVAL_SECS`].
    fn sweep_expired(&mut self, now: u64) {
        if now.saturating_sub(self.last_sweep) < SWEEP_INTERVAL_SECS {
            return;
        }
        self.last_sweep = now;
        let expired: Vec<String> = self
            .events
            .iter()
            .filter(|(_, event)| is_expired(event, now))
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            let Some(event) = self.events.remove(&id) else {
                continue;
            };
            self.unindex(&id, &event);
            self.total_bytes = self.total_bytes.saturating_sub(event.to_string().len());
            let kind = event.get("kind").and_then(Value::as_u64).unwrap_or(0);
            if let Some(slot) = slot_key(&event, kind) {
                self.slots.remove(&slot);
            }
        }
    }

    /// Adds one event to every secondary index.
    fn index(&mut self, id: &str, event: &Value) {
        let key = (created_at_of(event), id.to_owned());
        self.order.insert(key.clone());
        if let Some(author) = author_of(event) {
            self.by_author.entry(author).or_default().insert(key);
        }
    }

    /// Removes one event from every secondary index, dropping an author entry that empties.
    fn unindex(&mut self, id: &str, event: &Value) {
        let key = (created_at_of(event), id.to_owned());
        self.order.remove(&key);
        if let Some(author) = author_of(event) {
            if let Some(set) = self.by_author.get_mut(&author) {
                set.remove(&key);
                if set.is_empty() {
                    self.by_author.remove(&author);
                }
            }
        }
    }

    /// Events matching any of `filters`, newest first, capped by the combined filter limits.
    ///
    /// Bounded three ways, deliberately — the measured finding was not one mistake but several
    /// individually-enforced limits multiplying:
    ///
    /// - **Selective filters are answered by lookup.** A filter naming ids reads those ids; a
    ///   filter naming authors reads that author's index. Neither touches the rest of the store,
    ///   so the shape that was previously *most* expensive (many ids and authors, matching
    ///   nothing) is now among the cheapest.
    /// - **A broad filter walks the time index backwards** and stops as soon as the cap is filled,
    ///   so it costs what it returns rather than what the store holds, and never sorts.
    /// - **A work budget in `Filter::match_cost` units** ([`crate::config::MAX_QUERY_WORK`]) plus
    ///   an event ceiling ([`crate::config::MAX_QUERY_SCAN`]) bound what is left. Budgeting work
    ///   rather than events is the point: an expensive filter is cut off early while a cheap one
    ///   still covers far more than the default capacity.
    ///
    /// Hitting a bound returns fewer events than exist. That is a resource bound, not a claim of
    /// completeness: NIP-01 lets a relay decide what it serves, and answering honestly with what
    /// was found beats either pretending or dropping the connection.
    #[must_use]
    pub fn query_filters(&self, filters: &[Filter]) -> Vec<Value> {
        self.query_filters_at(filters, unix_now())
    }

    /// [`Self::query_filters`] as of `now`: events that have expired by then are not returned.
    fn query_filters_at(&self, filters: &[Filter], now: u64) -> Vec<Value> {
        if filters.is_empty() {
            return Vec::new();
        }
        let cap = filters
            .iter()
            .filter_map(Filter::limit)
            .max()
            .unwrap_or(crate::config::DEFAULT_QUERY_LIMIT)
            .min(crate::config::MAX_QUERY_LIMIT);
        if cap == 0 {
            return Vec::new();
        }

        // Candidates from the selective filters, and whether any filter needs a full walk.
        let mut candidates: BTreeSet<(u64, String)> = BTreeSet::new();
        let mut broad: Vec<&Filter> = Vec::new();
        for filter in filters {
            if let Some(ids) = filter.ids() {
                for id in ids {
                    if let Some(event) = self.events.get(id) {
                        candidates.insert((created_at_of(event), id.clone()));
                    }
                }
            } else if let Some(authors) = filter.authors() {
                for author in authors {
                    if let Some(keys) = self.by_author.get(author) {
                        candidates.extend(keys.iter().cloned());
                    }
                }
            } else {
                broad.push(filter);
            }
        }

        let mut spent: usize = 0;
        let mut examined: usize = 0;
        let mut matched: Vec<Value> = Vec::new();
        let mut taken: std::collections::HashSet<&str> = std::collections::HashSet::new();

        // Newest first across both sources, without merging them into one allocation: candidates
        // are already a small, bounded set, so they are walked first and the broad walk skips
        // anything already taken.
        for (_, id) in candidates.iter().rev() {
            if matched.len() >= cap {
                break;
            }
            let Some(event) = self.events.get(id) else {
                continue;
            };
            if !is_expired(event, now)
                && filters.iter().any(|filter| filter.matches(event))
                && taken.insert(id.as_str())
            {
                matched.push(event.clone());
            }
        }

        if !broad.is_empty() {
            for (_, id) in self.order.iter().rev() {
                if matched.len() >= cap
                    || spent >= crate::config::MAX_QUERY_WORK
                    || examined >= crate::config::MAX_QUERY_SCAN
                {
                    break;
                }
                examined = examined.saturating_add(1);
                let Some(event) = self.events.get(id) else {
                    continue;
                };
                for filter in &broad {
                    spent = spent.saturating_add(filter.match_cost());
                    if filter.matches(event) {
                        if !is_expired(event, now) && taken.insert(id.as_str()) {
                            matched.push(event.clone());
                        }
                        break;
                    }
                }
            }
        }

        // Both sources are individually newest-first; the merge of the two is not, so order once
        // at the end over a set already bounded by `cap`.
        matched.sort_by(|a, b| {
            created_at_of(b).cmp(&created_at_of(a)).then_with(|| {
                a.get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .cmp(b.get("id").and_then(Value::as_str).unwrap_or_default())
            })
        });
        matched
    }

    /// Events matching `filter`, newest first, capped by the filter's own `limit`.
    #[must_use]
    #[allow(dead_code)]
    pub fn query(&self, filter: &Filter) -> Vec<Value> {
        self.query_filters(std::slice::from_ref(filter))
    }

    /// Writes the store back to its file, if it has one, using an atomic write-to-temp-then-rename
    /// pattern.
    ///
    /// # Errors
    ///
    /// Any I/O failure. A relay that cannot persist keeps serving from memory; the caller decides
    /// whether to treat that as fatal.
    pub fn persist(&self) -> Result<(), io::Error> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let events: Vec<&Value> = self.events.values().collect();
        let bytes = serde_json::to_vec_pretty(&events)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

        let parent = path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "store path has no parent directory",
            )
        })?;

        let temp_path = parent.join(format!(
            ".satbraid-relay-temp-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));

        fs::write(&temp_path, &bytes)?;
        if let Ok(file) = fs::File::open(&temp_path) {
            let _ = file.sync_all();
        }
        fs::rename(&temp_path, path)
    }
}

/// The replacement slot an event occupies, or `None` if it is a regular event.
fn slot_key(event: &Value, kind: u64) -> Option<String> {
    let pubkey = event.get("pubkey").and_then(Value::as_str)?;
    match classify(kind) {
        KindClass::Replaceable => Some(format!("{kind}:{pubkey}:")),
        KindClass::Addressable => {
            let identifier = event
                .get("tags")
                .and_then(Value::as_array)
                .and_then(|tags| {
                    tags.iter().find_map(|tag| {
                        let tag = tag.as_array()?;
                        (tag.first()?.as_str()? == "d").then(|| tag.get(1)?.as_str())?
                    })
                })
                .unwrap_or("");
            Some(format!("{kind}:{pubkey}:{identifier}"))
        }
        KindClass::Regular | KindClass::Ephemeral => None,
    }
}

/// Whether `candidate` should replace `current`: newer wins, and on a tie the lower id wins.
fn supersedes(candidate: &Value, current: &Value) -> bool {
    let at = |event: &Value| event.get("created_at").and_then(Value::as_u64).unwrap_or(0);
    fn id(event: &Value) -> &str {
        event.get("id").and_then(Value::as_str).unwrap_or_default()
    }
    match at(candidate).cmp(&at(current)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => id(candidate) < id(current),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event(id: &str, kind: u64, created_at: u64, identifier: &str) -> Value {
        json!({
            "id": id,
            "pubkey": "aa",
            "kind": kind,
            "created_at": created_at,
            "tags": [["d", identifier]],
            "content": ""
        })
    }

    #[test]
    fn kind_ranges_are_classified_as_nip01_specifies() {
        assert_eq!(classify(1), KindClass::Regular);
        assert_eq!(classify(0), KindClass::Replaceable);
        assert_eq!(classify(3), KindClass::Replaceable);
        assert_eq!(classify(10_050), KindClass::Replaceable);
        assert_eq!(classify(21_059), KindClass::Ephemeral);
        assert_eq!(classify(31_987), KindClass::Addressable);
        assert_eq!(classify(1_059), KindClass::Regular);
    }

    #[test]
    fn regular_events_all_accumulate() {
        let mut store = Store::in_memory();
        assert_eq!(store.insert(event("a", 1, 1, "")), Accepted::Stored);
        assert_eq!(store.insert(event("b", 1, 2, "")), Accepted::Stored);
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn an_addressable_event_replaces_the_older_one_with_the_same_d_tag() {
        let mut store = Store::in_memory();
        assert_eq!(store.insert(event("a", 31_987, 1, "x")), Accepted::Stored);
        assert_eq!(store.insert(event("b", 31_987, 2, "x")), Accepted::Stored);
        assert_eq!(store.len(), 1, "the older one is gone");
        assert_eq!(store.query(&Filter::default())[0]["id"], json!("b"));
    }

    #[test]
    fn different_d_tags_are_different_slots() {
        let mut store = Store::in_memory();
        store.insert(event("a", 31_987, 1, "x"));
        store.insert(event("b", 31_987, 1, "y"));
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn an_older_event_never_displaces_a_newer_one() {
        let mut store = Store::in_memory();
        store.insert(event("b", 31_987, 5, "x"));
        assert_eq!(store.insert(event("a", 31_987, 1, "x")), Accepted::Outdated);
        assert_eq!(store.query(&Filter::default())[0]["id"], json!("b"));
    }

    #[test]
    fn on_an_equal_timestamp_the_lower_id_wins() {
        // NIP-01's tie-break. Without it two relays given the same pair could keep different
        // events, and a client would see an offer flip depending which relay it asked.
        let mut store = Store::in_memory();
        store.insert(event("bbbb", 31_987, 7, "x"));
        assert_eq!(
            store.insert(event("aaaa", 31_987, 7, "x")),
            Accepted::Stored
        );
        assert_eq!(store.query(&Filter::default())[0]["id"], json!("aaaa"));

        let mut reverse = Store::in_memory();
        reverse.insert(event("aaaa", 31_987, 7, "x"));
        assert_eq!(
            reverse.insert(event("bbbb", 31_987, 7, "x")),
            Accepted::Outdated,
            "the tie-break must not depend on arrival order"
        );
    }

    #[test]
    fn ephemeral_events_are_never_stored() {
        let mut store = Store::in_memory();
        assert_eq!(
            store.insert(event("a", 21_059, 1, "")),
            Accepted::NotStoredEphemeral
        );
        assert!(store.is_empty());
    }

    #[test]
    fn a_duplicate_id_is_reported_and_changes_nothing() {
        let mut store = Store::in_memory();
        store.insert(event("a", 1, 1, ""));
        assert_eq!(store.insert(event("a", 1, 1, "")), Accepted::Duplicate);
        assert_eq!(store.len(), 1);
    }

    /// An event by a specific author, for the author-index tests.
    fn authored(id: &str, author: &str, created_at: u64) -> Value {
        json!({
            "id": id,
            "pubkey": author,
            "kind": 1,
            "created_at": created_at,
            "tags": [],
            "content": ""
        })
    }

    #[test]
    fn an_author_filter_is_answered_from_the_index_and_stays_correct_after_replacement() {
        // The index has to lose exactly what the map loses. If it did not, a replaced event would
        // still be reachable by author — the store would answer with something it no longer holds.
        let mut store = Store::in_memory();
        store.insert(authored("a1", "alice", 10));
        store.insert(authored("b1", "bob", 11));
        // A replaceable kind so the second insert supersedes the first.
        store.insert(event("old", 0, 12, ""));
        store.insert(event("new", 0, 13, ""));

        let by_alice = store.query(&Filter::from_json(&json!({ "authors": ["alice"] })));
        assert_eq!(by_alice.len(), 1);
        assert_eq!(by_alice[0]["id"], json!("a1"));

        // `event()` authors everything as "aa"; only the surviving one may come back.
        let by_aa = store.query(&Filter::from_json(&json!({ "authors": ["aa"] })));
        assert_eq!(by_aa.len(), 1);
        assert_eq!(by_aa[0]["id"], json!("new"));

        let unknown = store.query(&Filter::from_json(&json!({ "authors": ["nobody"] })));
        assert!(unknown.is_empty());
    }

    #[test]
    fn an_id_filter_returns_the_event_and_nothing_else() {
        let mut store = Store::in_memory();
        store.insert(authored("a1", "alice", 10));
        store.insert(authored("a2", "alice", 11));
        let found = store.query(&Filter::from_json(&json!({ "ids": ["a1"] })));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["id"], json!("a1"));
    }

    #[test]
    fn results_are_newest_first_even_when_two_filters_take_different_routes() {
        // One filter is answered from the id index, the other by the ordered walk. The merge of
        // two individually-ordered sources is not ordered, so the result has to be re-ordered —
        // this is the test that would catch dropping that step.
        let mut store = Store::in_memory();
        store.insert(authored("old", "alice", 10));
        store.insert(authored("mid", "bob", 20));
        store.insert(authored("new", "carol", 30));

        let filters = vec![
            Filter::from_json(&json!({ "ids": ["old"] })),
            Filter::from_json(&json!({ "kinds": [1] })),
        ];
        let found = store.query_filters(&filters);
        let ids: Vec<&str> = found
            .iter()
            .map(|e| e["id"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(ids, ["new", "mid", "old"], "newest first, no duplicates");
    }

    #[test]
    fn an_expensive_broad_filter_is_cut_off_by_the_work_budget() {
        // The bound that replaces "one message = one unit of budget regardless of cost". Asserted
        // behaviourally rather than by wall clock: a filter whose per-event cost is high enough
        // must stop before reaching an event that a cheap filter still finds.
        let mut store = Store::in_memory();
        let count = 4_000;
        for i in 0..count {
            store.insert(authored(&format!("e{i}"), "alice", 1_000 + i as u64));
        }

        // Expensive and broad: ten tag conditions of a hundred values each, no ids or authors, so
        // it cannot be answered from an index.
        let mut object = serde_json::Map::new();
        object.insert("kinds".into(), json!([9_999]));
        let values: Vec<String> = (0..100).map(|i| format!("v{i}")).collect();
        for c in 0..10u8 {
            object.insert(format!("#{}", (b'a' + c) as char), json!(values));
        }
        let expensive = Filter::from_json(&Value::Object(object));
        assert!(expensive.match_cost() > 1_000, "the shape under test");

        // It matches nothing at all, which used to be the most expensive possible query.
        let found = store.query_filters(std::slice::from_ref(&expensive));
        assert!(found.is_empty());

        // And the budget really is what stopped it: the same walk with a cheap filter reaches the
        // whole store.
        let cheap = Filter::from_json(&json!({ "kinds": [1], "limit": 500 }));
        assert_eq!(store.query_filters(&[cheap]).len(), 500);

        // The oldest event is beyond the expensive filter's budget by construction: with a
        // per-event cost above 1000 and a 2,000,000-unit budget, fewer than 2000 of the 4000
        // events can be examined.
        let reachable = crate::config::MAX_QUERY_WORK / expensive.match_cost();
        assert!(
            reachable < count,
            "the budget must bite before the store is exhausted: {reachable} of {count}"
        );
    }

    #[test]
    fn an_expired_event_is_not_served_and_makes_room_when_the_store_is_full() {
        let mut store = Store::with_limits(2, 1 << 20);
        let mut lapsed = event("aa", 30_402, 10, "one");
        lapsed["tags"]
            .as_array_mut()
            .unwrap()
            .push(json!(["expiration", "100"]));
        assert_eq!(store.insert(lapsed.clone()), Accepted::Stored);
        assert_eq!(
            store.insert(event("bb", 30_402, 10, "two")),
            Accepted::Stored
        );

        let all = [Filter::from_json(&json!({}))];
        let by_id = [Filter::from_json(&json!({"ids": ["aa"]}))];
        assert_eq!(store.query_filters_at(&all, 99).len(), 2);
        assert_eq!(store.query_filters_at(&all, 100).len(), 1);
        assert_eq!(store.query_filters_at(&by_id, 99).len(), 1);
        assert!(store.query_filters_at(&by_id, 100).is_empty());

        // The expired event's place is free for a new one, and so is its slot.
        assert_eq!(
            store.insert(event("cc", 30_402, 5, "one")),
            Accepted::Stored
        );
        assert_eq!(store.len(), 2);
        // Nothing left to sweep: full means full.
        assert_eq!(
            store.insert(event("dd", 30_402, 5, "three")),
            Accepted::RejectedStoreFull
        );
    }

    #[test]
    fn an_unreadable_expiration_never_expires() {
        for tags in [
            json!([["expiration", "soon"]]),
            json!([["expiration"]]),
            json!([]),
        ] {
            assert!(!is_expired(&json!({ "tags": tags }), u64::MAX));
        }
    }

    #[test]
    fn query_returns_newest_first_and_honours_limit() {
        let mut store = Store::in_memory();
        store.insert(event("a", 1, 1, ""));
        store.insert(event("b", 1, 3, ""));
        store.insert(event("c", 1, 2, ""));
        let all = store.query(&Filter::default());
        assert_eq!(all[0]["id"], json!("b"));
        assert_eq!(all[2]["id"], json!("a"));
        let limited = store.query(&Filter::from_json(&json!({ "limit": 2 })));
        assert_eq!(limited.len(), 2);
    }

    fn valid_signed_event(kind: u64, created_at: u64, identifier: &str) -> Value {
        use satbraid_nostr::event::UnsignedEvent;
        use satbraid_nostr::keys::TransportKey;

        let secret = "1111111111111111111111111111111111111111111111111111111111111111";
        let key = TransportKey::from_hex(secret).unwrap();
        let tags = if identifier.is_empty() {
            vec![]
        } else {
            vec![vec!["d".to_owned(), identifier.to_owned()]]
        };
        let unsigned = UnsignedEvent {
            pubkey: *key.public_key(),
            created_at,
            kind: u32::try_from(kind).unwrap_or_default(),
            tags,
            content: String::new(),
        };
        let signed = unsigned.sign(&key).unwrap();
        signed.to_json()
    }

    #[test]
    fn persistence_round_trips_and_reapplies_the_rules() {
        let dir = std::env::temp_dir().join("satbraid-relay-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("store-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let mut store = Store::at(&path).unwrap();
        store.insert(valid_signed_event(31_987, 1, "x"));
        store.insert(valid_signed_event(1, 1, ""));
        store.persist().unwrap();

        let reloaded = Store::at(&path).unwrap();
        assert_eq!(reloaded.len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_missing_or_empty_store_file_is_not_an_error() {
        let dir = std::env::temp_dir().join("satbraid-relay-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("definitely-not-there.json");
        let _ = std::fs::remove_file(&missing);
        assert!(Store::at(&missing).unwrap().is_empty());

        let empty = dir.join(format!("empty-{}.json", std::process::id()));
        std::fs::write(&empty, b"").unwrap();
        assert!(Store::at(&empty).unwrap().is_empty());
        let _ = std::fs::remove_file(&empty);
    }

    #[test]
    fn atomic_rename_prevents_torn_reads() {
        let dir = std::env::temp_dir().join("satbraid-relay-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!(
            "atomic-{}-{:?}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
        ));
        let _ = std::fs::remove_file(&path);

        let mut store = Store::at(&path).unwrap();

        for i in 0..50 {
            store.insert(valid_signed_event(1, i as u64, ""));
            store.persist().unwrap();
        }

        let loaded = Store::at(&path);
        assert!(
            loaded.is_ok(),
            "file should be valid JSON after rapid writes"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn custom_limits_bind_and_defaults_still_apply() {
        let mut small = Store::with_limits(1, usize::MAX);
        assert_eq!(small.insert(event("a", 1, 1, "")), Accepted::Stored);
        assert_eq!(
            small.insert(event("b", 1, 2, "")),
            Accepted::RejectedStoreFull
        );

        let one_event_bytes = event("a", 1, 1, "").to_string().len();
        let mut byte_capped = Store::with_limits(usize::MAX, one_event_bytes);
        assert_eq!(byte_capped.insert(event("a", 1, 1, "")), Accepted::Stored);
        assert_eq!(
            byte_capped.insert(event("b", 1, 2, "")),
            Accepted::RejectedStoreFull
        );

        let def = Store::in_memory();
        assert_eq!(def.max_events(), MAX_STORE_EVENTS);
        assert_eq!(def.max_bytes(), MAX_STORE_BYTES);
    }
}
