//! Optional file-backed persistence, so two independent `satbraid-mcp` processes (e.g. two
//! different coding-agent tools, each launching their own copy) can see the same offers instead
//! of each holding an isolated in-memory index.
//!
//! # Guarantees
//!
//! - **Atomic read-modify-write cycle**: Cross-process protection for the
//!   read-modify-write cycle via OS-level advisory file locking (`fd-lock`). Concurrent processes
//!   attempting to publish or withdraw offers serialize cleanly using `Store::modify`, ensuring
//!   no lost updates among cooperating writers. `save` replaces a snapshot; separate `load` and
//!   `save` calls do not form a transaction.
//! - **Torn-Read Safety**: `Store::save` uses an atomic write-to-temp-then-rename pattern. Readers
//!   never observe partially written or malformed JSON files.
//! - **Automatic Lock Release**: The OS advisory lock is tied to the lockfile descriptor and
//!   released automatically on drop, even if a process panics or exits early.
//!
//! # What this is not
//!
//! **Not** the kernel's own still-`UNRESOLVED` persistence/durability question
//! (`docs/ARCHITECTURE.md`) — this is adapter-local convenience state for a discovery index that
//! already asserts nothing (I-10, I-11), not a durability guarantee for anything settlement
//! affects. Uncooperative external processes that directly edit `<path>` without acquiring the
//! lockfile (`<path>.lock`) bypass advisory locking and can corrupt the file directly.
//!
//! # Adversarial/corrupted-file behavior, established by test (`mod tests` below)
//!
//! This file lives outside the process and can be edited, truncated, or replaced by anything —
//! another `satbraid-mcp` copy, a hand-edited fixture, or something hostile. CLAUDE.md requires
//! treating it as adversarial input, so every case below was actually run, not assumed:
//!
//! | Input | [`Store::load`] result | Verified by |
//! |---|---|---|
//! | file does not exist | `Ok(vec![])` — not an error | `loading_a_missing_file_is_empty_not_an_error` |
//! | empty or whitespace-only file | `Ok(vec![])` — treated exactly like a missing file | `loading_an_empty_file_is_empty_not_an_error`, `loading_a_whitespace_only_file_is_empty_not_an_error` |
//! | not valid JSON at all | `Err(StoreError::Json)` | `a_corrupted_file_is_a_typed_error_not_a_panic` |
//! | valid JSON, not an array | `Err(StoreError::Shape)` | `a_json_object_instead_of_an_array_is_a_shape_error` |
//! | array entry missing a field | `Err(StoreError::Shape)` | `an_entry_missing_a_field_is_a_shape_error` |
//! | `id_hex`/`offering_party_hex` wrong length, non-hex, or id/body mismatch | `Err(StoreError::Shape)` | `an_entry_with_malformed_hex_is_a_shape_error` and consumer validation |
//! | `price_msat` negative or a string | `Err(StoreError::Shape)` | `an_entry_with_a_negative_or_string_price_is_a_shape_error` |
//! | two entries sharing one `id_hex` | `Ok(vec![.., ..])` — **both** kept, no dedup here | `load_does_not_deduplicate_entries_sharing_an_id` |
//! | 100,000 entries | `Ok(vec![...; 100_000])`, round-trips correctly | `save_then_load_round_trips_a_very_large_number_of_offers` |
//! | file exists but is unreadable (permission denied) | `Err(StoreError::Io)` | `a_file_with_no_read_permission_is_a_typed_io_error` — confirmed with a real Windows ACL deny, not just by code inspection |
//!
//! None of these panic and none silently drop or invent data. Two behaviors above are
//! **deliberately** left as they are, not defects:
//!
//! - **One malformed entry invalidates the whole load, not just that entry.** `load()` collects
//!   every entry through a `Result`-short-circuiting `collect`, so one bad row discards all
//!   sibling rows in the same read rather than silently admitting 999 good offers and dropping the
//!   bad one. Combined with `sync_from_store`'s (in `server.rs`) "log and keep the last known-good
//!   in-memory state" behavior on a reload failure, the practical effect of a corrupted store file
//!   *after* startup is: the server keeps answering with its last good snapshot and stops picking
//!   up new writes until the file is fixed, logging why on stderr each time — it does not crash,
//!   does not serve partial/corrupt data, and does not silently accept adversarial input. A
//!   corrupted file *at startup* (`McpServer::with_store`) is not swallowed at all: `main.rs`
//!   exits with `ExitCode::FAILURE` and a stderr message, a clean startup abort rather than
//!   serving from an unknown state.
//! - **Duplicate `id_hex` entries are not deduplicated by this module.** `Store::load` returns
//!   them as separate `Offer` values in the `Vec`; whether a later one silently overwrites an
//!   earlier one is `satbraid_market::OfferIndex::publish`'s call, made once per loaded offer by
//!   `server.rs` — the same "republishing under an existing id is an update, not an error"
//!   semantics that already governs a live `publish_offer` call, not a new rule invented here.

use std::fs;
use std::io;
use std::path::PathBuf;

use fd_lock::RwLock;
use satbraid_market::goal::FundingGoal;
use satbraid_protocol::{AgentId, Msat, Offer, OfferId};
use serde_json::{json, Value};

/// Keeps temporary file names apart when the clock is coarser than a nanosecond, as on macOS:
/// without it, two stores in one folder could rename each other's file into place.
static TEMP_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Environment variable naming the shared store file. Unset means "in-memory only, this
/// process's index is not shared with any other."
pub const STORE_PATH_ENV: &str = "SATBRAID_MCP_STORE";

/// A file path to persist published offers to, or `None` for process-local memory only.
#[derive(Debug, Clone)]
pub struct Store {
    path: Option<PathBuf>,
}

impl Store {
    /// Reads [`STORE_PATH_ENV`] from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            path: std::env::var_os(STORE_PATH_ENV).map(PathBuf::from),
        }
    }

    /// No shared file — every operation stays process-local.
    #[must_use]
    pub const fn none() -> Self {
        Self { path: None }
    }

    /// A specific shared store file, bypassing the environment.
    #[must_use]
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
        }
    }

    /// Whether this store actually persists anywhere.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.path.is_some()
    }

    /// Helper to open or create the lockfile for this store path (`<path>.lock`).
    fn lockfile_handle(&self) -> Result<Option<RwLock<fs::File>>, StoreError> {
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
            .map_err(StoreError::Io)?;
        Ok(Some(RwLock::new(file)))
    }

    /// Reads every offer currently on disk. An absent file (nothing published yet) is `Ok(vec![])`,
    /// not an error. Returns `Ok(vec![])` immediately, without touching the filesystem, if this
    /// store has no path configured.
    ///
    /// Acquires a shared advisory lock during the read.
    ///
    /// # Errors
    ///
    /// The file exists but cannot be read, or its contents are not the JSON shape this module
    /// writes.
    pub fn load(&self) -> Result<Vec<Offer>, StoreError> {
        let listings = self.load_listings()?;
        Ok(listings.into_iter().map(|listing| listing.offer).collect())
    }

    /// [`Self::load`], with the time each offer lapses. Offers that already have are left out.
    ///
    /// # Errors
    ///
    /// See [`Self::load`].
    pub fn load_listings(&self) -> Result<Vec<Listing>, StoreError> {
        let Some(path) = &self.path else {
            return Ok(Vec::new());
        };

        let mut lock_file = self.lockfile_handle()?;
        let _guard = match lock_file.as_mut() {
            Some(lock) => Some(lock.read().map_err(StoreError::Io)?),
            None => None,
        };

        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(StoreError::Io(err)),
        };
        listings_from_bytes(&bytes)
    }

    /// Overwrites the shared file with exactly `offers`. A no-op if this store has no path
    /// configured.
    ///
    /// Acquires an exclusive advisory lock during the save, and uses an atomic
    /// write-to-temp-then-rename pattern.
    ///
    /// # Errors
    ///
    /// The file cannot be written (permissions, missing parent directory, disk full).
    pub fn save(&self, offers: &[Offer]) -> Result<(), StoreError> {
        if !self.is_active() {
            return Ok(());
        }

        let mut lock_file = self.lockfile_handle()?;
        let _guard = match lock_file.as_mut() {
            Some(lock) => Some(lock.write().map_err(StoreError::Io)?),
            None => None,
        };

        let listings: Vec<Listing> = offers
            .iter()
            .map(|offer| Listing {
                offer: offer.clone(),
                expires_at: None,
            })
            .collect();
        self.save_unlocked(&listings)
    }

    /// Executes an atomic Read-Modify-Write cycle under a single exclusive advisory file lock.
    ///
    /// `f` receives a mutable slice/vec of existing offers loaded from disk, modifies them in
    /// place (or adds/removes offers), and returns a result `R`. If `f` succeeds (`Ok(res)`), the
    /// modified offers are atomically written back to disk before releasing the lock. If `f`
    /// fails (`Err(err)`), no changes are saved.
    ///
    /// # Errors
    ///
    /// Returns `StoreError` if file locking, loading, or saving fails, or passes through any custom
    /// error returned by `f`.
    pub fn modify<F, R, E>(&self, f: F) -> Result<R, E>
    where
        F: FnOnce(&mut Vec<Offer>) -> Result<R, E>,
        E: From<StoreError>,
    {
        self.modify_with_expiry(None, f)
    }

    /// [`Self::modify`], also recording in the same transaction when one offer lapses.
    ///
    /// `expiry` names an offer and its new end, where `None` as the end removes an earlier one.
    /// Every other offer keeps the end it had.
    ///
    /// # Errors
    ///
    /// See [`Self::modify`].
    pub fn modify_with_expiry<F, R, E>(
        &self,
        expiry: Option<(OfferId, Option<u64>)>,
        f: F,
    ) -> Result<R, E>
    where
        F: FnOnce(&mut Vec<Offer>) -> Result<R, E>,
        E: From<StoreError>,
    {
        let Some(path) = &self.path else {
            let mut offers = Vec::new();
            return f(&mut offers);
        };

        let mut lock_file = self.lockfile_handle().map_err(E::from)?;
        let _guard = match lock_file.as_mut() {
            Some(lock) => Some(lock.write().map_err(|err| E::from(StoreError::Io(err)))?),
            None => None,
        };

        // Load existing offers without re-acquiring the lock
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(err) => return Err(E::from(StoreError::Io(err))),
        };

        let listings = listings_from_bytes(&bytes).map_err(E::from)?;
        let mut ends: std::collections::HashMap<[u8; 32], u64> = listings
            .iter()
            .filter_map(|listing| Some((*listing.offer.id().as_bytes(), listing.expires_at?)))
            .collect();
        match expiry {
            Some((id, Some(at))) => {
                ends.insert(*id.as_bytes(), at);
            }
            Some((id, None)) => {
                ends.remove(id.as_bytes());
            }
            None => {}
        }

        let mut offers = listings.into_iter().map(|listing| listing.offer).collect();
        let result = f(&mut offers)?;
        let listings: Vec<Listing> = offers
            .into_iter()
            .map(|offer| Listing {
                expires_at: ends.get(offer.id().as_bytes()).copied(),
                offer,
            })
            .collect();
        self.save_unlocked(&listings).map_err(E::from)?;
        Ok(result)
    }

    /// Internal helper to save without acquiring the lock file (caller must hold the lock).
    fn save_unlocked(&self, listings: &[Listing]) -> Result<(), StoreError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let json_offers: Vec<Value> = listings.iter().map(listing_to_json).collect();
        let bytes = serde_json::to_vec_pretty(&json_offers)?;

        let parent = path.parent().ok_or_else(|| {
            StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "store path has no parent directory",
            ))
        })?;

        let temp_path = parent.join(format!(
            ".satbraid-mcp-temp-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));

        fs::write(&temp_path, &bytes).map_err(StoreError::Io)?;
        fs::rename(&temp_path, path).map_err(StoreError::Io)
    }
}

/// One stored offer and when it lapses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    /// The offer itself.
    pub offer: Offer,
    /// Unix seconds after which it is no longer listed. `None` means until withdrawn.
    pub expires_at: Option<u64>,
}

fn listings_from_bytes(bytes: &[u8]) -> Result<Vec<Listing>, StoreError> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_slice(bytes)?;
    let entries = value
        .as_array()
        .ok_or_else(|| StoreError::Shape("top-level JSON value is not an array".to_owned()))?;
    let now = crate::server::current_unix_time();
    let listings: Vec<Listing> = entries
        .iter()
        .map(listing_from_json)
        .collect::<Result<_, _>>()?;
    Ok(listings
        .into_iter()
        .filter(|listing| listing.expires_at.map_or(true, |at| at > now))
        .collect())
}

/// What went wrong reading or writing the shared store file.
#[derive(Debug)]
pub enum StoreError {
    /// The filesystem operation itself failed.
    Io(io::Error),
    /// The bytes on disk were not valid JSON.
    Json(serde_json::Error),
    /// The JSON was valid but not the shape this module writes (a foreign or corrupted file).
    Shape(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "store I/O error: {err}"),
            Self::Json(err) => write!(f, "store file is not valid JSON: {err}"),
            Self::Shape(msg) => write!(f, "store file has an unexpected shape: {msg}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<serde_json::Error> for StoreError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

/// Upper bound on published goals in one store. Refusing beats evicting.
pub const MAX_GOALS: usize = 512;
/// Published funding goals (ADR-0042, ADR-0050), kept beside the offers file rather than in it.
///
/// Goals are deliberately a separate surface: a goal is somebody asking for work to be funded, an
/// offer is somebody selling work, and mixing them would make `list_offers` return things nobody
/// can buy. Nothing here holds, promises or reserves money — publishing a goal is publishing a
/// document, and the server has no way to do anything else (`crates/market` cannot reach `risk`,
/// `payments` or `core`).
impl Store {
    fn goals_path(&self) -> Option<PathBuf> {
        self.path.as_ref().map(|path| {
            let mut goals = path.clone().into_os_string();
            goals.push(".goals");
            PathBuf::from(goals)
        })
    }

    /// Reads every published goal envelope. An absent file is `Ok(vec![])`, not an error.
    ///
    /// Malformed entries are refused rather than skipped: a goal a reader cannot parse is a goal
    /// nobody can safely pledge against, and silently dropping it would hide that.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or its contents are not the JSON array of envelopes this module
    /// writes.
    pub fn load_goals(&self) -> Result<Vec<FundingGoal>, StoreError> {
        let Some(path) = self.goals_path() else {
            return Ok(Vec::new());
        };
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(StoreError::Io(err)),
        };
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Vec::new());
        }
        let value: Value = serde_json::from_slice(&bytes)?;
        let entries = value
            .as_array()
            .ok_or_else(|| StoreError::Shape("goal store is not a JSON array".to_owned()))?;
        entries
            .iter()
            .map(|entry| {
                let text = entry
                    .as_str()
                    .ok_or_else(|| StoreError::Shape("goal entry is not a string".to_owned()))?;
                FundingGoal::from_description(text)
                    .map_err(|err| StoreError::Shape(err.to_string()))
            })
            .collect()
    }

    /// Appends one goal, keyed by its criterion digest so republishing the identical document is
    /// idempotent and a changed document is a different goal rather than an edit of this one.
    ///
    /// # Errors
    ///
    /// The goal does not validate, the store is over [`MAX_GOALS`], or the file cannot be written.
    pub fn publish_goal(&self, goal: &FundingGoal) -> Result<PublishedGoal, StoreError> {
        let criterion = goal
            .criterion()
            .map_err(|err| StoreError::Shape(err.to_string()))?;
        let Some(path) = self.goals_path() else {
            return Ok(PublishedGoal {
                criterion,
                already_present: false,
            });
        };
        let mut goals = self.load_goals()?;
        for existing in &goals {
            if existing
                .criterion()
                .map_err(|err| StoreError::Shape(err.to_string()))?
                == criterion
            {
                return Ok(PublishedGoal {
                    criterion,
                    already_present: true,
                });
            }
        }
        if goals.len() >= MAX_GOALS {
            // Refuse rather than evict: dropping an older goal to fit a newer one would let
            // whoever publishes fastest displace everyone else's.
            return Err(StoreError::Shape("goal store is full".to_owned()));
        }
        goals.push(goal.clone());
        let encoded: Vec<Value> = goals
            .iter()
            .map(|goal| {
                goal.to_description()
                    .map(Value::String)
                    .map_err(|err| StoreError::Shape(err.to_string()))
            })
            .collect::<Result<_, _>>()?;
        let text = serde_json::to_string_pretty(&Value::Array(encoded))?;
        let temporary = {
            let mut candidate = path.clone().into_os_string();
            candidate.push(".tmp");
            PathBuf::from(candidate)
        };
        fs::write(&temporary, text.as_bytes()).map_err(StoreError::Io)?;
        fs::rename(&temporary, &path).map_err(StoreError::Io)?;
        Ok(PublishedGoal {
            criterion,
            already_present: false,
        })
    }
}

/// The outcome of publishing a goal: its criterion digest, and whether the identical document was
/// already there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedGoal {
    /// What a pledge binds to. Callers should re-derive it from the text they read.
    pub criterion: satbraid_protocol::ContentDigest,
    /// True when this exact document was already published; republishing changes nothing.
    pub already_present: bool,
}

fn lockfile_path(path: &std::path::Path) -> PathBuf {
    let mut lock_path = path.to_path_buf().into_os_string();
    lock_path.push(".lock");
    PathBuf::from(lock_path)
}

fn offer_to_json(offer: &Offer) -> Value {
    json!({
        "id_hex": encode_hex(offer.id().as_bytes()),
        "offering_party_hex": encode_hex(offer.offering_party().as_bytes()),
        "description": offer.description(),
        "price_msat": offer.price().to_u64(),
    })
}

fn listing_to_json(listing: &Listing) -> Value {
    let mut value = offer_to_json(&listing.offer);
    if let (Some(at), Some(fields)) = (listing.expires_at, value.as_object_mut()) {
        fields.insert("expires_at".to_owned(), at.into());
    }
    value
}

fn listing_from_json(value: &Value) -> Result<Listing, StoreError> {
    let expires_at = match value.get("expires_at") {
        None => None,
        Some(at) => Some(
            at.as_u64()
                .ok_or_else(|| StoreError::Shape("non-integer expires_at".to_owned()))?,
        ),
    };
    Ok(Listing {
        offer: offer_from_json(value)?,
        expires_at,
    })
}

fn offer_from_json(value: &Value) -> Result<Offer, StoreError> {
    let id_hex = require_str(value, "id_hex")?;
    let offering_party_hex = require_str(value, "offering_party_hex")?;
    let description = require_str(value, "description")?;
    let price_msat = value
        .get("price_msat")
        .and_then(Value::as_u64)
        .ok_or_else(|| StoreError::Shape("missing or non-integer price_msat".to_owned()))?;

    let id = decode_hex_32(id_hex)
        .ok_or_else(|| StoreError::Shape("id_hex is not 64 hex characters".to_owned()))?;
    let offering_party = decode_hex_32(offering_party_hex).ok_or_else(|| {
        StoreError::Shape("offering_party_hex is not 64 hex characters".to_owned())
    })?;

    let offer = Offer::new(
        OfferId::from_bytes(id),
        AgentId::from_bytes(offering_party),
        description.to_owned(),
        Msat::from_u64(price_msat),
    );
    if offer.compute_id().ok() != Some(offer.id()) {
        return Err(StoreError::Shape(
            "offer id does not match the canonical offer body".to_owned(),
        ));
    }
    Ok(offer)
}

fn require_str<'a>(value: &'a Value, field: &str) -> Result<&'a str, StoreError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| StoreError::Shape(format!("missing or non-string field: {field}")))
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if !s.is_ascii() || s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, chunk) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        let hex_str = std::str::from_utf8(chunk).ok()?;
        *slot = u8::from_str_radix(hex_str, 16).ok()?;
    }
    Some(out)
}

/// A path under the OS temp directory, unique per process, safe for tests to use as a scratch
/// store file that will not collide with a concurrently running test.
#[cfg(test)]
pub fn scratch_path(label: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "satbraid-mcp-test-{label}-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    ));
    path
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use satbraid_protocol::encoding::derive_offer_id;

    #[test]
    fn an_end_survives_other_changes_and_an_ended_offer_is_dropped() {
        let path = scratch_path("expiry");
        let store = Store::at(&path);
        let add = |byte: u8, end: Option<u64>| {
            let offer = sample_offer(byte);
            store
                .modify_with_expiry::<_, _, StoreError>(Some((offer.id(), end)), |offers| {
                    offers.retain(|held| held.id() != offer.id());
                    offers.push(offer.clone());
                    Ok(())
                })
                .unwrap();
        };
        let ends = || -> Vec<Option<u64>> {
            let listings = store.load_listings().unwrap();
            listings.iter().map(|listing| listing.expires_at).collect()
        };
        add(1, Some(u64::MAX));
        add(2, None);
        assert_eq!(ends(), [Some(u64::MAX), None]);
        // Publishing again without an end removes the earlier one.
        add(1, None);
        assert_eq!(ends(), [None, None]);
        add(2, Some(1));
        assert_eq!(ends(), [None]);
        store.modify::<_, _, StoreError>(|_| Ok(())).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("expires_at"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lockfile_path(&path));
    }

    fn sample_offer(byte: u8) -> Offer {
        let party = AgentId::from_bytes([byte; 32]);
        let description = format!("offer {byte}");
        let price = Msat::from_u64(u64::from(byte));
        Offer::new(
            derive_offer_id(&party, &description, price.to_u64()).unwrap(),
            party,
            description,
            price,
        )
    }

    #[test]
    fn a_store_with_no_path_never_touches_the_filesystem() {
        let store = Store::none();
        assert!(!store.is_active());
        assert_eq!(store.load().unwrap(), Vec::new());
        store.save(&[sample_offer(1)]).unwrap();
    }

    #[test]
    fn loading_a_missing_file_is_empty_not_an_error() {
        let store = Store::at(scratch_path("missing"));
        assert_eq!(store.load().unwrap(), Vec::new());
    }

    #[test]
    fn loading_an_empty_file_is_empty_not_an_error() {
        // Same meaning as a missing file. Before this, an empty file aborted the server at
        // startup — see the comment in `load`.
        let path = scratch_path("empty");
        fs::write(&path, b"").unwrap();
        assert_eq!(Store::at(&path).load().unwrap(), Vec::new());
    }

    #[test]
    fn loading_a_whitespace_only_file_is_empty_not_an_error() {
        let path = scratch_path("whitespace");
        fs::write(&path, b"   ").unwrap();
        assert_eq!(Store::at(&path).load().unwrap(), Vec::new());
    }

    #[test]
    fn a_file_that_is_not_empty_but_not_json_is_still_an_error() {
        // The relaxation above must not widen into accepting garbage: only the empty case
        // changed.
        let path = scratch_path("garbage");
        fs::write(&path, b"not json at all").unwrap();
        assert!(matches!(Store::at(&path).load(), Err(StoreError::Json(_))));
    }

    #[test]
    fn save_then_load_round_trips_offers_exactly() {
        let path = scratch_path("roundtrip");
        let store = Store::at(&path);
        let offers = vec![sample_offer(1), sample_offer(2)];

        store.save(&offers).unwrap();
        let loaded = store.load().unwrap();

        assert_eq!(loaded, offers);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_second_store_pointed_at_the_same_path_sees_the_first_ones_writes() {
        let path = scratch_path("shared");
        let writer = Store::at(&path);
        let reader = Store::at(&path);

        writer.save(&[sample_offer(9)]).unwrap();
        assert_eq!(reader.load().unwrap(), vec![sample_offer(9)]);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_corrupted_file_is_a_typed_error_not_a_panic() {
        let path = scratch_path("corrupt");
        fs::write(&path, b"not json at all").unwrap();
        let store = Store::at(&path);
        assert!(matches!(store.load(), Err(StoreError::Json(_))));
        let _ = fs::remove_file(&path);
    }

    // --- Adversarial/corrupted-file cases, see the module-level table above ---

    #[test]
    fn a_json_object_instead_of_an_array_is_a_shape_error() {
        let path = scratch_path("not-an-array");
        fs::write(&path, br#"{"id_hex": "not an array at the top level"}"#).unwrap();
        let store = Store::at(&path);
        assert!(matches!(store.load(), Err(StoreError::Shape(_))));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn an_entry_missing_a_field_is_a_shape_error() {
        let path = scratch_path("missing-field");
        // No `price_msat` at all.
        fs::write(
            &path,
            format!(
                r#"[{{"id_hex":"{}","offering_party_hex":"{}","description":"x"}}]"#,
                "11".repeat(32),
                "22".repeat(32)
            ),
        )
        .unwrap();
        let store = Store::at(&path);
        assert!(matches!(store.load(), Err(StoreError::Shape(_))));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn an_entry_with_malformed_hex_is_a_shape_error() {
        for (label, id_hex, offering_party_hex) in [
            ("id_too_short", "11".repeat(10), "22".repeat(32)),
            ("id_non_hex", "zz".repeat(32), "22".repeat(32)),
            ("party_too_short", "11".repeat(32), "22".repeat(5)),
            ("party_non_hex", "11".repeat(32), "gg".repeat(32)),
            ("both_empty", String::new(), String::new()),
        ] {
            let path = scratch_path(&format!("malformed-hex-{label}"));
            fs::write(
                &path,
                format!(
                    r#"[{{"id_hex":"{id_hex}","offering_party_hex":"{offering_party_hex}","description":"x","price_msat":1}}]"#
                ),
            )
            .unwrap();
            let store = Store::at(&path);
            assert!(
                matches!(store.load(), Err(StoreError::Shape(_))),
                "case {label} should be a shape error"
            );
            let _ = fs::remove_file(&path);
        }
    }

    #[test]
    fn an_entry_with_a_self_inconsistent_offer_id_is_a_shape_error() {
        let path = scratch_path("mismatched-offer-id");
        fs::write(
            &path,
            format!(
                r#"[{{"id_hex":"{}","offering_party_hex":"{}","description":"offer 7","price_msat":7}}]"#,
                "ff".repeat(32),
                "07".repeat(32)
            ),
        )
        .unwrap();
        assert!(
            matches!(Store::at(&path).load(), Err(StoreError::Shape(message)) if message.contains("canonical offer body"))
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn an_entry_with_a_negative_or_string_price_is_a_shape_error() {
        for (label, price_json) in [("negative", "-1"), ("string", "\"1000\"")] {
            let path = scratch_path(&format!("bad-price-{label}"));
            fs::write(
                &path,
                format!(
                    r#"[{{"id_hex":"{}","offering_party_hex":"{}","description":"x","price_msat":{price_json}}}]"#,
                    "11".repeat(32),
                    "22".repeat(32)
                ),
            )
            .unwrap();
            let store = Store::at(&path);
            assert!(
                matches!(store.load(), Err(StoreError::Shape(_))),
                "case {label} should be a shape error"
            );
            let _ = fs::remove_file(&path);
        }
    }

    #[test]
    fn load_does_not_deduplicate_entries_sharing_an_id() {
        let path = scratch_path("duplicate-id");
        let offer = sample_offer(17);
        let shared_id = encode_hex(offer.id().as_bytes());
        let party = encode_hex(offer.offering_party().as_bytes());
        fs::write(
            &path,
            format!(
                r#"[
                    {{"id_hex":"{shared_id}","offering_party_hex":"{party}","description":"offer 17","price_msat":17}},
                    {{"id_hex":"{shared_id}","offering_party_hex":"{party}","description":"offer 17","price_msat":17}}
                ]"#
            ),
        )
        .unwrap();
        let store = Store::at(&path);
        let loaded = store.load().unwrap();
        // Store::load itself performs no deduplication — both rows come back; whichever
        // "wins" is OfferIndex::publish's call, made by the caller once per loaded offer.
        assert_eq!(loaded.len(), 2);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn save_then_load_round_trips_a_very_large_number_of_offers() {
        let path = scratch_path("many-entries");
        let offers: Vec<Offer> = (0..100_000u32)
            .map(|i| {
                let mut party = [0u8; 32];
                party[..4].copy_from_slice(&i.to_be_bytes());
                party[31] = 1;
                let party = AgentId::from_bytes(party);
                let description = format!("offer number {i}");
                Offer::new(
                    derive_offer_id(&party, &description, u64::from(i)).unwrap(),
                    party,
                    description,
                    Msat::from_u64(u64::from(i)),
                )
            })
            .collect();

        store_and_verify_round_trip(&path, &offers);
        let _ = fs::remove_file(&path);
    }

    fn store_and_verify_round_trip(path: &std::path::Path, offers: &[Offer]) {
        let store = Store::at(path);
        store.save(offers).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.len(), offers.len());
        assert_eq!(loaded, offers);
    }

    #[test]
    #[cfg(windows)]
    fn a_file_with_no_read_permission_is_a_typed_io_error() {
        // USERNAME may describe the desktop owner rather than the test process token.
        // Everyone's well-known SID covers the actual reader without localized account names.
        // Deny only this unique scratch file and remove the ACE even if an assertion panics.
        struct DeniedFile(PathBuf);
        impl Drop for DeniedFile {
            fn drop(&mut self) {
                let _ = std::process::Command::new("icacls")
                    .arg(&self.0)
                    .args(["/remove:d", "*S-1-1-0"])
                    .output();
                let _ = fs::remove_file(&self.0);
                let _ = fs::remove_file(lockfile_path(&self.0));
            }
        }
        let path = scratch_path("no-read-permission");
        fs::write(&path, b"[]").unwrap();
        let _cleanup = DeniedFile(path.clone());
        let denied = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/deny", "*S-1-1-0:(R)"])
            .output()
            .unwrap();
        assert!(
            denied.status.success(),
            "could not apply test deny ACE: {denied:?}"
        );
        assert_eq!(
            fs::read(&path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(matches!(Store::at(&path).load(),
            Err(StoreError::Io(err)) if err.kind() == io::ErrorKind::PermissionDenied));
        drop(_cleanup);
        assert!(
            !path.exists(),
            "scratch file must be removed after restoring access"
        );
        assert!(!lockfile_path(&path).exists());
    }

    #[test]
    fn atomic_rename_prevents_torn_reads() {
        // Verify that the atomic write-to-temp-then-rename pattern prevents torn reads:
        // multiple rapid writes should never produce invalid JSON.
        let path = scratch_path("atomic");
        let store = Store::at(&path);

        // Perform multiple rapid writes with different data
        for i in 0..100 {
            let offers = vec![sample_offer(i as u8)];
            store.save(&offers).unwrap();
        }

        // The final file should always be valid JSON (no torn reads)
        let loaded = store.load();
        assert!(
            loaded.is_ok(),
            "file should be valid JSON after rapid writes"
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lockfile_path(&path));
    }

    #[test]
    fn concurrent_writers_serialize_without_lost_updates() {
        use std::sync::Arc;
        use std::thread;

        let path = scratch_path("concurrent-writers");
        let store = Arc::new(Store::at(&path));

        let num_threads = 8;
        let writes_per_thread = 50;
        let total_expected = num_threads * writes_per_thread;

        let mut handles = Vec::new();

        for t in 0..num_threads {
            let store_clone = Arc::clone(&store);
            let handle = thread::spawn(move || {
                for i in 0..writes_per_thread {
                    let offer_num = (t * writes_per_thread + i) as u64;
                    let mut agent_bytes = [0u8; 32];
                    agent_bytes[0] = t as u8;

                    let party = AgentId::from_bytes(agent_bytes);
                    let description = format!("concurrent offer {offer_num}");
                    let offer = Offer::new(
                        derive_offer_id(&party, &description, offer_num).unwrap(),
                        party,
                        description,
                        Msat::from_u64(offer_num),
                    );

                    store_clone
                        .modify::<_, _, StoreError>(|offers_vec| {
                            offers_vec.push(offer);
                            Ok(())
                        })
                        .unwrap();
                }
            });
            handles.push(handle);
        }

        for handle in handles {
            handle.join().unwrap();
        }

        let loaded = store.load().unwrap();
        assert_eq!(
            loaded.len(),
            total_expected,
            "100% of concurrent writes should survive (0% data loss under load)"
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lockfile_path(&path));
    }

    // Re-entered only by the parent test below. Per-child environment avoids global mutation.
    #[test]
    fn cross_process_store_worker() {
        let Some(path) = std::env::var_os("SATBRAID_TEST_STORE_WORKER_PATH") else {
            return;
        };
        let worker: u8 = std::env::var("SATBRAID_TEST_STORE_WORKER_ID")
            .unwrap()
            .parse()
            .unwrap();
        let store = Store::at(path);
        for sequence in 0..20_u8 {
            let id = worker
                .checked_mul(20)
                .unwrap()
                .checked_add(sequence)
                .unwrap();
            store
                .modify::<_, _, StoreError>(|offers| {
                    // Widen the stale-read window: without the transaction lock, workers overwrite
                    // each other's updates even though each individual rename remains atomic.
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    offers.push(sample_offer(id));
                    Ok(())
                })
                .unwrap();
        }
    }

    #[test]
    fn independent_processes_preserve_every_update() {
        struct Workers(Vec<std::process::Child>);
        impl Drop for Workers {
            fn drop(&mut self) {
                for child in &mut self.0 {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        let path = scratch_path("independent-processes");
        let mut workers = Workers(Vec::new());
        for id in 0..4_u8 {
            workers.0.push(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "store::tests::cross_process_store_worker",
                        "--nocapture",
                    ])
                    .env("SATBRAID_TEST_STORE_WORKER_PATH", &path)
                    .env("SATBRAID_TEST_STORE_WORKER_ID", id.to_string())
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .unwrap(),
            );
        }
        let started = std::time::Instant::now();
        for child in &mut workers.0 {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success(), "store worker failed: {status}");
                    break;
                }
                assert!(
                    started.elapsed() < std::time::Duration::from_secs(30),
                    "cross-process store workers exceeded deadline"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let mut actual = Store::at(&path).load().unwrap();
        actual.sort_by_key(|offer| offer.description().to_owned());
        let mut expected: Vec<_> = (0..80_u8).map(sample_offer).collect();
        expected.sort_by_key(|offer| offer.description().to_owned());
        assert_eq!(
            actual, expected,
            "every process's exact offers must survive"
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lockfile_path(&path));
    }
}
