//! `OfferIndex`: discovery over published offers with optional snapshot persistence.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use satbraid_protocol::identity::AgentId;
use satbraid_protocol::money::Msat;
use satbraid_protocol::offer::{Offer, OfferId};
use thiserror::Error;

/// Maximum number of published offers retained in [`OfferIndex`].
///
/// Prevents unbounded memory growth and DoS attacks via offer flooding.
/// Matches repository conventions for index/discovery bounds (e.g. 10,000 entries).
///
/// Oldest-first (FIFO) eviction is used when capacity is reached because [`OfferIndex`] is
/// strictly a discovery index for claims with zero settlement authority (I-15,
/// `docs/ARCHITECTURE.md`). An evicted offer simply disappears from search/discovery results
/// without any contractual, financial, or state-machine consequence. Rejection would allow an
/// attacker to publish 10,000 dummy offers and permanently block all subsequent publishing by any
/// agent.
pub const MAX_OFFERS: usize = 10_000;

/// Why an externally supplied offer was refused by the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PublishError {
    /// The stated identifier is not the canonical hash of the offer body.
    #[error("offer id does not match its canonical body")]
    IdentifierMismatch,
    /// The offer body exceeded the canonical encoder's resource limits.
    #[error("offer body cannot be canonically encoded")]
    Encoding,
}

/// The outcome of publishing an offer in [`OfferIndex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    /// The offer was newly inserted without displacing any existing offer.
    Inserted,
    /// An existing offer with the same [`OfferId`] was updated/replaced.
    ///
    /// Because the id is the canonical hash of the body, a replacement is necessarily
    /// byte-identical to what it replaced: an id cannot be reused to smuggle in a different body.
    Replaced(Offer),
    /// The index was at capacity ([`MAX_OFFERS`]), so the oldest offer was evicted to make room.
    Evicted(Offer),
}

#[derive(Serialize, Deserialize)]
struct OfferRecord {
    id: String,
    offering_party: String,
    description: String,
    price_msat: u64,
}

fn bytes_to_hex(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hex_to_bytes(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        let start = i.checked_mul(2)?;
        let end = start.checked_add(2)?;
        let byte_str = s.get(start..end)?;
        *byte = u8::from_str_radix(byte_str, 16).ok()?;
    }
    Some(bytes)
}

/// Parses raw JSON snapshot bytes into an offer map and FIFO insertion-order queue, bounded by
/// [`MAX_OFFERS`].
///
/// A snapshot file is externally supplied data and is treated as adversarial: every record's
/// stated id must be the canonical hash of its own body, exactly as [`OfferIndex::publish`]
/// requires of a live publish. A single record failing that check discards the whole snapshot
/// rather than loading a partially attacker-chosen index.
///
/// Records are consumed in file order, which [`OfferIndex`] writes in FIFO publish order, so a
/// reloaded index evicts in the same order it would have without the restart.
///
/// Returns an empty map and queue if input is missing, corrupted, or malformed JSON. Never panics.
#[must_use]
pub fn load_snapshot_bytes(bytes: &[u8]) -> (BTreeMap<OfferId, Offer>, VecDeque<OfferId>) {
    let mut offers = BTreeMap::new();
    let mut order = VecDeque::new();

    let Ok(records) = serde_json::from_slice::<Vec<OfferRecord>>(bytes) else {
        return (offers, order);
    };

    for record in records {
        let Some(id_bytes) = hex_to_bytes(&record.id) else {
            return (BTreeMap::new(), VecDeque::new());
        };
        let Some(party_bytes) = hex_to_bytes(&record.offering_party) else {
            return (BTreeMap::new(), VecDeque::new());
        };
        let offer = Offer::new(
            OfferId::from_bytes(id_bytes),
            AgentId::from_bytes(party_bytes),
            record.description,
            Msat::from_u64(record.price_msat),
        );
        if offer.compute_id().ok() != Some(offer.id()) {
            return (BTreeMap::new(), VecDeque::new());
        }
        let id = offer.id();
        if let Some(pos) = order.iter().position(|x| x == &id) {
            order.remove(pos);
        } else if offers.len() >= MAX_OFFERS {
            if let Some(evicted_id) = order.pop_front() {
                offers.remove(&evicted_id);
            }
        }
        offers.insert(id, offer);
        order.push_back(id);
    }

    (offers, order)
}

fn load_snapshot(path: &Path) -> (BTreeMap<OfferId, Offer>, VecDeque<OfferId>) {
    let Ok(bytes) = std::fs::read(path) else {
        return (BTreeMap::new(), VecDeque::new());
    };
    load_snapshot_bytes(&bytes)
}

/// Writes the index to `path` in FIFO publish order.
///
/// The order matters: [`load_snapshot_bytes`] rebuilds the eviction queue from file order, so
/// writing in map (id-sorted) order instead would silently turn oldest-first eviction into
/// lowest-id-first eviction across a restart — an ordering a publisher can grind for.
fn save_snapshot(path: &Path, offers: &BTreeMap<OfferId, Offer>, order: &VecDeque<OfferId>) {
    let records: Vec<OfferRecord> = order
        .iter()
        .filter_map(|id| offers.get(id))
        .map(|offer| OfferRecord {
            id: bytes_to_hex(offer.id().as_bytes()),
            offering_party: bytes_to_hex(offer.offering_party().as_bytes()),
            description: offer.description().to_string(),
            price_msat: offer.price().to_u64(),
        })
        .collect();

    let Ok(json) = serde_json::to_string_pretty(&records) else {
        return;
    };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }

    let tmp_path = path.with_extension("tmp");
    if std::fs::write(&tmp_path, json).is_ok() {
        let _ = std::fs::rename(tmp_path, path);
    }
}

/// An index of published [`Offer`]s, optionally backed by file persistence.
///
/// Holds claims, not agreements — the same caution [`Offer`]'s own docs state. Publishing an
/// offer here asserts nothing about the offering party's capacity or honesty (I-10, I-11), and a
/// search or price-filter match asserts nothing about quality or trustworthiness: it means the
/// offer matched the query, nothing more.
///
/// Capacity is bounded to [`MAX_OFFERS`] to prevent unbounded memory growth.
///
/// Persistence is supported via single-JSON snapshot files when constructed with
/// [`OfferIndex::with_persistence`]. If constructed via [`OfferIndex::new`], the index remains
/// in-memory only. On construction with persistence, missing or corrupted snapshot files start
/// with an empty index without error or panic.
#[derive(Debug, Clone, Default)]
pub struct OfferIndex {
    offers: BTreeMap<OfferId, Offer>,
    order: VecDeque<OfferId>,
    persistence_path: Option<PathBuf>,
}

impl OfferIndex {
    /// An in-memory index with nothing published yet and no file persistence.
    #[must_use]
    pub fn new() -> Self {
        Self {
            offers: BTreeMap::new(),
            order: VecDeque::new(),
            persistence_path: None,
        }
    }

    /// Constructs an index backed by a snapshot file at `path`.
    ///
    /// If the file exists and contains a valid snapshot, existing offers are loaded into the
    /// index. If the file is missing, corrupted, or malformed, construction succeeds gracefully by
    /// starting with an empty index, preventing process panics or crash loops.
    ///
    /// The snapshot format is a single JSON file containing an array of offer objects serialized
    /// as hex identifiers and strings.
    #[must_use]
    pub fn with_persistence<P: AsRef<Path>>(path: P) -> Self {
        let path_buf = path.as_ref().to_path_buf();
        let (offers, order) = load_snapshot(&path_buf);
        Self {
            offers,
            order,
            persistence_path: Some(path_buf),
        }
    }

    /// Publishes `offer`, inserting it or replacing whatever was previously published under the
    /// same id.
    ///
    /// The stated id must be the canonical hash of the offer body. Changing any body field
    /// necessarily changes that hash, so a body cannot be smuggled in as an update under an old
    /// id.
    ///
    /// If the index is at capacity ([`MAX_OFFERS`]), inserting a new offer evicts the oldest
    /// published offer (FIFO) and returns [`PublishOutcome::Evicted`]. Eviction is chosen over
    /// rejection because the index carries no settlement authority (I-15): losing a discovery
    /// entry has no contractual consequence, whereas rejecting would let a flooder permanently
    /// block every other publisher.
    ///
    /// Republishing under an id already in the index refreshes its position in the eviction queue.
    /// This crate does not adjudicate whether the update is legitimate.
    ///
    /// If configured with a persistence path, the updated index state is immediately saved to
    /// disk.
    ///
    /// # Errors
    ///
    /// The stated id mismatches the canonical body, or the body cannot be canonically encoded.
    pub fn publish(&mut self, offer: Offer) -> Result<PublishOutcome, PublishError> {
        let computed = offer.compute_id().map_err(|_| PublishError::Encoding)?;
        if computed != offer.id() {
            return Err(PublishError::IdentifierMismatch);
        }

        let id = offer.id();
        let outcome = if let Some(old_offer) = self.offers.insert(id, offer) {
            self.order.retain(|x| x != &id);
            self.order.push_back(id);
            PublishOutcome::Replaced(old_offer)
        } else {
            self.order.push_back(id);
            if self.offers.len() > MAX_OFFERS {
                // The freshly published id sits at the back, so `pop_front` can never select it.
                match self.order.pop_front().and_then(|e| self.offers.remove(&e)) {
                    Some(evicted) => PublishOutcome::Evicted(evicted),
                    None => PublishOutcome::Inserted,
                }
            } else {
                PublishOutcome::Inserted
            }
        };

        if let Some(path) = &self.persistence_path {
            save_snapshot(path, &self.offers, &self.order);
        }

        Ok(outcome)
    }

    /// Removes the offer published under `id`, returning it if it was present.
    ///
    /// If configured with a persistence path, the updated index state is immediately saved to
    /// disk.
    pub fn withdraw(&mut self, id: OfferId) -> Option<Offer> {
        let removed = self.offers.remove(&id);
        if removed.is_some() {
            self.order.retain(|x| x != &id);
            if let Some(path) = &self.persistence_path {
                save_snapshot(path, &self.offers, &self.order);
            }
        }
        removed
    }

    /// The offer published under `id`, if any.
    #[must_use]
    pub fn get(&self, id: OfferId) -> Option<&Offer> {
        self.offers.get(&id)
    }

    /// Every currently published offer, in ascending id order.
    pub fn offers(&self) -> impl Iterator<Item = &Offer> {
        self.offers.values()
    }

    /// Offers whose description contains `needle`, case-insensitively.
    ///
    /// A match means the free-text description happened to contain the query — nothing about
    /// relevance ranking or the offering party's reliability. `description()` stays untyped per
    /// `crates/protocol`'s own docs, so this is substring matching, not a capability taxonomy.
    pub fn matching_description<'a>(&'a self, needle: &'a str) -> impl Iterator<Item = &'a Offer> {
        let needle_lower = needle.to_lowercase();
        self.offers
            .values()
            .filter(move |offer| offer.description().to_lowercase().contains(&needle_lower))
    }

    /// Offers priced at or below `max_price`.
    pub fn at_or_below(&self, max_price: Msat) -> impl Iterator<Item = &Offer> {
        self.offers
            .values()
            .filter(move |offer| offer.price() <= max_price)
    }
}
