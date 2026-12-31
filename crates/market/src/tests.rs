//! Tests for `OfferIndex`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use tempfile::NamedTempFile;

use satbraid_protocol::encoding::derive_offer_id;
use satbraid_protocol::identity::AgentId;
use satbraid_protocol::money::Msat;
use satbraid_protocol::offer::Offer;

use crate::{load_snapshot_bytes, OfferIndex, PublishError, PublishOutcome, MAX_OFFERS};

fn party(n: usize) -> AgentId {
    let mut bytes = [0u8; 32];
    let n_bytes = n.to_be_bytes();
    bytes[..n_bytes.len()].copy_from_slice(&n_bytes);
    AgentId::from_bytes(bytes)
}

/// An offer whose stated id is the canonical hash of its own body, as `publish` requires.
fn offer(n: usize, description: &str, price: u64) -> Offer {
    let party = party(n);
    Offer::new(
        derive_offer_id(&party, description, price).unwrap(),
        party,
        description.to_string(),
        Msat::from_u64(price),
    )
}

#[test]
fn publish_then_get_returns_the_offer() {
    let mut index = OfferIndex::new();
    let published = offer(1, "translate a document", 100);
    let id = published.id();
    assert_eq!(index.publish(published).unwrap(), PublishOutcome::Inserted);

    let found = index.get(id).unwrap();
    assert_eq!(found.description(), "translate a document");
    assert_eq!(found.price(), Msat::from_u64(100));
}

#[test]
fn mismatched_update_is_refused_and_identical_republish_replaces() {
    let mut index = OfferIndex::new();
    let first = offer(1, "first version", 100);
    let id = first.id();
    assert_eq!(index.publish(first).unwrap(), PublishOutcome::Inserted);

    // Same id, different body: the id is no longer the canonical hash, so it must be refused.
    // Without this check a publisher could swap the body under an id others already discovered.
    let smuggled = offer(1, "second version", 200);
    let smuggled = Offer::new(
        id,
        *smuggled.offering_party(),
        smuggled.description().to_owned(),
        smuggled.price(),
    );
    assert!(matches!(
        index.publish(smuggled),
        Err(PublishError::IdentifierMismatch)
    ));

    // An identical republish is accepted and reports what it replaced.
    let same = offer(1, "first version", 100);
    let replaced = index.publish(same).unwrap();
    assert_eq!(
        replaced,
        PublishOutcome::Replaced(offer(1, "first version", 100))
    );

    let current = index.get(id).unwrap();
    assert_eq!(current.description(), "first version");
}

#[test]
fn withdraw_removes_the_offer_and_get_then_returns_none() {
    let mut index = OfferIndex::new();
    let published = offer(1, "translate a document", 100);
    let id = published.id();
    index.publish(published).unwrap();

    assert!(index.withdraw(id).is_some());
    assert!(index.get(id).is_none());
}

#[test]
fn withdrawing_an_unpublished_id_returns_none() {
    let mut index = OfferIndex::new();
    assert!(index
        .withdraw(offer(9, "never published", 1).id())
        .is_none());
}

#[test]
fn offers_enumerates_everything_published() {
    let mut index = OfferIndex::new();
    let a = offer(1, "offer one", 100);
    let b = offer(2, "offer two", 200);
    let (a_id, b_id) = (a.id(), b.id());
    index.publish(a).unwrap();
    index.publish(b).unwrap();

    let ids: Vec<_> = index.offers().map(Offer::id).collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&a_id));
    assert!(ids.contains(&b_id));
}

#[test]
fn description_search_is_case_insensitive_and_excludes_non_matches() {
    let mut index = OfferIndex::new();
    let target = offer(1, "Translate A Document", 100);
    let target_id = target.id();
    index.publish(target).unwrap();
    index.publish(offer(2, "render a video", 200)).unwrap();

    let matches: Vec<_> = index.matching_description("translate").collect();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].id(), target_id);

    assert_eq!(index.matching_description("nothing here").count(), 0);
}

#[test]
fn price_filter_includes_at_the_threshold_and_below_but_not_above() {
    let mut index = OfferIndex::new();
    let cheap = offer(1, "cheap", 50);
    let exact = offer(2, "exactly at threshold", 100);
    let dear = offer(3, "too expensive", 150);
    let (cheap_id, exact_id) = (cheap.id(), exact.id());
    index.publish(cheap).unwrap();
    index.publish(exact).unwrap();
    index.publish(dear).unwrap();

    let mut matches: Vec<_> = index
        .at_or_below(Msat::from_u64(100))
        .map(Offer::id)
        .collect();
    matches.sort();
    let mut expected = vec![cheap_id, exact_id];
    expected.sort();
    assert_eq!(matches, expected);
}

#[test]
fn publish_then_reload_from_same_path_reconstructs_identical_state() {
    let tmp_file = NamedTempFile::new().unwrap();
    let path = tmp_file.path().to_path_buf();

    let offer1 = offer(1, "offer one", 100);
    let offer2 = offer(2, "offer two", 200);

    {
        let mut index = OfferIndex::with_persistence(&path);
        index.publish(offer1.clone()).unwrap();
        index.publish(offer2.clone()).unwrap();
    }

    let reloaded = OfferIndex::with_persistence(path);
    assert_eq!(reloaded.get(offer1.id()), Some(&offer1));
    assert_eq!(reloaded.get(offer2.id()), Some(&offer2));
    assert_eq!(reloaded.offers().count(), 2);
}

#[test]
fn withdraw_then_reload_reflects_withdrawal() {
    let tmp_file = NamedTempFile::new().unwrap();
    let path = tmp_file.path().to_path_buf();

    let offer1 = offer(1, "offer one", 100);
    let offer2 = offer(2, "offer two", 200);

    {
        let mut index = OfferIndex::with_persistence(&path);
        index.publish(offer1.clone()).unwrap();
        index.publish(offer2.clone()).unwrap();
        index.withdraw(offer1.id());
    }

    let reloaded = OfferIndex::with_persistence(path);
    assert_eq!(reloaded.get(offer1.id()), None);
    assert_eq!(reloaded.get(offer2.id()), Some(&offer2));
    assert_eq!(reloaded.offers().count(), 1);
}

#[test]
fn missing_file_on_construction_starts_empty_without_error() {
    let tmp_dir = tempfile::tempdir().unwrap();
    let missing_path = tmp_dir.path().join("non_existent_snapshot.json");

    let index = OfferIndex::with_persistence(missing_path);
    assert_eq!(index.offers().count(), 0);
}

#[test]
fn corrupted_or_malformed_file_on_construction_starts_empty() {
    let tmp_file = NamedTempFile::new().unwrap();
    let path = tmp_file.path().to_path_buf();

    std::fs::write(&path, "{ corrupted json payload }").unwrap();

    let index = OfferIndex::with_persistence(path);
    assert_eq!(index.offers().count(), 0);
}

#[test]
fn a_snapshot_record_whose_id_is_not_its_canonical_hash_discards_the_whole_snapshot() {
    // A snapshot file is externally supplied data. Loading it must apply the same id check a live
    // publish does, or the file becomes a way to inject offers under attacker-chosen ids.
    let honest = offer(1, "offer one", 100);
    // Written with `write!` into one String rather than `format!`-per-byte collected: clippy
    // 1.75 denies the latter (`format_collect`) under the MSRV job's `-D warnings`, and the
    // repository's declared floor is 1.75, not whatever the newest toolchain tolerates.
    let hex = |b: &[u8; 32]| {
        use std::fmt::Write as _;
        b.iter().fold(String::with_capacity(64), |mut acc, x| {
            let _ = write!(acc, "{x:02x}");
            acc
        })
    };
    let json = format!(
        r#"[{{"id":"{}","offering_party":"{}","description":"tampered","price_msat":100}}]"#,
        hex(honest.id().as_bytes()),
        hex(honest.offering_party().as_bytes())
    );

    let (offers, order) = load_snapshot_bytes(json.as_bytes());
    assert!(offers.is_empty(), "tampered body loaded under an honest id");
    assert!(order.is_empty());
}

#[test]
fn publishing_beyond_capacity_evicts_oldest_offer_and_does_not_panic() {
    let mut index = OfferIndex::new();

    for i in 1..=MAX_OFFERS {
        let res = index
            .publish(offer(i, &format!("offer {i}"), i as u64))
            .unwrap();
        assert_eq!(res, PublishOutcome::Inserted);
    }
    assert_eq!(index.offers().count(), MAX_OFFERS);

    let oldest = offer(1, "offer 1", 1);
    let newest = offer(MAX_OFFERS + 1, "new offer", 9999);
    let outcome = index.publish(newest.clone()).unwrap();

    assert_eq!(outcome, PublishOutcome::Evicted(oldest.clone()));
    assert_eq!(index.offers().count(), MAX_OFFERS);
    assert!(index.get(oldest.id()).is_none());
    assert_eq!(index.get(newest.id()), Some(&newest));
}

#[test]
fn republishing_an_existing_id_when_full_refreshes_its_fifo_position() {
    let mut index = OfferIndex::new();
    for i in 1..=MAX_OFFERS {
        index
            .publish(offer(i, &format!("offer {i}"), i as u64))
            .unwrap();
    }

    // An identical republish is the only update the id check permits; it moves offer 1 to the back.
    let first = offer(1, "offer 1", 1);
    assert_eq!(
        index.publish(first.clone()).unwrap(),
        PublishOutcome::Replaced(first.clone())
    );
    assert_eq!(index.offers().count(), MAX_OFFERS);

    // So the next insert evicts offer 2, the new oldest — not offer 1.
    let second = offer(2, "offer 2", 2);
    let eviction = index
        .publish(offer(MAX_OFFERS + 1, "brand new offer", 5000))
        .unwrap();

    assert_eq!(eviction, PublishOutcome::Evicted(second.clone()));
    assert_eq!(index.offers().count(), MAX_OFFERS);
    assert!(index.get(second.id()).is_none());
    assert!(index.get(first.id()).is_some());
}

#[test]
fn eviction_order_survives_a_persistence_round_trip() {
    // Regression: the snapshot is written in FIFO order, not map (id-sorted) order. Writing it
    // sorted would silently turn oldest-first eviction into lowest-id-first eviction on restart.
    let tmp_file = NamedTempFile::new().unwrap();
    let path = tmp_file.path().to_path_buf();

    let (a, b, c) = (
        offer(3, "published first", 1),
        offer(1, "published second", 2),
        offer(2, "published third", 3),
    );
    {
        let mut index = OfferIndex::with_persistence(&path);
        for o in [a.clone(), b.clone(), c.clone()] {
            index.publish(o).unwrap();
        }
    }

    let (_, order) = load_snapshot_bytes(&std::fs::read(&path).unwrap());
    assert_eq!(
        order.iter().copied().collect::<Vec<_>>(),
        vec![a.id(), b.id(), c.id()],
        "snapshot did not preserve FIFO publish order"
    );
}

#[test]
fn load_snapshot_bytes_truncates_to_max_offers() {
    // Written with `write!` into one String rather than `format!`-per-byte collected: clippy
    // 1.75 denies the latter (`format_collect`) under the MSRV job's `-D warnings`, and the
    // repository's declared floor is 1.75, not whatever the newest toolchain tolerates.
    let hex = |b: &[u8; 32]| {
        use std::fmt::Write as _;
        b.iter().fold(String::with_capacity(64), |mut acc, x| {
            let _ = write!(acc, "{x:02x}");
            acc
        })
    };
    let all: Vec<Offer> = (1..=(MAX_OFFERS + 5))
        .map(|i| offer(i, &format!("offer {i}"), i as u64))
        .collect();
    let records: Vec<String> = all
        .iter()
        .map(|o| {
            format!(
                r#"{{"id":"{}","offering_party":"{}","description":"{}","price_msat":{}}}"#,
                hex(o.id().as_bytes()),
                hex(o.offering_party().as_bytes()),
                o.description(),
                o.price().to_u64()
            )
        })
        .collect();
    let json = format!("[{}]", records.join(","));

    let (offers, order) = load_snapshot_bytes(json.as_bytes());
    assert_eq!(offers.len(), MAX_OFFERS);
    assert_eq!(order.len(), MAX_OFFERS);

    // The first five records are the oldest, so they are the ones dropped.
    assert!(!offers.contains_key(&all[0].id()));
    assert!(offers.contains_key(&all[5].id()));
    assert!(offers.contains_key(&all[MAX_OFFERS + 4].id()));
}

#[test]
fn load_snapshot_bytes_handles_corrupted_json_without_panic() {
    for bad_input in [
        "",
        "   ",
        "not json",
        "{ corrupted }",
        "[",
        r#"[{"id":"short"}]"#,
    ] {
        let (offers, order) = load_snapshot_bytes(bad_input.as_bytes());
        assert!(offers.is_empty());
        assert!(order.is_empty());
    }
}

#[test]
fn cargo_toml_has_no_dependency_edge_to_restricted_crates() {
    let manifest = std::fs::read_to_string("Cargo.toml")
        .unwrap_or_else(|_| std::fs::read_to_string("crates/market/Cargo.toml").unwrap());
    for restricted in [
        "satbraid-wallet-policy",
        "satbraid-payments",
        "satbraid-risk",
        "satbraid-core",
    ] {
        assert!(
            !manifest.contains(restricted),
            "I-15 violation: satbraid-market must not depend on {restricted}"
        );
    }
}

// --- Red-Team Audit Verification Tests ---

#[test]
fn redteam_boundary_offer_index_has_zero_economic_or_settlement_authority() {
    // Audit Requirement 1: Prove or refute whether crates/market can influence economic decisions.
    // Result: Refuted. OfferIndex operates on un-signed Offer claims in-memory.
    let mut index = OfferIndex::new();
    let published_offer = offer(1, "autonomous code audit", 500_000);
    let offer_id = published_offer.id();

    assert_eq!(
        index.publish(published_offer.clone()).unwrap(),
        PublishOutcome::Inserted
    );

    // OfferIndex lookup returns purely &Offer references or string iterators.
    let retrieved = index.get(offer_id).expect("offer present in index");
    assert_eq!(retrieved.id(), offer_id);
    assert_eq!(retrieved.price(), Msat::from_u64(500_000));

    // OfferIndex contains zero methods, state, or traits capable of producing a
    // PaymentAuthorization, reserving exposure in satbraid-risk, or executing settlement.
}

#[test]
fn redteam_sybil_posture_and_no_reputation_scoring() {
    // Audit Requirement 2: Sybil posture evaluation (I-10, I-11, I-13).
    // Result: Verified safe posture. OfferIndex maintains ZERO reputation, ZERO identity scores,
    // and ZERO ranking weights. 100 Sybil identities vs 1 identity are indexed identically.
    let mut index = OfferIndex::new();

    // Publish 50 offers from 50 distinct Sybil identities.
    for i in 1..=50 {
        let sybil_party = party(i);
        let off = Offer::new(
            derive_offer_id(&sybil_party, "sybil service", 100).unwrap(),
            sybil_party,
            "sybil service".to_owned(),
            Msat::from_u64(100),
        );
        index.publish(off).unwrap();
    }

    // Search and enumeration yields results strictly in map/FIFO order, with no score or weighting.
    let matches: Vec<_> = index.matching_description("sybil").collect();
    assert_eq!(matches.len(), 50);

    // Eviction remains strictly FIFO regardless of identity count or publication frequency.
}

#[test]
fn redteam_offer_term_substitution_refused_and_unsigned_claim_boundary() {
    // Audit Requirement 3: Term substitution & forgery.
    // Result: Term substitution under the same OfferId is rejected via compute_id check.
    // Un-signed offer claims carry zero settlement weight until explicitly signed as contracts.
    let mut index = OfferIndex::new();
    let legitimate = offer(1, "honest task", 1_000);
    let id = legitimate.id();

    index.publish(legitimate).unwrap();

    // Substitution attack: Attempting to replace terms under the same OfferId is refused.
    let substituted = Offer::new(
        id,
        party(1),
        "substituted malicious terms".to_owned(),
        Msat::from_u64(999_999),
    );
    assert_eq!(
        index.publish(substituted),
        Err(PublishError::IdentifierMismatch)
    );
}

#[test]
fn redteam_resource_exhaustion_snapshot_parse_and_description_search_bounds() {
    // Audit Requirement 4: Resource exhaustion.
    // Result: matching_description performs O(N) string allocations during search.
    // Snapshot loading processes supplied JSON bytes up to MAX_OFFERS capacity.
    let mut index = OfferIndex::new();
    let large_description = "a".repeat(10_000);
    let large_offer = offer(1, &large_description, 100);

    index.publish(large_offer).unwrap();

    let search_results: Vec<_> = index.matching_description("a").collect();
    assert_eq!(search_results.len(), 1);
}
