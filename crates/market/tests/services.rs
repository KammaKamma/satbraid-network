use satbraid_market::service::{ServiceProfile, MAX_PROFILE_BYTES};
use satbraid_market::OfferIndex;
use satbraid_protocol::{AgentId, Msat};
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("../../../integrations/ii-agent/examples/service.json");

#[test]
fn fixture_roundtrips_through_existing_offer_and_index() {
    let profile = ServiceProfile::from_description(FIXTURE).unwrap();
    let description = profile.to_description().unwrap();
    assert_eq!(
        ServiceProfile::from_description(&description).unwrap(),
        profile
    );
    assert_eq!(description, profile.to_description().unwrap());
    let offer = profile
        .offer(AgentId::from_bytes([1; 32]), Msat::from_u64(1500))
        .unwrap();
    assert_eq!(offer.compute_id().unwrap(), offer.id());
    let mut index = OfferIndex::new();
    index.publish(offer.clone()).unwrap();
    assert_eq!(index.get(offer.id()), Some(&offer));
}

#[test]
fn changed_price_party_model_dataset_policy_or_predicate_changes_offer_id() {
    let original = ServiceProfile::from_description(FIXTURE).unwrap();
    let party = AgentId::from_bytes([1; 32]);
    let price = Msat::from_u64(1500);
    let id = original.offer(party, price).unwrap().id();
    assert_ne!(
        id,
        original
            .offer(AgentId::from_bytes([2; 32]), price)
            .unwrap()
            .id()
    );
    assert_ne!(
        id,
        original.offer(party, Msat::from_u64(1501)).unwrap().id()
    );
    for (pointer, value) in [
        ("/title", json!("Other job")),
        ("/lot/quantity", json!(2)),
        ("/lot/scope", json!("Other scope")),
        ("/datasets/0/sha256", json!("00".repeat(32))),
        ("/datasets/0/version", json!("2")),
        ("/datasets/0/license", json!("Apache-2.0")),
        ("/data_handling/training_allowed", json!(true)),
        ("/data_handling/retention_seconds", json!(100)),
        ("/delivery_seconds", json!(120)),
        ("/delivery/sha256", json!("22".repeat(32))),
        (
            "/model",
            json!({"name":"model", "version":"1", "sha256":"33".repeat(32), "license":"Apache-2.0"}),
        ),
    ] {
        let mut changed: Value = serde_json::from_str(FIXTURE).unwrap();
        *changed.pointer_mut(pointer).unwrap() = value;
        let changed = ServiceProfile::from_description(&changed.to_string()).unwrap();
        assert_ne!(id, changed.offer(party, price).unwrap().id(), "{pointer}");
    }
}

#[test]
fn malformed_profiles_cannot_be_advertised_as_structured_services() {
    for (pointer, value) in [
        ("/schema", json!("satbraid/service/v2")),
        ("/title", json!("")),
        ("/title", json!("hostile\ncontrol")),
        ("/lot/quantity", json!(0)),
        ("/lot/quantity", json!(-1)),
        ("/lot/quantity", json!(1.5)),
        ("/lot/unit", json!("unbounded")),
        ("/kind", json!("inference")), // no pinned model
        ("/delivery_seconds", json!(0)),
        ("/delivery/sha256", json!("AA".repeat(32))),
        ("/delivery/sha256", json!("a".repeat(63))),
        ("/delivery/kind", json!("objective_truth")),
        ("/datasets/0/license", json!("x".repeat(1025))),
    ] {
        let mut changed: Value = serde_json::from_str(FIXTURE).unwrap();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(
            ServiceProfile::from_description(&changed.to_string()).is_err(),
            "{pointer}"
        );
    }
    let mut value: Value = serde_json::from_str(FIXTURE).unwrap();
    value["payment_authorized"] = json!(true);
    assert!(ServiceProfile::from_description(&value.to_string()).is_err());
    assert!(ServiceProfile::from_description(&" ".repeat(MAX_PROFILE_BYTES + 1)).is_err());
    let duplicate = FIXTURE.replacen(
        "\"schema\":",
        "\"schema\":\"satbraid/service/v1\",\"schema\":",
        1,
    );
    assert!(ServiceProfile::from_description(&duplicate).is_err());
}

#[test]
fn bounded_datasets_and_explicit_subjective_or_reproducible_conditions() {
    let mut value: Value = serde_json::from_str(FIXTURE).unwrap();
    let reference = value["datasets"][0].clone();
    value["datasets"] = json!(vec![reference.clone(); 2]);
    assert!(ServiceProfile::from_description(&value.to_string()).is_err());
    value["datasets"] = json!([]);
    value["kind"] = json!("inference");
    value["model"] = reference.clone();
    value["delivery"] = json!({"kind":"human_review", "criteria":"Usefulness assessed by owner"});
    assert!(ServiceProfile::from_description(&value.to_string()).is_ok());
    value["delivery"] =
        json!({"kind":"reproducible_check", "verifier":reference, "environment":reference});
    assert!(ServiceProfile::from_description(&value.to_string()).is_ok());
    value["delivery"]["environment"]["sha256"] = json!("latest");
    assert!(ServiceProfile::from_description(&value.to_string()).is_err());
}
