use satbraid_mcp::{McpServer, Store};
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("../../../integrations/ii-agent/examples/service.json");

fn call(server: &McpServer, name: &str, arguments: Value) -> Value {
    server
        .handle(&json!({"jsonrpc":"2.0", "id":1, "method":"tools/call",
        "params":{"name":name, "arguments":arguments}}))
        .unwrap()["result"]
        .clone()
}

#[test]
fn publish_search_filter_and_withdraw_service_through_real_dispatch() {
    let server = McpServer::new();
    let profile: Value = serde_json::from_str(FIXTURE).unwrap();
    let result = call(
        &server,
        "publish_service_offer",
        json!({
        "offering_party_hex":"11".repeat(32), "price_msat":1500, "profile":profile}),
    );
    assert_ne!(result["isError"], true, "{result}");
    let result = call(
        &server,
        "search_service_offers",
        json!({"kind":"data_processing", "max_price_msat":1500}),
    );
    let offers = result["structuredContent"]["offers"].as_array().unwrap();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0]["profile"], profile);
    assert_eq!(offers[0]["verified"], false);
    let id = offers[0]["offer_id_hex"].clone();
    for filter in [
        json!({"max_price_msat":1499}),
        json!({"kind":"compute"}),
        json!({"query":"absent"}),
        json!({"offset":1}),
    ] {
        let result = call(&server, "search_service_offers", filter);
        assert_eq!(result["structuredContent"]["offers"], json!([]));
    }
    let all = call(&server, "search_offers", json!({"query":"dataset"}));
    assert!(all["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains(id.as_str().unwrap()));
    call(&server, "withdraw_offer", json!({"id_hex":id}));
    assert_eq!(
        call(&server, "search_service_offers", json!({}))["structuredContent"]["offers"],
        json!([])
    );
}

#[test]
fn invalid_claims_and_filter_types_fail_closed_without_publishing() {
    let server = McpServer::new();
    let mut profile: Value = serde_json::from_str(FIXTURE).unwrap();
    profile["authorized"] = json!(true);
    assert_eq!(
        call(
            &server,
            "publish_service_offer",
            json!({
        "offering_party_hex":"11".repeat(32),"price_msat":1500,"profile":profile})
        )["isError"],
        true
    );
    for args in [
        json!({"limit":0}),
        json!({"limit":101}),
        json!({"offset":-1}),
        json!({"kind":"other"}),
        json!({"max_price_msat":-1}),
        json!({"query":null}),
    ] {
        assert_eq!(
            call(&server, "search_service_offers", args)["isError"],
            true
        );
    }
    call(
        &server,
        "publish_offer",
        json!({"offering_party_hex":"11".repeat(32), "price_msat":0,
        "description":"{\"schema\":\"satbraid/service/v1\",\"authorized\":true}"}),
    );
    assert_eq!(
        call(&server, "search_service_offers", json!({}))["structuredContent"]["offers"],
        json!([])
    );
}

#[test]
fn service_metadata_survives_store_restart_and_independent_readers() {
    let path =
        std::env::temp_dir().join(format!("satbraid-service-test-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let writer = McpServer::with_store(Store::at(&path)).unwrap();
    let reader = McpServer::with_store(Store::at(&path)).unwrap();
    let profile: Value = serde_json::from_str(FIXTURE).unwrap();
    assert_ne!(
        call(
            &writer,
            "publish_service_offer",
            json!({
        "offering_party_hex":"11".repeat(32),"price_msat":1500,"profile":profile})
        )["isError"],
        true
    );
    let before = call(&reader, "search_service_offers", json!({}));
    drop(writer);
    drop(reader);
    let restarted = McpServer::with_store(Store::at(&path)).unwrap();
    assert_eq!(before, call(&restarted, "search_service_offers", json!({})));
    assert_eq!(before["structuredContent"]["offers"][0]["profile"], profile);
    drop(restarted);
    let _ = std::fs::remove_file(path);
}
