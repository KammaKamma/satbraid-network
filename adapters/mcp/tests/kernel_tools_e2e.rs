//! Discovery → negotiation → formed contract, through the MCP surface alone (P1-6).
//!
//! Every step below is a real JSON-RPC `tools/call` against the real server, not a direct call
//! into a helper. What the test deliberately does **not** claim: no daemon is configured here, so
//! nothing is opened, nothing is paid, and the state-changing tools are asserted to *refuse*. The
//! daemon-side half of the same chain — opening a formed contract, delivering and accepting a
//! milestone against a live `satbraidd` — is covered by `adapters/kernel-host`'s
//! `tests/daemon_smoke.rs`, which has the binary to run.

use satbraid_mcp::server::McpServer;
use serde_json::{json, Value};

fn call(server: &McpServer, name: &str, arguments: Value) -> Value {
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    });
    let response = server
        .handle(&request)
        .expect("the server answered nothing");
    assert!(
        response.get("error").is_none(),
        "protocol error: {response}"
    );
    response["result"].clone()
}

fn text(result: &Value) -> String {
    result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn is_error(result: &Value) -> bool {
    result.get("isError").and_then(Value::as_bool) == Some(true)
}

#[test]
fn an_agent_discovers_an_offer_and_derives_the_contract_it_accepts() {
    let server = McpServer::new();
    let seller_hex = "01".repeat(32);
    let buyer_hex = "02".repeat(32);

    // 1. The seller publishes a capability claim.
    let published = call(
        &server,
        "publish_offer",
        json!({
            "offering_party_hex": seller_hex,
            "description": "renders a scene",
            "price_msat": 12_000,
        }),
    );
    assert!(!is_error(&published), "{}", text(&published));

    // 2. A buyer finds it by description.
    let found = call(&server, "search_offers", json!({ "query": "renders" }));
    let listing = text(&found);
    assert!(listing.contains("renders a scene"), "{listing}");

    // The published id is what the buyer must accept; pull it out of the publish result.
    let offer_id = listing
        .split_whitespace()
        .find(|token| token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()))
        .expect("no offer id in the listing")
        .to_owned();

    // 3. The buyer folds the negotiation into the contract it determines.
    let formed = call(
        &server,
        "form_contract",
        json!({
            "offer": {
                "id_hex": offer_id,
                "offering_party_hex": seller_hex,
                "description": "renders a scene",
                "price_msat": 12_000,
            },
            "accept": {
                "reference_kind": "offer",
                "reference_id_hex": offer_id,
                "accepting_party_hex": buyer_hex,
            },
            "open_as_hex": buyer_hex,
        }),
    );
    assert!(!is_error(&formed), "{}", text(&formed));
    let body = text(&formed);
    assert!(body.contains("contract_id_hex"));
    assert!(body.contains("opening_event_signing_digest_hex"));
    // The floor is reported to the agent, not just enforced underneath it.
    assert!(body.contains("\"permits_automatic_settlement\": false"));

    // 4. Nothing here can open or pay anything: with no daemon configured, every state-changing
    //    tool refuses and says so, rather than pretending locally.
    let opened = call(
        &server,
        "open_contract",
        json!({
            "offer": {
                "id_hex": offer_id,
                "offering_party_hex": seller_hex,
                "description": "renders a scene",
                "price_msat": 12_000,
            },
            "accept": {
                "reference_kind": "offer",
                "reference_id_hex": offer_id,
                "accepting_party_hex": buyer_hex,
            },
            "author_hex": buyer_hex,
            "signature_hex": "00".repeat(64),
        }),
    );
    assert!(is_error(&opened));
    assert!(text(&opened).contains("SATBRAID_KERNEL_SOCKET"));
}

#[test]
fn the_surface_refuses_a_negotiation_it_cannot_fold() {
    let server = McpServer::new();
    // An offer id that is not the id its body derives: the recompute-and-reject rule reaches all
    // the way out to the agent-facing tool.
    let formed = call(
        &server,
        "form_contract",
        json!({
            "offer": {
                "id_hex": "ff".repeat(32),
                "offering_party_hex": "01".repeat(32),
                "description": "renders a scene",
                "price_msat": 12_000,
            },
            "accept": {
                "reference_kind": "offer",
                "reference_id_hex": "ff".repeat(32),
                "accepting_party_hex": "02".repeat(32),
            }
        }),
    );
    assert!(is_error(&formed));
}
