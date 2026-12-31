//! The funding-goal surface, driven the way an agent drives it: through `tools/call`.
//!
//! What these check is not "the JSON came back" but the two properties that make a goal usable at
//! all — the criterion digest this server hands out is the one a funder re-derives from the text,
//! and publishing a goal here moves, promises and reserves nothing.

use satbraid_mcp::{McpServer, Store};
use serde_json::{json, Value};

fn goal(target: u64) -> Value {
    json!({
        "schema": "satbraid/funding-goal/v1",
        "author_hex": "aa".repeat(32),
        "title": "Fuzz the canonical encoder for a week",
        "statement": "Run the protocol fuzz targets on dedicated hardware and publish the corpus.",
        "acceptance": "A public corpus, the crash triage, and a reproducible run script.",
        "target_msat": target,
        "expires_at": 1_800_000_000_u64,
    })
}

fn temp_store(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "satbraid-goal-test-{}-{tag}.json",
        std::process::id()
    ));
    for suffix in ["", ".goals", ".lock", ".goals.tmp"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

fn call(server: &McpServer, name: &str, arguments: Value) -> Value {
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    });
    server.handle(&request).expect("a call must get a response")["result"].clone()
}

#[test]
fn a_goal_is_published_discovered_and_survives_a_restart() {
    let path = temp_store("restart");

    let criterion = {
        let server = McpServer::with_store(Store::at(&path)).unwrap();
        let published = call(
            &server,
            "publish_funding_goal",
            json!({"goal": goal(2_000_000)}),
        );
        assert_eq!(published["isError"], json!(false));
        let content = &published["structuredContent"];
        assert_eq!(content["already_published"], json!(false));
        assert_eq!(content["persisted"], json!(true));

        // Republishing the identical document changes nothing and says so.
        let again = call(
            &server,
            "publish_funding_goal",
            json!({"goal": goal(2_000_000)}),
        );
        assert_eq!(again["structuredContent"]["already_published"], json!(true));
        assert_eq!(
            again["structuredContent"]["criterion_hex"],
            content["criterion_hex"]
        );

        // A goal with one byte changed is a different goal, not an edit of this one.
        let edited = call(
            &server,
            "publish_funding_goal",
            json!({"goal": goal(1_999_999)}),
        );
        assert_ne!(
            edited["structuredContent"]["criterion_hex"],
            content["criterion_hex"]
        );
        content["criterion_hex"].clone()
    };

    // A new process against the same store: goals are on disk, not in one server's memory.
    let server = McpServer::with_store(Store::at(&path)).unwrap();
    let found = call(&server, "search_funding_goals", json!({"query": "fuzz"}));
    let goals = found["structuredContent"]["goals"].as_array().unwrap();
    assert_eq!(goals.len(), 2);
    assert!(goals.iter().any(|goal| goal["criterion_hex"] == criterion));

    // The digest this server reports is the one the market crate derives from the same document.
    let parsed =
        satbraid_market::goal::FundingGoal::from_description(&goal(2_000_000).to_string()).unwrap();
    let expected: String = parsed
        .criterion()
        .unwrap()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(criterion, json!(expected));
}

#[test]
fn an_expired_goal_is_labelled_rather_than_hidden() {
    let server = McpServer::with_store(Store::at(temp_store("expiry"))).unwrap();
    call(
        &server,
        "publish_funding_goal",
        json!({"goal": goal(2_000_000)}),
    );

    let after = call(
        &server,
        "search_funding_goals",
        json!({"now_unix_seconds": 1_900_000_000_u64}),
    );
    let goals = after["structuredContent"]["goals"].as_array().unwrap();
    assert_eq!(goals.len(), 1, "an expired goal must not disappear");
    assert_eq!(goals[0]["expired"], json!(true));

    let before = call(
        &server,
        "search_funding_goals",
        json!({"now_unix_seconds": 1_700_000_000_u64}),
    );
    assert_eq!(
        before["structuredContent"]["goals"][0]["expired"],
        json!(false)
    );
}

#[test]
fn a_goal_nobody_could_act_on_is_refused() {
    let server = McpServer::new();
    for (case, mutate) in [
        ("zero target", json!({"target_msat": 0})),
        ("no expiry", json!({"expires_at": 0})),
        (
            "wrong schema",
            json!({"schema": "satbraid/funding-goal/v2"}),
        ),
        ("empty acceptance", json!({"acceptance": "   "})),
        ("bad author", json!({"author_hex": "nope"})),
    ] {
        let mut document = goal(2_000_000);
        for (key, value) in mutate.as_object().unwrap() {
            document[key] = value.clone();
        }
        let response = call(&server, "publish_funding_goal", json!({"goal": document}));
        assert_eq!(response["isError"], json!(true), "{case} was accepted");
    }

    // An unknown field is refused rather than dropped: a reader that validated the document
    // without it validated a different document.
    let mut smuggled = goal(2_000_000);
    smuggled["settles_automatically"] = json!(true);
    assert_eq!(
        call(&server, "publish_funding_goal", json!({"goal": smuggled}))["isError"],
        json!(true)
    );
}

#[test]
fn publishing_a_goal_never_produces_anything_settlement_shaped() {
    let server = McpServer::new();
    let published = call(
        &server,
        "publish_funding_goal",
        json!({"goal": goal(2_000_000)}),
    );
    let found = call(&server, "search_funding_goals", json!({}));
    for response in [published, found] {
        let rendered = response.to_string().to_lowercase();
        for marker in [
            "preimage",
            "payment_hash",
            "bolt11",
            "authorization",
            "permit",
            "reservation",
            "escrow",
            "settled",
        ] {
            assert!(
                !rendered.contains(marker),
                "a funding-goal response contained {marker:?}"
            );
        }
    }
}
