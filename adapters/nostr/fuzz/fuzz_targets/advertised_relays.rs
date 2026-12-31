//! Fuzzes `satbraid_nostr::nip65::advertised_relays` with arbitrary adversarial tag inputs.
//!
//! Enforces security invariant I-5 (all input from relays is adversarial untrusted data).
//! Feeds arbitrary adversarial tag structures (arbitrary tag array lengths, arbitrary string content,
//! missing elements, non-string JSON types converted to strings, and malformed relay URLs)
//! into `advertised_relays`.
//!
//! Asserts that `advertised_relays` never panics on any input.

#![no_main]

use libfuzzer_sys::fuzz_target;
use satbraid_nostr::event::{SignedEvent, UnsignedEvent};
use satbraid_nostr::keys::TransportKey;
use satbraid_nostr::nip65::{advertised_relays, KIND_RELAY_LIST};
use std::sync::OnceLock;

static KEY: OnceLock<TransportKey> = OnceLock::new();

fn get_key() -> &'static TransportKey {
    KEY.get_or_init(|| {
        TransportKey::from_hex("0000000000000000000000000000000000000000000000000000000000000001")
            .expect("valid test key")
    })
}

fuzz_target!(|data: &[u8]| {
    let key = get_key();

    // 1. Construct tags from arbitrary JSON values (testing wrong JSON types, nulls, numbers, etc.)
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let mut tags = Vec::new();
        if let Some(arr) = value.as_array() {
            for item in arr {
                if let Some(sub_arr) = item.as_array() {
                    let sub_tags: Vec<String> = sub_arr
                        .iter()
                        .map(|v| match v {
                            serde_json::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        })
                        .collect();
                    tags.push(sub_tags);
                } else if let Some(obj) = item.as_object() {
                    let sub_tags: Vec<String> = obj.keys().cloned().collect();
                    tags.push(sub_tags);
                } else {
                    tags.push(vec![item.to_string()]);
                }
            }
        } else if let Some(obj) = value.as_object() {
            for (k, v) in obj {
                tags.push(vec![k.clone(), v.to_string()]);
            }
        }
        let unsigned = UnsignedEvent {
            pubkey: *key.public_key(),
            created_at: 1_700_000_000,
            kind: KIND_RELAY_LIST,
            tags,
            content: String::new(),
        };
        if let Ok(signed) = unsigned.sign(key) {
            let _ = advertised_relays(&signed);
        }

        // Also test parsing full JSON into SignedEvent if valid, then calling advertised_relays
        if let Ok(signed) = SignedEvent::from_json(&value) {
            let _ = advertised_relays(&signed);
        }
    }

    // 2. Construct tags directly from raw byte splitting / lossy UTF-8
    let lossy_str = String::from_utf8_lossy(data);
    let mut tags = Vec::new();
    for line in lossy_str.lines() {
        let items: Vec<String> = line.split([',', '\t', ' ']).map(str::to_owned).collect();
        tags.push(items);
    }

    // Vary kind to test non-10002 events as well
    let kind = if data.first().copied().unwrap_or(0) % 2 == 0 {
        KIND_RELAY_LIST
    } else {
        (data.get(1).copied().unwrap_or(0) as u32) + 1
    };

    let unsigned = UnsignedEvent {
        pubkey: *key.public_key(),
        created_at: 1_700_000_000,
        kind,
        tags,
        content: String::new(),
    };
    if let Ok(signed) = unsigned.sign(key) {
        let _ = advertised_relays(&signed);
    }
});
