//! Fuzzes `satbraid_nostr::event::SignedEvent::from_json` with arbitrary adversarial byte slices.
//!
//! Enforces security invariant I-5 (all input from relays is adversarial untrusted data).
//! Feeds raw adversarial byte slices (converted to JSON values via `from_slice` as well as `from_str`
//! on lossy UTF-8 conversion) into `SignedEvent::from_json`.
//!
//! Asserts that `SignedEvent::from_json` never panics on any input. Malformed or invalid events
//! must return a typed `EventError`, never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use satbraid_nostr::event::SignedEvent;

fuzz_target!(|data: &[u8]| {
    // 1. Direct JSON parsing if data is valid JSON bytes
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        if let Ok(event) = SignedEvent::from_json(&value) {
            let _ = event.verify();
            let _ = event.to_json();
            let _ = event.id();
            let _ = event.author();
        }
    }

    // 2. Lossy UTF-8 conversion -> serde_json parsing
    let lossy_str = String::from_utf8_lossy(data);
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&lossy_str) {
        if let Ok(event) = SignedEvent::from_json(&value) {
            let _ = event.verify();
            let _ = event.to_json();
        }
    }
});
