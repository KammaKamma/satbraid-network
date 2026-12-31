//! Fuzzes `satbraid_market::load_snapshot_bytes` with arbitrary adversarial bytes.
//!
//! Asserts only that `load_snapshot_bytes` never panics or crashes regardless of input.
//! A clean error or empty result for malformed JSON is expected and correct.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = satbraid_market::load_snapshot_bytes(data);
});
