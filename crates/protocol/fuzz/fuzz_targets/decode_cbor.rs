//! Fuzzes `satbraid_protocol::encoding::decode` with arbitrary bytes.
//!
//! Closes `CLAUDE.md` § Development gate's "canonical encoder (round-trip, canonicity)" fuzzing
//! requirement, alongside the property tests already in `crates/protocol/src/encoding/
//! proptests.rs`. Property tests generate well-formed `Value`s and check round-trip properties;
//! this instead throws raw adversarial bytes at the decoder directly — the actual threat model
//! (I-5: all input is adversarial) — and checks two things a malicious or buggy decoder could get
//! wrong that a well-formed-input property test would never exercise:
//!
//! 1. `decode` must never panic on any byte sequence, well-formed or not — every failure mode is
//!    a typed `DecodeError`, never a crash.
//! 2. If `decode` succeeds, canonicity must hold: `encode(decode(bytes)) == bytes`. A decoder
//!    that accepted some non-canonical input would satisfy every property test that only checks
//!    round-tripping *from* a `Value`, but would fail this the moment fuzzing finds the input.

#![no_main]

use libfuzzer_sys::fuzz_target;
use satbraid_protocol::encoding::{decode, encode};

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = decode(data) {
        let re_encoded = encode(&value).expect("a successfully decoded Value must re-encode");
        assert_eq!(
            re_encoded, data,
            "canonicity violated: decode(bytes) succeeded but encode(decode(bytes)) != bytes"
        );
    }
});
