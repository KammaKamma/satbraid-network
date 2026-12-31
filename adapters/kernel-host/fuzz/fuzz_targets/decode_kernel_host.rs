//! Fuzzes `satbraid_kernel_host` protocol decode entry points with arbitrary bytes.
//!
//! Enforces security invariant I-5 (all input is adversarial) for the kernel host Unix IPC protocol.
//! Throws raw adversarial byte slices directly into every client-facing decode entry point in
//! `satbraid_kernel_host::protocol`:
//!
//! 1. `Request::decode`
//! 2. `Response::decode`
//! 3. `decode_payment_binding`
//!
//! Asserts that:
//! - None of these decode functions ever panics or crashes on any input. Malformed input must
//!   always return a typed `HostProtocolError`, never panic.
//! - Frame size bounds at `MAX_REQUEST_BYTES` (128 KiB) and `MAX_REQUEST_BYTES + 1` are handled as
//!   typed results or explicit `HostProtocolError::TooLarge` rejections without panic or unbounded allocation.

#![no_main]

use libfuzzer_sys::fuzz_target;
use satbraid_kernel_host::protocol::{
    decode_payment_binding, HostProtocolError, Request, Response, MAX_REQUEST_BYTES,
};

fuzz_target!(|data: &[u8]| {
    // Feed raw adversarial bytes to all client-facing decode entry points.
    let _ = Request::decode(data);
    let _ = Response::decode(data);
    let _ = decode_payment_binding(data);

    // If input exceeds MAX_REQUEST_BYTES, confirm Request::decode returns HostProtocolError::TooLarge.
    if data.len() > MAX_REQUEST_BYTES {
        assert_eq!(
            Request::decode(data),
            Err(HostProtocolError::TooLarge),
            "frame exceeding MAX_REQUEST_BYTES must be rejected as HostProtocolError::TooLarge"
        );
    }

    // Fuzz boundary frames at exact MAX_REQUEST_BYTES (128 KiB) and MAX_REQUEST_BYTES + 1.
    let mut exact_frame = vec![0u8; MAX_REQUEST_BYTES];
    let copy_len = data.len().min(MAX_REQUEST_BYTES);
    exact_frame[..copy_len].copy_from_slice(&data[..copy_len]);

    // Exactly at 128 KiB limit: must return a typed Result, never panic.
    let _ = Request::decode(&exact_frame);

    // One byte beyond 128 KiB limit: must return HostProtocolError::TooLarge.
    let mut over_limit_frame = exact_frame;
    over_limit_frame.push(if let Some(&last) = data.last() { last } else { 0 });
    assert_eq!(
        Request::decode(&over_limit_frame),
        Err(HostProtocolError::TooLarge),
        "frame exceeding MAX_REQUEST_BYTES must be rejected as HostProtocolError::TooLarge"
    );
});
