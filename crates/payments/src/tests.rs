//! Tests for `MockPaymentRail`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use satbraid_protocol::{identity::AgentId, money::Msat};

use crate::{MockPaymentRail, PaymentError, PaymentRail, PaymentRequest, RailOutcome, HASH_LEN};

fn request(amount: u64) -> PaymentRequest {
    PaymentRequest::new(
        AgentId::from_bytes([7; 32]),
        Msat::from_u64(amount),
        [9; HASH_LEN],
    )
}

#[test]
fn default_behavior_is_success() {
    let rail = MockPaymentRail::new();
    let receipt = rail
        .pay(request(100))
        .expect("nothing scripted, must succeed");
    assert_eq!(receipt.amount_paid(), Msat::from_u64(100));
    assert_eq!(receipt.preimage(), request(100).payment_hash());
}

#[test]
fn each_payment_error_variant_can_be_scripted() {
    let variants = [
        PaymentError::RouteNotFound,
        PaymentError::InsufficientLiquidity,
        PaymentError::NodeUnreachable,
        PaymentError::Timeout,
    ];
    for error in variants {
        let rail = MockPaymentRail::new();
        rail.queue_outcome(RailOutcome::Failure(error));
        assert_eq!(rail.pay(request(100)), Err(error));
    }
}

#[test]
fn a_scripted_sequence_is_consumed_in_order() {
    let rail = MockPaymentRail::new();
    rail.queue_outcomes([
        RailOutcome::Failure(PaymentError::Timeout),
        RailOutcome::Failure(PaymentError::InsufficientLiquidity),
        RailOutcome::Success,
    ]);

    assert_eq!(rail.pay(request(1)), Err(PaymentError::Timeout));
    assert_eq!(
        rail.pay(request(2)),
        Err(PaymentError::InsufficientLiquidity)
    );
    assert!(rail.pay(request(3)).is_ok());
    // The script is now exhausted: subsequent calls fall back to success.
    assert!(rail.pay(request(4)).is_ok());
}

#[test]
fn queue_outcome_appends_to_the_end_of_an_existing_script() {
    let rail = MockPaymentRail::new();
    rail.queue_outcome(RailOutcome::Failure(PaymentError::RouteNotFound));
    rail.queue_outcome(RailOutcome::Success);

    assert_eq!(rail.pay(request(1)), Err(PaymentError::RouteNotFound));
    assert!(rail.pay(request(2)).is_ok());
}
