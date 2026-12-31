//! Live Ark signet smoke test. Never runs by default: it needs a reachable signet Ark server, a
//! signet esplora endpoint and a throwaway signet mnemonic, all supplied by the operator through
//! the environment. Nothing here defaults to, or names, any hosted service (ADR-0034), and no
//! secret is ever written to the repository.
//!
//! ```text
//! SATBRAID_ARK_MNEMONIC   throwaway SIGNET BIP-39 mnemonic (never a mainnet seed)
//! SATBRAID_ARK_SERVER     Ark server URL (signet)
//! SATBRAID_ARK_ESPLORA    esplora URL (signet)
//! SATBRAID_ARK_DATADIR    empty, private directory for wallet state
//! cargo test --test ark_signet_live -- --ignored
//! ```
//!
//! Scope is deliberately narrow: connect, then a non-spending lookup of a hash no one paid. A
//! full pay-and-settle run through the kernel needs a funded signet vTXO balance and a payable
//! signet invoice and belongs beside `adapters/kernel-host/tests/approved_breez_regtest.rs`.

#![allow(clippy::unwrap_used)]

use satbraid_ark::ArkExecutor;
use satbraid_lightning::InvoiceExecutor;
use satbraid_payments::InvoiceLookup;

#[test]
#[ignore = "requires a signet Ark server, esplora and a throwaway mnemonic via SATBRAID_ARK_* variables"]
fn connects_on_signet_and_reports_an_unpaid_hash_as_not_found() {
    let executor = ArkExecutor::connect(
        &std::env::var("SATBRAID_ARK_MNEMONIC").unwrap(),
        std::env::var("SATBRAID_ARK_SERVER").unwrap(),
        std::env::var("SATBRAID_ARK_ESPLORA").unwrap(),
        std::env::var("SATBRAID_ARK_DATADIR").unwrap().into(),
    )
    .unwrap();

    assert!(executor.now().unwrap() > 0);
    assert!(matches!(
        executor.lookup([0xa5; 32]).unwrap(),
        InvoiceLookup::NotFound
    ));
}
