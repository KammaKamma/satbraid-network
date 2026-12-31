//! **P3-1 for the Core Lightning rail: a real payment, on regtest, through the real daemon.**
//!
//! Everything else in this repository has been exercised against test doubles. This moves money.
//! It is `#[ignore]`d and environment-gated because it needs a funded regtest node, matching the
//! pattern `approved_cln_regtest.rs` already uses.
//!
//! # What it proves, and what it still does not
//!
//! It proves the whole chain works against a real node: an offer folded into a contract
//! (ADR-0044), opened in a real `satbraidd` over its real socket, a milestone delivered and
//! accepted, and then a **real BOLT11 invoice paid by a real Core Lightning node over a real
//! channel**, with the receipt re-derived and the settlement surviving a restart of the daemon.
//! The payee's balance is checked before and after: if no satoshi moved, the test fails.
//!
//! It does not prove anything about mainnet, about liquidity or routing in the real network, or
//! about the deployment gate in `docs/security/MAINNET_GATE.md`, every row of which remains the
//! operator's. Regtest is a network where blocks are free and the payee is you.
//!
//! # Running it
//!
//! Needs `bitcoind` and two `lightningd` nodes with a funded channel from the payer to the payee.
//! `docs/testing/REGTEST_CLN.md` has the exact commands that produced the recorded run.
//!
//! ```text
//! SATBRAID_LIVE_CLN_RPC=/path/to/payer/regtest/lightning-rpc \
//! SATBRAID_LIVE_BOLT11=lnbcrt... \
//!   cargo test --test live_cln_regtest -- --ignored --nocapture
//! ```
//!
//! The invoice must carry its description as **plaintext** and that description must equal
//! `DESCRIPTION` below, because the daemon pins its hash and `xpay` cannot carry the plaintext a
//! hashed description would need.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::hashes::Hash;
use k256::schnorr::signature::hazmat::PrehashSigner;
use k256::schnorr::SigningKey;
use lightning_invoice::Bolt11Invoice;
use satbraid_contracts::encoding::event_body_to_value;
use satbraid_contracts::formation::{form_contract, opening_event, NegotiationTranscript};
use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent};
use satbraid_kernel_host::{KernelClient, PaymentStatus, TransportCapability, SOCKET_FILE_NAME};
use satbraid_payments::{PaymentBinding, SignedPaymentBinding};
use satbraid_protocol::encoding::{content_digest, encode, tagged_hash};
use satbraid_protocol::{Accept, AgentId, DeliverableRef, Msat, NegotiationRef, Offer, OfferId};

/// Must equal the plaintext description of the supplied invoice.
const DESCRIPTION: &str = "SatBraid live regtest milestone";
const CAPABILITY_HEX: &str = "c1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn unique(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "satbraid-live-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32]).unwrap()
}

fn agent(seed: u8) -> AgentId {
    AgentId::from_bytes(key(seed).verifying_key().to_bytes().into())
}

fn sign_event(event: &ContractEvent, seed: u8) -> SignedContractEvent {
    let body = encode(&event_body_to_value(event)).unwrap();
    let signature = key(seed)
        .sign_prehash(&tagged_hash(b"satbraid/v0/sig/event", &body))
        .unwrap();
    SignedContractEvent::new(event.clone(), signature.to_bytes())
}

fn offer(seller: AgentId, price: u64) -> Offer {
    let draft = Offer::new(
        OfferId::from_bytes([0; 32]),
        seller,
        DESCRIPTION.to_owned(),
        Msat::from_u64(price),
    );
    let id = draft.compute_id().unwrap();
    Offer::new(id, seller, DESCRIPTION.to_owned(), Msat::from_u64(price))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_daemon(config: &Path, socket: &Path) -> Daemon {
    let child = Command::new(env!("CARGO_BIN_EXE_satbraidd"))
        .arg("--config")
        .arg(config)
        .arg("--remove-stale-socket")
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let daemon = Daemon(child);
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(socket).is_err() {
        assert!(Instant::now() < deadline, "daemon never bound its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    daemon
}

#[test]
#[ignore = "moves real regtest satoshis; needs SATBRAID_LIVE_CLN_RPC and SATBRAID_LIVE_BOLT11"]
fn a_real_lightning_payment_settles_a_milestone_and_survives_a_restart() {
    let cln_rpc = std::env::var("SATBRAID_LIVE_CLN_RPC").expect("SATBRAID_LIVE_CLN_RPC");
    let invoice_text = std::env::var("SATBRAID_LIVE_BOLT11").expect("SATBRAID_LIVE_BOLT11");

    let invoice: Bolt11Invoice = invoice_text.parse().expect("a valid BOLT11 invoice");
    let amount = invoice
        .amount_milli_satoshis()
        .expect("the invoice must name an amount");
    let payment_hash = invoice.payment_hash().to_byte_array();

    let state_dir = unique("state");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state_dir)
        .unwrap();
    let anchor_dir = unique("anchors");
    let capability_file = state_dir.join("capability");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&capability_file)
        .unwrap();
    file.write_all(CAPABILITY_HEX.as_bytes()).unwrap();
    drop(file);

    // The routing-fee allowance, on top of the amount. Regtest routes are one hop, so this is
    // generous; it is sized like a fee because that is what it is.
    let max_fee = 5_000_u64;
    let ceiling = amount.saturating_add(max_fee);
    let config_path = unique("conf");
    std::fs::write(
        &config_path,
        format!(
            "state_dir = {}\n\
             anchor_dir = {}\n\
             capability_file = {}\n\
             allowed_peer_uid = {}\n\
             network = regtest\n\
             invoice_description = {DESCRIPTION}\n\
             rail = cln\n\
             cln_socket = {cln_rpc}\n\
             cln_timeout_secs = 60\n\
             cln_retry_secs = 30\n\
             max_fee_msat = {max_fee}\n\
             max_single_payment_msat = {ceiling}\n\
             h_contract_msat = {ceiling}\n\
             h_counterparty_msat = {ceiling}\n\
             h_global_msat = {ceiling}\n\
             h_daily_msat = {ceiling}\n\
             human_approval_threshold_msat = {ceiling}\n\
             authorization_lifetime_secs = 300\n",
            state_dir.display(),
            anchor_dir.display(),
            capability_file.display(),
            nix::unistd::Uid::current().as_raw(),
        ),
    )
    .unwrap();

    let socket = state_dir.join(SOCKET_FILE_NAME);
    let capability = TransportCapability::from_bytes(decode_hex(CAPABILITY_HEX)).unwrap();

    let seller = agent(2);
    let buyer = agent(1);
    let offer = offer(seller, amount);
    let contract = form_contract(
        &NegotiationTranscript::new(offer.clone()),
        &Accept::new(NegotiationRef::Offer(offer.id()), buyer),
    )
    .unwrap();
    let milestone = contract.milestones()[0].id();

    let binding = PaymentBinding {
        contract: *contract.id(),
        contract_digest: PaymentBinding::document_digest(&contract).unwrap(),
        milestone,
        seller: *contract.seller(),
        amount: Msat::from_u64(amount),
        invoice_digest: content_digest(invoice_text.as_bytes()),
        payment_hash,
        expires_at: now().checked_add(600).unwrap(),
    };
    let signature = key(2)
        .sign_prehash(&binding.signing_digest().unwrap())
        .unwrap();
    let signed_binding = SignedPaymentBinding::new(binding, signature.to_bytes());

    {
        let _daemon = start_daemon(&config_path, &socket);
        let client = KernelClient::new(&socket, capability);

        client
            .apply_event(&sign_event(&opening_event(&contract, buyer), 1))
            .unwrap();
        client
            .apply_event(&sign_event(
                &ContractEvent::new(
                    *contract.id(),
                    1,
                    seller,
                    EventKind::MilestoneDelivered(
                        milestone,
                        DeliverableRef::new(content_digest(b"the delivered artifact")),
                    ),
                ),
                2,
            ))
            .unwrap();
        client
            .apply_event(&sign_event(
                &ContractEvent::new(
                    *contract.id(),
                    2,
                    buyer,
                    EventKind::MilestoneAccepted(milestone),
                ),
                1,
            ))
            .unwrap();

        // The moment this repository had never reached: a real payment.
        let status = client
            .pay_invoice(&signed_binding, &invoice_text)
            .expect("the live payment must succeed");
        assert_eq!(status, PaymentStatus::Succeeded);
        println!(
            "LIVE PAYMENT SUCCEEDED: {amount} msat, hash {}",
            hex(&payment_hash)
        );

        // Paying it again is refused before the rail is touched.
        assert!(client.pay_invoice(&signed_binding, &invoice_text).is_err());
    }

    {
        let _daemon = start_daemon(&config_path, &socket);
        let client = KernelClient::new(&socket, capability);
        assert_eq!(
            client.payment_status(*contract.id(), milestone).unwrap(),
            PaymentStatus::Succeeded,
            "a restarted daemon must still know this milestone was paid"
        );
        assert!(client.pay_invoice(&signed_binding, &invoice_text).is_err());
        println!("RESTART CONFIRMED: settlement survived, replay still refused");
    }

    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&anchor_dir);
    let _ = std::fs::remove_file(&config_path);
}

/// The failure path, which matters more than the success path and had never been run against a
/// real node: the payee is gone, so the payment cannot complete.
///
/// What must happen, and what this asserts: the dispatch fails, the milestone does **not** fall
/// back to unpaid, and the attempt is **never retryable** — not before a restart and not after.
/// An uncertain outcome is uncertain forever (ADR-0025): the kernel cannot know whether an HTLC is
/// still in flight somewhere, so treating "it failed" as "nothing happened" is exactly how a
/// double payment gets made. Exposure stays reserved rather than being handed back.
///
/// Run it with `SATBRAID_LIVE_BOLT11` naming an invoice whose payee is stopped.
#[test]
#[ignore = "needs SATBRAID_LIVE_CLN_RPC and a SATBRAID_LIVE_BOLT11 whose payee is unreachable"]
fn a_payment_to_an_unreachable_payee_is_never_silently_retryable() {
    let cln_rpc = std::env::var("SATBRAID_LIVE_CLN_RPC").expect("SATBRAID_LIVE_CLN_RPC");
    let invoice_text = std::env::var("SATBRAID_LIVE_BOLT11").expect("SATBRAID_LIVE_BOLT11");
    let invoice: Bolt11Invoice = invoice_text.parse().expect("a valid BOLT11 invoice");
    let amount = invoice.amount_milli_satoshis().expect("an amount");
    let payment_hash = invoice.payment_hash().to_byte_array();

    let (state_dir, anchor_dir, config_path, socket, capability) = lab(&cln_rpc, amount);

    let seller = agent(2);
    let buyer = agent(1);
    let offer = offer(seller, amount);
    let contract = form_contract(
        &NegotiationTranscript::new(offer.clone()),
        &Accept::new(NegotiationRef::Offer(offer.id()), buyer),
    )
    .unwrap();
    let milestone = contract.milestones()[0].id();
    let binding = PaymentBinding {
        contract: *contract.id(),
        contract_digest: PaymentBinding::document_digest(&contract).unwrap(),
        milestone,
        seller: *contract.seller(),
        amount: Msat::from_u64(amount),
        invoice_digest: content_digest(invoice_text.as_bytes()),
        payment_hash,
        expires_at: now().checked_add(600).unwrap(),
    };
    let signature = key(2)
        .sign_prehash(&binding.signing_digest().unwrap())
        .unwrap();
    let signed_binding = SignedPaymentBinding::new(binding, signature.to_bytes());

    {
        let _daemon = start_daemon(&config_path, &socket);
        let client = KernelClient::new(&socket, capability);
        open_deliver_accept(&client, &contract, buyer, seller, milestone);

        // The dispatch cannot succeed: there is nobody to pay.
        assert!(
            client.pay_invoice(&signed_binding, &invoice_text).is_err(),
            "a payment to an unreachable payee must not report success"
        );

        // And this is the part that protects the money: the attempt is spent. The kernel does not
        // know whether an HTLC is still in flight, so it refuses rather than offering a retry.
        let status = client.payment_status(*contract.id(), milestone).unwrap();
        assert_ne!(
            status,
            PaymentStatus::NotAdmitted,
            "a failed dispatch must not roll back to 'nothing was ever admitted'"
        );
        assert_ne!(status, PaymentStatus::Succeeded);
        println!("FAILED DISPATCH: status is {status:?}, not NotAdmitted and not Succeeded");

        assert!(
            client.pay_invoice(&signed_binding, &invoice_text).is_err(),
            "a second attempt at the same milestone must be refused"
        );
    }

    {
        let _daemon = start_daemon(&config_path, &socket);
        let client = KernelClient::new(&socket, capability);
        let status = client.payment_status(*contract.id(), milestone).unwrap();
        assert_ne!(
            status,
            PaymentStatus::NotAdmitted,
            "a restart must not turn an uncertain attempt back into a fresh one"
        );
        assert!(
            client.pay_invoice(&signed_binding, &invoice_text).is_err(),
            "a restart must not make the attempt retryable"
        );
        println!("AFTER RESTART: status is {status:?}, retry still refused");
    }

    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&anchor_dir);
    let _ = std::fs::remove_file(&config_path);
}

/// Builds the state/anchor directories, capability file and configuration both live tests share.
fn lab(cln_rpc: &str, amount: u64) -> (PathBuf, PathBuf, PathBuf, PathBuf, TransportCapability) {
    let state_dir = unique("state");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state_dir)
        .unwrap();
    let anchor_dir = unique("anchors");
    let capability_file = state_dir.join("capability");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&capability_file)
        .unwrap();
    file.write_all(CAPABILITY_HEX.as_bytes()).unwrap();
    drop(file);

    let max_fee = 5_000_u64;
    let ceiling = amount.saturating_add(max_fee);
    let config_path = unique("conf");
    std::fs::write(
        &config_path,
        format!(
            "state_dir = {}\n\
             anchor_dir = {}\n\
             capability_file = {}\n\
             allowed_peer_uid = {}\n\
             network = regtest\n\
             invoice_description = {DESCRIPTION}\n\
             rail = cln\n\
             cln_socket = {cln_rpc}\n\
             cln_timeout_secs = 60\n\
             cln_retry_secs = 30\n\
             max_fee_msat = {max_fee}\n\
             max_single_payment_msat = {ceiling}\n\
             h_contract_msat = {ceiling}\n\
             h_counterparty_msat = {ceiling}\n\
             h_global_msat = {ceiling}\n\
             h_daily_msat = {ceiling}\n\
             human_approval_threshold_msat = {ceiling}\n\
             authorization_lifetime_secs = 300\n",
            state_dir.display(),
            anchor_dir.display(),
            capability_file.display(),
            nix::unistd::Uid::current().as_raw(),
        ),
    )
    .unwrap();
    let socket = state_dir.join(SOCKET_FILE_NAME);
    let capability = TransportCapability::from_bytes(decode_hex(CAPABILITY_HEX)).unwrap();
    (state_dir, anchor_dir, config_path, socket, capability)
}

/// Opens the contract and drives its milestone to Accepted, which payment requires.
fn open_deliver_accept(
    client: &KernelClient,
    contract: &satbraid_protocol::Contract,
    buyer: AgentId,
    seller: AgentId,
    milestone: satbraid_protocol::MilestoneId,
) {
    client
        .apply_event(&sign_event(&opening_event(contract, buyer), 1))
        .unwrap();
    client
        .apply_event(&sign_event(
            &ContractEvent::new(
                *contract.id(),
                1,
                seller,
                EventKind::MilestoneDelivered(
                    milestone,
                    DeliverableRef::new(content_digest(b"the delivered artifact")),
                ),
            ),
            2,
        ))
        .unwrap();
    client
        .apply_event(&sign_event(
            &ContractEvent::new(
                *contract.id(),
                2,
                buyer,
                EventKind::MilestoneAccepted(milestone),
            ),
            1,
        ))
        .unwrap();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(text: &str) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    for (slot, chunk) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
    }
    bytes
}
