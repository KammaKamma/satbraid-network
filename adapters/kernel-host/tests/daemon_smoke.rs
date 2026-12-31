//! End-to-end smoke test for the `satbraidd` binary (P1-3).
//!
//! Starts the real binary as a subprocess against a temporary state directory, connects a real
//! [`KernelClient`] over the real local socket, and applies the opening event of a contract formed
//! by `satbraid_contracts::formation` from an actual negotiation. That is the whole vertical seam
//! in one test: offer → accept → formed contract → signed event → separate hardened host process.
//!
//! No payment is dispatched: the daemon runs with `rail = none`, which validates invoices and
//! refuses every dispatch. A payment path needs a node and belongs to P3-1.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use k256::schnorr::signature::hazmat::PrehashSigner;
use k256::schnorr::SigningKey;
use satbraid_contracts::encoding::event_body_to_value;
use satbraid_contracts::formation::{form_contract, opening_event, NegotiationTranscript};
use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent};
use satbraid_kernel_host::{KernelClient, PaymentStatus, TransportCapability, SOCKET_FILE_NAME};
use satbraid_protocol::encoding::{encode, tagged_hash};
use satbraid_protocol::{Accept, AgentId, Msat, NegotiationRef, Offer, OfferId, Verdict};

/// A stand-in delivered-artifact digest (ADR-0047): a delivery names what it delivered. Nothing
/// below inspects it — comparing it against the agreed deliverable is verification, not delivery.
fn delivered_digest() -> satbraid_protocol::DeliverableRef {
    satbraid_protocol::DeliverableRef::new(satbraid_protocol::ContentDigest::from_bytes([7; 32]))
}

const CAPABILITY_HEX: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn unique(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "satbraidd-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn private_dir(path: &Path) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32]).unwrap()
}

fn agent(seed: u8) -> AgentId {
    AgentId::from_bytes(key(seed).verifying_key().to_bytes().into())
}

/// A self-certifying offer, exactly as a publisher must build one.
fn offer(seller: AgentId, description: &str, price: u64) -> Offer {
    let draft = Offer::new(
        OfferId::from_bytes([0; 32]),
        seller,
        description.to_owned(),
        Msat::from_u64(price),
    );
    let id = draft.compute_id().unwrap();
    Offer::new(id, seller, description.to_owned(), Msat::from_u64(price))
}

/// Signs an event with the seed's key, over the canonical body under the event tag.
fn sign(event: &ContractEvent, seed: u8) -> SignedContractEvent {
    let body = encode(&event_body_to_value(event)).unwrap();
    let signature = key(seed)
        .sign_prehash(&tagged_hash(b"satbraid/v0/sig/event", &body))
        .unwrap();
    SignedContractEvent::new(event.clone(), signature.to_bytes())
}

struct Daemon {
    child: Child,
    state_dir: PathBuf,
    anchor_dir: PathBuf,
    config_path: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.state_dir);
        let _ = std::fs::remove_dir_all(&self.anchor_dir);
        let _ = std::fs::remove_file(&self.config_path);
    }
}

fn write_config(state_dir: &Path, anchor_dir: &Path, capability_file: &Path) -> PathBuf {
    let path = unique("conf");
    let uid = nix::unistd::Uid::current().as_raw();
    let text = format!(
        "state_dir = {}\n\
         anchor_dir = {}\n\
         capability_file = {}\n\
         allowed_peer_uid = {uid}\n\
         network = regtest\n\
         invoice_description = SatBraid daemon smoke test\n\
         rail = none\n\
         max_fee_msat = 1000\n\
         max_single_payment_msat = 100000\n\
         h_contract_msat = 200000\n\
         h_counterparty_msat = 300000\n\
         h_global_msat = 400000\n\
         h_daily_msat = 500000\n\
         human_approval_threshold_msat = 90000\n\
         authorization_lifetime_secs = 60\n",
        state_dir.display(),
        anchor_dir.display(),
        capability_file.display(),
    );
    std::fs::write(&path, text).unwrap();
    path
}

fn start_daemon() -> Daemon {
    let state_dir = unique("state");
    private_dir(&state_dir);
    // Not created here: the daemon creates it 0700 itself, which is also what an operator gets.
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

    let config_path = write_config(&state_dir, &anchor_dir, &capability_file);
    let child = Command::new(env!("CARGO_BIN_EXE_satbraidd"))
        .arg("--config")
        .arg(&config_path)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let daemon = Daemon {
        child,
        state_dir,
        anchor_dir,
        config_path,
    };

    let socket = daemon.state_dir.join(SOCKET_FILE_NAME);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never bound its socket");
        std::thread::sleep(Duration::from_millis(25));
    }
    daemon
}

#[test]
fn the_daemon_serves_a_contract_opened_from_a_real_negotiation() {
    let daemon = start_daemon();
    let client = KernelClient::new(
        daemon.state_dir.join(SOCKET_FILE_NAME),
        TransportCapability::from_bytes(decode_hex(CAPABILITY_HEX)).unwrap(),
    );

    let seller = agent(1);
    let buyer = agent(2);
    let offer = offer(seller, "smoke-test work", 10_000);
    let transcript = NegotiationTranscript::new(offer.clone());
    let accept = Accept::new(NegotiationRef::Offer(offer.id()), buyer);
    let contract = form_contract(&transcript, &accept).unwrap();

    // The buyer opens the contract it just derived. Signed with the buyer's own key, over the
    // canonical event body — the host authenticates before any state change (ADR-0016).
    let event = opening_event(&contract, buyer);
    let body = encode(&event_body_to_value(&event)).unwrap();
    let signature = key(2)
        .sign_prehash(&tagged_hash(b"satbraid/v0/sig/event", &body))
        .unwrap();
    let signed = SignedContractEvent::new(event, signature.to_bytes());

    client.apply_event(&signed).unwrap();

    // Replaying the identical event is refused without disturbing the contract: the daemon is a
    // real kernel, not an echo.
    assert!(client.apply_event(&signed).is_err());
}

/// deliver -> accept, through the real daemon, on a contract formed from a real negotiation.
///
/// This is the lifecycle the state machine has always implemented and nothing could reach. No
/// payment is involved: `rail = none` dispatches nothing, and acceptance of a Subjective-evidence
/// milestone is a buyer decision, never automatic (ADR-0044 § 5).
#[test]
fn the_daemon_runs_a_milestone_through_delivery_and_acceptance() {
    let daemon = start_daemon();
    let client = KernelClient::new(
        daemon.state_dir.join(SOCKET_FILE_NAME),
        TransportCapability::from_bytes(decode_hex(CAPABILITY_HEX)).unwrap(),
    );

    let seller_seed = 5_u8;
    let buyer_seed = 6_u8;
    let seller = agent(seller_seed);
    let buyer = agent(buyer_seed);
    let offer = offer(seller, "lifecycle work", 2_500);
    let contract = form_contract(
        &NegotiationTranscript::new(offer.clone()),
        &Accept::new(NegotiationRef::Offer(offer.id()), buyer),
    )
    .unwrap();
    let milestone = contract.milestones()[0].id();

    client
        .apply_event(&sign(&opening_event(&contract, buyer), buyer_seed))
        .unwrap();

    // The seller claims delivery. A claim, not a proof of anything.
    client
        .apply_event(&sign(
            &ContractEvent::new(
                *contract.id(),
                1,
                seller,
                EventKind::MilestoneDelivered(milestone, delivered_digest()),
            ),
            seller_seed,
        ))
        .unwrap();

    // Only the buyer may accept. The seller accepting its own delivery is refused by the daemon.
    assert!(client
        .apply_event(&sign(
            &ContractEvent::new(
                *contract.id(),
                2,
                seller,
                EventKind::MilestoneAccepted(milestone),
            ),
            seller_seed,
        ))
        .is_err());

    client
        .apply_event(&sign(
            &ContractEvent::new(
                *contract.id(),
                2,
                buyer,
                EventKind::MilestoneAccepted(milestone),
            ),
            buyer_seed,
        ))
        .unwrap();

    // A contract formed from a bare negotiation can never settle automatically, end to end: its
    // milestone requires Subjective evidence and it names no verifier, so a `MilestoneVerified`
    // is refused by the daemon no matter who authors it or what verdict it carries (ADR-0044 § 5,
    // ADR-0047 § 2). Checked here rather than only in the state machine's own unit tests, because
    // this is the property an operator is actually relying on.
    for (author_seed, author) in [(buyer_seed, buyer), (seller_seed, seller), (9, agent(9))] {
        assert!(client
            .apply_event(&sign(
                &ContractEvent::new(
                    *contract.id(),
                    3,
                    author,
                    EventKind::MilestoneVerified(milestone, Verdict::Pass),
                ),
                author_seed,
            ))
            .is_err());
    }

    // Accepted is not paid: with no rail dispatching, the daemon has admitted no payment.
    assert_eq!(
        client.payment_status(*contract.id(), milestone).unwrap(),
        PaymentStatus::NotAdmitted
    );
}

#[test]
fn a_client_without_the_capability_is_refused() {
    let daemon = start_daemon();
    let wrong = KernelClient::new(
        daemon.state_dir.join(SOCKET_FILE_NAME),
        TransportCapability::from_bytes([7; 32]).unwrap(),
    );

    let seller = agent(3);
    let buyer = agent(4);
    let offer = offer(seller, "smoke-test work", 10_000);
    let contract = form_contract(
        &NegotiationTranscript::new(offer.clone()),
        &Accept::new(NegotiationRef::Offer(offer.id()), buyer),
    )
    .unwrap();
    let event = opening_event(&contract, buyer);
    let body = encode(&event_body_to_value(&event)).unwrap();
    let signature = key(4)
        .sign_prehash(&tagged_hash(b"satbraid/v0/sig/event", &body))
        .unwrap();

    assert!(wrong
        .apply_event(&SignedContractEvent::new(event, signature.to_bytes()))
        .is_err());

    // And the daemon is still serving afterwards: one rejected client does not take it down.
    let right = KernelClient::new(
        daemon.state_dir.join(SOCKET_FILE_NAME),
        TransportCapability::from_bytes(decode_hex(CAPABILITY_HEX)).unwrap(),
    );
    let event = opening_event(&contract, buyer);
    let body = encode(&event_body_to_value(&event)).unwrap();
    let signature = key(4)
        .sign_prehash(&tagged_hash(b"satbraid/v0/sig/event", &body))
        .unwrap();
    right
        .apply_event(&SignedContractEvent::new(event, signature.to_bytes()))
        .unwrap();
}

#[test]
fn a_configuration_check_binds_nothing() {
    let state_dir = unique("check-state");
    private_dir(&state_dir);
    let anchor_dir = unique("check-anchors");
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
    let config_path = write_config(&state_dir, &anchor_dir, &capability_file);

    let output = Command::new(env!("CARGO_BIN_EXE_satbraidd"))
        .arg("--config")
        .arg(&config_path)
        .arg("--check")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!state_dir.join(SOCKET_FILE_NAME).exists());

    // A configuration naming mainnet fails the same check, loudly.
    let mainnet = std::fs::read_to_string(&config_path)
        .unwrap()
        .replace("network = regtest", "network = mainnet");
    std::fs::write(&config_path, mainnet).unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_satbraidd"))
        .arg("--config")
        .arg(&config_path)
        .arg("--check")
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("mainnet"));

    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&anchor_dir);
    let _ = std::fs::remove_file(&config_path);
}

fn decode_hex(text: &str) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    for (index, slot) in bytes.iter_mut().enumerate() {
        slot.clone_from(&u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap());
    }
    bytes
}
