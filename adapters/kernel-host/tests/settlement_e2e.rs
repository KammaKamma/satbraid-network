//! Settlement end to end through the real `satbraidd`, against a stub Core Lightning RPC.
//!
//! # What this is, and what it is not
//!
//! **It is** the first exercise of the whole chain in one process tree: an offer folded into a
//! contract (ADR-0044), opened in a real daemon over a real socket, a milestone delivered and
//! accepted, a seller-signed payment binding paid through the **real `ClnRpcExecutor`** — its real
//! JSON-RPC session, its real `getinfo` network check, its real receipt re-derivation — and then
//! the daemon killed and restarted to confirm the settlement survives from the journal.
//!
//! **It is not P3-1.** No satoshi moves. The node at the other end of the socket is a stub in this
//! file: it speaks CLN's JSON-RPC and returns a receipt whose preimage really does hash to the
//! invoice's payment hash, which is why the executor's own validation accepts it. That makes the
//! *rail code* genuinely exercised and the *node* simulated — the opposite of a rail that returns
//! a fabricated success, and still not evidence that a real node would behave the same. P3-1 needs
//! a real regtest node and stays open.
//!
//! This test found a real defect on its first run: the daemon pinned the BOLT11 description hash
//! as a SatBraid *tagged* digest rather than plain SHA-256, so no real invoice could ever have
//! validated and every payment would have been refused. Nothing in review caught it; the first
//! attempt to actually pay something did.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use k256::schnorr::signature::hazmat::PrehashSigner;
use k256::schnorr::SigningKey;
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use satbraid_contracts::encoding::event_body_to_value;
use satbraid_contracts::formation::{form_contract, opening_event, NegotiationTranscript};
use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent};
use satbraid_kernel_host::{KernelClient, PaymentStatus, TransportCapability, SOCKET_FILE_NAME};
use satbraid_payments::{PaymentBinding, SignedPaymentBinding};
use satbraid_protocol::encoding::{content_digest, encode, tagged_hash};
use satbraid_protocol::{Accept, AgentId, Msat, NegotiationRef, Offer, OfferId};
use serde_json::{json, Value};

const CAPABILITY_HEX: &str = "b1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const DESCRIPTION: &str = "SatBraid settlement end-to-end";
const PREIMAGE: [u8; 32] = [42; 32];
const AMOUNT_MSAT: u64 = 50_000;
/// What the stub reports as actually sent: the recipient amount plus a routing fee.
const SENT_MSAT: u64 = 50_025;

fn unique(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "satbraid-settle-{tag}-{}-{}",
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

/// A self-certifying offer, priced so the derived milestone matches the invoice exactly.
fn offer(seller: AgentId) -> Offer {
    let draft = Offer::new(
        OfferId::from_bytes([0; 32]),
        seller,
        DESCRIPTION.to_owned(),
        Msat::from_u64(AMOUNT_MSAT),
    );
    let id = draft.compute_id().unwrap();
    Offer::new(
        id,
        seller,
        DESCRIPTION.to_owned(),
        Msat::from_u64(AMOUNT_MSAT),
    )
}

/// A real BOLT11 invoice: regtest, the exact amount, and a description hash the daemon pins.
fn invoice() -> String {
    InvoiceBuilder::new(Currency::Regtest)
        .payment_hash(sha256::Hash::hash(&PREIMAGE))
        .payment_secret(PaymentSecret([7; 32]))
        .duration_since_epoch(Duration::from_secs(now()))
        .expiry_time(Duration::from_secs(3_600))
        .min_final_cltv_expiry_delta(18)
        // Plaintext, not a description *hash*: `ClnRpcExecutor::execute` refuses hashed-
        // description invoices outright, because `xpay` has no parameter to carry the plaintext
        // the payee would need. The validator hashes this plaintext and compares it against the
        // daemon's pinned `invoice_description`, so both ends still agree on exactly one string.
        .description(DESCRIPTION.to_owned())
        .amount_milli_satoshis(AMOUNT_MSAT)
        .build_signed(|message| {
            Secp256k1::new()
                .sign_ecdsa_recoverable(message, &SecretKey::from_slice(&[1; 32]).unwrap())
        })
        .unwrap()
        .to_string()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A stub speaking Core Lightning's JSON-RPC on a Unix socket.
///
/// It answers `getinfo` with `regtest` and `xpay` with a receipt whose preimage genuinely hashes
/// to the invoice's payment hash — the executor re-derives that itself and would reject anything
/// else, which is the property being relied on rather than worked around.
fn start_stub_cln(path: &Path) -> std::thread::JoinHandle<usize> {
    let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        let mut payments = 0_usize;
        // One session per executor call; the test makes one payment and then stops connecting.
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            while let Some(request) = read_request(&mut stream) {
                let method = request["method"].as_str().unwrap_or_default().to_owned();
                let result = match method.as_str() {
                    "getinfo" => json!({ "network": "regtest" }),
                    "xpay" => {
                        payments = payments.saturating_add(1);
                        json!({
                            "payment_preimage": hex(&PREIMAGE),
                            "amount_msat": AMOUNT_MSAT,
                            "amount_sent_msat": SENT_MSAT,
                            "failed_parts": 0,
                            "successful_parts": 1
                        })
                    }
                    "listpays" => json!({ "pays": [] }),
                    other => panic!("the executor asked for an unexpected method: {other}"),
                };
                let response = json!({
                    "jsonrpc": "2.0",
                    "id": request["id"].clone(),
                    "result": result,
                });
                if serde_json::to_writer(&mut stream, &response).is_err() {
                    break;
                }
                let _ = stream.write_all(b"\n\n");
                let _ = stream.flush();
            }
            if payments > 0 {
                break;
            }
        }
        payments
    })
}

/// Reads one JSON object off the socket. CLN's framing is one JSON value per request.
fn read_request(stream: &mut std::os::unix::net::UnixStream) -> Option<Value> {
    let mut buffer = Vec::new();
    let mut byte = [0_u8; 1];
    let mut depth = 0_i32;
    loop {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        buffer.push(byte[0]);
        match byte[0] {
            b'{' => depth = depth.saturating_add(1),
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return serde_json::from_slice(&buffer).ok();
                }
            }
            _ => {}
        }
    }
}

struct Daemon {
    child: Child,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_daemon(config: &Path, socket: &Path) -> Daemon {
    let child = Command::new(env!("CARGO_BIN_EXE_satbraidd"))
        .arg("--config")
        .arg(config)
        .arg("--remove-stale-socket")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let daemon = Daemon { child };
    // Waiting for the socket *file* is not enough on a restart: the killed daemon leaves its
    // socket behind, so the path exists before the new process has bound anything. Wait until a
    // connection actually succeeds.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "daemon never bound its socket");
        std::thread::sleep(Duration::from_millis(25));
    }
    daemon
}

#[test]
fn a_milestone_settles_through_the_daemon_and_survives_a_restart() {
    let state_dir = unique("state");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state_dir)
        .unwrap();
    let anchor_dir = unique("anchors");
    let cln_socket = unique("cln.sock");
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

    let stub = start_stub_cln(&cln_socket);

    // `max_fee_msat` is the routing-fee allowance added on top of the amount, not a ceiling on
    // the payment — so it is sized like a fee, while the risk limits carry the ceiling.
    let max_fee = 1_000_u64;
    let ceiling = AMOUNT_MSAT.saturating_add(max_fee);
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
             cln_socket = {}\n\
             cln_timeout_secs = 20\n\
             cln_retry_secs = 5\n\
             max_fee_msat = {max_fee}\n\
             max_single_payment_msat = {ceiling}\n\
             h_contract_msat = {ceiling}\n\
             h_counterparty_msat = {ceiling}\n\
             h_global_msat = {ceiling}\n\
             h_daily_msat = {ceiling}\n\
             human_approval_threshold_msat = {ceiling}\n\
             authorization_lifetime_secs = 120\n",
            state_dir.display(),
            anchor_dir.display(),
            capability_file.display(),
            nix::unistd::Uid::current().as_raw(),
            cln_socket.display(),
        ),
    )
    .unwrap();

    let socket = state_dir.join(SOCKET_FILE_NAME);
    let capability = TransportCapability::from_bytes(decode_hex(CAPABILITY_HEX)).unwrap();

    // --- the contract, folded from a real negotiation -------------------------------------
    let seller = agent(2);
    let buyer = agent(1);
    let offer = offer(seller);
    let contract = form_contract(
        &NegotiationTranscript::new(offer.clone()),
        &Accept::new(NegotiationRef::Offer(offer.id()), buyer),
    )
    .unwrap();
    let milestone = contract.milestones()[0].id();
    assert_eq!(contract.total_amount(), Ok(Msat::from_u64(AMOUNT_MSAT)));

    let invoice_text = invoice();
    let binding = PaymentBinding {
        contract: *contract.id(),
        contract_digest: PaymentBinding::document_digest(&contract).unwrap(),
        milestone,
        seller: *contract.seller(),
        amount: Msat::from_u64(AMOUNT_MSAT),
        invoice_digest: content_digest(invoice_text.as_bytes()),
        payment_hash: sha256::Hash::hash(&PREIMAGE).to_byte_array(),
        expires_at: now().checked_add(600).unwrap(),
    };
    // The *seller* signs the binding: it is the seller committing that this invoice pays this
    // milestone of this contract.
    let signature = key(2)
        .sign_prehash(&binding.signing_digest().unwrap())
        .unwrap();
    let signed_binding = SignedPaymentBinding::new(binding, signature.to_bytes());

    // --- first run: open, deliver, accept, pay ---------------------------------------------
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
                        satbraid_protocol::DeliverableRef::new(content_digest(b"the artifact")),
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

        assert_eq!(
            client.payment_status(*contract.id(), milestone).unwrap(),
            PaymentStatus::NotAdmitted,
            "nothing admitted before the payment is requested"
        );

        assert_eq!(
            client.pay_invoice(&signed_binding, &invoice_text).unwrap(),
            PaymentStatus::Succeeded
        );

        // Paying the same milestone twice is refused, and refused *before* the rail: the stub
        // asserts the dispatch count at the end.
        assert!(client.pay_invoice(&signed_binding, &invoice_text).is_err());

        assert_eq!(
            client.payment_status(*contract.id(), milestone).unwrap(),
            PaymentStatus::Succeeded
        );
    }

    // --- restart: the settlement has to come back from the journal, not from memory ---------
    {
        let _daemon = start_daemon(&config_path, &socket);
        let client = KernelClient::new(&socket, capability);
        assert_eq!(
            client.payment_status(*contract.id(), milestone).unwrap(),
            PaymentStatus::Succeeded,
            "a restarted daemon must still know this milestone was paid"
        );
        // And it must still refuse to pay it again after the restart — the replay key survives.
        assert!(client.pay_invoice(&signed_binding, &invoice_text).is_err());
    }

    let dispatched = stub.join().unwrap();
    assert_eq!(
        dispatched, 1,
        "exactly one payment reached the rail, across both runs"
    );

    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&anchor_dir);
    let _ = std::fs::remove_file(&config_path);
    let _ = std::fs::remove_file(&cln_socket);
}

fn decode_hex(text: &str) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    for (slot, chunk) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
    }
    bytes
}
