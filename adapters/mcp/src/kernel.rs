//! Contract and payment tools over a `satbraidd` connection (P1-6).
//!
//! # This module gains no authority whatsoever
//!
//! The agent process is untrusted (`CLAUDE.md` § Security rules). Everything here is a *request*
//! the daemon validates, and three properties keep that true rather than merely stated:
//!
//! 1. **No key ever reaches this process.** Every tool that changes state takes a signature the
//!    caller produced elsewhere. The `*_signing_digest` tools hand back the 32 bytes to sign, so
//!    an agent can use its own signer without this adapter ever seeing a private key.
//! 2. **No state is kept here.** A contract is re-derived from the negotiation transcript on every
//!    call (`satbraid_contracts::formation` is a pure fold), so this server holds no economic
//!    record that could drift from the daemon's journal.
//! 3. **No default connection.** With no socket configured every tool answers "not configured"
//!    (ADR-0034). There is no hosted fallback and no discovery of a daemon.
//!
//! A refusal from the daemon is deliberately coarse — [`satbraid_kernel_host::HostError`] does not
//! say *why* an economic request failed, and this module does not widen it.
//!
//! # Platform
//!
//! `satbraid-kernel-host`'s transport is Linux-only (peer-credential authentication over a Unix
//! socket). On any other platform these tools report the daemon as unreachable, which is what
//! [`KernelClient`] itself returns. See ADR-0046 for the topology decision.

use std::path::PathBuf;

use satbraid_contracts::encoding::event_body_to_value;
use satbraid_contracts::formation::{
    form_contract, opening_event, NegotiationMessage, NegotiationTranscript,
};
use satbraid_contracts::{ContractEvent, EventKind, SignedContractEvent};
use satbraid_kernel_host::{KernelClient, PaymentStatus, TransportCapability};
use satbraid_market::refund::{check_refund, looks_like_refund, refund_offer, RefundOf};
use satbraid_payments::{PaymentBinding, SignedPaymentBinding};
use satbraid_protocol::encoding::{encode, tagged_hash};
use satbraid_protocol::{
    Accept, AgentId, ContentDigest, Contract, ContractId, Counter, DeliverableRef, MilestoneId,
    Msat, NegotiationRef, Offer, OfferId, ProposalId, Quote, Verdict, Withdraw,
};
use serde_json::{json, Value};

/// Environment variable naming the daemon's socket. Unset means the kernel tools are unavailable.
pub const SOCKET_ENV: &str = "SATBRAID_KERNEL_SOCKET";
/// Environment variable naming the file holding the 32-byte transport capability, hex-encoded.
pub const CAPABILITY_FILE_ENV: &str = "SATBRAID_KERNEL_CAPABILITY_FILE";

/// A configured connection to a `satbraidd`, or nothing.
#[derive(Debug, Clone)]
pub struct KernelBridge {
    socket: PathBuf,
    capability: [u8; 32],
}

impl KernelBridge {
    /// Reads the connection from the environment.
    ///
    /// Returns `None` when either variable is unset, so a server started without a daemon keeps
    /// working as the discovery-only server it has always been. A capability file that exists but
    /// cannot be read as 64 hex characters also yields `None` — a half-configured connection is
    /// not a connection.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let socket = std::env::var_os(SOCKET_ENV)?;
        let capability_file = std::env::var_os(CAPABILITY_FILE_ENV)?;
        let text = std::fs::read_to_string(PathBuf::from(capability_file)).ok()?;
        Some(Self {
            socket: PathBuf::from(socket),
            capability: decode_hex32(text.trim())?,
        })
    }

    fn client(&self) -> Option<KernelClient> {
        let capability = TransportCapability::from_bytes(self.capability).ok()?;
        Some(KernelClient::new(self.socket.clone(), capability))
    }
}

/// The names of every tool this module contributes.
pub const TOOL_NAMES: &[&str] = &[
    "form_contract",
    "prepare_refund",
    "open_contract",
    "contract_event_signing_digest",
    "submit_contract_event",
    "payment_binding_signing_digest",
    "pay_invoice",
    "verify_delivery_digest",
    "payment_status",
];

/// Dispatches one kernel tool call. Returns `None` if `name` is not one of [`TOOL_NAMES`].
pub fn dispatch(bridge: Option<&KernelBridge>, name: &str, arguments: &Value) -> Option<Value> {
    let result = match name {
        "form_contract" => tool_form_contract(arguments),
        "prepare_refund" => tool_prepare_refund(arguments),
        "open_contract" => tool_open_contract(bridge, arguments),
        "contract_event_signing_digest" => tool_event_signing_digest(arguments),
        "submit_contract_event" => tool_submit_contract_event(bridge, arguments),
        "payment_binding_signing_digest" => tool_payment_binding_digest(arguments),
        "pay_invoice" => tool_pay_invoice(bridge, arguments),
        "payment_status" => tool_payment_status(bridge, arguments),
        "verify_delivery_digest" => tool_verify_delivery_digest(arguments),
        _ => return None,
    };
    Some(result)
}

// --- argument decoding -------------------------------------------------------------------------

fn decode_hex32(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (slot, chunk) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
    }
    Some(bytes)
}

fn decode_hex64(text: &str) -> Option<[u8; 64]> {
    let text = text.trim();
    if text.len() != 128 {
        return None;
    }
    let mut bytes = [0_u8; 64];
    for (slot, chunk) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
    }
    Some(bytes)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        text.push_str(&format!("{byte:02x}"));
        text
    })
}

fn field<'a>(arguments: &'a Value, name: &str) -> Result<&'a str, String> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or non-string argument: {name}"))
}

fn hex32_field(arguments: &Value, name: &str) -> Result<[u8; 32], String> {
    decode_hex32(field(arguments, name)?)
        .ok_or_else(|| format!("{name} must be 64 lowercase hex characters"))
}

fn u64_field(arguments: &Value, name: &str) -> Result<u64, String> {
    arguments
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing or non-integer argument: {name}"))
}

/// Rebuilds the negotiation from the arguments and folds it into a contract.
///
/// Every id is recomputed by `satbraid_contracts::formation`, so a caller cannot smuggle in a
/// message whose stated id does not match its body.
///
/// An offer that says it is a refund is compared with the original contract, which the caller has
/// to give as `refund_of`. Without that, a stranger could call any bill a refund.
fn contract_from_arguments(arguments: &Value) -> Result<(Contract, Accept), String> {
    let (contract, accept, description) = fold_negotiation(arguments)?;
    if let Some(stated) = RefundOf::parse(&description) {
        let original = arguments.get("refund_of").ok_or(
            "this offer says it is a refund; give the original negotiation as refund_of, so that \
             it can be compared",
        )?;
        let original = original_contract(original)?;
        check_refund(&original, stated, &contract).map_err(|error| error.to_string())?;
    } else if looks_like_refund(&description) || arguments.get("refund_of").is_some() {
        return Err("this offer is not a proper refund; use prepare_refund to make one".to_owned());
    }
    Ok((contract, accept))
}

/// The contract a refund refers to. A refund cannot itself be refunded.
fn original_contract(negotiation: &Value) -> Result<Contract, String> {
    let (contract, _, description) =
        fold_negotiation(negotiation).map_err(|error| format!("refund_of: {error}"))?;
    if looks_like_refund(&description) {
        return Err("refund_of: this is a refund itself".to_owned());
    }
    Ok(contract)
}

fn fold_negotiation(arguments: &Value) -> Result<(Contract, Accept, String), String> {
    let offer_value = arguments
        .get("offer")
        .ok_or_else(|| "missing argument: offer".to_owned())?;
    let offer = Offer::new(
        OfferId::from_bytes(hex32_field(offer_value, "id_hex")?),
        AgentId::from_bytes(hex32_field(offer_value, "offering_party_hex")?),
        field(offer_value, "description")?.to_owned(),
        Msat::from_u64(u64_field(offer_value, "price_msat")?),
    );

    if !satbraid_market::settlement::allows_automatic(offer.description()) {
        return Err(
            "this offer states only settlement methods SatBraid cannot carry out, so it forms no \
             contract here; settle it directly with the other party, or ask for an offer that \
             includes after-acceptance"
                .to_owned(),
        );
    }

    let description = offer.description().to_owned();
    let mut transcript = NegotiationTranscript::new(offer);
    if let Some(messages) = arguments.get("messages").and_then(Value::as_array) {
        for message in messages {
            transcript = transcript.with_message(negotiation_message(message)?);
        }
    }

    let accept_value = arguments
        .get("accept")
        .ok_or_else(|| "missing argument: accept".to_owned())?;
    let accept = Accept::new(
        negotiation_ref(accept_value)?,
        AgentId::from_bytes(hex32_field(accept_value, "accepting_party_hex")?),
    );

    let contract = form_contract(&transcript, &accept).map_err(|error| error.to_string())?;
    Ok((contract, accept, description))
}

fn negotiation_ref(value: &Value) -> Result<NegotiationRef, String> {
    let id = hex32_field(value, "reference_id_hex")?;
    match field(value, "reference_kind")? {
        "offer" => Ok(NegotiationRef::Offer(OfferId::from_bytes(id))),
        "proposal" => Ok(NegotiationRef::Proposal(ProposalId::from_bytes(id))),
        other => Err(format!(
            "reference_kind must be `offer` or `proposal`, not `{other}`"
        )),
    }
}

fn negotiation_message(value: &Value) -> Result<NegotiationMessage, String> {
    match field(value, "type")? {
        "quote" => Ok(NegotiationMessage::Quote(Quote::new(
            ProposalId::from_bytes(hex32_field(value, "id_hex")?),
            OfferId::from_bytes(hex32_field(value, "offer_id_hex")?),
            AgentId::from_bytes(hex32_field(value, "party_hex")?),
            Msat::from_u64(u64_field(value, "amount_msat")?),
        ))),
        "counter" => Ok(NegotiationMessage::Counter(Counter::new(
            ProposalId::from_bytes(hex32_field(value, "id_hex")?),
            ProposalId::from_bytes(hex32_field(value, "responds_to_hex")?),
            AgentId::from_bytes(hex32_field(value, "party_hex")?),
            Msat::from_u64(u64_field(value, "amount_msat")?),
        ))),
        "withdraw" => Ok(NegotiationMessage::Withdraw(Withdraw::new(
            negotiation_ref(value)?,
            AgentId::from_bytes(hex32_field(value, "party_hex")?),
        ))),
        other => Err(format!("unknown negotiation message type `{other}`")),
    }
}

fn event_kind(arguments: &Value) -> Result<EventKind, String> {
    let milestone = || -> Result<MilestoneId, String> {
        u64_field(arguments, "milestone_id")
            .and_then(|value| {
                u32::try_from(value).map_err(|_| "milestone_id is out of range".to_owned())
            })
            .map(MilestoneId::from_u32)
    };
    match field(arguments, "kind")? {
        "milestone_delivered" => {
            let digest = hex32_field(arguments, "delivered_digest_hex")?;
            Ok(EventKind::MilestoneDelivered(
                milestone()?,
                DeliverableRef::new(ContentDigest::from_bytes(digest)),
            ))
        }
        "milestone_accepted" => Ok(EventKind::MilestoneAccepted(milestone()?)),
        "milestone_disputed" => Ok(EventKind::MilestoneDisputed(milestone()?)),
        "milestone_timed_out" => Ok(EventKind::MilestoneTimedOut(milestone()?)),
        "milestone_verified" => {
            // Only a contract's named verifier may author this, and only a Pass on a milestone
            // whose evidence class permits automatic settlement changes anything — both checked
            // by the daemon's state machine, never here (ADR-0011).
            let verdict = match field(arguments, "verdict")? {
                "pass" => Verdict::Pass,
                "fail" => Verdict::Fail,
                "unknown" => Verdict::Unknown,
                other => {
                    return Err(format!(
                        "verdict must be pass, fail or unknown, not `{other}`"
                    ))
                }
            };
            Ok(EventKind::MilestoneVerified(milestone()?, verdict))
        }
        "cancelled" => Ok(EventKind::Cancelled),
        // `opened` is deliberately absent: an `Opened` event carries the whole contract, which
        // must be *derived* from a negotiation rather than asserted. Use `open_contract`.
        other => Err(format!(
            "unknown or unsupported event kind `{other}` (use open_contract for opening)"
        )),
    }
}

fn signing_digest(event: &ContractEvent) -> Result<[u8; 32], String> {
    let body = encode(&event_body_to_value(event))
        .map_err(|_| "the event could not be canonically encoded".to_owned())?;
    Ok(tagged_hash(b"satbraid/v0/sig/event", &body))
}

fn event_from_arguments(arguments: &Value) -> Result<ContractEvent, String> {
    Ok(ContractEvent::new(
        ContractId::from_bytes(hex32_field(arguments, "contract_id_hex")?),
        u64_field(arguments, "sequence")?,
        AgentId::from_bytes(hex32_field(arguments, "author_hex")?),
        event_kind(arguments)?,
    ))
}

fn binding_from_arguments(arguments: &Value) -> Result<PaymentBinding, String> {
    Ok(PaymentBinding {
        contract: ContractId::from_bytes(hex32_field(arguments, "contract_id_hex")?),
        contract_digest: ContentDigest::from_bytes(hex32_field(arguments, "contract_digest_hex")?),
        milestone: MilestoneId::from_u32(
            u32::try_from(u64_field(arguments, "milestone_id")?)
                .map_err(|_| "milestone_id is out of range".to_owned())?,
        ),
        seller: AgentId::from_bytes(hex32_field(arguments, "seller_hex")?),
        amount: Msat::from_u64(u64_field(arguments, "amount_msat")?),
        invoice_digest: ContentDigest::from_bytes(hex32_field(arguments, "invoice_digest_hex")?),
        payment_hash: hex32_field(arguments, "payment_hash_hex")?,
        expires_at: u64_field(arguments, "expires_at")?,
    })
}

// --- tools -------------------------------------------------------------------------------------

fn text(body: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": body }] })
}

fn failure(message: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": message }], "isError": true })
}

fn with_client<T>(
    bridge: Option<&KernelBridge>,
    call: impl FnOnce(&KernelClient) -> Result<T, satbraid_kernel_host::HostError>,
) -> Result<T, String> {
    let bridge = bridge.ok_or_else(|| {
        format!(
            "no kernel daemon is configured: set {SOCKET_ENV} and {CAPABILITY_FILE_ENV}. \
             This server has no default daemon and will not look for one."
        )
    })?;
    let client = bridge
        .client()
        .ok_or_else(|| "the configured transport capability is unusable".to_owned())?;
    call(&client).map_err(|error| error.to_string())
}

fn tool_form_contract(arguments: &Value) -> Value {
    match contract_from_arguments(arguments) {
        Err(message) => failure(&message),
        Ok((contract, _)) => {
            let opening = arguments
                .get("open_as_hex")
                .and_then(Value::as_str)
                .and_then(decode_hex32)
                .map(|author| {
                    let event = opening_event(&contract, AgentId::from_bytes(author));
                    signing_digest(&event)
                });
            let opening_digest = match opening {
                Some(Ok(digest)) => Some(to_hex(&digest)),
                Some(Err(message)) => return failure(&message),
                None => None,
            };
            let milestones: Vec<Value> = contract
                .milestones()
                .iter()
                .map(|milestone| {
                    json!({
                        "id": milestone.id().to_u32(),
                        "amount_msat": milestone.amount().to_u64(),
                        "evidence_requirement": format!("{:?}", milestone.evidence_requirement()),
                        "permits_automatic_settlement":
                            milestone.evidence_requirement().permits_automatic_settlement(),
                    })
                })
                .collect();
            // The terms are only here: the daemon sees the digest of the description, not the text.
            let terms = arguments
                .get("offer")
                .and_then(|offer| offer.get("description"))
                .and_then(Value::as_str)
                .map_or(Value::Null, crate::server::terms_json);
            text(&format!(
                "{}\n\nThe terms are words of the offering party, or null if the offer says nothing \
                 about faults; signing the contract agrees to them. Both parties folding this same negotiation derive this identical contract \
                 id. Forming a contract authorizes nothing: it is agreed only once both the buyer \
                 and the seller have signed this exact body (ADR-0044).",
                serde_json::to_string_pretty(&json!({
                    "contract_id_hex": to_hex(contract.id().as_bytes()),
                    "buyer_hex": to_hex(contract.buyer().as_bytes()),
                    "seller_hex": to_hex(contract.seller().as_bytes()),
                    "milestones": milestones,
                    "terms": terms,
                    "opening_event_signing_digest_hex": opening_digest,
                }))
                .unwrap_or_else(|_| "{}".to_owned())
            ))
        }
    }
}

fn tool_prepare_refund(arguments: &Value) -> Value {
    let prepared = || -> Result<Value, String> {
        let original = original_contract(
            arguments
                .get("refund_of")
                .ok_or("missing argument: refund_of")?,
        )?;
        let milestone = match arguments.get("milestone_id") {
            None | Some(Value::Null) => 0,
            Some(_) => u32::try_from(u64_field(arguments, "milestone_id")?)
                .map_err(|_| "milestone_id is too large")?,
        };
        let offer = refund_offer(
            &original,
            MilestoneId::from_u32(milestone),
            Msat::from_u64(u64_field(arguments, "amount_msat")?),
        )
        .map_err(|error| error.to_string())?;
        let id = to_hex(offer.id().as_bytes());
        let next = json!({
            "offer": {
                "id_hex": id,
                "offering_party_hex": to_hex(offer.offering_party().as_bytes()),
                "description": offer.description(),
                "price_msat": offer.price().to_u64(),
            },
            "accept": {
                "reference_kind": "offer",
                "reference_id_hex": id,
                "accepting_party_hex": to_hex(original.seller().as_bytes()),
            },
            "refund_of": arguments.get("refund_of"),
        });
        let (contract, _) = contract_from_arguments(&next)?;
        Ok(json!({
            "payer_hex": to_hex(contract.buyer().as_bytes()),
            "receiver_hex": to_hex(contract.seller().as_bytes()),
            "amount_msat": offer.price().to_u64(),
            "refund_contract_id_hex": to_hex(contract.id().as_bytes()),
            "open_contract_arguments": next,
        }))
    };
    match prepared() {
        Err(message) => failure(&message),
        Ok(value) => text(&format!(
            "{}\n\nNothing was sent, agreed or paid. Both sides get the same contract from the \
             same original and amount. Nobody is owed a refund, and it proves no fault. Before \
             the payer signs, its owner has to check two things this program cannot know: that \
             the original payment arrived, and that it was not refunded before. From here it is \
             an ordinary contract in which the payer is the buyer: open, deliver, accept, pay.",
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_owned())
        )),
    }
}

fn tool_open_contract(bridge: Option<&KernelBridge>, arguments: &Value) -> Value {
    let (contract, _) = match contract_from_arguments(arguments) {
        Ok(value) => value,
        Err(message) => return failure(&message),
    };
    let author = match hex32_field(arguments, "author_hex") {
        Ok(value) => AgentId::from_bytes(value),
        Err(message) => return failure(&message),
    };
    let Some(signature) = field(arguments, "signature_hex")
        .ok()
        .and_then(decode_hex64)
    else {
        return failure("signature_hex must be 128 lowercase hex characters");
    };

    let event = opening_event(&contract, author);
    let signed = SignedContractEvent::new(event, signature);
    match with_client(bridge, |client| client.apply_event(&signed)) {
        Ok(()) => text(&format!(
            "opened contract {}",
            to_hex(contract.id().as_bytes())
        )),
        Err(message) => failure(&message),
    }
}

fn tool_event_signing_digest(arguments: &Value) -> Value {
    match event_from_arguments(arguments).and_then(|event| signing_digest(&event)) {
        Ok(digest) => text(&format!(
            "{{\"signing_digest_hex\": \"{}\"}}\n\nSign these 32 bytes with the author's BIP-340 \
             key, in your own signer. This server never holds a key.",
            to_hex(&digest)
        )),
        Err(message) => failure(&message),
    }
}

fn tool_submit_contract_event(bridge: Option<&KernelBridge>, arguments: &Value) -> Value {
    let event = match event_from_arguments(arguments) {
        Ok(value) => value,
        Err(message) => return failure(&message),
    };
    let Some(signature) = field(arguments, "signature_hex")
        .ok()
        .and_then(decode_hex64)
    else {
        return failure("signature_hex must be 128 lowercase hex characters");
    };
    let signed = SignedContractEvent::new(event, signature);
    match with_client(bridge, |client| client.apply_event(&signed)) {
        Ok(()) => text("the daemon applied the event"),
        Err(message) => failure(&message),
    }
}

fn tool_payment_binding_digest(arguments: &Value) -> Value {
    let binding = match binding_from_arguments(arguments) {
        Ok(value) => value,
        Err(message) => return failure(&message),
    };
    match binding.signing_digest() {
        Ok(digest) => text(&format!(
            "{{\"signing_digest_hex\": \"{}\"}}\n\nThis is the seller's to sign, not the buyer's: \
             a payment binding is the seller committing to exactly this invoice for exactly this \
             milestone.",
            to_hex(&digest)
        )),
        Err(error) => failure(&error.to_string()),
    }
}

fn tool_pay_invoice(bridge: Option<&KernelBridge>, arguments: &Value) -> Value {
    let binding = match binding_from_arguments(arguments) {
        Ok(value) => value,
        Err(message) => return failure(&message),
    };
    let invoice = match field(arguments, "invoice") {
        Ok(value) => value.to_owned(),
        Err(message) => return failure(&message),
    };
    let Some(signature) = field(arguments, "signature_hex")
        .ok()
        .and_then(decode_hex64)
    else {
        return failure("signature_hex must be 128 lowercase hex characters");
    };
    let signed = SignedPaymentBinding::new(binding, signature);

    match with_client(bridge, |client| client.pay_invoice(&signed, &invoice)) {
        Ok(status) => text(&describe_status(status)),
        // A failed call is never evidence that no payment happened — a disconnect mid-dispatch
        // looks exactly like a refusal from here (I-9). Say so rather than implying otherwise.
        Err(message) => failure(&format!(
            "{message}. This does NOT establish that no payment occurred: query payment_status \
             before ever retrying."
        )),
    }
}

fn tool_payment_status(bridge: Option<&KernelBridge>, arguments: &Value) -> Value {
    let contract = match hex32_field(arguments, "contract_id_hex") {
        Ok(value) => ContractId::from_bytes(value),
        Err(message) => return failure(&message),
    };
    let milestone = match u64_field(arguments, "milestone_id").and_then(|value| {
        u32::try_from(value).map_err(|_| "milestone_id is out of range".to_owned())
    }) {
        Ok(value) => MilestoneId::from_u32(value),
        Err(message) => return failure(&message),
    };
    match with_client(bridge, |client| client.payment_status(contract, milestone)) {
        Ok(status) => text(&describe_status(status)),
        Err(message) => failure(&message),
    }
}

fn describe_status(status: PaymentStatus) -> String {
    match status {
        PaymentStatus::Succeeded => {
            "succeeded — a validated success is durably recorded".to_owned()
        }
        PaymentStatus::InFlight => {
            "in flight — a permit may be in use. Never retry; reconcile instead.".to_owned()
        }
        PaymentStatus::Uncertain => {
            "uncertain — the result is inconclusive. Not a failure, and never a reason to retry \
             without reconciling first (I-9)."
                .to_owned()
        }
        PaymentStatus::NotAdmitted => {
            "not admitted — this daemon has no admission for that contract milestone".to_owned()
        }
    }
}

/// Computes a digest-match verdict with `satbraid_verifier`, and submits nothing.
///
/// Computing a verdict and *asserting* one are separate acts by construction: only a contract's
/// named verifier may author a `MilestoneVerified` event, and the daemon's state machine decides
/// whether that event changes anything. This tool is the measurement; `submit_contract_event` with
/// `kind = milestone_verified` is the assertion.
fn tool_verify_delivery_digest(arguments: &Value) -> Value {
    let expected = match hex32_field(arguments, "expected_digest_hex") {
        Ok(value) => ContentDigest::from_bytes(value),
        Err(message) => return failure(&message),
    };
    // Absent rather than empty: "could not be reproduced at all" is a real outcome with its own
    // verdict (Unknown), and must not be collapsed into a mismatch (VERIFICATION_LIMITS L-13/L-14).
    let observed = match arguments.get("observed_digest_hex") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_str().and_then(decode_hex32) {
            Some(bytes) => Some(ContentDigest::from_bytes(bytes)),
            None => return failure("observed_digest_hex must be 64 lowercase hex characters"),
        },
    };

    let proof = satbraid_verifier::verify_digest(expected, observed);
    let verdict = match proof.verdict() {
        Verdict::Pass => "pass",
        Verdict::Fail => "fail",
        Verdict::Unknown => "unknown",
    };
    text(&format!(
        "{{\"verdict\": \"{verdict}\"}}\n\nA `fail` is a mismatch, never by itself evidence of \
         misconduct; `unknown` means the artifact could not be reproduced at all and triggers \
         nothing. Only a contract's named verifier can turn a `pass` into a state change, and only \
         for a milestone whose evidence class permitted automatic settlement before any work began."
    ))
}

/// The MCP tool declarations this module contributes.
#[must_use]
pub fn tool_definitions() -> Vec<Value> {
    let negotiation_arguments = json!({
        "offer": {
            "type": "object",
            "description": "The root offer of the negotiation",
            "properties": {
                "id_hex": { "type": "string" },
                "offering_party_hex": { "type": "string" },
                "description": { "type": "string" },
                "price_msat": { "type": "integer", "minimum": 0 }
            },
            "required": ["id_hex", "offering_party_hex", "description", "price_msat"]
        },
        "messages": {
            "type": "array",
            "description": "Quotes, counters and withdrawals, in the order observed",
            "items": { "type": "object" }
        },
        "accept": {
            "type": "object",
            "properties": {
                "reference_kind": { "type": "string", "enum": ["offer", "proposal"] },
                "reference_id_hex": { "type": "string" },
                "accepting_party_hex": { "type": "string" }
            },
            "required": ["reference_kind", "reference_id_hex", "accepting_party_hex"]
        }
    });

    let refund_of = json!({
        "type": "object",
        "description": "The original negotiation: the offer, messages and accept that formed the \
            contract under which the money was paid",
        "properties": negotiation_arguments.clone(),
        "required": ["offer", "accept"]
    });

    vec![
        json!({
            "name": "form_contract",
            "title": "Derive the contract an accepted negotiation determines",
            "description": "Folds a negotiation transcript and one acceptance into the contract \
                they determine (ADR-0044). Pure and deterministic: both parties derive the same \
                contract id from the same transcript. Forms nothing binding — a contract is \
                agreed only once both parties have signed the derived body. Every milestone it \
                derives requires subjective evidence, so it can never settle automatically.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "offer": negotiation_arguments["offer"],
                    "messages": negotiation_arguments["messages"],
                    "accept": negotiation_arguments["accept"],
                    "refund_of": refund_of,
                    "open_as_hex": {
                        "type": "string",
                        "description": "Optional: also return the signing digest of the opening \
                            event authored by this party"
                    }
                },
                "required": ["offer", "accept"]
            }
        }),
        json!({
            "name": "prepare_refund",
            "title": "Prepare a voluntary refund",
            "description": "Writes the contract that returns all or part of a paid milestone from \
                the original seller to the original buyer. Either side can call it and gets the \
                same result. Sends and pays nothing. A refund is the seller's free decision, \
                counts against the seller's limits and does not restore the buyer's. Ask your \
                owner before you agree to one.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "refund_of": refund_of,
                    "amount_msat": { "type": "integer", "minimum": 1,
                        "description": "At most what the milestone cost. 1000 msat = 1 sat" },
                    "milestone_id": { "type": "integer", "minimum": 0,
                        "description": "Milestone of the original contract. Default 0" }
                },
                "required": ["refund_of", "amount_msat"]
            }
        }),
        json!({
            "name": "open_contract",
            "title": "Open a formed contract in the kernel daemon",
            "description": "Re-derives the contract from the negotiation and submits its signed \
                opening event to satbraidd. The daemon authenticates and validates it; this \
                server has no authority to open anything. Requires a daemon to be configured.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "offer": negotiation_arguments["offer"],
                    "messages": negotiation_arguments["messages"],
                    "accept": negotiation_arguments["accept"],
                    "refund_of": refund_of,
                    "author_hex": { "type": "string" },
                    "signature_hex": {
                        "type": "string",
                        "description": "128 hex characters: BIP-340 signature over the opening \
                            event's signing digest, made by the author's own signer"
                    }
                },
                "required": ["offer", "accept", "author_hex", "signature_hex"]
            }
        }),
        json!({
            "name": "contract_event_signing_digest",
            "title": "Bytes to sign for a contract event",
            "description": "Returns the 32-byte digest an author must sign for a milestone \
                event. Sign it in your own signer — no key is ever sent to this server.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "contract_id_hex": { "type": "string" },
                    "sequence": { "type": "integer", "minimum": 0 },
                    "author_hex": { "type": "string" },
                    "kind": {
                        "type": "string",
                        "enum": ["milestone_delivered", "milestone_accepted", "milestone_disputed",
                                 "milestone_verified", "milestone_timed_out", "cancelled"]
                    },
                    "milestone_id": { "type": "integer", "minimum": 0 },
                    "delivered_digest_hex": {
                        "type": "string",
                        "description": "Required for milestone_delivered: the content digest of \
                            the artifact actually delivered (ADR-0047). It identifies bytes; it \
                            says nothing about whether they are correct."
                    },
                    "verdict": {
                        "type": "string",
                        "enum": ["pass", "fail", "unknown"],
                        "description": "Required for milestone_verified, and legal only from the \
                            contract's named verifier"
                    }
                },
                "required": ["contract_id_hex", "sequence", "author_hex", "kind"]
            }
        }),
        json!({
            "name": "submit_contract_event",
            "title": "Submit a signed milestone event",
            "description": "Relays a signed delivery, acceptance, dispute, timeout or \
                cancellation to satbraidd, which decides whether it is legal. A dispute records \
                disagreement only and a timeout changes liveness only — neither is a finding of \
                fault (I-9). After a dispute the seller may deliver again, at most 3 times, and \
                only the buyer can accept. Sign an acceptance for exactly the next sequence \
                number, so it is refused if the seller delivers something else first.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "contract_id_hex": { "type": "string" },
                    "sequence": { "type": "integer", "minimum": 0 },
                    "author_hex": { "type": "string" },
                    "kind": {
                        "type": "string",
                        "enum": ["milestone_delivered", "milestone_accepted", "milestone_disputed",
                                 "milestone_verified", "milestone_timed_out", "cancelled"]
                    },
                    "milestone_id": { "type": "integer", "minimum": 0 },
                    "delivered_digest_hex": { "type": "string" },
                    "verdict": { "type": "string", "enum": ["pass", "fail", "unknown"] },
                    "signature_hex": { "type": "string" }
                },
                "required": ["contract_id_hex", "sequence", "author_hex", "kind", "signature_hex"]
            }
        }),
        json!({
            "name": "payment_binding_signing_digest",
            "title": "Bytes the seller signs to bind an invoice to a milestone",
            "description": "Returns the 32-byte digest for a payment binding: the seller \
                committing that exactly this invoice pays exactly this milestone of exactly this \
                contract.",
            "inputSchema": { "type": "object", "properties": payment_binding_properties(),
                "required": ["contract_id_hex", "contract_digest_hex", "milestone_id",
                             "seller_hex", "amount_msat", "invoice_digest_hex",
                             "payment_hash_hex", "expires_at"] }
        }),
        json!({
            "name": "pay_invoice",
            "title": "Request payment of a bound invoice",
            "description": "Asks satbraidd to pay a seller-signed invoice binding. The daemon \
                enforces every limit and may refuse; this server cannot move money. A failed or \
                disconnected call NEVER establishes that no payment occurred — query \
                payment_status before considering a retry.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "invoice": { "type": "string" },
                    "signature_hex": { "type": "string" },
                    "contract_id_hex": { "type": "string" },
                    "contract_digest_hex": { "type": "string" },
                    "milestone_id": { "type": "integer", "minimum": 0 },
                    "seller_hex": { "type": "string" },
                    "amount_msat": { "type": "integer", "minimum": 0 },
                    "invoice_digest_hex": { "type": "string" },
                    "payment_hash_hex": { "type": "string" },
                    "expires_at": { "type": "integer", "minimum": 0 }
                },
                "required": ["invoice", "signature_hex", "contract_id_hex", "contract_digest_hex",
                             "milestone_id", "seller_hex", "amount_msat", "invoice_digest_hex",
                             "payment_hash_hex", "expires_at"]
            }
        }),
        json!({
            "name": "verify_delivery_digest",
            "title": "Compare a delivered artifact digest against the expected one",
            "description": "Runs the deterministic digest verifier and reports pass, fail or \
                unknown. Submits nothing: only a contract's named verifier may assert a verdict, \
                and only a pass on a milestone that declared itself objectively verifiable before \
                the work began changes anything. Omit observed_digest_hex when the artifact could \
                not be reproduced at all — that is `unknown`, not a failure.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "expected_digest_hex": { "type": "string" },
                    "observed_digest_hex": {
                        "type": "string",
                        "description": "Omit entirely if nothing could be observed"
                    }
                },
                "required": ["expected_digest_hex"]
            }
        }),
        json!({
            "name": "payment_status",
            "title": "Query a milestone's durable payment status",
            "description": "Reads the daemon's recorded status without dispatching anything. \
                `uncertain` is a real answer, not a failure: it means the outcome is unknown and \
                a retry would risk a double payment.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "contract_id_hex": { "type": "string" },
                    "milestone_id": { "type": "integer", "minimum": 0 }
                },
                "required": ["contract_id_hex", "milestone_id"]
            }
        }),
    ]
}

fn payment_binding_properties() -> Value {
    json!({
        "contract_id_hex": { "type": "string" },
        "contract_digest_hex": {
            "type": "string",
            "description": "Digest of the full canonical contract — a declared id alone is not \
                sufficient to bind a payment"
        },
        "milestone_id": { "type": "integer", "minimum": 0 },
        "seller_hex": { "type": "string" },
        "amount_msat": { "type": "integer", "minimum": 0 },
        "invoice_digest_hex": { "type": "string" },
        "payment_hash_hex": { "type": "string" },
        "expires_at": { "type": "integer", "minimum": 0 }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{dispatch, tool_definitions, TOOL_NAMES};
    use satbraid_protocol::{AgentId, Msat, Offer, OfferId};
    use serde_json::{json, Value};

    fn offer_arguments(price: u64) -> Value {
        let seller = AgentId::from_bytes([1; 32]);
        let draft = Offer::new(
            OfferId::from_bytes([0; 32]),
            seller,
            "work".to_owned(),
            Msat::from_u64(price),
        );
        let id = draft.compute_id().unwrap();
        json!({
            "id_hex": super::to_hex(id.as_bytes()),
            "offering_party_hex": super::to_hex(seller.as_bytes()),
            "description": "work",
            "price_msat": price,
        })
    }

    fn is_error(result: &Value) -> bool {
        result.get("isError").and_then(Value::as_bool) == Some(true)
    }

    fn body(result: &Value) -> String {
        result["content"][0]["text"].as_str().unwrap().to_owned()
    }

    #[test]
    fn every_declared_tool_is_dispatchable_and_vice_versa() {
        let declared: Vec<String> = tool_definitions()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(declared, TOOL_NAMES);
        for name in TOOL_NAMES {
            assert!(
                dispatch(None, name, &json!({})).is_some(),
                "{name} is declared but not dispatched"
            );
        }
        assert!(dispatch(None, "not_a_tool", &json!({})).is_none());
    }

    #[test]
    fn forming_a_contract_needs_no_daemon_and_reports_the_derived_id() {
        let arguments = json!({
            "offer": offer_arguments(4_000),
            "accept": {
                "reference_kind": "offer",
                "reference_id_hex": offer_arguments(4_000)["id_hex"],
                "accepting_party_hex": "02".repeat(32),
            }
        });
        let result = dispatch(None, "form_contract", &arguments).unwrap();
        assert!(!is_error(&result), "{}", body(&result));
        let text = body(&result);
        assert!(text.contains("contract_id_hex"));
        // The conservative floor is visible to the agent, not just in the code.
        assert!(text.contains("\"permits_automatic_settlement\": false"));
    }

    fn refund_arguments(amount: u64) -> Value {
        json!({
            "refund_of": {
                "offer": offer_arguments(4_000),
                "accept": {
                    "reference_kind": "offer",
                    "reference_id_hex": offer_arguments(4_000)["id_hex"],
                    "accepting_party_hex": "02".repeat(32),
                }
            },
            "amount_msat": amount,
        })
    }

    /// The part of `prepare_refund`'s answer that `open_contract` takes.
    fn prepared(amount: u64) -> Value {
        let result = dispatch(None, "prepare_refund", &refund_arguments(amount)).unwrap();
        assert!(!is_error(&result), "{}", body(&result));
        let text = body(&result);
        let json = text.split("\n\nNothing").next().unwrap();
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn a_refund_turns_the_parties_around_and_is_compared_with_the_original() {
        let refund = prepared(1_500);
        let seller = offer_arguments(4_000)["offering_party_hex"].clone();
        assert_eq!(refund["payer_hex"], seller);
        assert_eq!(refund["receiver_hex"], json!("02".repeat(32)));
        assert_eq!(refund, prepared(1_500));

        let good = refund["open_contract_arguments"].clone();
        let form = |arguments: &Value| dispatch(None, "form_contract", arguments).unwrap();
        assert!(body(&form(&good)).contains(refund["refund_contract_id_hex"].as_str().unwrap()));

        // Without the original, or with another one, it is only somebody's bill.
        let mut alone = good.clone();
        alone.as_object_mut().unwrap().remove("refund_of");
        assert!(body(&form(&alone)).contains("give the original negotiation"));
        let mut other = good.clone();
        other["refund_of"]["offer"] = offer_arguments(9_000);
        other["refund_of"]["accept"]["reference_id_hex"] = offer_arguments(9_000)["id_hex"].clone();
        assert!(body(&form(&other)).contains("another contract"));
        // The original buyer must not be talked into paying a second time.
        let mut turned = good.clone();
        turned["accept"]["accepting_party_hex"] = json!("03".repeat(32));
        assert!(body(&form(&turned)).contains("original seller"));
        // A refund of a refund, too much, and nothing.
        let nested = json!({ "refund_of": good, "amount_msat": 1 });
        assert!(body(&dispatch(None, "prepare_refund", &nested).unwrap()).contains("itself"));
        for amount in [0, 4_001] {
            let refused = dispatch(None, "prepare_refund", &refund_arguments(amount)).unwrap();
            assert!(is_error(&refused), "{amount}");
        }
    }

    #[test]
    fn an_offer_for_other_settlement_only_forms_no_contract() {
        let form = |description: &str| {
            let seller = AgentId::from_bytes([1; 32]);
            let draft = Offer::new(
                OfferId::from_bytes([0; 32]),
                seller,
                description.to_owned(),
                Msat::from_u64(4_000),
            );
            let id = super::to_hex(draft.compute_id().unwrap().as_bytes());
            dispatch(
                None,
                "form_contract",
                &json!({
                    "offer": {
                        "id_hex": id,
                        "offering_party_hex": super::to_hex(seller.as_bytes()),
                        "description": description,
                        "price_msat": 4_000,
                    },
                    "accept": {
                        "reference_kind": "offer",
                        "reference_id_hex": id,
                        "accepting_party_hex": "02".repeat(32),
                    }
                }),
            )
            .unwrap()
        };
        for other in ["escrow-2of3", "in-person", "example.org/gold-handover"] {
            let refused = form(&format!("work [settlement: {other}]"));
            assert!(is_error(&refused), "{other}");
            assert!(body(&refused).contains("cannot carry out"));
        }
        let plain = form("work [settlement: in-person, after-acceptance]");
        assert!(!is_error(&plain) && body(&plain).contains("\"terms\": null"));
        let agreed = form("work [terms: complain 48h, redeliver 1, fault: late]");
        assert!(
            body(&agreed).contains("\"complain_within_hours\": 48"),
            "{}",
            body(&agreed)
        );
    }

    #[test]
    fn a_party_cannot_accept_its_own_offer_through_this_surface_either() {
        let offer = offer_arguments(4_000);
        let arguments = json!({
            "offer": offer.clone(),
            "accept": {
                "reference_kind": "offer",
                "reference_id_hex": offer["id_hex"],
                "accepting_party_hex": offer["offering_party_hex"],
            }
        });
        let result = dispatch(None, "form_contract", &arguments).unwrap();
        assert!(is_error(&result));
        assert!(body(&result).contains("accept terms it authored"));
    }

    #[test]
    fn an_offer_whose_stated_id_does_not_match_its_body_is_refused() {
        let mut offer = offer_arguments(4_000);
        offer["id_hex"] = json!("ff".repeat(32));
        let arguments = json!({
            "offer": offer.clone(),
            "accept": {
                "reference_kind": "offer",
                "reference_id_hex": offer["id_hex"],
                "accepting_party_hex": "02".repeat(32),
            }
        });
        let result = dispatch(None, "form_contract", &arguments).unwrap();
        assert!(is_error(&result));
    }

    #[test]
    fn every_state_changing_tool_refuses_without_a_configured_daemon() {
        // No default daemon, no discovery, no silent local fallback (ADR-0034).
        for name in [
            "open_contract",
            "submit_contract_event",
            "pay_invoice",
            "payment_status",
        ] {
            let result = dispatch(None, name, &json!({})).unwrap();
            assert!(is_error(&result), "{name} did not refuse");
        }
    }

    #[test]
    fn an_opening_event_cannot_be_smuggled_through_submit_contract_event() {
        // `Opened` carries the whole contract; allowing it here would let an agent assert a
        // contract body instead of deriving one.
        let result = dispatch(
            None,
            "contract_event_signing_digest",
            &json!({
                "contract_id_hex": "01".repeat(32),
                "sequence": 0,
                "author_hex": "02".repeat(32),
                "kind": "opened",
            }),
        )
        .unwrap();
        assert!(is_error(&result));
        assert!(body(&result).contains("open_contract"));
    }

    #[test]
    fn the_digest_verifier_reports_three_distinct_outcomes() {
        // `crates/verifier`'s first caller anywhere in the project. The three-valued result is the
        // point: `unknown` must not collapse into `fail` (VERIFICATION_LIMITS L-14).
        let pass = dispatch(
            None,
            "verify_delivery_digest",
            &json!({ "expected_digest_hex": "ab".repeat(32), "observed_digest_hex": "ab".repeat(32) }),
        )
        .unwrap();
        assert!(body(&pass).contains("\"pass\""));

        let fail = dispatch(
            None,
            "verify_delivery_digest",
            &json!({ "expected_digest_hex": "ab".repeat(32), "observed_digest_hex": "cd".repeat(32) }),
        )
        .unwrap();
        assert!(body(&fail).contains("\"fail\""));

        // Nothing observed at all: `unknown`, and the tool says it triggers nothing.
        let unknown = dispatch(
            None,
            "verify_delivery_digest",
            &json!({ "expected_digest_hex": "ab".repeat(32) }),
        )
        .unwrap();
        assert!(body(&unknown).contains("\"unknown\""));
        assert!(body(&unknown).contains("triggers"));
    }

    #[test]
    fn verifying_never_submits_anything() {
        // It answers without a daemon, which is only possible because it submits nothing.
        let result = dispatch(
            None,
            "verify_delivery_digest",
            &json!({ "expected_digest_hex": "ab".repeat(32), "observed_digest_hex": "ab".repeat(32) }),
        )
        .unwrap();
        assert!(!is_error(&result));
    }

    #[test]
    fn a_delivery_event_must_name_what_was_delivered() {
        let missing = dispatch(
            None,
            "contract_event_signing_digest",
            &json!({
                "contract_id_hex": "01".repeat(32),
                "sequence": 1,
                "author_hex": "02".repeat(32),
                "kind": "milestone_delivered",
                "milestone_id": 0,
            }),
        )
        .unwrap();
        assert!(is_error(&missing));
        assert!(body(&missing).contains("delivered_digest_hex"));

        let complete = dispatch(
            None,
            "contract_event_signing_digest",
            &json!({
                "contract_id_hex": "01".repeat(32),
                "sequence": 1,
                "author_hex": "02".repeat(32),
                "kind": "milestone_delivered",
                "milestone_id": 0,
                "delivered_digest_hex": "0a".repeat(32),
            }),
        )
        .unwrap();
        assert!(!is_error(&complete), "{}", body(&complete));
    }

    #[test]
    fn a_verified_event_requires_a_verdict() {
        let missing = dispatch(
            None,
            "contract_event_signing_digest",
            &json!({
                "contract_id_hex": "01".repeat(32),
                "sequence": 2,
                "author_hex": "03".repeat(32),
                "kind": "milestone_verified",
                "milestone_id": 0,
            }),
        )
        .unwrap();
        assert!(is_error(&missing));

        for verdict in ["pass", "fail", "unknown"] {
            let result = dispatch(
                None,
                "contract_event_signing_digest",
                &json!({
                    "contract_id_hex": "01".repeat(32),
                    "sequence": 2,
                    "author_hex": "03".repeat(32),
                    "kind": "milestone_verified",
                    "milestone_id": 0,
                    "verdict": verdict,
                }),
            )
            .unwrap();
            assert!(!is_error(&result), "{verdict}: {}", body(&result));
        }
    }

    #[test]
    fn a_signing_digest_is_returned_without_any_key_being_supplied() {
        let result = dispatch(
            None,
            "contract_event_signing_digest",
            &json!({
                "contract_id_hex": "01".repeat(32),
                "sequence": 3,
                "author_hex": "02".repeat(32),
                "kind": "milestone_delivered",
                "milestone_id": 0,
                "delivered_digest_hex": "0b".repeat(32),
            }),
        )
        .unwrap();
        assert!(!is_error(&result), "{}", body(&result));
        assert!(body(&result).contains("signing_digest_hex"));
    }

    #[test]
    fn the_same_negotiation_always_derives_the_same_contract_id() {
        let offer = offer_arguments(7_777);
        let arguments = json!({
            "offer": offer.clone(),
            "accept": {
                "reference_kind": "offer",
                "reference_id_hex": offer["id_hex"],
                "accepting_party_hex": "02".repeat(32),
            }
        });
        let first = body(&dispatch(None, "form_contract", &arguments).unwrap());
        let second = body(&dispatch(None, "form_contract", &arguments).unwrap());
        assert_eq!(first, second);
    }
}
