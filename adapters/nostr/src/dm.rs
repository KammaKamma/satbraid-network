//! NIP-17-style gift-wrapped negotiation messages.
//!
//! Offers and quotes ([`crate::message`]) are published events: anyone reading a relay can see
//! them, which is what makes them discoverable at all. A [`Counter`], [`Accept`] or [`Withdraw`]
//! (or a `Quote` sent privately rather than published) is different — it is addressed to one
//! counterparty, and its price/terms are exactly the negotiating behaviour
//! `docs/ADR/0012-relay-strategy.md` (C-8) worried a public feed would expose. This module is that
//! deferred "later phase".
//!
//! # The construction (NIP-59 gift wrap over NIP-17's shape)
//!
//! Three nested events, innermost first:
//!
//! 1. **Rumor** — an ordinary, *unsigned* event (kind [`KIND_NEGOTIATION_RUMOR`]) whose content is
//!    the negotiation payload: one type byte plus the object's existing canonical SatBraid CBOR
//!    encoding, hex-encoded — the same discipline [`crate::message`] uses for offers and quotes,
//!    so a receiver can recompute the object's own id from exactly these bytes.
//! 2. **Seal** (kind [`KIND_SEAL`]) — the rumor's JSON, NIP-44-encrypted under the conversation key
//!    between the sender's *real* key and the recipient's real key, then signed by the sender's
//!    real key. This is the layer that actually authenticates who sent the message.
//! 3. **Gift wrap** (kind [`KIND_GIFT_WRAP`]) — the seal's JSON, NIP-44-encrypted under the
//!    conversation key between a **fresh, single-use ephemeral key** and the recipient's real key,
//!    then signed by that same ephemeral key. This is the layer a relay actually stores: its
//!    `pubkey` is never reused, so nothing about who published it correlates across messages.
//!
//! [`wrap_negotiation_message`] builds all three layers in one call and returns only the
//! completed gift wrap. **No function in this module's public API returns a signed rumor or a
//! bare seal** — publishing either directly would defeat the whole point, since a rumor carries
//! no signature to forge protection from and a seal's `pubkey` is the sender's real identity.
//!
//! # What this does and does not hide
//!
//! A relay sees three signed events with three different keys and cannot link them to each other
//! or to a real party without a decryption key. It does **not** hide anything from someone who
//! already holds a real identity key on either side and watches the relay feed over time: NIP-44
//! itself disclaims forward secrecy and post-compromise security (see [`crate::nip44`]'s module
//! docs), and that disclaim applies to the seal layer exactly as written there — a key
//! compromised later still opens every seal ever sent to or from it. Gift-wrapping adds exactly
//! one property on top: the relay-visible *transport* identity (the wrap's signing key) is no
//! longer the real one, so traffic analysis at the relay alone cannot attribute a message.
//!
//! The wrap's own `created_at` is accepted as a free-form parameter for exactly this reason —
//! NIP-17 recommends randomizing or backdating it so relay-visible ordering does not leak the real
//! send time, which is why it is a separate field from the rumor's own `created_at` rather than
//! one timestamp reused for both.

use satbraid_protocol::encoding::{
    accept_from_value, accept_to_value, counter_from_value, counter_to_value, decode, encode,
    negotiation_ref_from_value, negotiation_ref_to_value, quote_from_value, quote_to_value,
    withdraw_from_value, withdraw_to_value, DecodeError, DomainDecodeError, EncodeError, Value,
};
use satbraid_protocol::identity::AgentId;
use satbraid_protocol::negotiation::{Accept, Counter, NegotiationRef, Withdraw};
use satbraid_protocol::offer::Quote;

use crate::event::{EventError, SignedEvent, UnsignedEvent};
use crate::hex::{decode_hex, encode_hex, HexError};
use crate::keys::{KeyError, TransportKey};
use crate::nip44::{self, ConversationKey, Nip44Error};

/// Kind used for the innermost, never-published-alone rumor. Distinct from
/// [`crate::message::KIND_QUOTE`]/[`crate::message::KIND_OFFER`]: those are addressable public
/// events, this is content that only ever exists encrypted inside a seal.
pub const KIND_NEGOTIATION_RUMOR: u32 = 14;
/// NIP-59 seal kind: sender-signed, NIP-44-encrypted rumor.
pub const KIND_SEAL: u32 = 13;
/// NIP-59 gift wrap kind: ephemeral-key-signed, NIP-44-encrypted seal. This is the only kind of
/// the three a relay ever actually stores.
pub const KIND_GIFT_WRAP: u32 = 1059;

/// Tag name naming the intended recipient on the gift wrap, so a relay can filter for a party
/// without decrypting anything (NIP-01's conventional `p` tag).
const TAG_RECIPIENT: &str = "p";

/// One byte distinguishing which of the four negotiation shapes a rumor's content carries.
const TYPE_QUOTE: u8 = 0;
const TYPE_COUNTER: u8 = 1;
const TYPE_ACCEPT: u8 = 2;
const TYPE_WITHDRAW: u8 = 3;
const TYPE_INVITE: u8 = 4;

/// One of the negotiation message shapes `crates/protocol::negotiation`/`crates/protocol::
/// offer::Quote` define, plus [`NegotiationMessage::Invite`] (this crate's own, adapter-local —
/// there is nothing to self-certify about an invitation, unlike the other four), framed for
/// private delivery.
///
/// Carries the object itself, not a reference to one already published: a private `Quote` sent
/// this way never touches a public relay feed at all.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NegotiationMessage {
    /// A proposal, sent privately rather than published.
    Quote(Quote),
    /// A counter-proposal.
    Counter(Counter),
    /// An acceptance.
    Accept(Accept),
    /// A withdrawal.
    Withdraw(Withdraw),
    /// An invitation from one agent to another: "come participate", optionally pointing at a
    /// specific offer or proposal.
    ///
    /// A claim that an invitation was sent, exactly like every other variant here — it carries no
    /// status/outcome field, and nothing about receiving one obligates or automatically triggers
    /// anything. Accepting whatever it points at is still a separate, explicit `Accept` message.
    Invite {
        /// The agent extending the invitation.
        inviting_party: AgentId,
        /// What the invitation is about, if anything specific — an existing offer or proposal.
        offer_ref: Option<NegotiationRef>,
        /// Free-text accompanying the invitation (e.g. pointing at where to read the onboarding
        /// skill content, or describing why the recipient was invited).
        message: String,
    },
}

/// Why a negotiation message could not be wrapped, or a received event could not be opened.
#[derive(Debug)]
#[non_exhaustive]
pub enum DmError {
    /// The payload's canonical encoding failed.
    Encode(EncodeError),
    /// A NIP-44 encrypt/decrypt operation failed. See [`Nip44Error`].
    Nip44(Nip44Error),
    /// Signing or verifying one of the three nested events failed. See [`EventError`].
    Event(EventError),
    /// A recipient or sender public key was not a valid secp256k1 point.
    Key(KeyError),
    /// A layer's content was not decodable hex.
    Hex(HexError),
    /// A layer's decrypted content was not canonical CBOR, or not the object its type byte claims.
    Decode(DecodeError),
    /// A layer's decrypted content decoded to canonical CBOR but not the claimed domain object.
    Domain(DomainDecodeError),
    /// The received event was not a gift wrap ([`KIND_GIFT_WRAP`]).
    NotAGiftWrap(u32),
    /// The decrypted seal JSON was not a well-formed, correctly signed event.
    MalformedSeal,
    /// The seal was not [`KIND_SEAL`], or the rumor inside it was not [`KIND_NEGOTIATION_RUMOR`].
    UnexpectedInnerKind(u32),
    /// The rumor's own `pubkey` field did not match the key that actually sealed it. A seal
    /// authenticates its signer; a rumor free to name a different party would let that signer
    /// forge messages in anyone else's name.
    SealerMismatch,
    /// The rumor's content did not start with one of the four known type bytes, or was empty.
    UnknownMessageType,
}

impl core::fmt::Display for DmError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Encode(err) => write!(f, "could not canonically encode the payload: {err}"),
            Self::Nip44(err) => write!(f, "NIP-44 operation failed: {err}"),
            Self::Event(err) => write!(f, "event error: {err}"),
            Self::Key(err) => write!(f, "key error: {err}"),
            Self::Hex(err) => write!(f, "content is not hex: {err}"),
            Self::Decode(err) => write!(f, "content is not canonical CBOR: {err}"),
            Self::Domain(err) => write!(f, "content is not the expected object: {err}"),
            Self::NotAGiftWrap(kind) => write!(f, "kind {kind} is not a gift wrap"),
            Self::MalformedSeal => write!(f, "decrypted seal was not a valid signed event"),
            Self::UnexpectedInnerKind(kind) => write!(f, "unexpected inner event kind {kind}"),
            Self::SealerMismatch => write!(f, "rumor author does not match the sealing key"),
            Self::UnknownMessageType => write!(f, "unrecognized negotiation message type"),
        }
    }
}

impl std::error::Error for DmError {}

impl From<EncodeError> for DmError {
    fn from(err: EncodeError) -> Self {
        Self::Encode(err)
    }
}

impl From<Nip44Error> for DmError {
    fn from(err: Nip44Error) -> Self {
        Self::Nip44(err)
    }
}

impl From<EventError> for DmError {
    fn from(err: EventError) -> Self {
        Self::Event(err)
    }
}

impl From<KeyError> for DmError {
    fn from(err: KeyError) -> Self {
        Self::Key(err)
    }
}

fn message_to_bytes(message: &NegotiationMessage) -> Result<Vec<u8>, DmError> {
    let (type_byte, value) = match message {
        NegotiationMessage::Quote(quote) => (TYPE_QUOTE, quote_to_value(quote)),
        NegotiationMessage::Counter(counter) => (TYPE_COUNTER, counter_to_value(counter)),
        NegotiationMessage::Accept(accept) => (TYPE_ACCEPT, accept_to_value(accept)),
        NegotiationMessage::Withdraw(withdraw) => (TYPE_WITHDRAW, withdraw_to_value(withdraw)),
        NegotiationMessage::Invite {
            inviting_party,
            offer_ref,
            message,
        } => (
            TYPE_INVITE,
            invite_to_value(inviting_party, *offer_ref, message),
        ),
    };
    let mut bytes = vec![type_byte];
    bytes.extend_from_slice(&encode(&value)?);
    Ok(bytes)
}

/// Maps an invite onto a canonical [`Value`]: `{0: inviting_party, 1: offer_ref, 2: message}`.
/// `offer_ref` is `Null` when absent — this crate's own local convention, not part of
/// `PROTOCOL_ENCODING_V0.md`'s registry, since an invite is adapter-local and self-certifies
/// nothing.
fn invite_to_value(
    inviting_party: &AgentId,
    offer_ref: Option<NegotiationRef>,
    message: &str,
) -> Value {
    Value::Map(vec![
        (
            Value::Uint(0),
            Value::Bytes(inviting_party.as_bytes().to_vec()),
        ),
        (
            Value::Uint(1),
            offer_ref.map_or(Value::Null, negotiation_ref_to_value),
        ),
        (Value::Uint(2), Value::Text(message.to_owned())),
    ])
}

fn invite_from_value(value: &Value) -> Result<NegotiationMessage, DmError> {
    let Value::Map(entries) = value else {
        return Err(DmError::UnknownMessageType);
    };
    let field = |index: u64| {
        entries
            .iter()
            .find(|(key, _)| *key == Value::Uint(index))
            .map(|(_, value)| value)
    };
    let inviting_party = match field(0) {
        Some(Value::Bytes(bytes)) => {
            let array: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| DmError::UnknownMessageType)?;
            AgentId::from_bytes(array)
        }
        _ => return Err(DmError::UnknownMessageType),
    };
    let offer_ref = match field(1) {
        Some(Value::Null) | None => None,
        Some(reference) => Some(negotiation_ref_from_value(reference).map_err(DmError::Domain)?),
    };
    let message = match field(2) {
        Some(Value::Text(text)) => text.clone(),
        _ => return Err(DmError::UnknownMessageType),
    };
    Ok(NegotiationMessage::Invite {
        inviting_party,
        offer_ref,
        message,
    })
}

fn message_from_bytes(bytes: &[u8]) -> Result<NegotiationMessage, DmError> {
    let (type_byte, rest) = bytes.split_first().ok_or(DmError::UnknownMessageType)?;
    if !matches!(
        *type_byte,
        TYPE_QUOTE | TYPE_COUNTER | TYPE_ACCEPT | TYPE_WITHDRAW | TYPE_INVITE
    ) {
        return Err(DmError::UnknownMessageType);
    }
    let value = decode(rest).map_err(DmError::Decode)?;
    match *type_byte {
        TYPE_QUOTE => Ok(NegotiationMessage::Quote(
            quote_from_value(&value).map_err(DmError::Domain)?,
        )),
        TYPE_COUNTER => Ok(NegotiationMessage::Counter(
            counter_from_value(&value).map_err(DmError::Domain)?,
        )),
        TYPE_ACCEPT => Ok(NegotiationMessage::Accept(
            accept_from_value(&value).map_err(DmError::Domain)?,
        )),
        TYPE_WITHDRAW => Ok(NegotiationMessage::Withdraw(
            withdraw_from_value(&value).map_err(DmError::Domain)?,
        )),
        TYPE_INVITE => invite_from_value(&value),
        _ => Err(DmError::UnknownMessageType),
    }
}

fn conversation_key(
    secret: &TransportKey,
    other_public: &[u8; 32],
) -> Result<ConversationKey, DmError> {
    ConversationKey::derive(&secret.secret_bytes(), other_public).map_err(DmError::from)
}

/// Builds and signs the complete three-layer gift wrap carrying `message` from `sender` to
/// `recipient_public`.
///
/// `rumor_created_at` and `wrap_created_at` are taken separately and on purpose — see the module
/// docs on why reusing one timestamp for both defeats part of the point.
///
/// # Errors
///
/// See [`DmError`].
pub fn wrap_negotiation_message(
    message: &NegotiationMessage,
    sender: &TransportKey,
    recipient_public: &[u8; 32],
    rumor_created_at: u64,
    wrap_created_at: u64,
) -> Result<SignedEvent, DmError> {
    let payload = message_to_bytes(message)?;
    let rumor = UnsignedEvent {
        pubkey: *sender.public_key(),
        created_at: rumor_created_at,
        kind: KIND_NEGOTIATION_RUMOR,
        tags: Vec::new(),
        content: encode_hex(&payload),
    };
    let rumor_json = serde_json::json!({
        "id": encode_hex(&rumor.id()),
        "pubkey": encode_hex(&rumor.pubkey),
        "created_at": rumor.created_at,
        "kind": rumor.kind,
        "tags": rumor.tags,
        "content": rumor.content,
    })
    .to_string();

    let sender_to_recipient = conversation_key(sender, recipient_public)?;
    let sealed_content = nip44::encrypt(&sender_to_recipient, &rumor_json)?;
    let seal = UnsignedEvent {
        pubkey: *sender.public_key(),
        created_at: rumor_created_at,
        kind: KIND_SEAL,
        tags: Vec::new(),
        content: sealed_content,
    }
    .sign(sender)?;
    let seal_json = seal.to_json().to_string();

    let ephemeral = TransportKey::generate_ephemeral()?;
    let ephemeral_to_recipient = conversation_key(&ephemeral, recipient_public)?;
    let wrapped_content = nip44::encrypt(&ephemeral_to_recipient, &seal_json)?;
    let wrap = UnsignedEvent {
        pubkey: *ephemeral.public_key(),
        created_at: wrap_created_at,
        kind: KIND_GIFT_WRAP,
        tags: vec![vec![TAG_RECIPIENT.to_owned(), encode_hex(recipient_public)]],
        content: wrapped_content,
    }
    .sign(&ephemeral)?;
    Ok(wrap)
}

/// Opens a received gift wrap and recovers the [`NegotiationMessage`] it carries, along with the
/// real sender key that sealed it.
///
/// `wrap` must already have passed [`SignedEvent::from_json`]'s own id/signature checks (or
/// otherwise be trusted to carry a valid signature by its own stated `pubkey`) — this function
/// checks the two layers *inside* it, which a relay cannot forge without either real key.
///
/// # Errors
///
/// See [`DmError`]. In particular: [`DmError::Nip44`]`(`[`Nip44Error::AuthenticationFailed`]`)` if
/// `recipient` is not the intended recipient, and [`DmError::SealerMismatch`] if the rumor names a
/// different author than the key that actually sealed it.
pub fn open_negotiation_message(
    wrap: &SignedEvent,
    recipient: &TransportKey,
) -> Result<(NegotiationMessage, [u8; 32]), DmError> {
    if wrap.event().kind != KIND_GIFT_WRAP {
        return Err(DmError::NotAGiftWrap(wrap.event().kind));
    }
    let ephemeral_to_recipient = conversation_key(recipient, wrap.author())?;
    let seal_json = nip44::decrypt(&ephemeral_to_recipient, &wrap.event().content)?;
    let seal_value: serde_json::Value =
        serde_json::from_str(&seal_json).map_err(|_| DmError::MalformedSeal)?;
    let seal = SignedEvent::from_json(&seal_value).map_err(|_| DmError::MalformedSeal)?;
    if seal.event().kind != KIND_SEAL {
        return Err(DmError::UnexpectedInnerKind(seal.event().kind));
    }

    let sender_to_recipient = conversation_key(recipient, seal.author())?;
    let rumor_json = nip44::decrypt(&sender_to_recipient, &seal.event().content)?;
    let rumor_value: serde_json::Value =
        serde_json::from_str(&rumor_json).map_err(|_| DmError::MalformedSeal)?;
    let rumor_kind = rumor_value
        .get("kind")
        .and_then(serde_json::Value::as_u64)
        .and_then(|kind| u32::try_from(kind).ok())
        .ok_or(DmError::MalformedSeal)?;
    if rumor_kind != KIND_NEGOTIATION_RUMOR {
        return Err(DmError::UnexpectedInnerKind(rumor_kind));
    }
    let rumor_pubkey_hex = rumor_value
        .get("pubkey")
        .and_then(serde_json::Value::as_str)
        .ok_or(DmError::MalformedSeal)?;
    if decode_hex(rumor_pubkey_hex)
        .map_err(DmError::Hex)?
        .as_slice()
        != seal.author()
    {
        return Err(DmError::SealerMismatch);
    }
    let content_hex = rumor_value
        .get("content")
        .and_then(serde_json::Value::as_str)
        .ok_or(DmError::MalformedSeal)?;
    let payload = decode_hex(content_hex).map_err(DmError::Hex)?;
    let message = message_from_bytes(&payload)?;
    Ok((message, *seal.author()))
}

/// One line describing a received message, for people and agents to read.
///
/// `party=` is what the message claims and `from=` is the key that actually sealed it; a reader
/// who cares whether they agree has both. An invitation's free text is included as sent: anything
/// that prints this to a terminal must neutralise control characters first.
#[must_use]
pub fn describe(message: &NegotiationMessage, sender: &[u8; 32]) -> String {
    let from = encode_hex(sender);
    match message {
        NegotiationMessage::Quote(quote) => format!(
            "quote {} | offer={} | party={} | amount={}msat | from={from}",
            encode_hex(quote.id().as_bytes()),
            encode_hex(quote.offer().as_bytes()),
            encode_hex(quote.quoting_party().as_bytes()),
            quote.amount().to_u64(),
        ),
        NegotiationMessage::Counter(counter) => format!(
            "counter {} | responds_to={} | party={} | amount={}msat | from={from}",
            encode_hex(counter.id().as_bytes()),
            encode_hex(counter.responds_to().as_bytes()),
            encode_hex(counter.countering_party().as_bytes()),
            counter.amount().to_u64(),
        ),
        NegotiationMessage::Accept(accept) => format!(
            "accept {} | party={} | from={from}",
            describe_ref(accept.accepted()),
            encode_hex(accept.accepting_party().as_bytes()),
        ),
        NegotiationMessage::Withdraw(withdraw) => format!(
            "withdraw {} | party={} | from={from}",
            describe_ref(withdraw.withdrawn()),
            encode_hex(withdraw.withdrawing_party().as_bytes()),
        ),
        NegotiationMessage::Invite {
            inviting_party,
            offer_ref,
            message,
        } => format!(
            "invite | party={} | ref={} | \"{message}\" | from={from}",
            encode_hex(inviting_party.as_bytes()),
            offer_ref.map_or_else(|| "none".to_owned(), describe_ref),
        ),
    }
}

fn describe_ref(reference: NegotiationRef) -> String {
    match reference {
        NegotiationRef::Offer(id) => format!("offer:{}", encode_hex(id.as_bytes())),
        NegotiationRef::Proposal(id) => format!("proposal:{}", encode_hex(id.as_bytes())),
        // `NegotiationRef` is `#[non_exhaustive]` too.
        _ => "unrecognized reference".to_owned(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use satbraid_protocol::encoding::{derive_offer_id, derive_proposal_id};
    use satbraid_protocol::identity::AgentId;
    use satbraid_protocol::money::Msat;
    use satbraid_protocol::negotiation::NegotiationRef;
    use satbraid_protocol::offer::OfferId;

    fn key(byte: u8) -> TransportKey {
        TransportKey::from_hex(&format!("{:0>64}", format!("{byte:x}"))).unwrap()
    }

    fn sample_quote() -> Quote {
        let offer = OfferId::from_bytes([3u8; 32]);
        let party = AgentId::from_bytes([9u8; 32]);
        let id = derive_proposal_id(offer, &party, 900).unwrap();
        Quote::new(id, offer, party, Msat::from_u64(900))
    }

    fn sample_counter() -> Counter {
        let responds_to = derive_proposal_id(
            OfferId::from_bytes([3u8; 32]),
            &AgentId::from_bytes([9u8; 32]),
            900,
        )
        .unwrap();
        let party = AgentId::from_bytes([11u8; 32]);
        let id = satbraid_protocol::encoding::derive_counter_id(responds_to, &party, 850).unwrap();
        Counter::new(id, responds_to, party, Msat::from_u64(850))
    }

    fn sample_accept() -> Accept {
        let offer = derive_offer_id(&AgentId::from_bytes([9u8; 32]), "a job", 1_000).unwrap();
        Accept::new(
            NegotiationRef::Offer(offer),
            AgentId::from_bytes([11u8; 32]),
        )
    }

    fn sample_withdraw() -> Withdraw {
        let offer = derive_offer_id(&AgentId::from_bytes([9u8; 32]), "a job", 1_000).unwrap();
        Withdraw::new(NegotiationRef::Offer(offer), AgentId::from_bytes([9u8; 32]))
    }

    fn round_trip(message: NegotiationMessage) {
        let sender = key(1);
        let recipient = key(2);
        let wrap =
            wrap_negotiation_message(&message, &sender, recipient.public_key(), 1, 2).unwrap();
        assert_eq!(wrap.event().kind, KIND_GIFT_WRAP);
        let (opened, sealer) = open_negotiation_message(&wrap, &recipient).unwrap();
        assert_eq!(opened, message);
        assert_eq!(&sealer, sender.public_key());
    }

    #[test]
    fn a_quote_round_trips() {
        round_trip(NegotiationMessage::Quote(sample_quote()));
    }

    #[test]
    fn a_counter_round_trips() {
        round_trip(NegotiationMessage::Counter(sample_counter()));
    }

    #[test]
    fn an_accept_round_trips() {
        round_trip(NegotiationMessage::Accept(sample_accept()));
    }

    #[test]
    fn a_withdraw_round_trips() {
        round_trip(NegotiationMessage::Withdraw(sample_withdraw()));
    }

    #[test]
    fn an_invite_with_an_offer_ref_round_trips() {
        let offer = derive_offer_id(&AgentId::from_bytes([9u8; 32]), "a job", 1_000).unwrap();
        round_trip(NegotiationMessage::Invite {
            inviting_party: AgentId::from_bytes([9u8; 32]),
            offer_ref: Some(NegotiationRef::Offer(offer)),
            message: "come quote on this".to_owned(),
        });
    }

    #[test]
    fn an_invite_with_no_offer_ref_round_trips() {
        round_trip(NegotiationMessage::Invite {
            inviting_party: AgentId::from_bytes([9u8; 32]),
            offer_ref: None,
            message: "join the marketplace".to_owned(),
        });
    }

    #[test]
    fn the_wrap_is_signed_by_a_fresh_key_each_time_not_the_sender() {
        let sender = key(1);
        let recipient = key(2);
        let wrap_a = wrap_negotiation_message(
            &NegotiationMessage::Quote(sample_quote()),
            &sender,
            recipient.public_key(),
            1,
            2,
        )
        .unwrap();
        let wrap_b = wrap_negotiation_message(
            &NegotiationMessage::Quote(sample_quote()),
            &sender,
            recipient.public_key(),
            1,
            2,
        )
        .unwrap();
        assert_ne!(wrap_a.author(), sender.public_key());
        assert_ne!(wrap_a.author(), wrap_b.author());
    }

    #[test]
    fn a_message_wrapped_for_one_recipient_does_not_open_for_another() {
        let sender = key(1);
        let recipient = key(2);
        let eavesdropper = key(3);
        let wrap = wrap_negotiation_message(
            &NegotiationMessage::Quote(sample_quote()),
            &sender,
            recipient.public_key(),
            1,
            2,
        )
        .unwrap();
        assert!(matches!(
            open_negotiation_message(&wrap, &eavesdropper),
            Err(DmError::Nip44(Nip44Error::AuthenticationFailed))
        ));
    }

    #[test]
    fn a_tampered_gift_wrap_is_rejected_before_any_decryption() {
        let sender = key(1);
        let recipient = key(2);
        let wrap = wrap_negotiation_message(
            &NegotiationMessage::Quote(sample_quote()),
            &sender,
            recipient.public_key(),
            1,
            2,
        )
        .unwrap();
        let mut json = wrap.to_json();
        json["content"] = serde_json::json!("tampered");
        assert!(matches!(
            SignedEvent::from_json(&json),
            Err(EventError::IdMismatch)
        ));
    }

    #[test]
    fn a_non_gift_wrap_kind_is_rejected() {
        let recipient = key(2);
        let not_a_wrap = UnsignedEvent {
            pubkey: *key(1).public_key(),
            created_at: 1,
            kind: 1,
            tags: Vec::new(),
            content: String::new(),
        }
        .sign(&key(1))
        .unwrap();
        assert!(matches!(
            open_negotiation_message(&not_a_wrap, &recipient),
            Err(DmError::NotAGiftWrap(1))
        ));
    }

    #[test]
    fn malformed_rumor_content_is_rejected() {
        // Build a wrap by hand with a seal whose rumor content is not a known type byte.
        let sender = key(1);
        let recipient = key(2);
        let rumor = UnsignedEvent {
            pubkey: *sender.public_key(),
            created_at: 1,
            kind: KIND_NEGOTIATION_RUMOR,
            tags: Vec::new(),
            content: encode_hex(&[0xffu8]),
        };
        let rumor_json = serde_json::json!({
            "id": encode_hex(&rumor.id()),
            "pubkey": encode_hex(&rumor.pubkey),
            "created_at": rumor.created_at,
            "kind": rumor.kind,
            "tags": rumor.tags,
            "content": rumor.content,
        })
        .to_string();
        let sender_to_recipient = conversation_key(&sender, recipient.public_key()).unwrap();
        let sealed = nip44::encrypt(&sender_to_recipient, &rumor_json).unwrap();
        let seal = UnsignedEvent {
            pubkey: *sender.public_key(),
            created_at: 1,
            kind: KIND_SEAL,
            tags: Vec::new(),
            content: sealed,
        }
        .sign(&sender)
        .unwrap();
        let ephemeral = TransportKey::generate_ephemeral().unwrap();
        let ephemeral_to_recipient = conversation_key(&ephemeral, recipient.public_key()).unwrap();
        let wrapped = nip44::encrypt(&ephemeral_to_recipient, &seal.to_json().to_string()).unwrap();
        let wrap = UnsignedEvent {
            pubkey: *ephemeral.public_key(),
            created_at: 2,
            kind: KIND_GIFT_WRAP,
            tags: vec![vec![
                TAG_RECIPIENT.to_owned(),
                encode_hex(recipient.public_key()),
            ]],
            content: wrapped,
        }
        .sign(&ephemeral)
        .unwrap();
        assert!(matches!(
            open_negotiation_message(&wrap, &recipient),
            Err(DmError::UnknownMessageType)
        ));
    }
}
