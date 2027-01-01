//! Mapping SatBraid domain objects onto Nostr events, and back.
//!
//! # What travels in the content field
//!
//! The object's **canonical SatBraid encoding**, hex-encoded — `encode(offer_to_value(&offer))`
//! from `satbraid_protocol::encoding`, not a JSON re-description of it. That matters for one
//! concrete reason: an `OfferId` is a hash over exactly those bytes
//! (`PROTOCOL_ENCODING_V0.md` § 3.4), so a receiver can recompute the id and check the sender's
//! claim. A JSON payload would force the receiver to re-encode before it could check anything, and
//! any disagreement about how to re-encode would surface as an id mismatch that looks like fraud.
//!
//! Hex rather than base64: nothing else in this adapter needs base64, offers are a few hundred
//! bytes, and a dependency avoided is a dependency that cannot break.
//!
//! # Event kinds — provisional, and not yet registered
//!
//! [`KIND_OFFER`] and [`KIND_QUOTE`] sit in NIP-01's *addressable* range (30000–39999), where the
//! `d` tag identifies the object and a later event from the same author with the same `d` replaces
//! the earlier one. That is the right shape here: republishing an offer under its own id is an
//! repeated publication. SatBraid additionally recomputes the self-certifying `OfferId`, so a
//! changed body must use a changed id even though Nostr addressable events support replacement.
//!
//! **The two numbers themselves are provisional and claim nothing.** They are not registered in
//! any NIP, and another application may already use them. Settling this before anything is
//! published to public relays at scale is an open item — NIP-99 classified listings is the obvious
//! candidate to adopt instead, but adopting it requires verifying its schema against the primary
//! source first, which `docs/EXTERNAL_TECH_STATUS.md` has not yet done (the Nostr row is still
//! `NEEDS_EXTERNAL_VERIFICATION`). Using a registered kind with a schema this adapter guessed at
//! would be worse than using an unregistered one honestly.
//!
//! # This module authenticates nothing
//!
//! An event's author key and the `offering_party` inside its payload are two independent things,
//! and nothing here requires them to match — see [`crate::keys`] for why that is the operator's
//! choice. Any client may publish an offer naming any party, exactly as in `adapters/mcp`. The
//! `Offer` that comes out of [`offer_from_event`] is a claim, not a verified capability
//! (I-10, I-11).

use satbraid_market::{settlement, terms};
use satbraid_protocol::encoding::{
    decode, encode, offer_from_value, offer_to_value, quote_from_value, quote_to_value,
};
use satbraid_protocol::offer::{Offer, OfferId, Quote};

use crate::event::{EventError, SignedEvent, UnsignedEvent};
use crate::hex::{decode_hex, encode_hex, HexError};
use crate::keys::TransportKey;

/// Standard NIP-99 addressable classified listing event kind.
pub const KIND_CLASSIFIED_LISTING: u32 = 30_402;
/// Addressable event kind carrying a SatBraid `Offer`. Provisional (legacy) — see the module docs.
pub const KIND_OFFER: u32 = 31_987;
/// Addressable event kind carrying a SatBraid `Quote`. Provisional — see the module docs.
pub const KIND_QUOTE: u32 = 31_988;

/// Tag name identifying the object an addressable event carries (NIP-01's `d` tag).
const TAG_IDENTIFIER: &str = "d";
/// NIP-99 tag name for listing title.
const TAG_TITLE: &str = "title";
/// NIP-99 tag name for listing summary.
const TAG_SUMMARY: &str = "summary";
/// NIP-99 tag name for published timestamp.
const TAG_PUBLISHED_AT: &str = "published_at";
/// NIP-99 tag name for price.
const TAG_PRICE: &str = "price";
/// Marker tag identifying an event as a SatBraid marketplace event.
///
/// `t` is NIP-01's conventional single-letter topic tag, which relays index and clients may filter
/// on. It exists because **the event kind alone is not enough to find SatBraid events on a public
/// relay**: [`KIND_OFFER`] is provisional and unregistered, and pointing the CLI at
/// `wss://relay.damus.io` on 2026-09-08 immediately returned events of that kind belonging to some
/// other application. Those are correctly rejected once decoded, but a discovery pass that has to
/// download and reject the whole world is not discovery.
///
/// Filtering on `#t` narrows the request at the relay instead. It is **not** a security boundary:
/// anyone can attach this tag to anything, so an event carrying it is still fully decoded,
/// id-checked and signature-checked before it counts (I-10, I-11).
const TAG_APP: &str = "t";
/// The value [`TAG_APP`] carries.
pub const APP_TAG: &str = "satbraid";
/// Topic prefix for each settlement method an offer states, such as `settlement-in-person`.
pub const SETTLEMENT_TOPIC: &str = "settlement-";

/// Tag name a quote uses to name the offer it responds to.
///
/// A single-letter tag, which NIP-01 specifies relays index and therefore allows filtering on.
/// This adapter does not *depend* on that: [`crate::client`] also matches client-side, so a relay
/// that indexes nothing still works, just less efficiently.
const TAG_OFFER_REF: &str = "o";

/// Why a domain object could not be turned into an event, or recovered from one.
#[derive(Debug)]
#[non_exhaustive]
pub enum MessageError {
    /// The object's canonical encoding failed.
    Encode(satbraid_protocol::encoding::EncodeError),
    /// The content field was not decodable hex.
    Hex(HexError),
    /// The content bytes were not canonical CBOR.
    Decode(satbraid_protocol::encoding::DecodeError),
    /// The decoded value was not the domain object this event's kind promises.
    Domain(satbraid_protocol::encoding::DomainDecodeError),
    /// The event's kind is not one this adapter carries.
    UnexpectedKind(u32),
    /// The event lacked the `d` tag its kind requires, or it disagreed with the payload's own id.
    ///
    /// Disagreement is rejected rather than resolved in the payload's favour: the tag is what
    /// relays address and deduplicate on, so an event whose tag points at a different object than
    /// its content would be stored under one identity and read as another.
    IdentifierMismatch,
    /// The offer's stated identifier is not the canonical hash of its body.
    SelfCertificationMismatch,
    /// Signing the event failed. See [`EventError`].
    Event(EventError),
}

impl core::fmt::Display for MessageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Encode(err) => write!(f, "could not canonically encode the object: {err}"),
            Self::Hex(err) => write!(f, "event content is not hex: {err}"),
            Self::Decode(err) => write!(f, "event content is not canonical CBOR: {err}"),
            Self::Domain(err) => write!(f, "event content is not the expected object: {err}"),
            Self::UnexpectedKind(kind) => write!(f, "event kind {kind} is not carried here"),
            Self::IdentifierMismatch => {
                write!(f, "the event's `d` tag disagrees with its payload's id")
            }
            Self::SelfCertificationMismatch => {
                write!(f, "the offer id does not match its canonical body")
            }
            Self::Event(err) => write!(f, "event error: {err}"),
        }
    }
}

impl std::error::Error for MessageError {}

/// Builds the unsigned Nostr event carrying `offer` using standard NIP-99 classified listing format.
///
/// Embeds NIP-99 metadata tags (`title`, `summary`, `price`, `published_at`) along with the
/// SatBraid marker tag `t=satbraid` and addressable identifier `d=<offer_id>`. The payload
/// remains the canonical SatBraid CBOR encoding (hex) in `.content` for deterministic
/// self-certification.
///
/// # Errors
///
/// See [`MessageError`].
pub fn offer_event_with_pubkey(
    offer: &Offer,
    pubkey: &[u8; 32],
    created_at: u64,
) -> Result<UnsignedEvent, MessageError> {
    let bytes = encode(&offer_to_value(offer)).map_err(MessageError::Encode)?;
    let (text, methods) = settlement::split(offer.description());
    let (text, _) = terms::split(text);
    let mut event = UnsignedEvent {
        pubkey: *pubkey,
        created_at,
        kind: KIND_CLASSIFIED_LISTING,
        tags: vec![
            vec![TAG_APP.to_owned(), APP_TAG.to_owned()],
            vec![TAG_IDENTIFIER.to_owned(), encode_hex(offer.id().as_bytes())],
            vec![TAG_TITLE.to_owned(), text.to_owned()],
            vec![TAG_SUMMARY.to_owned(), offer.description().to_owned()],
            vec![TAG_PUBLISHED_AT.to_owned(), created_at.to_string()],
            vec![
                TAG_PRICE.to_owned(),
                offer.price().to_u64().to_string(),
                "msat".to_owned(),
            ],
        ],
        content: encode_hex(&bytes),
    };
    // Topics let any Nostr client find offers by method. Readers of SatBraid offers take the
    // methods from the description, which the offer id covers.
    for method in methods {
        event.tags.push(vec![
            TAG_APP.to_owned(),
            format!("{SETTLEMENT_TOPIC}{method}"),
        ]);
    }
    Ok(event)
}

/// Builds the unsigned Nostr event carrying `offer` using standard NIP-99 classified listing format.
///
/// # Errors
///
/// See [`MessageError`].
pub fn offer_event(
    offer: &Offer,
    key: &TransportKey,
    created_at: u64,
) -> Result<UnsignedEvent, MessageError> {
    offer_event_with_pubkey(offer, key.public_key(), created_at)
}

/// Builds the unsigned legacy/provisional Nostr event carrying `offer` using kind `31987`.
///
/// Provided for backwards compatibility or tests that require the legacy provisional kind.
///
/// # Errors
///
/// See [`MessageError`].
pub fn legacy_offer_event(
    offer: &Offer,
    key: &TransportKey,
    created_at: u64,
) -> Result<UnsignedEvent, MessageError> {
    let bytes = encode(&offer_to_value(offer)).map_err(MessageError::Encode)?;
    Ok(UnsignedEvent {
        pubkey: *key.public_key(),
        created_at,
        kind: KIND_OFFER,
        tags: vec![
            vec![TAG_APP.to_owned(), APP_TAG.to_owned()],
            vec![TAG_IDENTIFIER.to_owned(), encode_hex(offer.id().as_bytes())],
        ],
        content: encode_hex(&bytes),
    })
}

/// Builds the unsigned Nostr event carrying `quote`, tagged with the offer it responds to.
///
/// # Errors
///
/// See [`MessageError`].
pub fn quote_event_with_pubkey(
    quote: &Quote,
    pubkey: &[u8; 32],
    created_at: u64,
) -> Result<UnsignedEvent, MessageError> {
    let bytes = encode(&quote_to_value(quote)).map_err(MessageError::Encode)?;
    Ok(UnsignedEvent {
        pubkey: *pubkey,
        created_at,
        kind: KIND_QUOTE,
        tags: vec![
            vec![TAG_APP.to_owned(), APP_TAG.to_owned()],
            vec![TAG_IDENTIFIER.to_owned(), encode_hex(quote.id().as_bytes())],
            vec![
                TAG_OFFER_REF.to_owned(),
                encode_hex(quote.offer().as_bytes()),
            ],
        ],
        content: encode_hex(&bytes),
    })
}

/// Builds the unsigned Nostr event carrying `quote`, tagged with the offer it responds to.
///
/// # Errors
///
/// See [`MessageError`].
pub fn quote_event(
    quote: &Quote,
    key: &TransportKey,
    created_at: u64,
) -> Result<UnsignedEvent, MessageError> {
    quote_event_with_pubkey(quote, key.public_key(), created_at)
}

/// Recovers the [`Offer`] carried by a verified event.
///
/// The event must already have passed [`SignedEvent::from_json`]'s id and signature checks — that
/// is what having a `SignedEvent` at all means. This function adds the payload-level checks: right
/// kind (accepts both standard NIP-99 `30402` and provisional `31987`), decodable canonical content,
/// and a `d` tag agreeing with the offer's own id.
///
/// The offer's stated `OfferId` must also match its canonical body. This is the consumer boundary:
/// a signed transport event can faithfully carry a self-inconsistent offer, so signature and
/// Nostr event-id verification alone are insufficient.
///
/// # Errors
///
/// See [`MessageError`].
pub fn offer_from_event(event: &SignedEvent) -> Result<Offer, MessageError> {
    let kind = event.event().kind;
    if kind != KIND_CLASSIFIED_LISTING && kind != KIND_OFFER {
        return Err(MessageError::UnexpectedKind(kind));
    }
    let bytes = decode_hex(&event.event().content).map_err(MessageError::Hex)?;
    let value = decode(&bytes).map_err(MessageError::Decode)?;
    let offer = offer_from_value(&value).map_err(MessageError::Domain)?;
    let computed = offer.compute_id().map_err(MessageError::Encode)?;
    if computed != offer.id() {
        return Err(MessageError::SelfCertificationMismatch);
    }
    match tag_value(event, TAG_IDENTIFIER) {
        Some(identifier) if identifier == encode_hex(offer.id().as_bytes()) => Ok(offer),
        _ => Err(MessageError::IdentifierMismatch),
    }
}

/// NIP-99 tag name for listing status.
const TAG_STATUS: &str = "status";
/// NIP-99 status value for a listing that is no longer available.
const STATUS_UNAVAILABLE: &str = "sold";

/// Builds the event that withdraws an offer previously published by the same transport key.
///
/// It occupies the same addressable slot as the offer (kind, author and `d`), so every relay that
/// follows NIP-01 replaces the offer with it and no relay needs to support deletion. The content is
/// not an offer, so a client that predates withdrawals drops the event instead of listing it.
#[must_use]
pub fn withdrawal_event_with_pubkey(
    offer: OfferId,
    pubkey: &[u8; 32],
    created_at: u64,
) -> UnsignedEvent {
    let id = encode_hex(offer.as_bytes());
    UnsignedEvent {
        pubkey: *pubkey,
        created_at,
        kind: KIND_CLASSIFIED_LISTING,
        tags: vec![
            vec![TAG_APP.to_owned(), APP_TAG.to_owned()],
            vec![TAG_IDENTIFIER.to_owned(), id.clone()],
            vec![TAG_TITLE.to_owned(), "Withdrawn offer".to_owned()],
            vec![TAG_STATUS.to_owned(), STATUS_UNAVAILABLE.to_owned()],
        ],
        content: format!("satbraid/withdrawn/{id}"),
    }
}

/// NIP-40 tag name for the moment after which an event no longer applies.
const TAG_EXPIRATION: &str = "expiration";

/// Makes an event lapse at `expires_at` (Unix seconds), by NIP-40.
///
/// Relays that support it stop serving the event then, and [`current_offers_at`] stops listing it
/// whatever the relay does. This is a property of the announcement, not of the offer: the offer id
/// does not cover it, and no contract term follows from it.
#[must_use]
pub fn with_expiration(mut event: UnsignedEvent, expires_at: u64) -> UnsignedEvent {
    event
        .tags
        .push(vec![TAG_EXPIRATION.to_owned(), expires_at.to_string()]);
    event
}

/// When `event` lapses, if it says so. An unreadable value counts as no expiry, as NIP-40 leaves
/// it undefined and hiding an offer over a typo would be worse than showing it.
#[must_use]
pub fn expiration(event: &SignedEvent) -> Option<u64> {
    tag_value(event, TAG_EXPIRATION)?.parse().ok()
}

/// When an offer lapses, and whether that is the offering party's own word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expiry {
    /// Unix seconds.
    pub at: u64,
    /// Whether the key that signed the event is the offering party. Anyone can republish someone
    /// else's offer with a short expiry, so a caller holding its own copy must not drop it on a
    /// stranger's word.
    pub by_offering_party: bool,
}

/// What a set of events says once superseded ones are set aside.
#[derive(Debug, Default)]
pub struct CurrentOffers {
    /// Offers whose author has not withdrawn them and which have not expired.
    pub live: Vec<Offer>,
    /// When each live offer lapses, by offer id. Absent means it does not.
    pub expiries: std::collections::BTreeMap<[u8; 32], Expiry>,
    /// Withdrawn or expired offers, as (event author, offer id). The author is reported because this
    /// binds only its author: anyone can sign an event naming someone else's offer.
    pub withdrawn: Vec<([u8; 32], OfferId)>,
    /// Why each remaining event was not usable.
    pub rejected: Vec<MessageError>,
}

/// Reduces discovered events to the offers that currently stand.
///
/// Relays disagree: one that was offline during a withdrawal still serves the offer. So the newest
/// event per author and offer wins here, whatever each relay kept. On equal timestamps withdrawal
/// wins, because acting on a withdrawn offer costs more than missing a live one. An offer whose
/// newest event has expired by `now` is gone even if an older copy without an expiry is still
/// around, because the newer one replaced it.
#[must_use]
pub fn current_offers_at(events: &[SignedEvent], now: u64) -> CurrentOffers {
    let mut newest: std::collections::BTreeMap<([u8; 32], String), &SignedEvent> =
        std::collections::BTreeMap::new();
    let mut result = CurrentOffers::default();
    for event in events {
        let Some(identifier) = tag_value(event, TAG_IDENTIFIER) else {
            result.rejected.push(MessageError::IdentifierMismatch);
            continue;
        };
        let rank = |event: &SignedEvent| (event.event().created_at, is_withdrawal(event));
        newest
            .entry((event.event().pubkey, identifier))
            .and_modify(|held| {
                if rank(event) > rank(held) {
                    *held = event;
                }
            })
            .or_insert(event);
    }
    for ((author, identifier), event) in newest {
        let expires_at = expiration(event);
        if is_withdrawal(event) || expires_at.is_some_and(|at| at <= now) {
            match crate::hex::decode_hex_32(&identifier) {
                Ok(id) => result.withdrawn.push((author, OfferId::from_bytes(id))),
                Err(err) => result.rejected.push(MessageError::Hex(err)),
            }
            continue;
        }
        match offer_from_event(event) {
            Ok(offer) => {
                let id = *offer.id().as_bytes();
                let by_offering_party = offer.offering_party().as_bytes() == &author;
                // The same offer can be listed by several keys. It is one offer, and the offering
                // party's own listing decides how long it stands.
                let known = result.live.contains(&offer);
                if !known {
                    result.live.push(offer);
                }
                if by_offering_party || !known {
                    match expires_at {
                        Some(at) => {
                            let expiry = Expiry {
                                at,
                                by_offering_party,
                            };
                            result.expiries.insert(id, expiry);
                        }
                        None => {
                            result.expiries.remove(&id);
                        }
                    }
                } else if let Some(held) = result.expiries.get(&id).copied() {
                    // Several strangers list it: it stands as long as the longest of them says.
                    match expires_at {
                        _ if held.by_offering_party => {}
                        Some(at) => {
                            let at = at.max(held.at);
                            result.expiries.insert(id, Expiry { at, ..held });
                        }
                        None => {
                            result.expiries.remove(&id);
                        }
                    }
                }
            }
            Err(err) => result.rejected.push(err),
        }
    }
    // A stranger still listing an offer does not keep it alive once its own party took it down.
    let CurrentOffers {
        live,
        expiries,
        withdrawn,
        ..
    } = &mut result;
    live.retain(|offer| {
        let keep = !withdrawn.contains(&(*offer.offering_party().as_bytes(), offer.id()));
        if !keep {
            expiries.remove(offer.id().as_bytes());
        }
        keep
    });
    result
}

fn is_withdrawal(event: &SignedEvent) -> bool {
    event.event().kind == KIND_CLASSIFIED_LISTING
        && tag_value(event, TAG_STATUS).as_deref() == Some(STATUS_UNAVAILABLE)
}

/// Recovers the [`Quote`] carried by a verified event. Same discipline as [`offer_from_event`].
///
/// # Errors
///
/// See [`MessageError`].
pub fn quote_from_event(event: &SignedEvent) -> Result<Quote, MessageError> {
    if event.event().kind != KIND_QUOTE {
        return Err(MessageError::UnexpectedKind(event.event().kind));
    }
    let bytes = decode_hex(&event.event().content).map_err(MessageError::Hex)?;
    let value = decode(&bytes).map_err(MessageError::Decode)?;
    let quote = quote_from_value(&value).map_err(MessageError::Domain)?;
    match tag_value(event, TAG_IDENTIFIER) {
        Some(identifier) if identifier == encode_hex(quote.id().as_bytes()) => Ok(quote),
        _ => Err(MessageError::IdentifierMismatch),
    }
}

/// The offer id a quote event names in its `o` tag, if it carries one.
#[must_use]
pub fn referenced_offer(event: &SignedEvent) -> Option<String> {
    tag_value(event, TAG_OFFER_REF)
}

fn tag_value(event: &SignedEvent, name: &str) -> Option<String> {
    event
        .event()
        .tags
        .iter()
        .find(|tag| tag.first().map(String::as_str) == Some(name))
        .and_then(|tag| tag.get(1))
        .cloned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use satbraid_protocol::encoding::{derive_offer_id, derive_proposal_id};
    use satbraid_protocol::identity::AgentId;
    use satbraid_protocol::money::Msat;

    const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    fn key() -> TransportKey {
        TransportKey::from_hex(SECRET).unwrap()
    }

    fn sample_offer() -> Offer {
        let party = AgentId::from_bytes([7u8; 32]);
        let id = derive_offer_id(&party, "a job", 1_000).unwrap();
        Offer::new(id, party, "a job".to_owned(), Msat::from_u64(1_000))
    }

    fn sample_quote(offer: OfferId) -> Quote {
        let party = AgentId::from_bytes([8u8; 32]);
        let id = derive_proposal_id(offer, &party, 900).unwrap();
        Quote::new(id, offer, party, Msat::from_u64(900))
    }

    #[test]
    fn a_withdrawal_beats_a_stale_relay_but_binds_only_its_author() {
        let offer = sample_offer();
        let published = offer_event(&offer, &key(), 10)
            .unwrap()
            .sign(&key())
            .unwrap();
        let withdraw = |key: &TransportKey, at| {
            withdrawal_event_with_pubkey(offer.id(), key.public_key(), at)
                .sign(key)
                .unwrap()
        };

        // Order of arrival is a relay's choice, so it must not matter. Equal times withdraw.
        for events in [
            vec![published.clone(), withdraw(&key(), 10)],
            vec![withdraw(&key(), 11), published.clone()],
        ] {
            let current = current_offers_at(&events, 20);
            assert!(current.live.is_empty());
            assert_eq!(current.withdrawn, [(*key().public_key(), offer.id())]);
            assert!(current.rejected.is_empty());
        }

        // Published again later: live again.
        let current = current_offers_at(&[withdraw(&key(), 9), published.clone()], 20);
        assert_eq!(current.live.len(), 1);

        // A stranger's withdrawal leaves the author's offer standing.
        let stranger = TransportKey::from_bytes([2; 32]).unwrap();
        let current = current_offers_at(&[published, withdraw(&stranger, 99)], 20);
        assert_eq!(current.live.len(), 1);
        assert_eq!(current.withdrawn, [(*stranger.public_key(), offer.id())]);

        // A client that predates withdrawals sees no offer in the event.
        assert!(offer_from_event(&withdraw(&key(), 11)).is_err());
    }

    #[test]
    fn an_expired_offer_is_gone_and_only_its_own_party_can_say_so() {
        let party = TransportKey::from_bytes([3; 32]).unwrap();
        let stranger = TransportKey::from_bytes([2; 32]).unwrap();
        let agent = AgentId::from_bytes(*party.public_key());
        let id = derive_offer_id(&agent, "a job", 1_000).unwrap();
        let offer = Offer::new(id, agent, "a job".to_owned(), Msat::from_u64(1_000));
        let list = |key: &TransportKey, at, expires_at: Option<u64>| {
            let event = offer_event(&offer, key, at).unwrap();
            match expires_at {
                Some(expires_at) => with_expiration(event, expires_at),
                None => event,
            }
            .sign(key)
            .unwrap()
        };
        let own = |at| Expiry {
            at,
            by_offering_party: true,
        };

        let listed = [list(&party, 10, None), list(&party, 11, Some(50))];
        let current = current_offers_at(&listed, 49);
        assert_eq!(current.live.len(), 1);
        assert_eq!(current.expiries.get(id.as_bytes()), Some(&own(50)));
        // At that second it is over, although an older copy without an end is still around.
        let current = current_offers_at(&listed, 50);
        assert!(current.live.is_empty() && current.expiries.is_empty());
        assert_eq!(current.withdrawn, [(*party.public_key(), id)]);

        // A stranger can neither shorten a listing nor keep an ended one alive.
        let short = list(&stranger, 99, Some(20));
        let endless = list(&stranger, 99, None);
        let current = current_offers_at(&[short.clone(), list(&party, 10, None)], 15);
        assert_eq!(current.live.len(), 1);
        assert!(current.expiries.is_empty());
        let current = current_offers_at(&[endless, list(&party, 10, Some(50))], 49);
        assert_eq!(current.live.len(), 1);
        assert_eq!(current.expiries.get(id.as_bytes()), Some(&own(50)));
        let current =
            current_offers_at(&[list(&stranger, 99, None), list(&party, 9, Some(12))], 15);
        assert!(current.live.is_empty());

        // A stranger's listing alone still carries its own end, marked as such.
        let current = current_offers_at(&[short], 15);
        let expiry = current.expiries.get(id.as_bytes()).unwrap();
        assert!(!expiry.by_offering_party);
        assert_eq!(expiry.at, 20);
    }

    #[test]
    fn an_offer_round_trips_through_an_event() {
        let offer = sample_offer();
        let signed = offer_event(&offer, &key(), 1)
            .unwrap()
            .sign(&key())
            .unwrap();
        assert_eq!(offer_from_event(&signed).unwrap(), offer);
    }

    #[test]
    fn a_quote_round_trips_and_names_its_offer() {
        let offer = sample_offer();
        let quote = sample_quote(offer.id());
        let signed = quote_event(&quote, &key(), 1)
            .unwrap()
            .sign(&key())
            .unwrap();
        assert_eq!(quote_from_event(&signed).unwrap(), quote);
        assert_eq!(
            referenced_offer(&signed),
            Some(encode_hex(offer.id().as_bytes()))
        );
    }

    #[test]
    fn the_content_is_the_canonical_encoding_so_the_id_can_be_rechecked() {
        // The reason the payload is canonical CBOR rather than JSON: a receiver can recompute the
        // OfferId from exactly these bytes and compare it with the one it was handed.
        let offer = sample_offer();
        let signed = offer_event(&offer, &key(), 1)
            .unwrap()
            .sign(&key())
            .unwrap();
        let decoded = offer_from_event(&signed).unwrap();
        assert_eq!(decoded.compute_id().unwrap(), decoded.id());
    }

    #[test]
    fn self_inconsistent_offer_id_is_rejected_at_ingress() {
        let valid = sample_offer();
        let inconsistent = Offer::new(
            satbraid_protocol::offer::OfferId::from_bytes([0xff; 32]),
            *valid.offering_party(),
            valid.description().to_owned(),
            valid.price(),
        );
        let signed = offer_event(&inconsistent, &key(), 1)
            .unwrap()
            .sign(&key())
            .unwrap();
        assert!(matches!(
            offer_from_event(&signed),
            Err(MessageError::SelfCertificationMismatch)
        ));
    }

    #[test]
    fn an_offer_event_is_not_readable_as_a_quote_and_the_reverse() {
        let offer = sample_offer();
        let quote = sample_quote(offer.id());
        let offer_signed = offer_event(&offer, &key(), 1)
            .unwrap()
            .sign(&key())
            .unwrap();
        let quote_signed = quote_event(&quote, &key(), 1)
            .unwrap()
            .sign(&key())
            .unwrap();
        assert!(matches!(
            quote_from_event(&offer_signed),
            Err(MessageError::UnexpectedKind(KIND_CLASSIFIED_LISTING))
        ));
        assert!(matches!(
            offer_from_event(&quote_signed),
            Err(MessageError::UnexpectedKind(KIND_QUOTE))
        ));
    }

    #[test]
    fn legacy_offer_event_round_trips_through_offer_from_event() {
        let offer = sample_offer();
        let legacy_signed = legacy_offer_event(&offer, &key(), 1)
            .unwrap()
            .sign(&key())
            .unwrap();
        assert_eq!(legacy_signed.event().kind, KIND_OFFER);
        assert_eq!(offer_from_event(&legacy_signed).unwrap(), offer);
    }

    #[test]
    fn stated_settlement_methods_become_topics_and_survive_the_round_trip() {
        let text = "a job [settlement: after-acceptance, example.org/gold-handover]";
        let draft = Offer::new(
            OfferId::from_bytes([0; 32]),
            *sample_offer().offering_party(),
            text.to_owned(),
            sample_offer().price(),
        );
        let offer = Offer::new(
            draft.compute_id().unwrap(),
            *draft.offering_party(),
            text.to_owned(),
            draft.price(),
        );
        let event = offer_event(&offer, &key(), 100).unwrap();
        let has = |name: &str, value: &str| {
            event
                .tags
                .contains(&vec![name.to_owned(), value.to_owned()])
        };
        assert!(has("title", "a job"));
        assert!(has("t", "settlement-after-acceptance"));
        assert!(has("t", "settlement-example.org/gold-handover"));
        let back = offer_from_event(&event.sign(&key()).unwrap()).unwrap();
        assert_eq!(back.description(), text);
    }

    #[test]
    fn nip99_offer_event_contains_required_metadata_tags() {
        let offer = sample_offer();
        let event = offer_event(&offer, &key(), 100).unwrap();
        assert_eq!(event.kind, KIND_CLASSIFIED_LISTING);
        assert!(event
            .tags
            .iter()
            .any(|t| t.first().map(String::as_str) == Some("title")
                && t.get(1).map(String::as_str) == Some("a job")));
        assert!(event
            .tags
            .iter()
            .any(|t| t.first().map(String::as_str) == Some("price")
                && t.get(1).map(String::as_str) == Some("1000")
                && t.get(2).map(String::as_str) == Some("msat")));
        assert!(event
            .tags
            .iter()
            .any(|t| t.first().map(String::as_str) == Some("published_at")
                && t.get(1).map(String::as_str) == Some("100")));
    }

    #[test]
    fn a_d_tag_naming_a_different_object_than_the_payload_is_rejected() {
        // A relay addresses and deduplicates on the `d` tag. An event stored under one identity
        // and read as another is not something to resolve in the payload's favour.
        let offer = sample_offer();
        let mut unsigned = offer_event(&offer, &key(), 1).unwrap();
        unsigned.tags = vec![vec!["d".to_owned(), encode_hex(&[0xffu8; 32])]];
        let signed = unsigned.sign(&key()).unwrap();
        assert!(matches!(
            offer_from_event(&signed),
            Err(MessageError::IdentifierMismatch)
        ));
    }

    #[test]
    fn a_missing_d_tag_is_rejected() {
        let offer = sample_offer();
        let mut unsigned = offer_event(&offer, &key(), 1).unwrap();
        unsigned.tags = Vec::new();
        let signed = unsigned.sign(&key()).unwrap();
        assert!(matches!(
            offer_from_event(&signed),
            Err(MessageError::IdentifierMismatch)
        ));
    }

    #[test]
    fn non_hex_and_non_canonical_content_are_rejected() {
        let offer = sample_offer();
        let mut unsigned = offer_event(&offer, &key(), 1).unwrap();
        unsigned.content = "not hex".to_owned();
        assert!(matches!(
            offer_from_event(&unsigned.clone().sign(&key()).unwrap()),
            Err(MessageError::Hex(_))
        ));
        // Well-formed hex, but not a canonical CBOR offer.
        unsigned.content = "00".to_owned();
        assert!(offer_from_event(&unsigned.sign(&key()).unwrap()).is_err());
    }

    #[test]
    fn the_two_kinds_are_distinct() {
        assert_ne!(KIND_OFFER, KIND_QUOTE);
    }
}
