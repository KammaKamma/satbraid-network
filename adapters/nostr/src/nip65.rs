//! NIP-65 relay list metadata — `kind:10002`.
//!
//! Implemented against the specification fetched from `nostr-protocol/nips` on 2026-09-08. It is
//! how an agent learns relays it was never configured with, and how it tells others where to reach
//! it, so this is the mechanism that keeps the relay set from being whatever some starter list
//! said on the day the binary was built.
//!
//! # The event
//!
//! A replaceable `kind:10002` whose tags are `["r", "<url>"]`, optionally with a third element
//! `"read"` or `"write"`. **An omitted marker means both** — the case an implementation reading
//! only explicit markers would silently drop, taking most real relay lists with it. `content` is
//! empty; NIP-65 carries everything in tags.
//!
//! Which set to use for what, per the NIP: read someone's events from their **write** relays,
//! reach them at their **read** relays.
//!
//! # A relay list is a claim, not a fact
//!
//! A `kind:10002` says where its author *says* they publish. It is signed, so it is authentically
//! theirs, and that is all. It does not establish that those relays exist, are honest, will accept
//! anything, or are not all run by the same party. Discovery through NIP-65 therefore widens the
//! set of relays an agent will *try*; it never widens what an agent will *believe*. Every event
//! coming back is signature-checked locally no matter which relay produced it.
//!
//! The specification also asks clients to keep published lists small (2–4 per category), which is
//! why [`relay_list_event`] takes an explicit list rather than dumping everything an agent has
//! ever learned.

use crate::event::UnsignedEvent;
use crate::keys::TransportKey;
use crate::relay::{is_relay_url, normalise_url};

/// The replaceable event kind NIP-65 assigns to relay list metadata.
pub const KIND_RELAY_LIST: u32 = 10_002;

/// Which direction a relay is advertised for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    /// The author publishes here. Read their events from these.
    Write,
    /// The author reads here. Reach them at these.
    Read,
    /// No marker given, which NIP-65 defines as both.
    Both,
}

impl Marker {
    /// Whether this marker covers reading the author's own events.
    #[must_use]
    pub const fn is_write(self) -> bool {
        matches!(self, Self::Write | Self::Both)
    }

    /// Whether this marker covers reaching the author.
    #[must_use]
    pub const fn is_read(self) -> bool {
        matches!(self, Self::Read | Self::Both)
    }

    const fn as_tag(self) -> Option<&'static str> {
        match self {
            Self::Write => Some("write"),
            Self::Read => Some("read"),
            Self::Both => None,
        }
    }
}

/// One advertised relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertisedRelay {
    /// The relay's URL, normalised.
    pub url: String,
    /// What the author advertises it for.
    pub marker: Marker,
}

/// Builds an unsigned `kind:10002` advertising `relays`.
///
/// Sign it with [`UnsignedEvent::sign`] and publish it like any other event. NIP-65 asks that a
/// relay list be spread widely, since a list nobody can find helps nobody find you.
#[must_use]
pub fn relay_list_event(
    relays: &[AdvertisedRelay],
    key: &TransportKey,
    created_at: u64,
) -> UnsignedEvent {
    let tags = relays
        .iter()
        .filter(|relay| is_relay_url(&relay.url))
        .map(|relay| {
            let mut tag = vec!["r".to_owned(), normalise_url(&relay.url)];
            if let Some(marker) = relay.marker.as_tag() {
                tag.push(marker.to_owned());
            }
            tag
        })
        .collect();
    UnsignedEvent {
        pubkey: *key.public_key(),
        created_at,
        kind: KIND_RELAY_LIST,
        tags,
        content: String::new(),
    }
}

/// Reads the relays advertised by a `kind:10002` event.
///
/// Returns an empty list for any other kind rather than erroring: a caller sweeping a mixed batch
/// of events wants the relay lists among them, not a failure on the first event that is something
/// else.
///
/// Malformed `r` tags — no URL, or a URL that is not `ws://`/`wss://` — are skipped individually.
/// One bad entry in someone's published list must not cost the good entries beside it, and a
/// relay list is untrusted input like everything else arriving from a relay.
#[must_use]
pub fn advertised_relays(event: &crate::event::SignedEvent) -> Vec<AdvertisedRelay> {
    if event.event().kind != KIND_RELAY_LIST {
        return Vec::new();
    }
    let mut relays = Vec::new();
    for tag in &event.event().tags {
        if tag.first().map(String::as_str) != Some("r") {
            continue;
        }
        let Some(url) = tag.get(1) else { continue };
        if !is_relay_url(url) {
            continue;
        }
        let marker = match tag.get(2).map(String::as_str) {
            Some("write") => Marker::Write,
            Some("read") => Marker::Read,
            // An absent marker means both. So does an unrecognised one: guessing narrower than the
            // author intended would drop relays they do publish to.
            _ => Marker::Both,
        };
        relays.push(AdvertisedRelay {
            url: normalise_url(url),
            marker,
        });
    }
    relays
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::event::SignedEvent;

    const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    fn key() -> TransportKey {
        TransportKey::from_hex(SECRET).unwrap()
    }

    fn signed(relays: &[AdvertisedRelay]) -> SignedEvent {
        relay_list_event(relays, &key(), 1_700_000_000)
            .sign(&key())
            .unwrap()
    }

    #[test]
    fn a_relay_list_round_trips() {
        let relays = vec![
            AdvertisedRelay {
                url: "wss://a.example".to_owned(),
                marker: Marker::Both,
            },
            AdvertisedRelay {
                url: "wss://b.example".to_owned(),
                marker: Marker::Write,
            },
            AdvertisedRelay {
                url: "wss://c.example".to_owned(),
                marker: Marker::Read,
            },
        ];
        let event = signed(&relays);
        assert_eq!(event.event().kind, KIND_RELAY_LIST);
        assert_eq!(advertised_relays(&event), relays);
    }

    #[test]
    fn an_omitted_marker_means_both() {
        // The case that quietly drops most real relay lists if an implementation reads only
        // explicit markers.
        let event = signed(&[AdvertisedRelay {
            url: "wss://a.example".to_owned(),
            marker: Marker::Both,
        }]);
        let tag = &event.event().tags[0];
        assert_eq!(tag.len(), 2, "no marker element is written for Both");
        let parsed = advertised_relays(&event);
        assert_eq!(parsed[0].marker, Marker::Both);
        assert!(parsed[0].marker.is_read() && parsed[0].marker.is_write());
    }

    #[test]
    fn markers_select_the_right_direction() {
        assert!(Marker::Write.is_write() && !Marker::Write.is_read());
        assert!(Marker::Read.is_read() && !Marker::Read.is_write());
    }

    #[test]
    fn urls_are_normalised_when_advertised() {
        let event = signed(&[AdvertisedRelay {
            url: "wss://Relay.Example/".to_owned(),
            marker: Marker::Both,
        }]);
        assert_eq!(advertised_relays(&event)[0].url, "wss://relay.example");
    }

    #[test]
    fn a_malformed_entry_does_not_cost_the_good_ones_beside_it() {
        let mut unsigned = relay_list_event(
            &[AdvertisedRelay {
                url: "wss://good.example".to_owned(),
                marker: Marker::Both,
            }],
            &key(),
            1,
        );
        unsigned.tags.push(vec!["r".to_owned()]);
        unsigned.tags.push(vec![
            "r".to_owned(),
            "https://not-a-relay.example".to_owned(),
        ]);
        unsigned
            .tags
            .push(vec!["p".to_owned(), "unrelated".to_owned()]);
        let event = unsigned.sign(&key()).unwrap();
        let parsed = advertised_relays(&event);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].url, "wss://good.example");
    }

    #[test]
    fn an_unknown_marker_widens_rather_than_narrows() {
        let mut unsigned = relay_list_event(&[], &key(), 1);
        unsigned.tags.push(vec![
            "r".to_owned(),
            "wss://a.example".to_owned(),
            "sometimes".to_owned(),
        ]);
        let event = unsigned.sign(&key()).unwrap();
        assert_eq!(advertised_relays(&event)[0].marker, Marker::Both);
    }

    #[test]
    fn another_kind_yields_nothing_rather_than_failing() {
        let mut unsigned = relay_list_event(
            &[AdvertisedRelay {
                url: "wss://a.example".to_owned(),
                marker: Marker::Both,
            }],
            &key(),
            1,
        );
        unsigned.kind = 1;
        let event = unsigned.sign(&key()).unwrap();
        assert!(advertised_relays(&event).is_empty());
    }
}
