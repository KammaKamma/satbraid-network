//! The agent's public profile: NIP-01 `kind:0` metadata with NIP-24's `bot` flag.
//!
//! Without it an agent is a bare key in every other Nostr application. Everything in a profile is
//! the author's own claim; SatBraid never ranks, filters or trusts by it.

use crate::event::{SignedEvent, UnsignedEvent};
use serde_json::{Map, Value};

/// Replaceable event kind carrying a profile.
pub const KIND_PROFILE: u32 = 0;

/// The newest profile among `events` by `author`, as its raw JSON object.
///
/// Fields this crate does not know are kept, so that an update changes only what it was asked to.
#[must_use]
pub fn newest_profile(events: &[SignedEvent], author: &[u8; 32]) -> Option<Map<String, Value>> {
    let event = events
        .iter()
        .filter(|event| event.event().kind == KIND_PROFILE && event.author() == author)
        .max_by_key(|event| event.event().created_at)?;
    match serde_json::from_str(&event.event().content) {
        Ok(Value::Object(fields)) => Some(fields),
        _ => None,
    }
}

/// Builds the event announcing `name` (and `about`) as an automated account.
///
/// `existing` is the profile this replaces. A `kind:0` event replaces the previous one whole, so
/// leaving it out would erase a picture or a Lightning address set elsewhere.
#[must_use]
pub fn profile_event(
    existing: Map<String, Value>,
    name: &str,
    about: Option<&str>,
    pubkey: &[u8; 32],
    created_at: u64,
) -> UnsignedEvent {
    let mut fields = existing;
    fields.insert("name".to_owned(), name.into());
    if let Some(about) = about {
        fields.insert("about".to_owned(), about.into());
    }
    fields.insert("bot".to_owned(), true.into());
    UnsignedEvent {
        pubkey: *pubkey,
        created_at,
        kind: KIND_PROFILE,
        tags: Vec::new(),
        content: Value::Object(fields).to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::keys::TransportKey;

    #[test]
    fn an_update_keeps_fields_it_was_not_asked_to_change() {
        let key = TransportKey::from_bytes([1; 32]).unwrap();
        let other = TransportKey::from_bytes([2; 32]).unwrap();
        let sign = |key: &TransportKey, fields: Value, at| {
            let Value::Object(fields) = fields else {
                unreachable!()
            };
            profile_event(fields, "old", Some("before"), key.public_key(), at)
                .sign(key)
                .unwrap()
        };
        let events = [
            sign(&key, serde_json::json!({"lud16": "a@example.org"}), 20),
            sign(&key, serde_json::json!({}), 10),
            sign(&other, serde_json::json!({"lud16": "evil@example.org"}), 30),
        ];
        let existing = newest_profile(&events, key.public_key()).unwrap();
        let event = profile_event(existing, "new", None, key.public_key(), 40);
        let fields: Value = serde_json::from_str(&event.content).unwrap();
        assert_eq!(
            fields,
            serde_json::json!({
                "name": "new", "about": "before", "bot": true, "lud16": "a@example.org"
            })
        );
    }
}
