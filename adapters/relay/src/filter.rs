//! NIP-01 subscription filters.
//!
//! A filter is a set of conditions that are **ANDed** together, where each condition is a list
//! whose members are **ORed**. An absent condition matches everything. That asymmetry is the part
//! implementations get wrong, so it is stated once here and tested directly: an empty filter
//! matches every event, an empty *list* inside a filter matches none.
//!
//! Single-letter tag conditions (`#e`, `#p`, `#o`, …) match against the event's tags of that name,
//! comparing the tag's *second* element — its value — never its name.

use serde_json::Value;

use crate::config::{
    DEFAULT_QUERY_LIMIT, MAX_FILTER_AUTHORS, MAX_FILTER_IDS, MAX_FILTER_KINDS,
    MAX_FILTER_TAG_CONDITIONS, MAX_FILTER_TAG_VALUES, MAX_QUERY_LIMIT, MAX_STRING_LEN,
};

/// One NIP-01 filter.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    ids: Option<Vec<String>>,
    authors: Option<Vec<String>>,
    kinds: Option<Vec<u64>>,
    since: Option<u64>,
    until: Option<u64>,
    /// `(tag name, permitted values)` for each `#x` condition present.
    tags: Vec<(String, Vec<String>)>,
    limit: Option<usize>,
}

impl Filter {
    /// Reads a filter from a relay request. Unknown members are ignored, which is what NIP-01
    /// requires for forward compatibility: a client may send a condition this relay does not
    /// implement, and answering with a superset is allowed where silently answering with a subset
    /// would not be.
    #[must_use]
    pub fn from_json(value: &Value) -> Self {
        let limit = value
            .get("limit")
            .and_then(Value::as_u64)
            .and_then(|limit| usize::try_from(limit).ok())
            .map_or(DEFAULT_QUERY_LIMIT, |l| l.min(MAX_QUERY_LIMIT));

        let mut filter = Self {
            ids: string_list(value.get("ids"), MAX_FILTER_IDS),
            authors: string_list(value.get("authors"), MAX_FILTER_AUTHORS),
            kinds: value.get("kinds").and_then(Value::as_array).map(|items| {
                items
                    .iter()
                    .filter_map(serde_json::Value::as_u64)
                    .take(MAX_FILTER_KINDS)
                    .collect::<Vec<u64>>()
            }),
            since: value.get("since").and_then(Value::as_u64),
            until: value.get("until").and_then(Value::as_u64),
            tags: Vec::new(),
            limit: Some(limit),
        };
        if let Some(object) = value.as_object() {
            for (key, condition) in object {
                if filter.tags.len() >= MAX_FILTER_TAG_CONDITIONS {
                    break;
                }
                let mut characters = key.chars();
                let (Some('#'), Some(name), None) =
                    (characters.next(), characters.next(), characters.next())
                else {
                    continue;
                };
                if let Some(values) = string_list(Some(condition), MAX_FILTER_TAG_VALUES) {
                    filter.tags.push((name.to_string(), values));
                }
            }
        }
        filter
    }

    /// The `limit` the client asked for, if any.
    #[must_use]
    pub const fn limit(&self) -> Option<usize> {
        self.limit
    }

    /// The kinds this filter is restricted to, if any.
    #[must_use]
    pub fn kinds(&self) -> Option<&[u64]> {
        self.kinds.as_deref()
    }

    /// Whether this filter names no ids and no authors.
    ///
    /// Such a filter is answered by a scan of everything stored, so it is the expensive shape a
    /// relay operator may want to narrow or refuse. It is not in itself abusive — "show me recent
    /// offers" is exactly this shape and exactly what a discovery relay is for.
    #[must_use]
    pub const fn is_broad(&self) -> bool {
        self.ids.is_none() && self.authors.is_none()
    }

    /// Lowers `limit` to at most `max`, including when the client asked for no limit at all.
    ///
    /// Only ever narrows: a filter already asking for fewer results keeps its own value. Returns
    /// whether anything changed, so a caller can log or count the narrowing.
    pub fn clamp_limit(&mut self, max: usize) -> bool {
        match self.limit {
            Some(current) if current <= max => false,
            _ => {
                self.limit = Some(max);
                true
            }
        }
    }

    /// The ids this filter is restricted to, if any.
    #[must_use]
    pub fn ids(&self) -> Option<&[String]> {
        self.ids.as_deref()
    }

    /// The authors this filter is restricted to, if any.
    #[must_use]
    pub fn authors(&self) -> Option<&[String]> {
        self.authors.as_deref()
    }

    /// Roughly what one [`Self::matches`] call costs, in values compared.
    ///
    /// Used to budget a query in units of *work* rather than events, which is the difference that
    /// matters: every individual limit in `crate::config` is enforced, but they multiply, and a
    /// filter carrying a hundred ids, a hundred authors and ten tag conditions of a hundred values
    /// each costs three orders of magnitude more per event than a filter carrying one id — while
    /// consuming exactly the same message-rate budget.
    ///
    /// Never zero, so an empty filter still advances a budget and cannot loop for free.
    #[must_use]
    pub fn match_cost(&self) -> usize {
        let ids = self.ids.as_ref().map_or(0, Vec::len);
        let authors = self.authors.as_ref().map_or(0, Vec::len);
        let kinds = self.kinds.as_ref().map_or(0, Vec::len);
        let tags: usize = self
            .tags
            .iter()
            .map(|(_, values)| values.len().saturating_add(1))
            .sum();
        ids.saturating_add(authors)
            .saturating_add(kinds)
            .saturating_add(tags)
            .max(1)
    }

    /// Whether `event` satisfies every condition in this filter.
    #[must_use]
    pub fn matches(&self, event: &Value) -> bool {
        if let Some(ids) = &self.ids {
            if !contains_string(ids, event.get("id")) {
                return false;
            }
        }
        if let Some(authors) = &self.authors {
            if !contains_string(authors, event.get("pubkey")) {
                return false;
            }
        }
        if let Some(kinds) = &self.kinds {
            let Some(kind) = event.get("kind").and_then(Value::as_u64) else {
                return false;
            };
            if !kinds.contains(&kind) {
                return false;
            }
        }
        let created_at = event.get("created_at").and_then(Value::as_u64);
        if let Some(since) = self.since {
            if created_at.map_or(true, |at| at < since) {
                return false;
            }
        }
        if let Some(until) = self.until {
            if created_at.map_or(true, |at| at > until) {
                return false;
            }
        }
        for (name, wanted) in &self.tags {
            if !has_matching_tag(event, name, wanted) {
                return false;
            }
        }
        true
    }
}

fn string_list(value: Option<&Value>, max_items: usize) -> Option<Vec<String>> {
    value.and_then(Value::as_array).map(|items| {
        items
            .iter()
            .filter_map(|item| {
                item.as_str().and_then(|s| {
                    if s.len() <= MAX_STRING_LEN {
                        Some(s.to_owned())
                    } else {
                        None
                    }
                })
            })
            .take(max_items)
            .collect()
    })
}

fn contains_string(list: &[String], value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|found| list.iter().any(|wanted| wanted == found))
}

fn has_matching_tag(event: &Value, name: &str, wanted: &[String]) -> bool {
    let Some(tags) = event.get("tags").and_then(Value::as_array) else {
        return false;
    };
    tags.iter().any(|tag| {
        let Some(tag) = tag.as_array() else {
            return false;
        };
        if tag.first().and_then(Value::as_str) != Some(name) {
            return false;
        }
        tag.get(1)
            .and_then(Value::as_str)
            .is_some_and(|value| wanted.iter().any(|candidate| candidate == value))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event() -> Value {
        json!({
            "id": "aa",
            "pubkey": "bb",
            "created_at": 1_000,
            "kind": 31_987,
            "tags": [["d", "offer-1"], ["o", "offer-0"]],
            "content": ""
        })
    }

    #[test]
    fn an_empty_filter_matches_everything() {
        assert!(Filter::from_json(&json!({})).matches(&event()));
    }

    #[test]
    fn an_empty_condition_list_matches_nothing() {
        assert!(!Filter::from_json(&json!({ "kinds": [] })).matches(&event()));
        assert!(!Filter::from_json(&json!({ "ids": [] })).matches(&event()));
    }

    #[test]
    fn conditions_are_anded_and_their_members_ored() {
        assert!(Filter::from_json(&json!({ "kinds": [1, 31_987] })).matches(&event()));
        assert!(
            !Filter::from_json(&json!({ "kinds": [31_987], "authors": ["cc"] })).matches(&event())
        );
    }

    #[test]
    fn tag_conditions_match_the_value_not_the_name() {
        assert!(Filter::from_json(&json!({ "#o": ["offer-0"] })).matches(&event()));
        assert!(!Filter::from_json(&json!({ "#o": ["offer-1"] })).matches(&event()));
        assert!(Filter::from_json(&json!({ "#d": ["offer-1"] })).matches(&event()));
    }

    #[test]
    fn since_and_until_are_inclusive_bounds() {
        assert!(Filter::from_json(&json!({ "since": 1_000 })).matches(&event()));
        assert!(Filter::from_json(&json!({ "until": 1_000 })).matches(&event()));
        assert!(!Filter::from_json(&json!({ "since": 1_001 })).matches(&event()));
        assert!(!Filter::from_json(&json!({ "until": 999 })).matches(&event()));
    }

    #[test]
    fn missing_created_at_fails_since_until() {
        let no_time_evt = json!({"id": "aa", "kind": 1});
        assert!(!Filter::from_json(&json!({ "since": 100 })).matches(&no_time_evt));
        assert!(!Filter::from_json(&json!({ "until": 100 })).matches(&no_time_evt));
    }

    #[test]
    fn malformed_tags_in_event_handled_gracefully() {
        let bad_tags_evt = json!({"id": "aa", "tags": ["not_a_sub_array", [123, 456]]});
        assert!(!Filter::from_json(&json!({ "#d": ["val"] })).matches(&bad_tags_evt));
    }

    #[test]
    fn an_unknown_condition_is_ignored_rather_than_treated_as_unmatchable() {
        assert!(Filter::from_json(&json!({ "search": "anything" })).matches(&event()));
    }

    #[test]
    fn a_multi_character_hash_key_is_not_a_tag_condition() {
        assert!(Filter::from_json(&json!({ "#oo": ["nope"] })).matches(&event()));
    }

    #[test]
    fn oversized_string_in_list_is_filtered_out() {
        let huge_str = "x".repeat(MAX_STRING_LEN + 10);
        let f = Filter::from_json(&json!({ "ids": [huge_str] }));
        assert!(!f.matches(&event()));
    }
}
