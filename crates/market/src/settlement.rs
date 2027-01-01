//! How a deal is settled, as stated in an offer (ADR-0059).
//!
//! An offer may end with ` [settlement: after-acceptance, in-person]`. The words are part of the
//! description, so the `OfferId` covers them and older versions show them as plain text. The list
//! is open: anyone can name a new method under a domain they use, such as
//! `example.org/gold-handover`, without asking this project.
//!
//! A stated method is a claim by the offering party. It authorizes nothing, and naming a method
//! here gives no program the ability to carry it out (I-15). Only [`Handling::Automatic`] methods
//! are paid by SatBraid itself; everything else is between the two parties.

use core::fmt;

use thiserror::Error;

/// Most methods one offer can state.
pub const MAX_METHODS: usize = 8;
/// Longest method name in bytes.
pub const MAX_METHOD_BYTES: usize = 64;

const OPEN: &str = " [settlement: ";
const CLOSE: &str = "]";

/// What this version of SatBraid can do with a method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handling {
    /// `satbraidd` can carry it out, inside the owner's limits.
    Automatic,
    /// Designed but not built. Nobody can use it through SatBraid yet.
    Planned,
    /// The two parties carry it out themselves. SatBraid neither pays nor protects.
    ByHand,
}

/// A method this version can describe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownMethod {
    /// Name used in offers.
    pub name: &'static str,
    /// What this version can do with it.
    pub handling: Handling,
    /// One sentence for a person.
    pub summary: &'static str,
}

/// The methods every installation can describe. Others are allowed under a domain name.
pub const KNOWN_METHODS: &[KnownMethod] = &[
    KnownMethod {
        name: "after-acceptance",
        handling: Handling::Automatic,
        summary: "the buyer checks the work first, then pays over Lightning",
    },
    KnownMethod {
        name: "escrow-2of3",
        handling: Handling::Planned,
        summary: "bitcoin is locked first; any two of buyer, seller and arbiter release it",
    },
    KnownMethod {
        name: "upfront",
        handling: Handling::ByHand,
        summary: "the buyer pays first and has to trust the seller",
    },
    KnownMethod {
        name: "in-person",
        handling: Handling::ByHand,
        summary: "the parties meet and hand over what they agreed",
    },
];

/// Why a list of methods cannot be published.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SettlementError {
    /// A name has characters, a length or a shape that is not allowed.
    #[error(
        "`{0}` is not a settlement method: use lowercase letters, digits and -, up to 64 characters"
    )]
    BadName(String),
    /// A plain word this version does not know, most likely a typing error.
    #[error(
        "`{0}` is unknown. Known: after-acceptance, escrow-2of3, upfront, in-person. Name your own \
         with a domain, such as example.org/{0}"
    )]
    Unknown(String),
    /// Too many methods.
    #[error("an offer can state at most {MAX_METHODS} settlement methods")]
    TooMany,
    /// The same method twice.
    #[error("`{0}` is listed twice")]
    Duplicate(String),
    /// The text already ends with a settlement list.
    #[error("the description already states settlement methods")]
    AlreadyStated,
}

/// The name of a settlement method, known or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Method(String);

impl Method {
    /// Reads a name somebody else published. A word this version does not know is kept, because a
    /// newer version may have added it.
    ///
    /// # Errors
    ///
    /// [`SettlementError::BadName`].
    pub fn parse(name: &str) -> Result<Self, SettlementError> {
        let (domain, path) = match name.split_once('/') {
            Some((domain, path)) => (Some(domain), path),
            None => (None, name),
        };
        let word = |text: &str| {
            !text.is_empty()
                && !text.starts_with('-')
                && !text.ends_with('-')
                && text
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        let domain_ok = domain.map_or(true, |domain| {
            domain.contains('.') && domain.split('.').all(word)
        });
        if name.len() > MAX_METHOD_BYTES || !domain_ok || !word(path) {
            return Err(SettlementError::BadName(
                name.chars()
                    .filter(|c| !c.is_control())
                    .take(MAX_METHOD_BYTES)
                    .collect(),
            ));
        }
        Ok(Self(name.to_owned()))
    }

    /// Reads a name for publishing: known, or under a domain.
    ///
    /// # Errors
    ///
    /// [`SettlementError::BadName`] or [`SettlementError::Unknown`].
    pub fn for_publishing(name: &str) -> Result<Self, SettlementError> {
        let method = Self::parse(name)?;
        if method.known().is_none() && !name.contains('/') {
            return Err(SettlementError::Unknown(name.to_owned()));
        }
        Ok(method)
    }

    /// The name as published.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }

    /// What this version knows about the method, if anything.
    #[must_use]
    pub fn known(&self) -> Option<&'static KnownMethod> {
        KNOWN_METHODS.iter().find(|known| known.name == self.0)
    }

    /// What this version can do with it. A method it does not know is never automatic.
    #[must_use]
    pub fn handling(&self) -> Handling {
        self.known()
            .map_or(Handling::ByHand, |known| known.handling)
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Appends `methods` to a description. An empty list leaves it unchanged.
///
/// # Errors
///
/// See [`SettlementError`].
pub fn with_methods(description: &str, methods: &[Method]) -> Result<String, SettlementError> {
    if !stated_methods(description).is_empty() {
        return Err(SettlementError::AlreadyStated);
    }
    if methods.is_empty() {
        return Ok(description.to_owned());
    }
    check_list(methods)?;
    let names: Vec<&str> = methods.iter().map(Method::name).collect();
    Ok(format!("{description}{OPEN}{}{CLOSE}", names.join(", ")))
}

/// Splits a description into its text and the methods it states.
///
/// A list that is malformed counts as ordinary text, so nobody is shown a method that was not
/// clearly stated.
#[must_use]
pub fn split(description: &str) -> (&str, Vec<Method>) {
    let parsed = description
        .strip_suffix(CLOSE)
        .and_then(|rest| rest.rsplit_once(OPEN))
        .and_then(|(text, list)| {
            let methods: Result<Vec<Method>, _> = list.split(", ").map(Method::parse).collect();
            let methods = methods.ok()?;
            check_list(&methods).ok()?;
            Some((text, methods))
        });
    parsed.unwrap_or((description, Vec::new()))
}

/// The methods a description states; empty if it states none.
#[must_use]
pub fn stated_methods(description: &str) -> Vec<Method> {
    split(description).1
}

/// Whether SatBraid may pay for an offer with this description by itself.
///
/// An offer that says nothing was written before methods existed and means the ordinary way. One
/// that lists only other methods must not be paid as if it had listed the ordinary one.
#[must_use]
pub fn allows_automatic(description: &str) -> bool {
    let methods = stated_methods(description);
    methods.is_empty()
        || methods
            .iter()
            .any(|method| method.handling() == Handling::Automatic)
}

fn check_list(methods: &[Method]) -> Result<(), SettlementError> {
    if methods.len() > MAX_METHODS {
        return Err(SettlementError::TooMany);
    }
    for (index, method) in methods.iter().enumerate() {
        if methods.iter().take(index).any(|earlier| earlier == method) {
            return Err(SettlementError::Duplicate(method.0.clone()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn methods(names: &[&str]) -> Vec<Method> {
        names
            .iter()
            .map(|name| Method::parse(name).unwrap())
            .collect()
    }

    #[test]
    fn a_stated_list_round_trips_and_keeps_the_text() {
        let list = methods(&["after-acceptance", "example.org/gold-handover"]);
        let text = with_methods("translate [fast]", &list).unwrap();
        assert_eq!(
            text,
            "translate [fast] [settlement: after-acceptance, example.org/gold-handover]"
        );
        assert_eq!(split(&text), ("translate [fast]", list));
    }

    #[test]
    fn a_malformed_list_is_ordinary_text() {
        for text in [
            "x [settlement: ]",
            "x [settlement: Escrow]",
            "x [settlement: upfront,in-person]",
            "x [settlement: upfront, upfront]",
            "x [settlement: upfront] tail",
            "x [settlement: up\u{202e}front]",
            "x [settlement: a/b]",
            "x [settlement: example..org/a]",
        ] {
            assert_eq!(split(text), (text, Vec::new()), "{text}");
        }
    }

    #[test]
    fn publishing_refuses_typing_errors_but_reading_keeps_future_words() {
        assert!(matches!(
            Method::for_publishing("escrow"),
            Err(SettlementError::Unknown(_))
        ));
        assert!(Method::for_publishing("example.org/escrow").is_ok());
        let later = stated_methods("x [settlement: something-new]");
        assert_eq!(later.len(), 1);
        assert_eq!(later.first().unwrap().handling(), Handling::ByHand);
    }

    #[test]
    fn only_the_ordinary_method_is_ever_automatic() {
        assert!(allows_automatic("an offer from version 0.1"));
        assert!(allows_automatic(
            "x [settlement: in-person, after-acceptance]"
        ));
        assert!(!allows_automatic("x [settlement: escrow-2of3]"));
        assert!(!allows_automatic(
            "x [settlement: example.org/after-acceptance]"
        ));
        assert!(!allows_automatic("x [settlement: something-new]"));
    }

    #[test]
    fn a_second_list_and_an_overlong_one_are_refused() {
        let one = methods(&["upfront"]);
        let text = with_methods("x", &one).unwrap();
        assert_eq!(
            with_methods(&text, &one),
            Err(SettlementError::AlreadyStated)
        );
        let many: Vec<Method> = (0..=MAX_METHODS)
            .map(|n| Method::parse(&format!("m{n}")).unwrap())
            .collect();
        assert_eq!(with_methods("x", &many), Err(SettlementError::TooMany));
    }
}
