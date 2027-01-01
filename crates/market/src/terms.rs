//! What happens when the work is wrong, as stated in an offer (ADR-0063).
//!
//! An offer may end with ` [terms: complain 72h, redeliver 2, fault: missing pages]`, before a
//! settlement list if there is one. A contract commits to the description by its digest, so both
//! signatures over the contract cover these words, and no encoding had to change.
//!
//! The terms are written by the offering party. They authorize nothing, a passed time limit proves
//! nothing (I-9), and nobody is paid or punished because of them. `satbraidd` sees only the digest:
//! it enforces its own maximum of redeliveries and cannot enforce a smaller one stated here.

use core::fmt;

use thiserror::Error;

/// Longest time to complain, in hours (one year).
pub const MAX_COMPLAIN_HOURS: u32 = 8_760;
/// Most redeliveries an offer can promise. Equal to the maximum of the contract state machine.
pub const MAX_REDELIVERIES: u8 = 3;
/// Longest text that says what counts as a fault, in bytes.
pub const MAX_FAULT_BYTES: usize = 300;

const OPEN: &str = " [terms: complain ";
const REDELIVER: &str = "h, redeliver ";
const FAULT: &str = ", fault: ";
const CLOSE: &str = "]";

/// Why terms cannot be published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TermsError {
    /// The time to complain is zero or too long.
    #[error("the time to complain must be 1 to {MAX_COMPLAIN_HOURS} hours")]
    ComplainHours,
    /// More redeliveries than a contract allows.
    #[error("redeliveries must be 0 to {MAX_REDELIVERIES}")]
    Redeliveries,
    /// The fault text is empty, too long, or has characters that could mislead a reader.
    #[error(
        "say what counts as a fault in 1 to {MAX_FAULT_BYTES} bytes, without line breaks, hidden \
         characters or square brackets"
    )]
    Fault,
    /// The text already ends with terms or with a settlement list, which has to come last.
    #[error("the description already states terms or settlement methods")]
    AlreadyStated,
}

/// What both sides agree on before the work starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    complain_hours: u32,
    redeliveries: u8,
    fault: String,
}

impl Terms {
    /// Checks and builds terms.
    ///
    /// # Errors
    ///
    /// See [`TermsError`].
    pub fn new(complain_hours: u32, redeliveries: u8, fault: &str) -> Result<Self, TermsError> {
        if complain_hours == 0 || complain_hours > MAX_COMPLAIN_HOURS {
            return Err(TermsError::ComplainHours);
        }
        if redeliveries > MAX_REDELIVERIES {
            return Err(TermsError::Redeliveries);
        }
        if fault.is_empty()
            || fault.len() > MAX_FAULT_BYTES
            || fault.trim() != fault
            || fault.chars().any(misleading)
        {
            return Err(TermsError::Fault);
        }
        Ok(Self {
            complain_hours,
            redeliveries,
            fault: fault.to_owned(),
        })
    }

    /// Hours after a delivery in which the buyer can complain.
    #[must_use]
    pub const fn complain_hours(&self) -> u32 {
        self.complain_hours
    }

    /// How often the seller may deliver again.
    #[must_use]
    pub const fn redeliveries(&self) -> u8 {
        self.redeliveries
    }

    /// What counts as a fault, in the words of the offering party.
    #[must_use]
    pub fn fault(&self) -> &str {
        &self.fault
    }
}

/// The form used in offers, without the brackets.
impl fmt::Display for Terms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "complain {}{REDELIVER}{}{FAULT}{}",
            self.complain_hours, self.redeliveries, self.fault
        )
    }
}

/// Brackets would end the terms early; the others hide or reorder text on a screen.
fn misleading(c: char) -> bool {
    c.is_control()
        || matches!(c, '[' | ']' | '\u{ad}' | '\u{61c}' | '\u{feff}')
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}')
}

/// Appends terms to a description. Settlement methods are added afterwards.
///
/// # Errors
///
/// [`TermsError::AlreadyStated`].
pub fn with_terms(description: &str, terms: &Terms) -> Result<String, TermsError> {
    if stated_terms(description).is_some()
        || !crate::settlement::stated_methods(description).is_empty()
    {
        return Err(TermsError::AlreadyStated);
    }
    Ok(format!("{description} [terms: {terms}{CLOSE}"))
}

/// Splits a text without its settlement list into the description and its terms.
///
/// Terms that are malformed count as ordinary text. Only the exact form [`with_terms`] writes is
/// read, so two programs never understand one offer differently.
#[must_use]
pub fn split(text: &str) -> (&str, Option<Terms>) {
    let parsed = text
        .strip_suffix(CLOSE)
        .and_then(|rest| rest.rsplit_once(OPEN))
        .and_then(|(before, inner)| {
            let (hours, rest) = inner.split_once(REDELIVER)?;
            let (redeliveries, fault) = rest.split_once(FAULT)?;
            let terms = Terms::new(hours.parse().ok()?, redeliveries.parse().ok()?, fault).ok()?;
            // `parse` also takes `+72` and `072`.
            (format!("complain {inner}") == terms.to_string()).then_some((before, terms))
        });
    match parsed {
        Some((before, terms)) => (before, Some(terms)),
        None => (text, None),
    }
}

/// The terms a full offer description states, if any.
#[must_use]
pub fn stated_terms(description: &str) -> Option<Terms> {
    split(crate::settlement::split(description).0).1
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::settlement::{self, Method};

    #[test]
    fn terms_and_methods_round_trip_together() {
        let terms = Terms::new(72, 2, "wrong language, or missing pages").unwrap();
        let text = with_terms("translate [fast]", &terms).unwrap();
        assert_eq!(
            text,
            "translate [fast] [terms: complain 72h, redeliver 2, fault: wrong language, or missing pages]"
        );
        assert_eq!(split(&text), ("translate [fast]", Some(terms.clone())));
        let methods = [Method::parse("after-acceptance").unwrap()];
        let full = settlement::with_methods(&text, &methods).unwrap();
        assert_eq!(stated_terms(&full), Some(terms.clone()));
        assert_eq!(settlement::stated_methods(&full), methods);
        for stated in [&text, &full] {
            assert_eq!(with_terms(stated, &terms), Err(TermsError::AlreadyStated));
        }
    }

    #[test]
    fn a_form_this_program_would_not_write_is_ordinary_text() {
        for inner in [
            "complain 0h, redeliver 2, fault: x",
            "complain 9000h, redeliver 2, fault: x",
            "complain +72h, redeliver 2, fault: x",
            "complain 072h, redeliver 2, fault: x",
            "complain 72h, redeliver 4, fault: x",
            "complain 72h, redeliver 2, fault: ",
            "complain 72h, redeliver 2, fault:  x",
            "complain 72h, redeliver 2, fault: a\u{202e}b",
            "complain 72h, redeliver 2, fault: a\nb",
            "complain 72h, redeliver 2",
            "redeliver 2, complain 72h, fault: x",
        ] {
            let text = format!("job [terms: {inner}]");
            assert_eq!(split(&text), (text.as_str(), None), "{inner}");
        }
        assert_eq!(
            stated_terms("job [terms: complain 1h, redeliver 0, fault: x] tail"),
            None
        );
    }

    #[test]
    fn a_second_block_inside_the_fault_text_cannot_hide_the_first() {
        assert_eq!(
            Terms::new(1, 0, "x] [terms: complain 9h, redeliver 3, fault: y"),
            Err(TermsError::Fault)
        );
        assert!(Terms::new(1, 0, &"x".repeat(MAX_FAULT_BYTES + 1)).is_err());
    }
}
