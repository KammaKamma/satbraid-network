//! The published side of a funding round: what a pledge's criterion digest is a digest *of*.
//!
//! [`crate::pledge`] binds a funder's pledge to a goal **by hash**, so that a pledge can never be
//! re-presented against a goal its funder never read. That discipline only pays off if the goal
//! itself is a fixed, canonically encoded document that any party can re-derive the digest from —
//! otherwise "the criterion" is whatever two parties separately remember it being.
//!
//! This module is that document, and nothing more:
//!
//! - **It funds nothing.** Publishing a goal reserves no money, creates no obligation on any
//!   funder, and gives the goal's author no claim on anyone (ADR-0050, ADR-0042). `crates/market`
//!   has no dependency edge to `risk`, `wallet-policy`, `payments` or `core`, so this is a
//!   structural incapacity rather than a rule this module follows (I-15).
//! - **`target` is an aim, not a cap and not an escrow.** Each funder's own pledge amount is that
//!   funder's exposure ceiling, and a reached target carries zero security weight (ADR-0043 F-4).
//! - **Completion is not defined here.** `acceptance` states in words what the funder expects to
//!   be delivered; whether it happened is decided by an ordinary contract, its milestones and its
//!   evidence requirement — the same path every other job in this project takes. A goal that says
//!   "pay on completion" is describing an intention, never a settlement rule (I-2, I-7).
//!
//! Every string is a claim by whoever published it. Validation here establishes shape and
//! boundedness only: never truth, capacity, funding, legality or public benefit.

use satbraid_protocol::encoding::{content_digest, encode, EncodeError, Value};
use satbraid_protocol::{AgentId, ContentDigest, Msat};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exact schema marker. An unknown version is refused, never reinterpreted.
pub const GOAL_SCHEMA: &str = "satbraid/funding-goal/v1";
/// Maximum encoded goal length. Bounded because a discovery surface accepts these from anyone.
pub const MAX_GOAL_BYTES: usize = 8_192;
/// Maximum length of any single free-text field.
pub const MAX_FIELD_BYTES: usize = 2_048;

/// Malformed or unbounded goal metadata.
#[derive(Debug, Error)]
pub enum GoalError {
    /// JSON parsing or serialization failed, including unknown fields.
    #[error("invalid funding goal JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// A field violates a constraint.
    #[error("invalid funding goal field: {0}")]
    Invalid(&'static str),
    /// Canonical encoding failed.
    #[error("funding goal cannot be canonically encoded")]
    Encoding,
}

impl From<EncodeError> for GoalError {
    fn from(_: EncodeError) -> Self {
        Self::Encoding
    }
}

/// A funder-published statement of work it would like to pay for.
///
/// The author is an ordinary identity. It is **not** treated as more trustworthy, better funded or
/// more likely to pay than any other identity, and two goals by the same author are not evidence
/// about each other (I-10, I-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FundingGoal {
    /// Must equal [`GOAL_SCHEMA`].
    pub schema: String,
    /// The identity that published this goal, as 64 lowercase hex characters. Publishing is not
    /// pledging, and an author is not a funder.
    pub author_hex: String,
    /// Short human-readable label.
    pub title: String,
    /// What the funder wants done, in the funder's own words.
    pub statement: String,
    /// What the funder says it will consider delivered. Prose, never an evidence class: an
    /// objective verdict comes from a contract's verifier, not from this field.
    pub acceptance: String,
    /// The amount this goal aims to raise across all funders. Not held, not promised, not a cap
    /// on anyone's exposure but the goal's own stated aim.
    pub target_msat: u64,
    /// Exclusive expiry, Unix seconds. Passing it stops the goal counting and means nothing more:
    /// an unmet goal is not evidence that anyone failed (I-9, R-7).
    pub expires_at: u64,
}

impl FundingGoal {
    /// Parses and validates a goal from its JSON envelope.
    ///
    /// # Errors
    /// Refuses input over [`MAX_GOAL_BYTES`], malformed or unknown-field JSON, and any goal that
    /// fails [`FundingGoal::validate`].
    pub fn from_description(description: &str) -> Result<Self, GoalError> {
        if description.len() > MAX_GOAL_BYTES {
            return Err(GoalError::Invalid("goal exceeds MAX_GOAL_BYTES"));
        }
        let goal: Self = serde_json::from_str(description)?;
        goal.validate()?;
        Ok(goal)
    }

    /// Shape and bounds only. A goal that validates has been read, not believed.
    ///
    /// # Errors
    /// Refuses a wrong schema, an empty or overlong text field, a zero target, and a zero expiry
    /// (which would be expired at every possible `now`, i.e. a goal that can never count).
    pub fn validate(&self) -> Result<(), GoalError> {
        if self.schema != GOAL_SCHEMA {
            return Err(GoalError::Invalid("schema"));
        }
        for (field, text) in [
            ("title", &self.title),
            ("statement", &self.statement),
            ("acceptance", &self.acceptance),
        ] {
            if text.trim().is_empty() {
                return Err(GoalError::Invalid(match field {
                    "title" => "title",
                    "statement" => "statement",
                    _ => "acceptance",
                }));
            }
            if text.len() > MAX_FIELD_BYTES {
                return Err(GoalError::Invalid(match field {
                    "title" => "title",
                    "statement" => "statement",
                    _ => "acceptance",
                }));
            }
        }
        if self.author().is_none() {
            return Err(GoalError::Invalid("author_hex"));
        }
        if self.target_msat == 0 {
            return Err(GoalError::Invalid("target_msat"));
        }
        if self.expires_at == 0 {
            return Err(GoalError::Invalid("expires_at"));
        }
        Ok(())
    }

    /// Canonical bytes: `{0: schema, 1: author, 2: title, 3: statement, 4: acceptance, 5: target,
    /// 6: expires_at}`, in the project's canonical encoding rather than in JSON.
    ///
    /// JSON is the transport; it is not canonical (key order, spacing and escaping all vary), so
    /// the digest a pledge binds to is taken over these bytes and never over the JSON text.
    ///
    /// # Errors
    /// [`GoalError::Invalid`] if the goal does not validate, [`GoalError::Encoding`] if encoding
    /// fails.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, GoalError> {
        self.validate()?;
        Ok(encode(&Value::Map(vec![
            (Value::Uint(0), Value::Text(self.schema.clone())),
            (
                Value::Uint(1),
                Value::Bytes(
                    self.author()
                        .ok_or(GoalError::Invalid("author_hex"))?
                        .as_bytes()
                        .to_vec(),
                ),
            ),
            (Value::Uint(2), Value::Text(self.title.clone())),
            (Value::Uint(3), Value::Text(self.statement.clone())),
            (Value::Uint(4), Value::Text(self.acceptance.clone())),
            (Value::Uint(5), Value::Uint(self.target_msat)),
            (Value::Uint(6), Value::Uint(self.expires_at)),
        ]))?)
    }

    /// The criterion digest a [`crate::pledge::Pledge`] binds to.
    ///
    /// A funder recomputes this from the goal text it actually read. A goal whose author later
    /// edits one byte produces a different digest, so the earlier pledges simply do not count
    /// toward the edited goal — which is the whole point of binding by hash.
    ///
    /// # Errors
    /// See [`FundingGoal::canonical_bytes`].
    pub fn criterion(&self) -> Result<ContentDigest, GoalError> {
        Ok(content_digest(&self.canonical_bytes()?))
    }

    /// The exact JSON envelope to publish, produced from a validated goal.
    ///
    /// # Errors
    /// See [`FundingGoal::validate`] and [`GoalError::Json`].
    pub fn to_description(&self) -> Result<String, GoalError> {
        self.validate()?;
        let encoded = serde_json::to_string(self)?;
        if encoded.len() > MAX_GOAL_BYTES {
            return Err(GoalError::Invalid("goal exceeds MAX_GOAL_BYTES"));
        }
        Ok(encoded)
    }

    /// The author as an [`AgentId`], or `None` if `author_hex` is not 64 lowercase hex characters.
    #[must_use]
    pub fn author(&self) -> Option<AgentId> {
        let text = &self.author_hex;
        if text.len() != 64
            || !text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let mut bytes = [0_u8; 32];
        for (index, slot) in bytes.iter_mut().enumerate() {
            let start = index.checked_mul(2)?;
            let end = start.checked_add(2)?;
            *slot = u8::from_str_radix(text.get(start..end)?, 16).ok()?;
        }
        Some(AgentId::from_bytes(bytes))
    }

    /// The target as a [`Msat`].
    #[must_use]
    pub const fn target(&self) -> Msat {
        Msat::from_u64(self.target_msat)
    }

    /// Whether this goal has expired at `now`. Exclusive, matching every other expiry here.
    #[must_use]
    pub const fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}
