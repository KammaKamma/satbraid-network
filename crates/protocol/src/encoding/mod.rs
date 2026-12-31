//! Canonical encoding: the wire-format decision `docs/ADR/0003-canonical-serialization.md` and
//! `docs/PROTOCOL_ENCODING_V0.md` specify.
//!
//! Implemented here: § 1 (the generic CBOR value codec, [`cbor`]), § 2 (domain-separated
//! hashing, [`hash`]), § 3's identifier derivations and the canonical [`cbor::Value`] mapping of
//! every protocol domain type ([`domain`]), § 6's signature envelope and BIP-340 verification
//! ([`signature`]), and the decode direction of § 3's mappings — [`cbor::Value`] back into a
//! domain type ([`parse`]).
//!
//! Still open: § 4's versioning question. `EventId` derivation lives in `satbraid-contracts`,
//! not here, since it needs that crate's `EventKind`.

pub mod cbor;
pub mod domain;
pub mod hash;
pub mod parse;
pub mod signature;

pub use cbor::{decode, encode, DecodeError, EncodeError, Value, MAX_NESTING_DEPTH};
pub use domain::{
    accept_to_value, contract_body_to_value, contract_to_value, counter_body_to_value,
    counter_to_value, derive_contract_id, derive_counter_id, derive_offer_id, derive_proposal_id,
    evidence_to_value, milestone_to_value, negotiation_ref_to_value, offer_body_to_value,
    offer_to_value, quote_body_to_value, quote_to_value, verify_accept_signature,
    verify_contract_signature, verify_withdraw_signature, withdraw_to_value, VerificationError,
};
pub use hash::{content_digest, tagged_hash};
pub use parse::{
    accept_from_value, contract_body_from_value, contract_from_value, counter_body_from_value,
    counter_from_value, evidence_from_value, milestone_from_value, negotiation_ref_from_value,
    offer_body_from_value, offer_from_value, quote_body_from_value, quote_from_value,
    withdraw_from_value, ContractBody, CounterBody, DomainDecodeError, OfferBody, QuoteBody,
};
pub use signature::{verify_schnorr, SignatureError, SignedObject};

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod proptests;
