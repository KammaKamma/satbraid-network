//! Nostr Signer Broker: isolates private Nostr keys from LLM/agent/MCP processes.
//!
//! An untrusted agent process creates an [`UnsignedNostrAction`]. It holds NO private keys.
//! The [`NostrSignerBroker`] validates the action against an issued [`NostrSignCapability`],
//! enforces replay protection via payload hashes, checks expiration and single-use constraints,
//! and only then uses the isolated [`TransportKey`] to sign the event.
//!
//! # Memory Bounds & Replay Protection Policy
//!
//! - **Payload Hash Eviction (`seen_payload_hashes`)**: Bounded by [`MAX_RETAINED_PAYLOAD_HASHES`]
//!   (10,000 entries) with deterministic FIFO (oldest-first) eviction using an auxiliary order queue
//!   ([`std::collections::VecDeque`]).
//!   - **Reasoning for 10,000 count**: Signing capabilities issued in MCP/agent processes (such as
//!     `publish_offer` or `send_negotiation_message`) carry explicit short expiry horizons (e.g. 300s).
//!     At typical agent signing rates, a retained count of 10,000 payload hashes covers several hours
//!     to days of active operations, far exceeding any valid capability's expiry window.
//!   - **Known Tradeoff**: Evicting an old hash allows that specific payload hash to be signed again if
//!     re-submitted after eviction. This is the accepted tradeoff of a bounded memory window versus
//!     unbounded process memory growth in a long-running security-critical process.
//! - **Capability Storage (`capabilities`)**: Capabilities are key-granted Grants retained in a
//!   [`HashMap`] keyed by capability ID. Manual revocation via [`revoke_capability`] is judged sufficient
//!   because in real runtime usage (such as `adapters/mcp::server::McpServer`), a small fixed set of
//!   long-lived capabilities (e.g., `CAP_PUBLISH_OFFER`, `CAP_SEND_NEGOTIATION`) are granted at process
//!   startup and reused across requests. Since capabilities are not dynamically generated per request
//!   without explicit cleanup, `capabilities` does not exhibit unbounded growth in real runtime usage.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::dm::{self, DmError, NegotiationMessage};
use crate::event::{SignedEvent, UnsignedEvent};
use crate::hex::encode_hex;
use crate::keys::TransportKey;

/// Maximum number of payload hashes retained for replay protection in [`NostrSignerBroker`].
pub const MAX_RETAINED_PAYLOAD_HASHES: usize = 10_000;

/// Helper to compute a standard SHA-256 payload hash (hex-encoded) for replay protection.
#[must_use]
pub fn compute_payload_hash(payload: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    encode_hex(&hasher.finalize())
}

/// Structured signing request produced by an untrusted agent or MCP process.
/// Contains NO private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedNostrAction {
    /// The ID of the requesting agent.
    pub agent_id: String,
    /// Optional job or task context identifier.
    pub job_id: Option<String>,
    /// Action identifier (e.g., "publish_offer").
    pub action: String,
    /// Nostr event kind (e.g., 1, 30402).
    pub event_kind: u64,
    /// Unique SHA-256 hash of the payload for replay protection.
    pub payload_hash: String,
    /// Optional intended recipient public key.
    pub recipient_pubkey: Option<String>,
    /// Capability ID authorizing this request.
    pub capability_id: u64,
    /// Expiration timestamp of the request.
    pub expires_at: SystemTime,
}

/// Granular capability grant for Nostr event signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NostrSignCapability {
    /// Unique capability identifier.
    pub capability_id: u64,
    /// The agent authorized by this capability.
    pub agent_id: String,
    /// Optional job restriction.
    pub job_id: Option<String>,
    /// Allowed Nostr event kinds.
    pub allowed_event_kinds: Vec<u64>,
    /// Allowed action string.
    pub allowed_action: String,
    /// Optional recipient constraint.
    pub allowed_recipient: Option<String>,
    /// Maximum number of allowed signing operations.
    pub max_events: u64,
    /// Expiration timestamp for this capability.
    pub expires_at: SystemTime,
    /// Whether this capability can be used only once.
    pub single_use: bool,
    /// Current count of events signed under this capability.
    pub used_count: u64,
}

impl NostrSignCapability {
    /// Validates whether `action` is permitted by `self` at `now`.
    pub fn allows_action(
        &self,
        action: &UnsignedNostrAction,
        now: SystemTime,
    ) -> Result<(), SignerBrokerError> {
        if now > self.expires_at || now > action.expires_at {
            return Err(SignerBrokerError::CapabilityExpired);
        }
        if self.agent_id != action.agent_id {
            return Err(SignerBrokerError::AgentMismatch);
        }
        if self.job_id.is_some() && self.job_id != action.job_id {
            return Err(SignerBrokerError::JobMismatch);
        }
        if !self.allowed_event_kinds.contains(&action.event_kind) {
            return Err(SignerBrokerError::EventKindNotAllowed(action.event_kind));
        }
        if self.allowed_action != action.action {
            return Err(SignerBrokerError::ActionNotAllowed(action.action.clone()));
        }
        if let Some(req_recip) = &self.allowed_recipient {
            if action.recipient_pubkey.as_ref() != Some(req_recip) {
                return Err(SignerBrokerError::RecipientMismatch);
            }
        }
        if self.used_count >= self.max_events || (self.single_use && self.used_count >= 1) {
            return Err(SignerBrokerError::CapabilityExhausted);
        }
        Ok(())
    }
}

/// Errors returned when Nostr signing capability validation fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerBrokerError {
    /// The requested capability ID was not found in the broker.
    CapabilityNotFound(u64),
    /// The capability or request has expired.
    CapabilityExpired,
    /// Requesting agent ID does not match the capability.
    AgentMismatch,
    /// Requesting job ID does not match the capability restriction.
    JobMismatch,
    /// Requested event kind is not in the allowed list.
    EventKindNotAllowed(u64),
    /// Requested action string does not match allowed action.
    ActionNotAllowed(String),
    /// Requested recipient pubkey does not match allowed recipient.
    RecipientMismatch,
    /// Capability limit or single-use constraint reached.
    CapabilityExhausted,
    /// Payload hash has already been signed (replay attempt).
    ReplayDetected(String),
    /// Internal key signing error.
    SigningKeyError(String),
    /// Internal DM error.
    DmError(String),
}

impl core::fmt::Display for SignerBrokerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CapabilityNotFound(id) => write!(f, "signing capability `{id}` not found"),
            Self::CapabilityExpired => write!(f, "signing capability or request has expired"),
            Self::AgentMismatch => write!(f, "request agent_id does not match capability"),
            Self::JobMismatch => write!(f, "request job_id does not match capability"),
            Self::EventKindNotAllowed(kind) => {
                write!(f, "event kind `{kind}` not permitted by capability")
            }
            Self::ActionNotAllowed(act) => {
                write!(f, "action `{act}` not permitted by capability")
            }
            Self::RecipientMismatch => {
                write!(
                    f,
                    "recipient pubkey mismatch against capability restriction"
                )
            }
            Self::CapabilityExhausted => write!(f, "signing capability usage limit reached"),
            Self::ReplayDetected(hash) => write!(f, "payload hash `{hash}` replayed"),
            Self::SigningKeyError(err) => write!(f, "signing failed: {err}"),
            Self::DmError(err) => write!(f, "direct message operation failed: {err}"),
        }
    }
}

impl std::error::Error for SignerBrokerError {}

/// The isolated Nostr Signer Broker holding the private key and enforcing capability validation.
pub struct NostrSignerBroker {
    signer_key: TransportKey,
    capabilities: HashMap<u64, NostrSignCapability>,
    seen_payload_hashes: HashSet<String>,
    payload_hash_order: VecDeque<String>,
}

impl NostrSignerBroker {
    /// Creates a broker backed by the given isolated signing key.
    #[must_use]
    pub fn new(signer_key: TransportKey) -> Self {
        Self {
            signer_key,
            capabilities: HashMap::new(),
            seen_payload_hashes: HashSet::new(),
            payload_hash_order: VecDeque::new(),
        }
    }

    /// The x-only public key associated with the broker's isolated signing key.
    #[must_use]
    pub fn public_key(&self) -> &[u8; 32] {
        self.signer_key.public_key()
    }

    /// Grants a new signing capability to the broker.
    pub fn grant_capability(&mut self, cap: NostrSignCapability) {
        self.capabilities.insert(cap.capability_id, cap);
    }

    /// Revokes a signing capability by ID.
    pub fn revoke_capability(&mut self, capability_id: u64) -> bool {
        self.capabilities.remove(&capability_id).is_some()
    }

    /// Records a payload hash into replay protection set, applying deterministic FIFO eviction
    /// if `seen_payload_hashes` exceeds [`MAX_RETAINED_PAYLOAD_HASHES`].
    ///
    /// Returns `true` if the hash was newly inserted, or `false` if it was already seen.
    fn record_payload_hash(&mut self, hash: String) -> bool {
        if self.seen_payload_hashes.contains(&hash) {
            return false;
        }

        self.seen_payload_hashes.insert(hash.clone());
        self.payload_hash_order.push_back(hash);

        if self.seen_payload_hashes.len() > MAX_RETAINED_PAYLOAD_HASHES {
            if let Some(oldest) = self.payload_hash_order.pop_front() {
                self.seen_payload_hashes.remove(&oldest);
            }
        }
        true
    }

    /// Read-only replay check, used to reject a duplicate payload *before* attempting a sign —
    /// see the callers in [`Self::sign_action`]/[`Self::wrap_negotiation_message`] for why the
    /// hash is only actually recorded (via [`Self::record_payload_hash`]) once signing succeeds.
    fn has_seen_payload_hash(&self, hash: &str) -> bool {
        self.seen_payload_hashes.contains(hash)
    }

    /// Validates `action` against capability and replay protection, and signs the event.
    ///
    /// # Errors
    ///
    /// Returns [`SignerBrokerError`] if capability checks, expiry, single-use, recipient,
    /// or replay protection fails.
    pub fn sign_action(
        &mut self,
        action: &UnsignedNostrAction,
        content: String,
        tags: Vec<Vec<String>>,
        created_at: u64,
        now: SystemTime,
    ) -> Result<SignedEvent, SignerBrokerError> {
        let cap = self
            .capabilities
            .get(&action.capability_id)
            .ok_or(SignerBrokerError::CapabilityNotFound(action.capability_id))?;

        cap.allows_action(action, now)?;

        if self.has_seen_payload_hash(&action.payload_hash) {
            return Err(SignerBrokerError::ReplayDetected(
                action.payload_hash.clone(),
            ));
        }

        let unsigned = UnsignedEvent {
            pubkey: *self.signer_key.public_key(),
            created_at,
            kind: u32::try_from(action.event_kind)
                .map_err(|_| SignerBrokerError::EventKindNotAllowed(action.event_kind))?,
            tags,
            content,
        };

        let signed = unsigned
            .sign(&self.signer_key)
            .map_err(|e| SignerBrokerError::SigningKeyError(e.to_string()))?;

        // Only debit the replay-protection set and the capability's usage counter once signing
        // has actually happened — a transient signing failure above must not permanently burn a
        // single-use capability or a `max_events` slot, and must not block a legitimate retry of
        // the same payload with a spurious `ReplayDetected`.
        self.record_payload_hash(action.payload_hash.clone());
        if let Some(cap_mut) = self.capabilities.get_mut(&action.capability_id) {
            cap_mut.used_count = cap_mut.used_count.saturating_add(1);
        }

        Ok(signed)
    }

    /// Validates `action` against capability and replay protection, and wraps the negotiation message.
    ///
    /// # Errors
    ///
    /// Returns [`SignerBrokerError`] if capability checks, expiry, single-use, recipient,
    /// replay protection, or NIP-59 DM wrapping fails.
    pub fn wrap_negotiation_message(
        &mut self,
        action: &UnsignedNostrAction,
        message: &NegotiationMessage,
        recipient_public: &[u8; 32],
        rumor_created_at: u64,
        wrap_created_at: u64,
        now: SystemTime,
    ) -> Result<SignedEvent, SignerBrokerError> {
        let cap = self
            .capabilities
            .get(&action.capability_id)
            .ok_or(SignerBrokerError::CapabilityNotFound(action.capability_id))?;

        cap.allows_action(action, now)?;

        if self.has_seen_payload_hash(&action.payload_hash) {
            return Err(SignerBrokerError::ReplayDetected(
                action.payload_hash.clone(),
            ));
        }

        let wrapped = dm::wrap_negotiation_message(
            message,
            &self.signer_key,
            recipient_public,
            rumor_created_at,
            wrap_created_at,
        )
        .map_err(|e| SignerBrokerError::DmError(e.to_string()))?;

        // See the matching comment in `sign_action`: debit only after the operation succeeded.
        self.record_payload_hash(action.payload_hash.clone());
        if let Some(cap_mut) = self.capabilities.get_mut(&action.capability_id) {
            cap_mut.used_count = cap_mut.used_count.saturating_add(1);
        }

        Ok(wrapped)
    }

    /// Opens a received gift-wrapped negotiation message using the isolated transport key.
    ///
    /// # Errors
    ///
    /// Returns [`DmError`] if gift wrap unwrapping fails.
    pub fn open_negotiation_message(
        &self,
        wrap: &SignedEvent,
    ) -> Result<(NegotiationMessage, [u8; 32]), DmError> {
        dm::open_negotiation_message(wrap, &self.signer_key)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::time::Duration;

    const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn valid_unsigned_action_succeeds_and_consumes_single_use() {
        let now = SystemTime::now();
        let key = TransportKey::from_hex(SECRET).unwrap();
        let mut broker = NostrSignerBroker::new(key);

        let cap = NostrSignCapability {
            capability_id: 100,
            agent_id: "agent-1".into(),
            job_id: Some("job-100".into()),
            allowed_event_kinds: vec![1, 30000],
            allowed_action: "publish_offer".into(),
            allowed_recipient: None,
            max_events: 1,
            expires_at: now + Duration::from_secs(60),
            single_use: true,
            used_count: 0,
        };
        broker.grant_capability(cap);

        let action = UnsignedNostrAction {
            agent_id: "agent-1".into(),
            job_id: Some("job-100".into()),
            action: "publish_offer".into(),
            event_kind: 1,
            payload_hash: "hash_001".into(),
            recipient_pubkey: None,
            capability_id: 100,
            expires_at: now + Duration::from_secs(30),
        };

        let signed_event = broker
            .sign_action(&action, "offer payload".into(), vec![], 1700000000, now)
            .map_err(|_| ())
            .unwrap_or_else(|_| panic!("valid capability must allow signing"));

        assert!(signed_event.verify());

        // Single-use capability is now exhausted
        let action2 = UnsignedNostrAction {
            payload_hash: "hash_002".into(),
            ..action.clone()
        };
        let err = broker
            .sign_action(&action2, "offer payload 2".into(), vec![], 1700000001, now)
            .unwrap_err();
        assert_eq!(err, SignerBrokerError::CapabilityExhausted);
    }

    #[test]
    fn replay_of_payload_hash_is_rejected() {
        let now = SystemTime::now();
        let key = TransportKey::from_hex(SECRET).unwrap();
        let mut broker = NostrSignerBroker::new(key);

        let cap = NostrSignCapability {
            capability_id: 200,
            agent_id: "agent-1".into(),
            job_id: None,
            allowed_event_kinds: vec![1],
            allowed_action: "publish_offer".into(),
            allowed_recipient: None,
            max_events: 10,
            expires_at: now + Duration::from_secs(60),
            single_use: false,
            used_count: 0,
        };
        broker.grant_capability(cap);

        let action = UnsignedNostrAction {
            agent_id: "agent-1".into(),
            job_id: None,
            action: "publish_offer".into(),
            event_kind: 1,
            payload_hash: "same_hash".into(),
            recipient_pubkey: None,
            capability_id: 200,
            expires_at: now + Duration::from_secs(30),
        };

        let _ = broker
            .sign_action(&action, "test".into(), vec![], 1700000000, now)
            .unwrap();

        let err = broker
            .sign_action(&action, "test".into(), vec![], 1700000001, now)
            .unwrap_err();

        assert_eq!(err, SignerBrokerError::ReplayDetected("same_hash".into()));
    }

    #[test]
    fn a_failed_sign_attempt_burns_neither_the_capability_nor_the_replay_slot() {
        let now = SystemTime::now();
        let key = TransportKey::from_hex(SECRET).unwrap();
        let mut broker = NostrSignerBroker::new(key);

        // `event_kind` passes the capability's own allow-list check (`allows_action`) but does
        // not fit in a `u32`, so `sign_action` fails *after* that check and *before* the actual
        // sign — exactly the class of failure that must not debit `used_count` or the replay set.
        let overflowing_kind = u64::from(u32::MAX) + 1;
        let cap = NostrSignCapability {
            capability_id: 400,
            agent_id: "agent-1".into(),
            job_id: None,
            allowed_event_kinds: vec![overflowing_kind],
            allowed_action: "publish_offer".into(),
            allowed_recipient: None,
            max_events: 1,
            expires_at: now + Duration::from_secs(60),
            single_use: true,
            used_count: 0,
        };
        broker.grant_capability(cap);

        let action = UnsignedNostrAction {
            agent_id: "agent-1".into(),
            job_id: None,
            action: "publish_offer".into(),
            event_kind: overflowing_kind,
            payload_hash: "retryable_hash".into(),
            recipient_pubkey: None,
            capability_id: 400,
            expires_at: now + Duration::from_secs(30),
        };

        let err = broker
            .sign_action(&action, "payload".into(), vec![], 1700000000, now)
            .unwrap_err();
        assert_eq!(
            err,
            SignerBrokerError::EventKindNotAllowed(overflowing_kind)
        );

        // Fix the capability up so a retry of the *same* payload hash can actually succeed, then
        // confirm it is not rejected as a replay and the single-use slot is still available.
        broker
            .capabilities
            .get_mut(&400)
            .unwrap()
            .allowed_event_kinds = vec![1];
        let retry = UnsignedNostrAction {
            event_kind: 1,
            ..action
        };
        let signed = broker
            .sign_action(&retry, "payload".into(), vec![], 1700000001, now)
            .expect("the failed attempt above must not have consumed the replay slot or capacity");
        assert!(signed.verify());
    }

    #[test]
    fn payload_hashes_are_bounded_and_evict_oldest_fifo() {
        let now = SystemTime::now();
        let key = TransportKey::from_hex(SECRET).unwrap();
        let mut broker = NostrSignerBroker::new(key);

        let cap = NostrSignCapability {
            capability_id: 300,
            agent_id: "agent-1".into(),
            job_id: None,
            allowed_event_kinds: vec![1],
            allowed_action: "publish_offer".into(),
            allowed_recipient: None,
            max_events: u64::MAX,
            expires_at: now + Duration::from_secs(3600),
            single_use: false,
            used_count: 0,
        };
        broker.grant_capability(cap);

        // Insert MAX_RETAINED_PAYLOAD_HASHES + 50 distinct payload hashes
        let total_inserts = MAX_RETAINED_PAYLOAD_HASHES.saturating_add(50);
        for i in 0..total_inserts {
            let action = UnsignedNostrAction {
                agent_id: "agent-1".into(),
                job_id: None,
                action: "publish_offer".into(),
                event_kind: 1,
                payload_hash: format!("hash_{i:064x}"),
                recipient_pubkey: None,
                capability_id: 300,
                expires_at: now + Duration::from_secs(1800),
            };
            let _ = broker
                .sign_action(&action, "content".into(), vec![], 1700000000, now)
                .unwrap();
        }

        // Verify retained count never exceeds MAX_RETAINED_PAYLOAD_HASHES
        assert_eq!(
            broker.seen_payload_hashes.len(),
            MAX_RETAINED_PAYLOAD_HASHES
        );
        assert_eq!(broker.payload_hash_order.len(), MAX_RETAINED_PAYLOAD_HASHES);

        // Oldest 50 hashes (0..50) were evicted; re-submitting hash 0 is no longer detected as replay
        let action_evicted = UnsignedNostrAction {
            agent_id: "agent-1".into(),
            job_id: None,
            action: "publish_offer".into(),
            event_kind: 1,
            payload_hash: format!("hash_{:064x}", 0),
            recipient_pubkey: None,
            capability_id: 300,
            expires_at: now + Duration::from_secs(1800),
        };
        assert!(broker
            .sign_action(&action_evicted, "content".into(), vec![], 1700000001, now)
            .is_ok());

        // A hash still within the retained window (e.g. hash 100) is correctly caught as a replay
        let action_retained = UnsignedNostrAction {
            agent_id: "agent-1".into(),
            job_id: None,
            action: "publish_offer".into(),
            event_kind: 1,
            payload_hash: format!("hash_{:064x}", 100),
            recipient_pubkey: None,
            capability_id: 300,
            expires_at: now + Duration::from_secs(1800),
        };
        let err = broker
            .sign_action(&action_retained, "content".into(), vec![], 1700000002, now)
            .unwrap_err();
        assert_eq!(
            err,
            SignerBrokerError::ReplayDetected(format!("hash_{:064x}", 100))
        );
    }
}
