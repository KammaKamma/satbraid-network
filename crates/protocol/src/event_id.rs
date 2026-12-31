//! Identifies a contract event.

/// Length of an [`EventId`] in bytes.
pub const EVENT_ID_LEN: usize = 32;

/// Identifies a contract event.
///
/// Derived as `tagged_hash("satbraid/v0/event-id", canonical_bytes(event_body))` per
/// `docs/PROTOCOL_ENCODING_V0.md` § 3.3, where `event_body` covers everything the event carries
/// (`ContractId`, `sequence`, author, and kind) — self-certifying, the same discipline
/// [`crate::contract::ContractId`] uses. The derivation itself lives in `satbraid-contracts`,
/// since it needs `EventKind`, which is defined there — this type is the bare 32-byte identifier
/// vocabulary, kept in `satbraid-protocol` alongside [`crate::contract::ContractId`] so both
/// identifiers live at the same layer.
///
/// `EventId::from_bytes` wraps an opaque value and validates nothing on its own, exactly like
/// [`crate::contract::ContractId::from_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventId([u8; EVENT_ID_LEN]);

impl EventId {
    /// Wraps raw event id bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; EVENT_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; EVENT_ID_LEN] {
        &self.0
    }
}
