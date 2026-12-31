//! Reservations: the unit of exposure this crate tracks.

use satbraid_protocol::contract::ContractId;
use satbraid_protocol::{identity::AgentId, money::Msat};

use crate::time::Timestamp;

/// Opaque handle identifying one admitted reservation.
///
/// Assigned by [`crate::ledger::RiskLedger`] from an internal counter — never randomness (this
/// crate is inside the economic kernel; see `CLAUDE.md` § Architecture boundaries) and never
/// derived from the reservation's own content, since two requests for the same amount and parties
/// must still be distinct reservations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReservationId(u64);

impl ReservationId {
    pub(crate) const fn from_u64(value: u64) -> Self {
        Self(value)
    }

    pub(crate) const fn to_u64(self) -> u64 {
        self.0
    }
}

/// A request to reserve exposure, before it has been checked against any limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationRequest {
    /// The contract this exposure is opened under.
    pub contract: ContractId,
    /// The counterparty this exposure is against.
    pub counterparty: AgentId,
    /// The amount at risk.
    pub amount: Msat,
}

impl ReservationRequest {
    /// Builds a request from its three fields.
    #[must_use]
    pub const fn new(contract: ContractId, counterparty: AgentId, amount: Msat) -> Self {
        Self {
            contract,
            counterparty,
            amount,
        }
    }
}

/// An admitted reservation: exposure that has been checked against every limit and committed.
///
/// Per `docs/security/ECONOMIC_SECURITY.md` § 3, this is the maximum amount that can be lost from
/// the position, counted once, at the moment the position opened — not expected loss, not netted
/// against anything owed back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation {
    pub(crate) id: ReservationId,
    pub(crate) contract: ContractId,
    pub(crate) counterparty: AgentId,
    pub(crate) amount: Msat,
    pub(crate) opened_at: Timestamp,
}

impl Reservation {
    /// The handle needed to release this reservation later.
    #[must_use]
    pub const fn id(&self) -> ReservationId {
        self.id
    }

    /// The contract this exposure was opened under.
    #[must_use]
    pub const fn contract(&self) -> &ContractId {
        &self.contract
    }

    /// The counterparty this exposure is against.
    #[must_use]
    pub const fn counterparty(&self) -> &AgentId {
        &self.counterparty
    }

    /// The amount reserved.
    #[must_use]
    pub const fn amount(&self) -> Msat {
        self.amount
    }
}
