//! `PaymentAuthorization` and its opaque id.

use satbraid_protocol::{contract::ContractId, identity::AgentId, money::Msat};
use satbraid_risk::Timestamp;

/// Exact invoice context supplied by the trusted kernel after seller/invoice validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentScope {
    /// Contract admitted by the risk engine.
    pub contract: ContractId,
    /// Specific milestone being paid.
    pub milestone: satbraid_protocol::MilestoneId,
    /// Content digest of the exact validated invoice.
    pub invoice_digest: satbraid_protocol::ContentDigest,
    /// Lightning payment hash.
    pub payment_hash: [u8; 32],
    /// Exact recipient amount, excluding routing fees.
    pub recipient_amount: Msat,
}

/// Opaque handle identifying one issued authorization.
///
/// Assigned by [`crate::policy::WalletPolicy`] from an internal counter — never randomness, same
/// discipline as `satbraid_risk::ReservationId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorizationId(u64);

impl AuthorizationId {
    pub(crate) const fn from_u64(value: u64) -> Self {
        Self(value)
    }

    pub(crate) const fn to_u64(self) -> u64 {
        self.0
    }
}

/// Permission to move a **specific** amount to a **specific** recipient, once.
///
/// Per `docs/security/WALLET_SECURITY.md` § 2, an authorization is produced by wallet policy only,
/// after a risk-engine reservation already passed — [`crate::policy::WalletPolicy::issue`] takes a
/// [`satbraid_risk::Reservation`] as a required input, so there is no code path that constructs an
/// authorization without one (T-7, structurally rather than behaviorally: I-2/I-4).
///
/// Invoice-scoped issuance additionally binds a PaymentScope. Legacy issue has no invoice scope
/// and cannot produce a PaymentPermit. Real invoice executors must require the scoped permit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentAuthorization {
    pub(crate) id: AuthorizationId,
    pub(crate) contract: ContractId,
    pub(crate) recipient: AgentId,
    pub(crate) amount: Msat,
    pub(crate) expires_at: Timestamp,
    pub(crate) scope: Option<PaymentScope>,
}

impl PaymentAuthorization {
    /// Exact invoice context, if this is an invoice-scoped authorization.
    #[must_use]
    pub const fn scope(&self) -> Option<PaymentScope> {
        self.scope
    }
    /// The handle needed to execute this authorization.
    #[must_use]
    pub const fn id(&self) -> AuthorizationId {
        self.id
    }

    /// The contract this authorization was issued under.
    #[must_use]
    pub const fn contract(&self) -> &ContractId {
        &self.contract
    }

    /// The sole recipient this authorization may pay.
    #[must_use]
    pub const fn recipient(&self) -> &AgentId {
        &self.recipient
    }

    /// The maximum amount this authorization may move (T-4: executed ≤ this value).
    #[must_use]
    pub const fn amount(&self) -> Msat {
        self.amount
    }

    /// When this authorization stops being executable (T-6).
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

/// Permission for the trusted executor, produced once by scoped wallet execution.
/// This is not a receipt. It has no public constructor and cannot be cloned.
///
/// ```compile_fail
/// use satbraid_wallet_policy::PaymentPermit;
/// fn duplicate(permit: PaymentPermit) -> (PaymentPermit, PaymentPermit) {
///     (permit.clone(), permit)
/// }
/// ```
#[derive(Debug)]
pub struct PaymentPermit {
    pub(crate) authorization: PaymentAuthorization,
    pub(crate) scope: PaymentScope,
    pub(crate) maximum_debit: Msat,
}

impl PaymentPermit {
    /// Issuing authorization, for audit and expiry checking.
    #[must_use]
    pub const fn authorization(&self) -> &PaymentAuthorization {
        &self.authorization
    }
    /// Exact context that the executor must enforce.
    #[must_use]
    pub const fn scope(&self) -> PaymentScope {
        self.scope
    }
    /// Maximum debit including fees; may narrow the original reservation.
    #[must_use]
    pub const fn maximum_debit(&self) -> Msat {
        self.maximum_debit
    }
}
