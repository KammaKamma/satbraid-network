//! `WalletPolicy`: issues and executes [`PaymentAuthorization`]s.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use satbraid_protocol::{identity::AgentId, money::Msat};
use satbraid_risk::{Reservation, Timestamp};

use crate::authorization::{AuthorizationId, PaymentAuthorization, PaymentPermit, PaymentScope};
use crate::error::WalletPolicyError;

/// One issued authorization and its consumption state, kept under the policy mutex.
#[derive(Debug, Clone, Copy)]
struct Entry {
    spent: bool,
    authorization: PaymentAuthorization,
    issued_at: Timestamp,
}

/// Everything this policy mutates, behind one lock — the same single-critical-section discipline
/// `satbraid_risk::RiskLedger` uses, so that issuing and executing authorizations cannot race.
struct PolicyState {
    authorizations: HashMap<u64, Entry>,
    next_id: u64,
    issued_reservations: HashSet<satbraid_risk::ReservationId>,
}

impl PolicyState {
    fn new() -> Self {
        Self {
            authorizations: HashMap::new(),
            next_id: 0,
            issued_reservations: HashSet::new(),
        }
    }
}

/// The authorization boundary between an intent to pay and the signer that actually moves money.
///
/// Both issue methods require an admitted Reservation (T-7). Scoped issuance additionally pins
/// exact invoice context, and only execute_scoped can consume it to create a PaymentPermit.
/// Both execution methods are single-use (T-5), amount/recipient-bound (T-4) and expiring (T-6).
/// One policy belongs to one RiskLedger: reservation ids are ledger-local. Reservations cannot
/// issue twice within that policy, including through a different issuance method.
///
/// # What this type is not
///
/// It does not verify signatures, does not move money, and does not talk to a payment rail —
/// those are `crates/payments` and the signer, downstream of this crate. It also does not protect
/// against replay of a *signed wire message* carrying this authorization across a network
/// boundary — that needs domain separation over the canonical encoding (`docs/security/
/// WALLET_SECURITY.md` § 2), which is no longer blocked (Task 2 is done) but not wired into this
/// crate: `PaymentAuthorization` has no signature envelope of its own yet (`docs/TASK_QUEUE.md`
/// § C-6). What it does protect, structurally, is in-process double-execution, amount widening,
/// recipient substitution, and stale execution — the properties T-4 through T-7 name.
pub struct WalletPolicy {
    state: Mutex<PolicyState>,
}

impl Default for WalletPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl WalletPolicy {
    /// Creates an empty policy with no authorizations issued.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(PolicyState::new()),
        }
    }

    /// Issues an authorization for exactly the amount and counterparty a risk-engine reservation
    /// already admitted.
    ///
    /// There is deliberately no way to request a *different* amount or recipient than the
    /// reservation carries — that would let this stage widen what the previous stage permitted,
    /// which `docs/ADR/0005-llm-outside-economic-authorization-boundary.md`'s monotone-narrowing
    /// rule forbids.
    ///
    /// `now` is caller-supplied; this crate never reads a clock.
    ///
    /// # Errors
    ///
    /// Returns [`WalletPolicyError::ExpiresInThePast`] if `expires_at` is not strictly after
    /// `now`, or ReservationAlreadyAuthorized when the reservation has already issued once.
    pub fn issue(
        &self,
        reservation: &Reservation,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<PaymentAuthorization, WalletPolicyError> {
        self.issue_inner(reservation, None, now, expires_at)
    }

    /// Issues an exact invoice-scoped authorization from admitted fee-inclusive exposure.
    /// The host must validate seller nomination and invoice before supplying scope.
    /// # Errors
    /// Rejects scope/amount mismatches, duplicate reservation use and invalid expiry.
    pub fn issue_scoped(
        &self,
        reservation: &Reservation,
        scope: PaymentScope,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<PaymentAuthorization, WalletPolicyError> {
        if scope.contract != *reservation.contract()
            || scope.recipient_amount == Msat::ZERO
            || scope.recipient_amount > reservation.amount()
        {
            return Err(WalletPolicyError::ScopeMismatch);
        }
        self.issue_inner(reservation, Some(scope), now, expires_at)
    }

    fn issue_inner(
        &self,
        reservation: &Reservation,
        scope: Option<PaymentScope>,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<PaymentAuthorization, WalletPolicyError> {
        if expires_at <= now {
            return Err(WalletPolicyError::ExpiresInThePast { now, expires_at });
        }

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let id = state.next_id;
        if state.issued_reservations.contains(&reservation.id()) {
            return Err(WalletPolicyError::ReservationAlreadyAuthorized);
        }
        // Unreachable in practice (2^64 authorizations); refusing on wraparound rather than
        // reusing an id is the only safe choice, matching `satbraid_risk::RiskLedger`.
        state.next_id = id
            .checked_add(1)
            .ok_or(WalletPolicyError::IdSpaceExhausted)?;

        let contract = *reservation.contract();
        let recipient = *reservation.counterparty();
        let amount = reservation.amount();
        let authorization = PaymentAuthorization {
            id: AuthorizationId::from_u64(id),
            contract,
            recipient,
            amount,
            expires_at,
            scope,
        };
        state.issued_reservations.insert(reservation.id());
        state.authorizations.insert(
            id,
            Entry {
                spent: false,
                authorization,
                issued_at: now,
            },
        );

        Ok(authorization)
    }

    /// Executes an authorization for `amount` to `recipient`, checked against everything the
    /// authorization was bound to.
    ///
    /// `now` is caller-supplied; this crate never reads a clock.
    ///
    /// # Errors
    ///
    /// - [`WalletPolicyError::UnknownAuthorization`] if `id` was never issued.
    /// - ScopeMismatch if this is a scoped authorization; use execute_scoped instead.
    /// - [`WalletPolicyError::AlreadyExecuted`] if this authorization already executed once
    ///   (T-5).
    /// - [`WalletPolicyError::Expired`] if `now` is after the authorization's expiry (T-6).
    /// - [`WalletPolicyError::AmountExceedsAuthorization`] if `amount` exceeds what was
    ///   authorized (T-4 allows executing for *less* than authorized, e.g. a lower routing fee —
    ///   only exceeding it is refused).
    /// - [`WalletPolicyError::RecipientMismatch`] if `recipient` does not match the authorized
    ///   recipient.
    ///
    /// On success, the authorization is marked spent and every future call with the same `id`
    /// returns [`WalletPolicyError::AlreadyExecuted`], never silently succeeding again.
    pub fn execute(
        &self,
        id: AuthorizationId,
        amount: Msat,
        recipient: AgentId,
        now: Timestamp,
    ) -> Result<(), WalletPolicyError> {
        self.execute_inner(id, amount, recipient, now, None)
            .map(|_| ())
    }

    /// Consumes a scoped authorization and returns its sole execution permit.
    /// Scoped expiry is exclusive. This does not perform a payment.
    /// # Errors
    /// Rejects replay, scope substitution, pre-issuance/expired time and debit/recipient widening.
    pub fn execute_scoped(
        &self,
        id: AuthorizationId,
        scope: PaymentScope,
        maximum_debit: Msat,
        recipient: AgentId,
        now: Timestamp,
    ) -> Result<PaymentPermit, WalletPolicyError> {
        let authorization = self.execute_inner(id, maximum_debit, recipient, now, Some(scope))?;
        Ok(PaymentPermit {
            authorization,
            scope,
            maximum_debit,
        })
    }

    fn execute_inner(
        &self,
        id: AuthorizationId,
        amount: Msat,
        recipient: AgentId,
        now: Timestamp,
        scope: Option<PaymentScope>,
    ) -> Result<PaymentAuthorization, WalletPolicyError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let entry = state
            .authorizations
            .get_mut(&id.to_u64())
            .ok_or(WalletPolicyError::UnknownAuthorization)?;

        if entry.spent {
            return Err(WalletPolicyError::AlreadyExecuted);
        }
        if entry.authorization.scope != scope {
            return Err(WalletPolicyError::ScopeMismatch);
        }
        if let Some(scope) = scope {
            if now < entry.issued_at {
                return Err(WalletPolicyError::BeforeIssuance);
            }
            if amount < scope.recipient_amount {
                return Err(WalletPolicyError::DebitBelowRecipientAmount);
            }
        }
        if now > entry.authorization.expires_at
            || (scope.is_some() && now == entry.authorization.expires_at)
        {
            return Err(WalletPolicyError::Expired {
                now,
                expired_at: entry.authorization.expires_at,
            });
        }
        if amount > entry.authorization.amount {
            return Err(WalletPolicyError::AmountExceedsAuthorization {
                requested: amount,
                authorized: entry.authorization.amount,
            });
        }
        if recipient != entry.authorization.recipient {
            return Err(WalletPolicyError::RecipientMismatch {
                requested: recipient,
                authorized: entry.authorization.recipient,
            });
        }

        entry.spent = true;
        Ok(entry.authorization)
    }
}
