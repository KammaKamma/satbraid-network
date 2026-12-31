//! Bounded trusted-host orchestration for one process lifetime.
//!
//! [`DispatchSession`] pins the policy and host and serializes preflight with a single callback
//! attempt. It cannot enforce effects outside that callback, across sessions, or after restart.
//! A host must never expose construction, its evidence verdicts, or its clock as agent-controlled
//! inputs. See ADR-0015 for the boundary and explicit recovery limitations.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use thiserror::Error;

use crate::{bounded, Constitution, EvidenceVerifier, Request, Review, Root, Verdict};

/// Maximum retained contracts per session, including revoked and attempted entries.
pub const MAX_REVIEWS: usize = 4096;

/// Trusted local integration, owned by the session rather than supplied with each request.
///
/// Implementations must enforce existing capabilities and execute only the exact immutable task,
/// targets and scope in `request`. Resolving a digest through a mutable lookup is not sufficient.
/// The callback is synchronous, must be bounded, and must not reenter the session. It runs while
/// the session is locked. Asynchronously spawned work needs separate cancellation/containment.
/// No production implementation is supplied by this crate.
pub trait DispatchHost: EvidenceVerifier {
    /// Host-specific failure. Failure never permits an automatic retry.
    type Failure;

    /// Trusted timestamp sampled inside the session lock, never supplied by an agent request.
    fn now(&self) -> u64;

    /// Attempt the exact stored operation after fresh preflight and capability enforcement.
    /// The binding is informational integrity context, not a bearer capability or payment proof.
    fn dispatch(&mut self, request: &Request, binding: Root) -> Result<(), Self::Failure>;
}

/// Local lifecycle only: none of these states establishes guilt or an external execution result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Stored review, which can still be Allow, Deny or Unknown.
    Reviewed,
    /// Local execution disabled; no new callback can start for this contract.
    Revoked,
    /// Callback was entered or about to be entered; it will never be retried by this session.
    Attempted,
}

/// Read-only status; it contains no raw evidence and conveys no execution capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub binding: Root,
    pub phase: Phase,
    /// Most recent preflight result, not a guarantee that a future preflight will allow.
    /// Revocation and session closure are separate non-punitive lifecycle restrictions.
    pub last_verdict: Verdict,
}

/// Whether the one callback returned success or failure. Both outcomes consume the attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum DispatchOutcome<E> {
    Returned,
    Failed(E),
}

/// Refusals occur before callback entry and cannot be converted into punitive proof.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("capacity must be between 1 and {MAX_REVIEWS}")]
    InvalidCapacity,
    #[error("session retained-state limit reached; entries cannot be evicted")]
    CapacityReached,
    #[error("contract has no review in this session")]
    UnknownContract,
    #[error("contract is already bound to a different request")]
    BindingConflict,
    #[error("session is permanently closed")]
    Closed,
    #[error("contract is revoked")]
    Revoked,
    #[error("contract dispatch was already attempted")]
    AlreadyAttempted,
    #[error("fresh preflight does not allow dispatch: {0:?}")]
    NotAllowed(Verdict),
    #[error("trusted host panic poisoned the session")]
    Poisoned,
    #[error(transparent)]
    Review(#[from] crate::Error),
}

struct Entry {
    request: Request,
    review: Review,
    status: Status,
}

struct State<H> {
    policy: Constitution,
    host: H,
    entries: BTreeMap<Root, Entry>,
    capacity: usize,
    closed: bool,
}

/// One bounded, in-memory lifecycle shared by concurrent callers through `Arc`, if needed.
///
/// No eviction, reset, host/policy replacement or persistence API is exposed. Creating another
/// session starts an independent history, so this type must not be marketed as durable replay or
/// rollback protection. The raw `Review` API remains useful for analysis; production integrations
/// must not create alternate reviews to bypass their owning session.
///
/// Register and dispatch through the same long-lived session; never create a session per request:
///
/// ```
/// use satbraid_market_safety::{Request, session::{
///     DispatchHost, DispatchOutcome, DispatchSession, SessionError,
/// }};
///
/// fn submit<H: DispatchHost>(
///     session: &DispatchSession<H>,
///     request: Request,
/// ) -> Result<DispatchOutcome<H::Failure>, SessionError> {
///     let contract = request.contract;
///     session.register(request)?;
///     // Dispatch rechecks the stored request; it does not trust the returned status.
///     session.dispatch(contract)
/// }
/// ```
pub struct DispatchSession<H> {
    state: Mutex<State<H>>,
}

impl<H: DispatchHost> DispatchSession<H> {
    pub fn new(policy: Constitution, host: H, capacity: usize) -> Result<Self, SessionError> {
        if !(1..=MAX_REVIEWS).contains(&capacity) {
            return Err(SessionError::InvalidCapacity);
        }
        Ok(Self {
            state: Mutex::new(State {
                policy,
                host,
                entries: BTreeMap::new(),
                capacity,
                closed: false,
            }),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, State<H>>, SessionError> {
        self.state.lock().map_err(|_| SessionError::Poisoned)
    }

    /// Pins the first request for a contract. Identical repeats return the retained status;
    /// they do not invoke the verifier, reset time, retry a callback or clear a denial.
    /// Use `refresh` to reevaluate a pending review against newly available host evidence.
    pub fn register(&self, request: Request) -> Result<Status, SessionError> {
        let mut state = self.lock()?;
        if state.closed {
            return Err(SessionError::Closed);
        }
        bounded(&state.policy, &request)?;
        if let Some(entry) = state.entries.get(&request.contract) {
            return if entry.request == request {
                Ok(entry.status)
            } else {
                Err(SessionError::BindingConflict)
            };
        }
        if state.entries.len() >= state.capacity {
            return Err(SessionError::CapacityReached);
        }
        let now = state.host.now();
        let (review, assessment) =
            Review::new(state.policy.clone(), request.clone(), &state.host, now)?;
        let status = Status {
            binding: review.root(),
            phase: Phase::Reviewed,
            last_verdict: assessment.admission(),
        };
        state.entries.insert(
            request.contract,
            Entry {
                request,
                review,
                status,
            },
        );
        Ok(status)
    }

    /// Reevaluates only the stored request. A denial is sticky through this review's lifetime.
    pub fn refresh(&self, contract: Root) -> Result<Status, SessionError> {
        let mut state = self.lock()?;
        if state.closed {
            return Err(SessionError::Closed);
        }
        let State {
            policy,
            host,
            entries,
            ..
        } = &mut *state;
        let entry = entries
            .get_mut(&contract)
            .ok_or(SessionError::UnknownContract)?;
        require_reviewed(entry.status.phase)?;
        entry.status.last_verdict =
            entry
                .review
                .preflight(policy, &entry.request, host, host.now())?;
        Ok(entry.status)
    }

    /// Serializes fresh preflight and the callback attempt. Callers provide only the contract
    /// reference, so an alternate payload cannot be substituted between checking and dispatch.
    /// Marks Attempted BEFORE invoking trusted host code. A failure may represent a partial
    /// external effect; retry requires reconciliation outside this API, never resetting an entry.
    pub fn dispatch(&self, contract: Root) -> Result<DispatchOutcome<H::Failure>, SessionError> {
        let mut state = self.lock()?;
        if state.closed {
            return Err(SessionError::Closed);
        }
        let State {
            policy,
            host,
            entries,
            ..
        } = &mut *state;
        let entry = entries
            .get_mut(&contract)
            .ok_or(SessionError::UnknownContract)?;
        require_reviewed(entry.status.phase)?;
        let verdict = entry
            .review
            .preflight(policy, &entry.request, host, host.now())?;
        entry.status.last_verdict = verdict;
        if verdict != Verdict::Allow {
            return Err(SessionError::NotAllowed(verdict));
        }
        entry.status.phase = Phase::Attempted;
        Ok(match host.dispatch(&entry.request, entry.status.binding) {
            Ok(()) => DispatchOutcome::Returned,
            Err(error) => DispatchOutcome::Failed(error),
        })
    }

    /// Idempotently disables a known, not-yet-attempted contract. For an attempted contract this
    /// reports AlreadyAttempted rather than falsely claiming that asynchronous work was stopped.
    pub fn revoke(&self, contract: Root) -> Result<(), SessionError> {
        let mut state = self.lock()?;
        if state.closed {
            return Err(SessionError::Closed);
        }
        let entry = state
            .entries
            .get_mut(&contract)
            .ok_or(SessionError::UnknownContract)?;
        match entry.status.phase {
            Phase::Attempted => Err(SessionError::AlreadyAttempted),
            Phase::Reviewed | Phase::Revoked => {
                entry.status.phase = Phase::Revoked;
                Ok(())
            }
        }
    }

    /// One-way local stop. Returns only after any callback holding the lock returns. Does not
    /// confiscate funds, accuse a party, or terminate work spawned asynchronously by the host.
    pub fn close(&self) -> Result<(), SessionError> {
        self.lock()?.closed = true;
        Ok(())
    }

    /// Status is observational; an old Allow status cannot be passed back as an authorization.
    pub fn status(&self, contract: Root) -> Result<Status, SessionError> {
        self.lock()?
            .entries
            .get(&contract)
            .map(|entry| entry.status)
            .ok_or(SessionError::UnknownContract)
    }

    pub fn is_closed(&self) -> Result<bool, SessionError> {
        Ok(self.lock()?.closed)
    }

    /// Includes terminal entries because forgetting them would reopen replay opportunities.
    pub fn retained_count(&self) -> Result<usize, SessionError> {
        Ok(self.lock()?.entries.len())
    }
}

fn require_reviewed(phase: Phase) -> Result<(), SessionError> {
    match phase {
        Phase::Reviewed => Ok(()),
        Phase::Revoked => Err(SessionError::Revoked),
        Phase::Attempted => Err(SessionError::AlreadyAttempted),
    }
}

#[cfg(test)]
mod tests;
