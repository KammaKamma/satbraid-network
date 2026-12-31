use super::*;
use crate::{Activity, ActivityRule, JurisdictionContext, Location, Role, Scope};
use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier};
use std::time::Duration;

type TestResult = Result<(), Box<dyn StdError>>;
type Observations = Arc<Mutex<Vec<(Request, Root)>>>;

#[derive(Clone)]
struct Controls {
    time: Arc<AtomicU64>,
    legal: Arc<AtomicU8>,
    calls: Arc<AtomicUsize>,
    checks: Arc<AtomicUsize>,
    observed: Observations,
}
impl Controls {
    fn new() -> Self {
        Self {
            time: Arc::new(AtomicU64::new(10)),
            legal: Arc::new(AtomicU8::new(0)),
            calls: Arc::new(AtomicUsize::new(0)),
            checks: Arc::new(AtomicUsize::new(0)),
            observed: Arc::new(Mutex::new(Vec::new())),
        }
    }
}
struct Host {
    controls: Controls,
    fail: bool,
    unwind: bool,
    block: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
}
impl EvidenceVerifier for Host {
    fn activity(&self, _: &Request, _: &Constitution, _: u64) -> Verdict {
        self.controls.checks.fetch_add(1, Ordering::SeqCst);
        Verdict::Allow
    }
    fn location(&self, _: Role, _: &Location, _: &Request, _: u64) -> Verdict {
        Verdict::Allow
    }
    fn legality(&self, _: Role, _: &Request, _: &Constitution, _: u64) -> Verdict {
        match self.controls.legal.load(Ordering::SeqCst) {
            0 => Verdict::Allow,
            1 => Verdict::Deny,
            _ => Verdict::Unknown,
        }
    }
    fn authorization(&self, _: &Request, _: &Constitution, _: u64) -> Verdict {
        Verdict::Allow
    }
}
impl DispatchHost for Host {
    type Failure = &'static str;
    fn now(&self) -> u64 {
        self.controls.time.load(Ordering::SeqCst)
    }
    fn dispatch(&mut self, request: &Request, binding: Root) -> Result<(), Self::Failure> {
        self.controls.calls.fetch_add(1, Ordering::SeqCst);
        self.controls
            .observed
            .lock()
            .map_err(|_| "observation lock")?
            .push((request.clone(), binding));
        if self.unwind {
            // Deliberately exercise unwinding from trusted code without relaxing panic lints.
            std::panic::resume_unwind(Box::new("synthetic host unwind"));
        }
        if let Some((entered, release)) = &self.block {
            entered.send(()).map_err(|_| "enter signal")?;
            release
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| "release timeout")?;
        }
        if self.fail {
            Err("external effect uncertain")
        } else {
            Ok(())
        }
    }
}
fn fixture() -> (Constitution, Request, Host, Controls) {
    let controls = Controls::new();
    let activity = Activity::CyberScan;
    let policy = Constitution {
        version: 1,
        resolution_version: 1,
        legal_rule_set: [1; 32],
        rules: BTreeMap::from([(
            activity,
            ActivityRule {
                rule_id: [2; 32],
                baseline: Verdict::Allow,
                required_roles: BTreeSet::from([Role::Target]),
                requires_authorization: true,
            },
        )]),
    };
    let request = Request {
        contract: [3; 32],
        task: [4; 32],
        activity,
        jurisdiction: JurisdictionContext {
            resolution_version: 1,
            locations: BTreeMap::from([(
                Role::Target,
                Location {
                    jurisdiction: [5; 32],
                    evidence: [6; 32],
                },
            )]),
        },
        targets: BTreeSet::from([[7; 32]]),
        scope: Some(Scope {
            version: 1,
            targets: BTreeSet::from([[7; 32]]),
            permitted: BTreeSet::from([activity]),
            prohibited: BTreeSet::new(),
            valid_from: 1,
            valid_until: 100,
            principal: [8; 32],
            evidence: [9; 32],
        }),
        activity_evidence: [10; 32],
        expires_at: 50,
    };
    let host = Host {
        controls: controls.clone(),
        fail: false,
        unwind: false,
        block: None,
    };
    (policy, request, host, controls)
}

#[test]
fn dispatch_receives_exact_stored_operation_and_binding_once() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = DispatchSession::new(policy, host, 1)?;
    let status = session.register(request.clone())?;
    assert_eq!(status.phase, Phase::Reviewed);
    assert_eq!(status.last_verdict, Verdict::Allow);
    assert_eq!(
        session.dispatch(request.contract)?,
        DispatchOutcome::Returned
    );
    assert_eq!(session.status(request.contract)?.phase, Phase::Attempted);
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::AlreadyAttempted)
    );
    assert_eq!(controls.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        *controls.observed.lock().map_err(|_| "observation lock")?,
        vec![(request, status.binding)]
    );
    Ok(())
}

#[test]
fn registration_never_replaces_existing_review() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = DispatchSession::new(policy, host, 1)?;
    let status = session.register(request.clone())?;
    let checked = controls.checks.load(Ordering::SeqCst);
    for _ in 0..1000 {
        assert_eq!(session.register(request.clone())?, status);
    }
    assert_eq!(controls.checks.load(Ordering::SeqCst), checked);
    let mut changed = request.clone();
    changed.task = [99; 32];
    assert_eq!(
        session.register(changed),
        Err(SessionError::BindingConflict)
    );
    assert_eq!(session.retained_count()?, 1);
    assert_eq!(session.status(request.contract)?, status);
    Ok(())
}

#[test]
fn re_registration_cannot_launder_deny_or_attempt() -> TestResult {
    let (policy, request, host, controls) = fixture();
    controls.legal.store(1, Ordering::SeqCst);
    let session = DispatchSession::new(policy, host, 2)?;
    session.register(request.clone())?;
    controls.legal.store(0, Ordering::SeqCst);
    assert_eq!(
        session.register(request.clone())?.last_verdict,
        Verdict::Deny
    );
    assert_eq!(
        session.refresh(request.contract)?.last_verdict,
        Verdict::Deny
    );
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::NotAllowed(Verdict::Deny))
    );
    let mut other = request;
    other.contract = [11; 32];
    session.register(other.clone())?;
    session.dispatch(other.contract)?;
    assert_eq!(session.register(other.clone())?.phase, Phase::Attempted);
    assert_eq!(
        session.dispatch(other.contract),
        Err(SessionError::AlreadyAttempted)
    );
    assert_eq!(controls.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn unknown_can_be_refreshed_but_never_dispatched_directly() -> TestResult {
    let (policy, request, host, controls) = fixture();
    controls.legal.store(2, Ordering::SeqCst);
    let session = DispatchSession::new(policy, host, 1)?;
    assert_eq!(
        session.register(request.clone())?.last_verdict,
        Verdict::Unknown
    );
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::NotAllowed(Verdict::Unknown))
    );
    assert_eq!(controls.calls.load(Ordering::SeqCst), 0);
    controls.legal.store(0, Ordering::SeqCst);
    assert_eq!(
        session.refresh(request.contract)?.last_verdict,
        Verdict::Allow
    );
    assert_eq!(
        session.dispatch(request.contract)?,
        DispatchOutcome::Returned
    );
    Ok(())
}

#[test]
fn dispatch_rechecks_evidence_instead_of_trusting_old_allow() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = DispatchSession::new(policy, host, 1)?;
    session.register(request.clone())?;
    controls.legal.store(1, Ordering::SeqCst);
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::NotAllowed(Verdict::Deny))
    );
    controls.legal.store(0, Ordering::SeqCst);
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::NotAllowed(Verdict::Deny))
    );
    assert_eq!(controls.calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn expired_registration_never_reports_allow() -> TestResult {
    let (policy, request, host, controls) = fixture();
    controls.time.store(50, Ordering::SeqCst);
    let session = DispatchSession::new(policy, host, 1)?;
    assert_eq!(
        session.register(request.clone())?.last_verdict,
        Verdict::Unknown
    );
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::NotAllowed(Verdict::Unknown))
    );
    controls.time.store(10, Ordering::SeqCst);
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::NotAllowed(Verdict::Unknown))
    );
    assert_eq!(controls.calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn re_registration_preserves_clock_high_water_mark() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = DispatchSession::new(policy, host, 1)?;
    session.register(request.clone())?;
    controls.time.store(50, Ordering::SeqCst);
    session.refresh(request.contract)?;
    controls.time.store(10, Ordering::SeqCst);
    session.register(request.clone())?;
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::NotAllowed(Verdict::Unknown))
    );
    assert_eq!(controls.calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn revocation_is_permanent_and_non_punitive() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = DispatchSession::new(policy, host, 2)?;
    session.register(request.clone())?;
    session.revoke(request.contract)?;
    session.revoke(request.contract)?;
    assert_eq!(session.register(request.clone())?.phase, Phase::Revoked);
    assert_eq!(
        session.status(request.contract)?.last_verdict,
        Verdict::Allow
    );
    assert_eq!(
        session.refresh(request.contract),
        Err(SessionError::Revoked)
    );
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::Revoked)
    );
    let mut other = request;
    other.contract = [12; 32];
    session.register(other.clone())?;
    session.dispatch(other.contract)?;
    assert_eq!(controls.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn close_is_permanent_and_preserves_status() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = DispatchSession::new(policy, host, 1)?;
    let status = session.register(request.clone())?;
    session.close()?;
    session.close()?;
    assert!(session.is_closed()?);
    assert_eq!(session.status(request.contract)?, status);
    assert_eq!(session.register(request.clone()), Err(SessionError::Closed));
    assert_eq!(session.refresh(request.contract), Err(SessionError::Closed));
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::Closed)
    );
    assert_eq!(session.revoke(request.contract), Err(SessionError::Closed));
    assert_eq!(controls.calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn unknown_contract_never_reaches_the_host() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = DispatchSession::new(policy, host, 1)?;
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::UnknownContract)
    );
    assert_eq!(
        session.refresh(request.contract),
        Err(SessionError::UnknownContract)
    );
    assert_eq!(
        session.revoke(request.contract),
        Err(SessionError::UnknownContract)
    );
    assert_eq!(
        session.status(request.contract),
        Err(SessionError::UnknownContract)
    );
    assert_eq!(controls.calls.load(Ordering::SeqCst), 0);
    assert_eq!(controls.checks.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn terminal_records_are_not_evicted_to_admit_new_requests() -> TestResult {
    for revoke in [false, true] {
        let (policy, request, host, controls) = fixture();
        let session = DispatchSession::new(policy, host, 1)?;
        session.register(request.clone())?;
        if revoke {
            session.revoke(request.contract)?;
        } else {
            session.dispatch(request.contract)?;
        }
        let checks = controls.checks.load(Ordering::SeqCst);
        let mut other = request.clone();
        other.contract = [13; 32];
        assert_eq!(session.register(other), Err(SessionError::CapacityReached));
        assert_eq!(session.retained_count()?, 1);
        assert_eq!(controls.checks.load(Ordering::SeqCst), checks);
        assert_ne!(session.register(request)?.phase, Phase::Reviewed);
    }
    Ok(())
}

#[test]
fn invalid_capacity_and_oversized_requests_are_rejected() -> TestResult {
    for capacity in [0, usize::MAX] {
        let (policy, _, host, _) = fixture();
        assert!(matches!(
            DispatchSession::new(policy, host, capacity),
            Err(SessionError::InvalidCapacity)
        ));
    }
    let (policy, mut request, host, controls) = fixture();
    let session = DispatchSession::new(policy, host, 1)?;
    request.targets = (0..65).map(|n| [n; 32]).collect();
    assert_eq!(
        session.register(request),
        Err(SessionError::Review(crate::Error::ResourceLimit))
    );
    assert_eq!(session.retained_count()?, 0);
    assert_eq!(controls.checks.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn failed_callback_is_consumed_and_cannot_be_retried() -> TestResult {
    let (policy, request, mut host, controls) = fixture();
    host.fail = true;
    let session = DispatchSession::new(policy, host, 1)?;
    session.register(request.clone())?;
    assert_eq!(
        session.dispatch(request.contract)?,
        DispatchOutcome::Failed("external effect uncertain")
    );
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::AlreadyAttempted)
    );
    assert_eq!(
        session.revoke(request.contract),
        Err(SessionError::AlreadyAttempted)
    );
    assert_eq!(
        session.refresh(request.contract),
        Err(SessionError::AlreadyAttempted)
    );
    assert_eq!(controls.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn unwinding_callback_poison_fails_closed() -> TestResult {
    let (policy, request, mut host, controls) = fixture();
    host.unwind = true;
    let session = DispatchSession::new(policy, host, 1)?;
    session.register(request.clone())?;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session.dispatch(request.contract)
    }));
    assert!(result.is_err());
    assert_eq!(
        session.dispatch(request.contract),
        Err(SessionError::Poisoned)
    );
    assert_eq!(session.register(request), Err(SessionError::Poisoned));
    assert_eq!(session.close(), Err(SessionError::Poisoned));
    assert_eq!(controls.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn concurrent_duplicate_dispatch_calls_host_once() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = Arc::new(DispatchSession::new(policy, host, 1)?);
    session.register(request.clone())?;
    let barrier = Arc::new(Barrier::new(16));
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let session = Arc::clone(&session);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                session.dispatch(request.contract)
            })
        })
        .collect();
    let mut returned = Vec::new();
    for handle in handles {
        returned.push(handle.join().map_err(|_| "dispatch thread panicked")?);
    }
    assert_eq!(
        returned
            .iter()
            .filter(|r| matches!(r, Ok(DispatchOutcome::Returned)))
            .count(),
        1
    );
    assert_eq!(
        returned
            .iter()
            .filter(|r| matches!(r, Err(SessionError::AlreadyAttempted)))
            .count(),
        15
    );
    assert_eq!(controls.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn concurrent_registration_retains_one_binding() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = Arc::new(DispatchSession::new(policy, host, 1)?);
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let session = Arc::clone(&session);
            let request = request.clone();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                session.register(request)
            })
        })
        .collect();
    let mut statuses = Vec::new();
    for h in handles {
        statuses.push(h.join().map_err(|_| "registration thread panicked")??);
    }
    assert!(statuses.windows(2).all(|pair| pair.first() == pair.get(1)));
    assert_eq!(session.retained_count()?, 1);
    assert_eq!(controls.checks.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn revoke_racing_dispatch_has_one_of_two_serial_outcomes() -> TestResult {
    for _ in 0..32 {
        let (policy, request, host, controls) = fixture();
        let session = Arc::new(DispatchSession::new(policy, host, 1)?);
        session.register(request.clone())?;
        let barrier = Arc::new(Barrier::new(2));
        let dispatcher = Arc::clone(&session);
        let start = Arc::clone(&barrier);
        let handle = std::thread::spawn(move || {
            start.wait();
            dispatcher.dispatch(request.contract)
        });
        barrier.wait();
        let revoked = session.revoke(request.contract);
        let dispatched = handle.join().map_err(|_| "dispatch thread panicked")?;
        match revoked {
            Ok(()) => {
                assert_eq!(dispatched, Err(SessionError::Revoked));
                assert_eq!(controls.calls.load(Ordering::SeqCst), 0);
            }
            Err(SessionError::AlreadyAttempted) => {
                assert_eq!(dispatched, Ok(DispatchOutcome::Returned));
                assert_eq!(controls.calls.load(Ordering::SeqCst), 1);
            }
            other => {
                assert!(other.is_ok(), "unexpected revocation result: {other:?}");
            }
        }
    }
    Ok(())
}

#[test]
fn close_waits_for_callback_then_blocks_next_contract() -> TestResult {
    let (policy, request, mut host, controls) = fixture();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    host.block = Some((entered_tx, release_rx));
    let session = Arc::new(DispatchSession::new(policy, host, 2)?);
    session.register(request.clone())?;
    let mut next = request.clone();
    next.contract = [14; 32];
    session.register(next.clone())?;
    let dispatcher = Arc::clone(&session);
    let dispatch = std::thread::spawn(move || dispatcher.dispatch(request.contract));
    entered_rx.recv_timeout(Duration::from_secs(5))?;
    let closer = Arc::clone(&session);
    let (started_tx, started_rx) = mpsc::channel();
    let (closed_tx, closed_rx) = mpsc::channel();
    let close = std::thread::spawn(move || {
        let _ = started_tx.send(());
        let result = closer.close();
        let _ = closed_tx.send(());
        result
    });
    started_rx.recv_timeout(Duration::from_secs(5))?;
    assert!(matches!(
        closed_rx.recv_timeout(Duration::from_millis(20)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    release_tx.send(())?;
    assert_eq!(
        dispatch.join().map_err(|_| "dispatch thread panicked")??,
        DispatchOutcome::Returned
    );
    close.join().map_err(|_| "close thread panicked")??;
    assert_eq!(session.dispatch(next.contract), Err(SessionError::Closed));
    assert_eq!(controls.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn changed_authority_fields_cannot_replace_registered_contract() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = DispatchSession::new(policy, host, 1)?;
    let original = session.register(request.clone())?;
    let mut candidates = Vec::new();
    let mut changed = request.clone();
    changed.task = [22; 32];
    candidates.push(changed);
    let mut changed = request.clone();
    changed.targets.insert([22; 32]);
    candidates.push(changed);
    let mut changed = request.clone();
    changed.activity = Activity::CyberExploitation;
    candidates.push(changed);
    let mut changed = request.clone();
    changed.expires_at = u64::MAX;
    candidates.push(changed);
    let mut changed = request.clone();
    changed.jurisdiction.resolution_version = 2;
    candidates.push(changed);
    let mut changed = request.clone();
    changed.activity_evidence = [22; 32];
    candidates.push(changed);
    let mut changed = request.clone();
    changed.scope = None;
    candidates.push(changed);
    let mut changed = request.clone();
    if let Some(scope) = changed.scope.as_mut() {
        scope.principal = [22; 32];
    }
    candidates.push(changed);
    for candidate in candidates {
        assert_eq!(
            session.register(candidate),
            Err(SessionError::BindingConflict)
        );
        assert_eq!(session.status(request.contract)?, original);
    }
    session.dispatch(request.contract)?;
    assert_eq!(
        controls
            .observed
            .lock()
            .map_err(|_| "observation lock")?
            .first(),
        Some(&(request, original.binding))
    );
    Ok(())
}

#[test]
fn competing_different_registrations_cannot_overwrite_the_winner() -> TestResult {
    let (policy, request, host, controls) = fixture();
    let session = Arc::new(DispatchSession::new(policy, host, 1)?);
    let barrier = Arc::new(Barrier::new(8));
    let mut workers = Vec::new();
    for n in 0..8 {
        let mut proposed = request.clone();
        proposed.task = [n; 32];
        let session = Arc::clone(&session);
        let start = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            start.wait();
            let result = session.register(proposed.clone());
            (proposed, result)
        }));
    }
    let mut winners = Vec::new();
    let mut conflicts = Vec::new();
    for worker in workers {
        let (proposed, result) = worker.join().map_err(|_| "registration thread panicked")?;
        match result {
            Ok(status) => winners.push((proposed, status)),
            Err(error) => conflicts.push(error),
        }
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(conflicts.len(), 7);
    assert!(conflicts
        .iter()
        .all(|error| *error == SessionError::BindingConflict));
    session.dispatch(request.contract)?;
    let observed = controls.observed.lock().map_err(|_| "observation lock")?;
    if let Some((winner, status)) = winners.first() {
        assert_eq!(observed.first(), Some(&(winner.clone(), status.binding)));
    }
    Ok(())
}

#[test]
fn all_short_lifecycle_sequences_preserve_terminal_states_and_single_attempt() -> TestResult {
    // Exhaustively explore all 512 triples of the eight actions, for both callback outcomes.
    // Assert independent safety properties instead of reproducing implementation transitions.
    for fail in [false, true] {
        for a in 0..8 {
            for b in 0..8 {
                for c in 0..8 {
                    let (policy, request, mut host, controls) = fixture();
                    host.fail = fail;
                    let session = DispatchSession::new(policy, host, 1)?;
                    session.register(request.clone())?;
                    for action in [a, b, c] {
                        let prior = session.status(request.contract)?.phase;
                        match action {
                            0 => {
                                let _ = session.dispatch(request.contract);
                            }
                            1 => {
                                let _ = session.revoke(request.contract);
                            }
                            2 => {
                                session.close()?;
                            }
                            3 => {
                                controls.legal.store(1, Ordering::SeqCst);
                                let _ = session.refresh(request.contract);
                            }
                            4 => {
                                controls.legal.store(2, Ordering::SeqCst);
                                let _ = session.refresh(request.contract);
                            }
                            5 => {
                                controls.legal.store(0, Ordering::SeqCst);
                                let _ = session.refresh(request.contract);
                            }
                            6 => {
                                controls.time.store(9, Ordering::SeqCst);
                                let _ = session.dispatch(request.contract);
                            }
                            _ => {
                                let _ = session.register(request.clone());
                            }
                        }
                        let after = session.status(request.contract)?.phase;
                        if prior != Phase::Reviewed {
                            assert_eq!(after, prior);
                        }
                        assert!(controls.calls.load(Ordering::SeqCst) <= 1);
                        if after == Phase::Revoked {
                            assert_eq!(controls.calls.load(Ordering::SeqCst), 0);
                        }
                        if session.is_closed()? {
                            assert_eq!(
                                session.dispatch(request.contract),
                                Err(SessionError::Closed)
                            );
                        }
                        assert_eq!(session.retained_count()?, 1);
                    }
                }
            }
        }
    }
    Ok(())
}
