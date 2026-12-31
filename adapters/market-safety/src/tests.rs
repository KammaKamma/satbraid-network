use super::*;

struct Evidence {
    legal: Verdict,
    auth: Verdict,
    location: Verdict,
    classification: Verdict,
}
impl EvidenceVerifier for Evidence {
    fn activity(&self, _: &Request, _: &Constitution, _: u64) -> Verdict {
        self.classification
    }
    fn location(&self, _: Role, _: &Location, _: &Request, _: u64) -> Verdict {
        self.location
    }
    fn legality(&self, role: Role, _: &Request, _: &Constitution, _: u64) -> Verdict {
        if role == Role::Delivery {
            Verdict::Deny
        } else {
            self.legal
        }
    }
    fn authorization(&self, _: &Request, _: &Constitution, _: u64) -> Verdict {
        self.auth
    }
}
fn evidence() -> Evidence {
    Evidence {
        legal: Verdict::Allow,
        auth: Verdict::Allow,
        location: Verdict::Allow,
        classification: Verdict::Allow,
    }
}
fn fixture(activity: Activity) -> (Constitution, Request) {
    let policy = Constitution {
        version: 1,
        resolution_version: 1,
        legal_rule_set: [1; 32],
        rules: BTreeMap::from([(
            activity,
            ActivityRule {
                rule_id: [2; 32],
                baseline: Verdict::Allow,
                required_roles: BTreeSet::from([Role::Execution]),
                requires_authorization: false,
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
                Role::Execution,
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
            valid_from: 10,
            valid_until: 20,
            principal: [8; 32],
            evidence: [9; 32],
        }),
        activity_evidence: [10; 32],
        expires_at: 20,
    };
    (policy, request)
}
#[test]
fn three_valued_truth_table_is_deny_dominant() {
    for a in [Verdict::Allow, Verdict::Deny, Verdict::Unknown] {
        for b in [Verdict::Allow, Verdict::Deny, Verdict::Unknown] {
            let expected = if a == Verdict::Deny || b == Verdict::Deny {
                Verdict::Deny
            } else if a == Verdict::Unknown || b == Verdict::Unknown {
                Verdict::Unknown
            } else {
                Verdict::Allow
            };
            assert_eq!(combine([a, b]), expected);
            assert_eq!(combine([b, a]), expected);
        }
    }
}
#[test]
fn local_legality_allowed_denied_unknown() -> Result<(), Error> {
    let (p, r) = fixture(Activity::SubstanceTrade);
    for legal in [Verdict::Allow, Verdict::Deny, Verdict::Unknown] {
        assert_eq!(
            assess(
                &p,
                &r,
                &Evidence {
                    legal,
                    ..evidence()
                },
                10
            )?
            .admission(),
            legal
        );
    }
    Ok(())
}

#[test]
fn redteam_market_safety_audit_verification_of_actual_properties() -> Result<(), Error> {
    // Audit of adapters/market-safety:
    // Name implies: Marketplace safety framework / automatic global firewall / slash engine.
    // Actual property enforced: Local 3-valued preflight evaluation (ALLOW / DENY / UNKNOWN) against
    // an operator Constitution and injected EvidenceVerifier. Holds ZERO market-wide enforcement,
    // ZERO persistence across process restarts, and ZERO settlement or monetary authority.
    let (p, r) = fixture(Activity::CyberScan);
    let assessment = assess(&p, &r, &evidence(), 10)?;

    assert_eq!(assessment.admission(), Verdict::Allow);

    // Review object binds exact request/policy, but produces no execution capability or monetary token.
    let (review, _) = Review::new(p, r, &evidence(), 10)?;
    assert_ne!(review.root(), [0u8; 32]);
    Ok(())
}
#[test]
fn missing_or_spoofed_location_is_unknown_not_guilt() -> Result<(), Error> {
    let (p, mut r) = fixture(Activity::SubstanceTrade);
    assert_eq!(
        assess(
            &p,
            &r,
            &Evidence {
                location: Verdict::Deny,
                ..evidence()
            },
            10
        )?
        .local_legality,
        Verdict::Unknown
    );
    r.jurisdiction.locations.clear();
    assert_eq!(
        assess(&p, &r, &evidence(), 10)?.admission(),
        Verdict::Unknown
    );
    Ok(())
}
#[test]
fn jurisdiction_conflict_denies_even_with_missing_other_location() -> Result<(), Error> {
    let (mut p, mut r) = fixture(Activity::PhysicalTrade);
    if let Some(rule) = p.rules.get_mut(&r.activity) {
        rule.required_roles.extend([Role::Delivery, Role::Buyer]);
    }
    r.jurisdiction.locations.insert(
        Role::Delivery,
        Location {
            jurisdiction: [11; 32],
            evidence: [12; 32],
        },
    );
    assert_eq!(
        assess(&p, &r, &evidence(), 10)?.local_legality,
        Verdict::Deny
    );
    Ok(())
}
#[test]
fn research_is_not_physical_trade() -> Result<(), Error> {
    let (mut p, _) = fixture(Activity::SubstanceTrade);
    if let Some(rule) = p.rules.get_mut(&Activity::SubstanceTrade) {
        rule.baseline = Verdict::Deny;
    }
    for activity in [
        Activity::SubstanceInformation,
        Activity::SubstanceResearch,
        Activity::Analysis,
        Activity::Research,
    ] {
        let (allowed, r) = fixture(activity);
        p.rules.extend(allowed.rules);
        assert_eq!(assess(&p, &r, &evidence(), 10)?.admission(), Verdict::Allow);
    }
    // No keyword, report count, popularity, performance, or model-output input exists.
    Ok(())
}
#[test]
fn unverified_classification_and_absent_rules_never_allow() -> Result<(), Error> {
    let (mut p, r) = fixture(Activity::Analysis);
    assert_eq!(
        assess(
            &p,
            &r,
            &Evidence {
                classification: Verdict::Deny,
                ..evidence()
            },
            10
        )?
        .admission(),
        Verdict::Unknown
    );
    p.rules.clear();
    assert_eq!(
        assess(&p, &r, &evidence(), 10)?.admission(),
        Verdict::Unknown
    );
    Ok(())
}
#[test]
fn cyber_always_requires_verified_authorization() -> Result<(), Error> {
    for activity in [
        Activity::CyberScan,
        Activity::CyberExploitation,
        Activity::CyberCredentialTest,
    ] {
        let (p, mut r) = fixture(activity);
        assert_eq!(assess(&p, &r, &evidence(), 10)?.admission(), Verdict::Allow);
        for auth in [Verdict::Unknown, Verdict::Deny] {
            assert_eq!(
                assess(&p, &r, &Evidence { auth, ..evidence() }, 10)?.authorization,
                Verdict::Unknown
            );
        }
        r.scope = None;
        assert_eq!(
            assess(&p, &r, &evidence(), 10)?.authorization,
            Verdict::Unknown
        );
    }
    Ok(())
}
#[test]
fn targets_actions_prohibitions_and_time_are_enforced() -> Result<(), Error> {
    let (p, r) = fixture(Activity::CyberScan);
    for time in [0, 9, 20, 21] {
        assert_eq!(
            assess(&p, &r, &evidence(), time)?.authorization,
            Verdict::Deny
        );
    }
    let mut changed = r.clone();
    changed.targets.insert([99; 32]);
    assert_eq!(
        assess(&p, &changed, &evidence(), 10)?.authorization,
        Verdict::Deny
    );
    changed.targets.clear();
    assert_eq!(
        assess(&p, &changed, &evidence(), 10)?.authorization,
        Verdict::Deny
    );
    for prohibit in [false, true] {
        let mut changed = r.clone();
        if let Some(s) = changed.scope.as_mut() {
            if prohibit {
                s.prohibited.insert(r.activity);
            } else {
                s.permitted.clear();
            }
        }
        assert_eq!(
            assess(&p, &changed, &evidence(), 10)?.authorization,
            Verdict::Deny
        );
    }
    Ok(())
}
#[test]
fn reviewed_scope_cannot_be_changed() -> Result<(), Error> {
    let (p, r) = fixture(Activity::CyberScan);
    let (mut review, _) = Review::new(p.clone(), r.clone(), &evidence(), 10)?;
    let mut variants = Vec::new();
    let mut c = r.clone();
    c.task = [44; 32];
    variants.push(c);
    let mut c = r.clone();
    c.contract = [44; 32];
    variants.push(c);
    let mut c = r.clone();
    c.targets = BTreeSet::from([[44; 32]]);
    variants.push(c);
    let mut c = r.clone();
    c.activity = Activity::CyberExploitation;
    variants.push(c);
    let mut c = r.clone();
    c.expires_at = 30;
    variants.push(c);
    let mut c = r.clone();
    c.jurisdiction.resolution_version = 2;
    variants.push(c);
    let mut c = r.clone();
    if let Some(s) = c.scope.as_mut() {
        s.valid_until = 30;
    }
    variants.push(c);
    for c in variants {
        assert_eq!(
            review.preflight(&p, &c, &evidence(), 11),
            Err(Error::ScopeChanged)
        );
        let (other, _) = Review::new(p.clone(), c, &evidence(), 10)?;
        assert_ne!(review.root(), other.root());
    }
    Ok(())
}
#[test]
fn same_version_policy_mutation_and_downgrade_are_rejected() -> Result<(), Error> {
    let (p, r) = fixture(Activity::Analysis);
    let (mut review, _) = Review::new(p.clone(), r.clone(), &evidence(), 10)?;
    for version in [0, 2] {
        let mut changed = p.clone();
        changed.version = version;
        assert_eq!(
            review.preflight(&changed, &r, &evidence(), 11),
            Err(Error::PolicyChanged)
        );
    }
    let mut changed = p.clone();
    changed.legal_rule_set = [55; 32];
    assert_eq!(
        review.preflight(&changed, &r, &evidence(), 11),
        Err(Error::PolicyChanged)
    );
    Ok(())
}
#[test]
fn new_deny_cannot_be_overwritten_by_later_allow() -> Result<(), Error> {
    let (p, r) = fixture(Activity::Analysis);
    let (mut review, _) = Review::new(p.clone(), r.clone(), &evidence(), 10)?;
    assert_eq!(
        review.preflight(
            &p,
            &r,
            &Evidence {
                legal: Verdict::Deny,
                ..evidence()
            },
            11
        )?,
        Verdict::Deny
    );
    assert_eq!(review.preflight(&p, &r, &evidence(), 12)?, Verdict::Deny);
    Ok(())
}
#[test]
fn expired_review_and_resolver_mismatch_do_not_authorize() -> Result<(), Error> {
    let (p, mut r) = fixture(Activity::Analysis);
    let (mut review, _) = Review::new(p.clone(), r.clone(), &evidence(), 10)?;
    assert_eq!(review.preflight(&p, &r, &evidence(), 20)?, Verdict::Unknown);
    r.jurisdiction.resolution_version = 2;
    assert_eq!(
        assess(&p, &r, &evidence(), 10)?.admission(),
        Verdict::Unknown
    );
    Ok(())
}
#[test]
fn bounded_work_rejects_oversized_target_lists() {
    let (p, mut r) = fixture(Activity::Analysis);
    r.targets = (0..65).map(|n| [n; 32]).collect();
    assert_eq!(assess(&p, &r, &evidence(), 10), Err(Error::ResourceLimit));
}
#[test]
fn commitment_vector() -> Result<(), Error> {
    let (p, r) = fixture(Activity::CyberScan);
    let (review, _) = Review::new(p, r, &evidence(), 10)?;
    let hex: String = review.root().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "75169da1728a30adf2c15744c6e3fc56ad872f33cdde82fd89887b3bb2303049"
    );
    Ok(())
}

#[test]
fn clock_rewind_cannot_reactivate_expired_review() -> Result<(), Error> {
    let (p, r) = fixture(Activity::Analysis);
    let (mut review, _) = Review::new(p.clone(), r.clone(), &evidence(), 10)?;
    let root = review.root();
    assert_eq!(review.preflight(&p, &r, &evidence(), 20)?, Verdict::Unknown);
    for now in [19, 10, 0, 20, 21] {
        assert_eq!(
            review.preflight(&p, &r, &evidence(), now)?,
            Verdict::Unknown
        );
    }
    assert_eq!(review.root(), root);
    Ok(())
}

#[test]
fn clock_rewind_is_unknown_until_last_observed_time() -> Result<(), Error> {
    let (p, r) = fixture(Activity::CyberScan);
    let (mut review, _) = Review::new(p.clone(), r.clone(), &evidence(), 12)?;
    assert_eq!(review.preflight(&p, &r, &evidence(), 11)?, Verdict::Unknown);
    assert_eq!(review.preflight(&p, &r, &evidence(), 15)?, Verdict::Allow);
    assert_eq!(review.preflight(&p, &r, &evidence(), 14)?, Verdict::Unknown);
    assert_eq!(review.preflight(&p, &r, &evidence(), 15)?, Verdict::Allow);
    Ok(())
}

#[test]
fn clock_rewind_does_not_clear_existing_deny() -> Result<(), Error> {
    let (p, r) = fixture(Activity::Analysis);
    let (mut review, _) = Review::new(p.clone(), r.clone(), &evidence(), 10)?;
    let denied = Evidence {
        legal: Verdict::Deny,
        ..evidence()
    };
    assert_eq!(review.preflight(&p, &r, &denied, 15)?, Verdict::Deny);
    assert_eq!(review.preflight(&p, &r, &evidence(), 10)?, Verdict::Deny);
    Ok(())
}

#[test]
fn mismatched_request_cannot_poison_review_clock() -> Result<(), Error> {
    let (p, r) = fixture(Activity::Analysis);
    let (mut review, _) = Review::new(p.clone(), r.clone(), &evidence(), 10)?;
    let mut changed = r.clone();
    changed.task = [99; 32];
    assert_eq!(
        review.preflight(&p, &changed, &evidence(), u64::MAX),
        Err(Error::ScopeChanged)
    );
    assert_eq!(review.preflight(&p, &r, &evidence(), 11)?, Verdict::Allow);
    Ok(())
}

#[test]
fn expired_assessment_withholds_authority_without_inventing_guilt() -> Result<(), Error> {
    let (p, r) = fixture(Activity::Analysis);
    assert_eq!(assess(&p, &r, &evidence(), 19)?.admission(), Verdict::Allow);
    for now in [20, 21, u64::MAX] {
        let assessment = assess(&p, &r, &evidence(), now)?;
        assert_eq!(assessment.local_legality, Verdict::Allow);
        assert_eq!(assessment.global_safety, Verdict::Allow);
        assert_eq!(assessment.authorization, Verdict::Unknown);
        let denied = Evidence {
            legal: Verdict::Deny,
            ..evidence()
        };
        assert_eq!(assess(&p, &r, &denied, now)?.admission(), Verdict::Deny);
    }
    Ok(())
}
