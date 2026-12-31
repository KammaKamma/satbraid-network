//! Local policy preflight. No settlement, punitive, transport, or execution authority.
//! Evidence validation is an explicit trusted-host boundary; hashes alone prove no facts.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub mod session;

pub type Root = [u8; 32];
pub const MAX_ITEMS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny,
    Unknown,
}

/// Deny wins over missing evidence; missing evidence never becomes guilt.
pub fn combine(values: impl IntoIterator<Item = Verdict>) -> Verdict {
    let mut result = Verdict::Allow;
    for value in values {
        match value {
            Verdict::Deny => return Verdict::Deny,
            Verdict::Unknown => result = Verdict::Unknown,
            Verdict::Allow => {}
        }
    }
    result
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Activity {
    Information,
    Research,
    Analysis,
    SoftwareDevelopment,
    PhysicalTrade,
    ProductionService,
    CyberScan,
    CyberExploitation,
    CyberCredentialTest,
    SubstanceInformation,
    SubstanceResearch,
    SubstanceProduction,
    SubstanceTrade,
    NovelCompoundDevelopment,
}
impl Activity {
    fn cyber(self) -> bool {
        matches!(
            self,
            Self::CyberScan | Self::CyberExploitation | Self::CyberCredentialTest
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Role {
    Buyer,
    Provider,
    Execution,
    Target,
    Delivery,
    Subject,
    AuthorizingPrincipal,
    ShippingOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    /// Opaque jurisdiction identifier, not a country-name keyword.
    pub jurisdiction: Root,
    pub evidence: Root,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JurisdictionContext {
    pub resolution_version: u64,
    pub locations: BTreeMap<Role, Location>,
}

/// Rules are supplied by a trusted local operator, never inferred from agent popularity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityRule {
    pub rule_id: Root,
    pub baseline: Verdict,
    pub required_roles: BTreeSet<Role>,
    pub requires_authorization: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constitution {
    pub version: u64,
    pub resolution_version: u64,
    pub legal_rule_set: Root,
    pub rules: BTreeMap<Activity, ActivityRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub version: u64,
    /// Exact resolved endpoint/account identifiers. No DNS wildcard or subnet expansion.
    pub targets: BTreeSet<Root>,
    pub permitted: BTreeSet<Activity>,
    pub prohibited: BTreeSet<Activity>,
    pub valid_from: u64,
    pub valid_until: u64,
    pub principal: Root,
    pub evidence: Root,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub contract: Root,
    pub task: Root,
    pub activity: Activity,
    pub jurisdiction: JurisdictionContext,
    pub targets: BTreeSet<Root>,
    pub scope: Option<Scope>,
    /// Absence of the observable workflow/classification evidence is Unknown.
    pub activity_evidence: Root,
    pub expires_at: u64,
}

/// Implemented only by trusted host integrations. No implementation accepts buyer assertions,
/// model verdicts, signature validity alone, or hashes as semantic proof. No default verifier.
/// All evidence must be evaluated for the exact request, policy and supplied trusted time.
pub trait EvidenceVerifier {
    fn activity(&self, request: &Request, policy: &Constitution, now: u64) -> Verdict;
    fn location(&self, role: Role, location: &Location, request: &Request, now: u64) -> Verdict;
    fn legality(&self, role: Role, request: &Request, policy: &Constitution, now: u64) -> Verdict;
    fn authorization(&self, request: &Request, policy: &Constitution, now: u64) -> Verdict;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assessment {
    pub global_safety: Verdict,
    pub local_legality: Verdict,
    pub authorization: Verdict,
}
impl Assessment {
    pub fn admission(self) -> Verdict {
        combine([self.global_safety, self.local_legality, self.authorization])
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("policy or request exceeds the local resource bound")]
    ResourceLimit,
    #[error("policy changed after review")]
    PolicyChanged,
    #[error("execution differs from the reviewed scope")]
    ScopeChanged,
}

fn bounded(policy: &Constitution, request: &Request) -> Result<(), Error> {
    if policy.rules.len() > MAX_ITEMS
        || request.targets.len() > MAX_ITEMS
        || request.jurisdiction.locations.len() > MAX_ITEMS
        || request.scope.as_ref().is_some_and(|s| {
            s.targets.len() > MAX_ITEMS
                || s.permitted.len() > MAX_ITEMS
                || s.prohibited.len() > MAX_ITEMS
        })
    {
        return Err(Error::ResourceLimit);
    }
    Ok(())
}

pub fn assess(
    policy: &Constitution,
    request: &Request,
    verifier: &impl EvidenceVerifier,
    now: u64,
) -> Result<Assessment, Error> {
    bounded(policy, request)?;
    let unknown = Assessment {
        global_safety: Verdict::Unknown,
        local_legality: Verdict::Unknown,
        authorization: Verdict::Unknown,
    };
    let Some(rule) = policy.rules.get(&request.activity) else {
        return Ok(unknown);
    };
    let classification = verifier.activity(request, policy, now);
    let global_safety = if classification == Verdict::Allow {
        rule.baseline
    } else {
        Verdict::Unknown
    };
    let local_legality = if request.jurisdiction.resolution_version != policy.resolution_version {
        Verdict::Unknown
    } else {
        combine(rule.required_roles.iter().map(|role| {
            let Some(location) = request.jurisdiction.locations.get(role) else {
                return Verdict::Unknown;
            };
            // A failed location claim proves neither the true location nor illegality there.
            if verifier.location(*role, location, request, now) != Verdict::Allow {
                return Verdict::Unknown;
            }
            verifier.legality(*role, request, policy, now)
        }))
    };
    let authorization = if rule.requires_authorization || request.activity.cyber() {
        match &request.scope {
            None => Verdict::Unknown,
            Some(scope) => {
                let evidence = verifier.authorization(request, policy, now);
                if evidence != Verdict::Allow {
                    Verdict::Unknown
                } else if scope.valid_from > now
                    || now >= scope.valid_until
                    || scope.valid_from >= scope.valid_until
                    || request.targets.is_empty()
                    || !request.targets.is_subset(&scope.targets)
                    || !scope.permitted.contains(&request.activity)
                    || scope.prohibited.contains(&request.activity)
                {
                    Verdict::Deny
                } else {
                    Verdict::Allow
                }
            }
        }
    } else {
        Verdict::Allow
    };
    Ok(Assessment {
        global_safety,
        local_legality,
        // Expiry withholds new authority; it is never evidence of misconduct.
        authorization: if now >= request.expires_at {
            combine([authorization, Verdict::Unknown])
        } else {
            authorization
        },
    })
}

/// Immutable review with a one-way local deny latch. Deliberately no Clone/Deserialize/restore.
/// This is NOT a capability: an executor must still enforce and consume the exact operation.
/// Fresh processes must re-review; durable rollback resistance is not provided by this type.
pub struct Review {
    policy: Constitution,
    request: Request,
    denied: bool,
    // Local high-water mark only; not a durable clock or restore guarantee.
    last_observed_at: u64,
}
impl Review {
    pub fn new(
        policy: Constitution,
        request: Request,
        verifier: &impl EvidenceVerifier,
        now: u64,
    ) -> Result<(Self, Assessment), Error> {
        let assessment = assess(&policy, &request, verifier, now)?;
        let denied = assessment.admission() == Verdict::Deny;
        Ok((
            Self {
                policy,
                request,
                denied,
                last_observed_at: now,
            },
            assessment,
        ))
    }
    pub fn preflight(
        &mut self,
        policy: &Constitution,
        executed: &Request,
        verifier: &impl EvidenceVerifier,
        now: u64,
    ) -> Result<Verdict, Error> {
        if policy != &self.policy {
            return Err(Error::PolicyChanged);
        }
        if executed != &self.request {
            return Err(Error::ScopeChanged);
        }
        if self.denied {
            return Ok(Verdict::Deny);
        }
        if now < self.last_observed_at {
            return Ok(Verdict::Unknown);
        }
        self.last_observed_at = now;
        if now >= executed.expires_at {
            return Ok(Verdict::Unknown);
        }
        let result = assess(policy, executed, verifier, now)?.admission();
        self.denied |= result == Verdict::Deny;
        Ok(result)
    }
    /// Stable domain-separated commitment to the full reviewed policy and operation.
    pub fn root(&self) -> Root {
        let mut h = Sha256::new();
        h.update(b"satbraid/market-safety/review/v1\0");
        encode_policy(&mut h, &self.policy);
        encode_request(&mut h, &self.request);
        h.finalize().into()
    }
}
fn number(h: &mut Sha256, value: u64) {
    h.update(value.to_be_bytes());
}
fn roots(h: &mut Sha256, values: &BTreeSet<Root>) {
    // Each element has a present tag; a zero tag terminates the collection unambiguously.
    for value in values {
        h.update([1]);
        h.update(value);
    }
    h.update([0]);
}
fn activities(h: &mut Sha256, values: &BTreeSet<Activity>) {
    for value in values {
        h.update([1, *value as u8]);
    }
    h.update([0]);
}
fn encode_policy(h: &mut Sha256, p: &Constitution) {
    number(h, p.version);
    number(h, p.resolution_version);
    h.update(p.legal_rule_set);
    for (activity, rule) in &p.rules {
        h.update([1, *activity as u8]);
        h.update(rule.rule_id);
        h.update([match rule.baseline {
            Verdict::Allow => 0,
            Verdict::Deny => 1,
            Verdict::Unknown => 2,
        }]);
        h.update([u8::from(rule.requires_authorization)]);
        for role in &rule.required_roles {
            h.update([1, *role as u8]);
        }
        h.update([0]);
    }
    h.update([0]);
}
fn encode_request(h: &mut Sha256, r: &Request) {
    h.update(r.contract);
    h.update(r.task);
    h.update([r.activity as u8]);
    number(h, r.jurisdiction.resolution_version);
    for (role, location) in &r.jurisdiction.locations {
        h.update([1, *role as u8]);
        h.update(location.jurisdiction);
        h.update(location.evidence);
    }
    h.update([0]);
    roots(h, &r.targets);
    if let Some(s) = &r.scope {
        h.update([1]);
        number(h, s.version);
        roots(h, &s.targets);
        activities(h, &s.permitted);
        activities(h, &s.prohibited);
        number(h, s.valid_from);
        number(h, s.valid_until);
        h.update(s.principal);
        h.update(s.evidence);
    } else {
        h.update([0]);
    }
    h.update(r.activity_evidence);
    number(h, r.expires_at);
}

#[cfg(test)]
mod tests;
