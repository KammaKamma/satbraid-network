//! Versioned service descriptions, carried unchanged by the existing offer wire format.
//!
//! All fields are seller claims. Validation establishes shape and boundedness, never truth,
//! capacity, identity, funding or settlement eligibility. The ordinary OfferId commits to the
//! complete description and lot price. No model, verifier or URL is executed here.

use satbraid_protocol::{AgentId, Msat, Offer, OfferId};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum encoded profile length, below the protocol's description limit.
pub const MAX_PROFILE_BYTES: usize = 16_384;
/// Exact version marker; unknown versions are refused rather than reinterpreted.
pub const SERVICE_SCHEMA: &str = "satbraid/service/v1";

/// Malformed or unbounded service metadata.
#[derive(Debug, Error)]
pub enum ServiceError {
    /// JSON parsing/serialization failed, including unknown fields or variants.
    #[error("invalid service JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// A field violates a profile constraint.
    #[error("invalid service field: {0}")]
    Invalid(&'static str),
    /// The existing canonical offer codec refused this offer.
    #[error("service offer cannot be canonically encoded")]
    Encoding,
}

/// Service category; classification is not a verification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    /// A bounded computational job.
    Compute,
    /// Model inference; requires a pinned model artifact.
    Inference,
    /// A bounded dataset transformation.
    DataProcessing,
}

/// Unit of the fixed lot bought by the enclosing offer's price.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LotUnit {
    /// Number of complete jobs.
    Job,
    /// Maximum combined input and output tokens, not independently priced tokens.
    TotalTokens,
    /// Milliseconds of GPU time with the hardware described in the scope.
    GpuMilliseconds,
}

/// A fixed-price lot, never permission for unbounded metering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceLot {
    /// What quantity measures.
    pub unit: LotUnit,
    /// Positive integer quantity purchased for the offer's entire price.
    pub quantity: u64,
    /// Concrete scope, including hardware or tokenization where relevant.
    pub scope: String,
}

/// Artifact provenance supplied by the publisher; no license or provenance attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactReference {
    /// Stable name within this description.
    pub name: String,
    /// Version of the referenced artifact.
    pub version: String,
    /// Lowercase SHA-256 of exact artifact bytes, not a proof of quality.
    pub sha256: String,
    /// Declared license identifier; not independently verified here.
    pub license: String,
}

/// Declared data handling; violations cannot be inferred from a successful inference call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataHandling {
    /// Maximum retention claimed by the provider; zero means no retention after the job.
    pub retention_seconds: u64,
    /// Whether submitted data may be used for training.
    pub training_allowed: bool,
    /// Whether another provider may receive submitted data.
    pub third_party_processing: bool,
    /// Declared processing region, not a proven location.
    pub processing_region: String,
}

/// Delivery predicate declaration; never an ObjectiveSettlementProof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeliveryCondition {
    /// Only byte integrity is checkable against this digest.
    ArtifactSha256 {
        /// Required output digest.
        sha256: String,
    },
    /// A reproducible checker is named, but still needs trusted execution and contract binding.
    ReproducibleCheck {
        /// Exact checker artifact, including version and license.
        verifier: ArtifactReference,
        /// Exact execution environment artifact.
        environment: ArtifactReference,
    },
    /// Human acceptance required; never automatically promoted to objective evidence.
    HumanReview {
        /// What the reviewer is asked to evaluate.
        criteria: String,
    },
}

/// Structured metadata embedded in a normal offer description (ADR-0054).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceProfile {
    /// Must equal [`SERVICE_SCHEMA`].
    pub schema: String,
    /// Service category.
    pub kind: ServiceKind,
    /// Short human-readable label.
    pub title: String,
    /// Entire fixed lot covered by the offer's price.
    pub lot: ServiceLot,
    /// Mandatory for inference; no implicit latest version.
    pub model: Option<ArtifactReference>,
    /// Input datasets, with explicit versions and licenses (at most sixteen).
    pub datasets: Vec<ArtifactReference>,
    /// Provider-declared data policy.
    pub data_handling: DataHandling,
    /// Maximum execution time claimed, in seconds; not an automatic fraud deadline.
    pub delivery_seconds: u64,
    /// Declared delivery predicate.
    pub delivery: DeliveryCondition,
}

fn bounded_text(value: &str, field: &'static str) -> Result<(), ServiceError> {
    if value.trim().is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
        return Err(ServiceError::Invalid(field));
    }
    Ok(())
}

fn digest(value: &str) -> Result<(), ServiceError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ServiceError::Invalid("sha256"));
    }
    Ok(())
}

impl ArtifactReference {
    fn validate(&self) -> Result<(), ServiceError> {
        bounded_text(&self.name, "artifact.name")?;
        bounded_text(&self.version, "artifact.version")?;
        bounded_text(&self.license, "artifact.license")?;
        digest(&self.sha256)
    }
}

impl ServiceProfile {
    /// Parse bounded JSON. Unknown fields, duplicate struct keys and versions are errors.
    pub fn from_description(description: &str) -> Result<Self, ServiceError> {
        if description.len() > MAX_PROFILE_BYTES {
            return Err(ServiceError::Invalid("profile size"));
        }
        // Terms and a settlement list may follow the profile; they are not part of it.
        let (json, _) = crate::terms::split(crate::settlement::split(description).0);
        let profile: Self = serde_json::from_str(json)?;
        // Ensure normalization cannot expand a near-limit input beyond the wire profile limit
        // (for example, an omitted optional model field serializes explicitly as null).
        profile.to_description()?;
        Ok(profile)
    }

    /// Validate all bounds and cross-field requirements without executing any artifact.
    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.schema != SERVICE_SCHEMA {
            return Err(ServiceError::Invalid("schema"));
        }
        bounded_text(&self.title, "title")?;
        bounded_text(&self.lot.scope, "lot.scope")?;
        if self.lot.quantity == 0 || self.delivery_seconds == 0 {
            return Err(ServiceError::Invalid(
                "quantity/delivery_seconds must be positive",
            ));
        }
        if self.kind == ServiceKind::Inference && self.model.is_none() {
            return Err(ServiceError::Invalid("inference requires a pinned model"));
        }
        if let Some(model) = &self.model {
            model.validate()?;
        }
        if self.datasets.len() > 16 {
            return Err(ServiceError::Invalid("too many datasets"));
        }
        let mut names = std::collections::BTreeSet::new();
        for dataset in &self.datasets {
            dataset.validate()?;
            if !names.insert(&dataset.name) {
                return Err(ServiceError::Invalid("duplicate dataset name"));
            }
        }
        bounded_text(&self.data_handling.processing_region, "processing_region")?;
        match &self.delivery {
            DeliveryCondition::ArtifactSha256 { sha256 } => digest(sha256)?,
            DeliveryCondition::ReproducibleCheck {
                verifier,
                environment,
            } => {
                verifier.validate()?;
                environment.validate()?;
            }
            DeliveryCondition::HumanReview { criteria } => bounded_text(criteria, "criteria")?,
        }
        Ok(())
    }

    /// Stable field-order JSON emitted by this version. Ordinary OfferId binds these exact bytes.
    pub fn to_description(&self) -> Result<String, ServiceError> {
        self.validate()?;
        let description = serde_json::to_string(self)?;
        if description.len() > MAX_PROFILE_BYTES {
            return Err(ServiceError::Invalid("profile size"));
        }
        Ok(description)
    }

    /// Construct an ordinary self-certifying offer with a price for the entire lot.
    pub fn offer(&self, party: AgentId, price: Msat) -> Result<Offer, ServiceError> {
        let description = self.to_description()?;
        let draft = Offer::new(
            OfferId::from_bytes([0; 32]),
            party,
            description.clone(),
            price,
        );
        let id = draft.compute_id().map_err(|_| ServiceError::Encoding)?;
        Ok(Offer::new(id, party, description, price))
    }
}
