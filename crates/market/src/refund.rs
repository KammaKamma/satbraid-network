//! A voluntary refund, written as a contract in the other direction (ADR-0064).
//!
//! The party that was paid becomes the buyer of a new, small contract, and the party that paid
//! becomes its seller. Its description names the original contract and milestone. Nothing else is
//! special about it: it is signed, accepted, limited and paid like every other contract, so a
//! refund needs no second way for money to leave a wallet.
//!
//! The description holds nothing but the reference. Both sides can therefore write the same offer
//! without exchanging it, and asking twice for the same amount gives the same contract id, which
//! `satbraidd` opens and pays once.
//!
//! Everything here is a request or a comparison. A refund proves no fault and nobody is owed one.

use satbraid_protocol::encoding::EncodeError;
use satbraid_protocol::{Contract, ContractId, MilestoneId, Msat, Offer, OfferId};
use thiserror::Error;

const OPEN: &str = "refund [refund: ";
const CLOSE: &str = "]";

/// Why something is not a proper refund of a contract.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RefundError {
    /// The original contract has no such milestone.
    #[error("the original contract has no milestone {}", .0.to_u32())]
    UnknownMilestone(MilestoneId),
    /// Zero, or more than the milestone was worth.
    #[error("a refund must be at least 1 msat and at most what the milestone cost ({} msat)", .0.to_u64())]
    Amount(Msat),
    /// The refund names another contract than the one it was compared with.
    #[error("this refund names another contract than the original you gave")]
    OtherContract,
    /// The money would not go back from the original seller to the original buyer.
    #[error("a refund goes from the original seller to the original buyer, and this one does not")]
    Parties,
    /// The contract says it is a refund, but has more than the one plain payment a refund is.
    #[error("a refund has exactly one milestone and no verifier")]
    Shape,
    /// The stated id of the original contract does not match its content.
    #[error("the id of the original contract does not match its content")]
    OriginalId,
    /// Canonical encoding failed.
    #[error("could not encode the refund: {0}")]
    Encode(#[from] EncodeError),
}

/// What a refund refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefundOf {
    /// The contract under which the original payment was made.
    pub contract: ContractId,
    /// The milestone that was paid.
    pub milestone: MilestoneId,
}

impl RefundOf {
    /// The whole description of a refund offer.
    #[must_use]
    pub fn description(&self) -> String {
        let mut id = String::with_capacity(64);
        for byte in self.contract.as_bytes() {
            for nibble in [byte >> 4, byte & 15] {
                id.extend(char::from_digit(u32::from(nibble), 16));
            }
        }
        format!("{OPEN}{id}/{}{CLOSE}", self.milestone.to_u32())
    }

    /// Reads a description. Only the exact form [`Self::description`] writes counts.
    #[must_use]
    pub fn parse(description: &str) -> Option<Self> {
        let inner = description.strip_prefix(OPEN)?.strip_suffix(CLOSE)?;
        let (id, milestone) = inner.split_once('/')?;
        if id.len() != 64 || !id.is_ascii() {
            return None;
        }
        let mut bytes = [0_u8; 32];
        for (index, slot) in bytes.iter_mut().enumerate() {
            let start = index.checked_mul(2)?;
            *slot = u8::from_str_radix(id.get(start..start.checked_add(2)?)?, 16).ok()?;
        }
        let found = Self {
            contract: ContractId::from_bytes(bytes),
            milestone: MilestoneId::from_u32(milestone.parse().ok()?),
        };
        (found.description() == description).then_some(found)
    }
}

/// Whether a description contains a refund mark that [`RefundOf::parse`] does not accept. Such a
/// text may make a reader believe in a refund that no program checked.
#[must_use]
pub fn looks_like_refund(description: &str) -> bool {
    description.to_ascii_lowercase().contains("[refund:")
}

/// The offer that asks for `amount` of a paid milestone back. Its author is the original buyer.
///
/// # Errors
///
/// See [`RefundError`].
pub fn refund_offer(
    original: &Contract,
    milestone: MilestoneId,
    amount: Msat,
) -> Result<Offer, RefundError> {
    check_original(original, milestone, amount)?;
    let description = RefundOf {
        contract: *original.id(),
        milestone,
    }
    .description();
    let draft = Offer::new(
        OfferId::from_bytes([0; 32]),
        *original.buyer(),
        description.clone(),
        amount,
    );
    Ok(Offer::new(
        draft.compute_id()?,
        *original.buyer(),
        description,
        amount,
    ))
}

/// Compares a contract that claims to be a refund with the original it names.
///
/// This does not show that the original was ever paid, or that no other refund was made for it.
/// The owner of the paying wallet has to know that.
///
/// # Errors
///
/// See [`RefundError`].
pub fn check_refund(
    original: &Contract,
    stated: RefundOf,
    refund: &Contract,
) -> Result<(), RefundError> {
    if original.id() != &stated.contract {
        return Err(RefundError::OtherContract);
    }
    if refund.buyer() != original.seller() || refund.seller() != original.buyer() {
        return Err(RefundError::Parties);
    }
    let [only] = refund.milestones() else {
        return Err(RefundError::Shape);
    };
    if refund.verifier().is_some() {
        return Err(RefundError::Shape);
    }
    check_original(original, stated.milestone, only.amount())
}

fn check_original(
    original: &Contract,
    milestone: MilestoneId,
    amount: Msat,
) -> Result<(), RefundError> {
    if &original.compute_id()? != original.id() {
        return Err(RefundError::OriginalId);
    }
    let paid = original
        .milestones()
        .iter()
        .find(|candidate| candidate.id() == milestone)
        .ok_or(RefundError::UnknownMilestone(milestone))?
        .amount();
    if amount.to_u64() == 0 || amount > paid {
        return Err(RefundError::Amount(paid));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use satbraid_protocol::encoding::derive_contract_id;
    use satbraid_protocol::{
        AgentId, ContentDigest, Deadline, DeliverableRef, EvidenceRequirement, Milestone,
    };

    fn agent(fill: u8) -> AgentId {
        AgentId::from_bytes([fill; 32])
    }

    fn contract(buyer: u8, seller: u8, amounts: &[u64]) -> Contract {
        let milestones: Vec<Milestone> = (0_u32..)
            .zip(amounts)
            .map(|(id, amount)| {
                Milestone::new(
                    MilestoneId::from_u32(id),
                    Msat::from_u64(*amount),
                    DeliverableRef::new(ContentDigest::from_bytes([7; 32])),
                    EvidenceRequirement::Subjective,
                    Deadline::Unspecified,
                )
            })
            .collect();
        let id = derive_contract_id(&agent(buyer), &agent(seller), &milestones, None).unwrap();
        Contract::new(id, agent(buyer), agent(seller), milestones)
    }

    fn of(original: &Contract, milestone: u32) -> RefundOf {
        RefundOf {
            contract: *original.id(),
            milestone: MilestoneId::from_u32(milestone),
        }
    }

    #[test]
    fn the_description_round_trips_and_nothing_else_is_read() {
        let stated = of(&contract(1, 2, &[500]), 3);
        let text = stated.description();
        assert_eq!(RefundOf::parse(&text), Some(stated));
        for other in [
            text.to_uppercase(),
            format!("{text} "),
            format!("free {text}"),
            text.replace("/3]", "/03]"),
            text.replace("/3]", "/+3]"),
            text.replace("/3]", "]"),
            text.replacen('0', "+", 1),
            "refund [refund: äää/0]".to_owned(),
        ] {
            if other != text {
                assert_eq!(RefundOf::parse(&other), None, "{other}");
            }
        }
        assert!(looks_like_refund("gift [REFUND: soon]") && !looks_like_refund("no refunds"));
    }

    #[test]
    fn both_sides_write_the_same_offer() {
        let original = contract(1, 2, &[500, 900]);
        let id = MilestoneId::from_u32(1);
        let offer = refund_offer(&original, id, Msat::from_u64(900)).unwrap();
        assert_eq!(offer.offering_party(), &agent(1));
        assert_eq!(offer.id(), offer.compute_id().unwrap());
        assert_eq!(
            offer,
            refund_offer(&original, id, Msat::from_u64(900)).unwrap()
        );
        for (milestone, amount) in [(1, 0), (1, 901), (0, 501), (2, 1)] {
            assert!(refund_offer(
                &original,
                MilestoneId::from_u32(milestone),
                Msat::from_u64(amount)
            )
            .is_err());
        }
    }

    #[test]
    fn a_false_refund_is_refused() {
        let original = contract(1, 2, &[500]);
        let good = contract(2, 1, &[500]);
        let stated = of(&original, 0);
        assert_eq!(check_refund(&original, stated, &good), Ok(()));
        // A stranger collects, or the original buyer pays a second time.
        for wrong in [
            contract(2, 9, &[500]),
            contract(1, 2, &[500]),
            contract(9, 1, &[500]),
        ] {
            assert_eq!(
                check_refund(&original, stated, &wrong),
                Err(RefundError::Parties)
            );
        }
        assert!(matches!(
            check_refund(&original, stated, &contract(2, 1, &[501])),
            Err(RefundError::Amount(_))
        ));
        assert_eq!(
            check_refund(&original, stated, &contract(2, 1, &[200, 300])),
            Err(RefundError::Shape)
        );
        assert_eq!(
            check_refund(&contract(1, 2, &[900]), stated, &good),
            Err(RefundError::OtherContract)
        );
        let forged = Contract::new(
            *original.id(),
            agent(1),
            agent(2),
            contract(1, 2, &[90_000]).milestones().to_vec(),
        );
        assert_eq!(
            check_refund(&forged, stated, &contract(2, 1, &[90_000])),
            Err(RefundError::OriginalId)
        );
    }
}
