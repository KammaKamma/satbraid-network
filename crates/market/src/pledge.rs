//! Threshold funding, default path: signed pledges and an informational funding-round count
//! (ADR-0043 options C/D, settled by ADR-0050).
//!
//! # What a pledge is
//!
//! A [`Pledge`] is a funder's signed, expiring statement that it intends to pay a stated amount
//! toward a goal identified by a criterion digest. It is **funder-held and funder-signed**: this
//! crate can check that a pledge says what it claims and was signed by the identity it names, and
//! nothing else.
//!
//! # What a pledge is not, and why this module is in `market` rather than anywhere lower
//!
//! **A pledge is not a payment, an escrow, a lock, or a claim on anything.** Nothing here can
//! reserve exposure, authorize a payment, or move money — structurally, because this crate has no
//! dependency edge to `wallet-policy`, `payments`, `risk` or `core` (I-15, and see the crate docs).
//! When a round's count reaches its target, each funder goes on to form an ordinary contract and
//! pay over the existing hash-bound invoice path: one payment, one hash, one permit, one receipt,
//! every existing kernel invariant untouched. That is ADR-0043's option D, and this module is only
//! its *coordination* half.
//!
//! **A reached threshold carries zero security weight** (ADR-0043 F-4). [`FundingRound::is_reached`]
//! answers a display question. It must never widen a limit, a reservation, a risk parameter or a
//! reputation figure, and nothing in this module returns a value that could be mistaken for one.
//! Counting pledges is also not a count of independent supporters: one identity is not one
//! economic actor, and ten pledges may be one funder (I-10, I-11, R-4).
//!
//! **An expired pledge is not a default.** Expiry simply stops it counting. There is no
//! "defaulted" state, no penalty, and no flag a later layer could read as fault: a funder that
//! does not pay when the criterion is met has not been proven to have done anything wrong, and
//! absence is never proof (I-9, R-7). The protection against pledge non-performance is the same
//! one this project uses everywhere truth cannot be established — bound the exposure, by keeping
//! each milestone small — not an adjudication.

use satbraid_protocol::encoding::cbor::{encode, EncodeError, Value};
use satbraid_protocol::encoding::hash::tagged_hash;
use satbraid_protocol::encoding::signature::{verify_schnorr, SignatureError};
use satbraid_protocol::{AgentId, ContentDigest, Msat};
use std::collections::BTreeMap;
use thiserror::Error;

/// The domain tag for a signature over a [`Pledge`], per `docs/PROTOCOL_ENCODING_V0.md` § 2.2.
///
/// Its own tag, like every other signed object: a signature over a pledge can therefore never
/// verify as a signature over a contract, an event, an offer, an accept or a payment binding
/// (I-21).
pub const PLEDGE_SIG_TAG: &[u8] = b"satbraid/v0/sig/pledge";

/// The most pledges one [`FundingRound`] will hold.
///
/// A round is fed by whoever can reach the discovery surface, so it needs a bound that does not
/// depend on those peers behaving. Exceeding it is a refusal, never an eviction: silently dropping
/// an earlier pledge to make room for a later one would let a peer displace other funders' records
/// by flooding.
pub const MAX_PLEDGES_PER_ROUND: usize = 1_024;

/// A funder's signed intention to contribute toward a criterion.
///
/// Constructing one asserts nothing: it is a description until [`SignedPledge::verify`] has
/// checked its signature, and even then it establishes only that the named key signed these exact
/// terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pledge {
    /// The identity that signs, and that would pay.
    pub funder: AgentId,
    /// Digest of the goal this pledge is bound to.
    ///
    /// Bound by hash so a pledge cannot be re-presented against a different goal than the one its
    /// funder read — the same recompute-and-compare discipline every other identifier here uses.
    pub criterion: ContentDigest,
    /// What this funder states it will contribute. Its own exposure ceiling, and nobody else's.
    pub amount: Msat,
    /// Exclusive expiry, Unix seconds. Passing it stops the pledge counting and means nothing more.
    pub expires_at: u64,
    /// Distinguishes two otherwise identical pledges by the same funder.
    ///
    /// Without it, a funder pledging the same amount to the same goal twice would produce
    /// byte-identical bodies, and the second would be indistinguishable from a replay of the
    /// first. With it, the two are different pledges and the *same* one is idempotent (I-21).
    pub nonce: [u8; 32],
}

impl Pledge {
    /// This pledge's canonical bytes: `{0: funder, 1: criterion, 2: amount, 3: expires_at,
    /// 4: nonce}`.
    ///
    /// # Errors
    ///
    /// See [`EncodeError`] — unreachable in practice, since the five keys are fixed and distinct.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        encode(&Value::Map(vec![
            (
                Value::Uint(0),
                Value::Bytes(self.funder.as_bytes().to_vec()),
            ),
            (
                Value::Uint(1),
                Value::Bytes(self.criterion.as_bytes().to_vec()),
            ),
            (Value::Uint(2), Value::Uint(self.amount.to_u64())),
            (Value::Uint(3), Value::Uint(self.expires_at)),
            (Value::Uint(4), Value::Bytes(self.nonce.to_vec())),
        ]))
    }

    /// The 32 bytes a funder signs: `tagged_hash("satbraid/v0/sig/pledge", canonical_bytes)`.
    ///
    /// # Errors
    ///
    /// See [`Pledge::canonical_bytes`].
    pub fn signing_digest(&self) -> Result<[u8; 32], EncodeError> {
        Ok(tagged_hash(PLEDGE_SIG_TAG, &self.canonical_bytes()?))
    }

    /// Whether this pledge has expired at `now`. Exclusive, matching every other expiry here.
    #[must_use]
    pub const fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}

/// A pledge with its funder's claimed signature. Construction verifies nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedPledge {
    pledge: Pledge,
    signature: [u8; 64],
}

impl SignedPledge {
    /// Wraps a pledge and a claimed signature.
    #[must_use]
    pub const fn new(pledge: Pledge, signature: [u8; 64]) -> Self {
        Self { pledge, signature }
    }

    /// The pledge body, as claimed.
    #[must_use]
    pub const fn pledge(&self) -> &Pledge {
        &self.pledge
    }

    /// The claimed signature.
    #[must_use]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// Checks that the pledge's own funder signed these exact terms.
    ///
    /// Success establishes authenticity and nothing else: not that the funder holds the money, will
    /// pay, is a distinct economic actor from any other funder, or that the goal is real.
    ///
    /// # Errors
    ///
    /// See [`PledgeError`].
    pub fn verify(&self) -> Result<(), PledgeError> {
        let digest = self.pledge.signing_digest()?;
        if verify_schnorr(&self.pledge.funder, &digest, &self.signature)? {
            Ok(())
        } else {
            Err(PledgeError::InvalidSignature)
        }
    }
}

/// Why a pledge was refused. Every variant is a refusal to count, never a finding of fault.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PledgeError {
    /// The signature does not authenticate the pledge's own funder and body.
    #[error("the pledge's signature does not match its funder and body")]
    InvalidSignature,
    /// The claimed key or signature bytes are malformed.
    #[error("pledge signature check failed: {0}")]
    Signature(#[from] SignatureError),
    /// The pledge could not be canonically encoded.
    #[error("the pledge could not be canonically encoded: {0}")]
    Encode(#[from] EncodeError),
    /// The pledge names a different goal than this round's.
    #[error("the pledge is bound to a different criterion than this round")]
    WrongCriterion,
    /// The pledge had already expired when it was offered. Says nothing about the funder.
    #[error("the pledge had already expired")]
    Expired,
    /// The round already holds [`MAX_PLEDGES_PER_ROUND`] pledges.
    #[error("this funding round is full")]
    RoundFull,
    /// Summing the round's pledges would overflow the money domain.
    #[error("the pledged total overflows")]
    TotalOverflow,
}

/// What admitting a pledge did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Admitted {
    /// A pledge this round had not seen before.
    Recorded,
    /// The identical pledge was already recorded; nothing changed.
    ///
    /// Re-offering a pledge is idempotent rather than additive — the replay behaviour I-21 requires
    /// be specified, and the reason [`Pledge::nonce`] exists.
    AlreadyRecorded,
}

/// A count of signed pledges toward one criterion.
///
/// A tally with no authority whatsoever — see the module docs. It holds no money, grants no rights,
/// and its `is_reached` answer must not reach any limit, reservation or risk parameter.
#[derive(Debug, Clone)]
pub struct FundingRound {
    criterion: ContentDigest,
    target: Msat,
    /// Keyed by signing digest, which makes an identical re-offer idempotent and two genuinely
    /// different pledges by one funder distinct.
    pledges: BTreeMap<[u8; 32], Pledge>,
}

impl FundingRound {
    /// An empty round for `criterion`, aiming at `target`.
    #[must_use]
    pub fn new(criterion: ContentDigest, target: Msat) -> Self {
        Self {
            criterion,
            target,
            pledges: BTreeMap::new(),
        }
    }

    /// The goal this round counts toward.
    #[must_use]
    pub const fn criterion(&self) -> &ContentDigest {
        &self.criterion
    }

    /// The amount this round is aiming at. A display figure, not a limit.
    #[must_use]
    pub const fn target(&self) -> Msat {
        self.target
    }

    /// Verifies a pledge and records it if it belongs to this round and has not expired.
    ///
    /// # Errors
    ///
    /// See [`PledgeError`]. A refusal records nothing, so a rejected pledge has no effect at all.
    pub fn admit(&mut self, signed: &SignedPledge, now: u64) -> Result<Admitted, PledgeError> {
        signed.verify()?;
        let pledge = *signed.pledge();
        if pledge.criterion != self.criterion {
            return Err(PledgeError::WrongCriterion);
        }
        if pledge.is_expired(now) {
            return Err(PledgeError::Expired);
        }
        let key = pledge.signing_digest()?;
        if self.pledges.contains_key(&key) {
            return Ok(Admitted::AlreadyRecorded);
        }
        if self.pledges.len() >= MAX_PLEDGES_PER_ROUND {
            return Err(PledgeError::RoundFull);
        }
        self.pledges.insert(key, pledge);
        Ok(Admitted::Recorded)
    }

    /// The pledges still unexpired at `now`, in a stable order.
    #[must_use]
    pub fn live_pledges(&self, now: u64) -> Vec<Pledge> {
        self.pledges
            .values()
            .filter(|pledge| !pledge.is_expired(now))
            .copied()
            .collect()
    }

    /// The sum of unexpired pledges at `now`.
    ///
    /// **A tally, not capacity.** It is what funders said, not what anyone holds, and it must not
    /// be used as or converted into an exposure limit (ADR-0043 F-4).
    ///
    /// # Errors
    ///
    /// [`PledgeError::TotalOverflow`] if the sum leaves the money domain. Refused rather than
    /// saturated: a saturating total would silently understate what was pledged.
    pub fn pledged_total(&self, now: u64) -> Result<Msat, PledgeError> {
        self.pledges
            .values()
            .filter(|pledge| !pledge.is_expired(now))
            .try_fold(Msat::ZERO, |sum, pledge| {
                sum.checked_add(pledge.amount)
                    .map_err(|_| PledgeError::TotalOverflow)
            })
    }

    /// Whether unexpired pledges reach the target at `now`.
    ///
    /// **Informational only, and this is a load-bearing sentence.** A `true` here means some
    /// identities signed messages adding up to a number. It is not evidence that the money exists,
    /// that those identities are distinct actors (I-10, I-11), or that anyone will pay. It must
    /// never widen a limit, a reservation, a risk parameter or a reputation figure (ADR-0043 F-4,
    /// R-4, R-5, ADR-0031). An overflowing total answers `false` rather than guessing.
    #[must_use]
    pub fn is_reached(&self, now: u64) -> bool {
        self.pledged_total(now)
            .is_ok_and(|total| total >= self.target)
    }

    /// How many pledges are recorded, expired ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pledges.len()
    }

    /// Whether no pledge has been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pledges.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{
        Admitted, FundingRound, Pledge, PledgeError, SignedPledge, MAX_PLEDGES_PER_ROUND,
        PLEDGE_SIG_TAG,
    };
    use k256::schnorr::signature::hazmat::PrehashSigner;
    use k256::schnorr::SigningKey;
    use satbraid_protocol::encoding::hash::tagged_hash;
    use satbraid_protocol::{AgentId, ContentDigest, Msat};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32]).unwrap()
    }

    fn funder(seed: u8) -> AgentId {
        AgentId::from_bytes(key(seed).verifying_key().to_bytes().into())
    }

    fn criterion(fill: u8) -> ContentDigest {
        ContentDigest::from_bytes([fill; 32])
    }

    fn pledge(seed: u8, criterion_fill: u8, amount: u64, expires_at: u64, nonce: u8) -> Pledge {
        Pledge {
            funder: funder(seed),
            criterion: criterion(criterion_fill),
            amount: Msat::from_u64(amount),
            expires_at,
            nonce: [nonce; 32],
        }
    }

    fn sign(pledge: Pledge, seed: u8) -> SignedPledge {
        let signature = key(seed)
            .sign_prehash(&pledge.signing_digest().unwrap())
            .unwrap();
        SignedPledge::new(pledge, signature.to_bytes())
    }

    #[test]
    fn a_signed_pledge_verifies_and_a_tampered_one_does_not() {
        let original = pledge(1, 9, 1_000, 100, 1);
        let signed = sign(original, 1);
        assert_eq!(signed.verify(), Ok(()));

        // Every field is inside the signed bytes; changing the amount invalidates it.
        let mut raised = original;
        raised.amount = Msat::from_u64(1_000_000);
        let forged = SignedPledge::new(raised, *signed.signature());
        assert_eq!(forged.verify(), Err(PledgeError::InvalidSignature));
    }

    #[test]
    fn a_pledge_signed_by_someone_other_than_its_funder_is_refused() {
        let signed = sign(pledge(1, 9, 1_000, 100, 1), 2);
        assert_eq!(signed.verify(), Err(PledgeError::InvalidSignature));
    }

    #[test]
    fn a_pledge_signature_cannot_be_replayed_under_another_tag() {
        // § 2.2's rule, checked rather than assumed: the pledge tag is its own.
        let pledge = pledge(1, 9, 1_000, 100, 1);
        let bytes = pledge.canonical_bytes().unwrap();
        assert_eq!(
            pledge.signing_digest().unwrap(),
            tagged_hash(PLEDGE_SIG_TAG, &bytes)
        );
        assert_ne!(
            pledge.signing_digest().unwrap(),
            tagged_hash(b"satbraid/v0/sig/contract", &bytes)
        );
    }

    #[test]
    fn a_round_counts_only_pledges_bound_to_its_own_criterion() {
        let mut round = FundingRound::new(criterion(9), Msat::from_u64(10_000));
        assert_eq!(
            round.admit(&sign(pledge(1, 8, 5_000, 100, 1), 1), 0),
            Err(PledgeError::WrongCriterion)
        );
        assert!(round.is_empty(), "a refusal records nothing");
    }

    #[test]
    fn re_offering_the_same_pledge_is_idempotent_and_a_second_pledge_is_not() {
        let mut round = FundingRound::new(criterion(9), Msat::from_u64(10_000));
        let first = sign(pledge(1, 9, 4_000, 100, 1), 1);
        assert_eq!(round.admit(&first, 0), Ok(Admitted::Recorded));
        assert_eq!(round.admit(&first, 0), Ok(Admitted::AlreadyRecorded));
        assert_eq!(round.pledged_total(0), Ok(Msat::from_u64(4_000)));

        // The same funder, same amount, different nonce: a genuinely second pledge.
        let second = sign(pledge(1, 9, 4_000, 100, 2), 1);
        assert_eq!(round.admit(&second, 0), Ok(Admitted::Recorded));
        assert_eq!(round.pledged_total(0), Ok(Msat::from_u64(8_000)));
    }

    #[test]
    fn expiry_stops_a_pledge_counting_and_implies_nothing_else() {
        let mut round = FundingRound::new(criterion(9), Msat::from_u64(10_000));
        round
            .admit(&sign(pledge(1, 9, 10_000, 100, 1), 1), 0)
            .unwrap();
        assert!(round.is_reached(99));

        // At expiry it simply stops counting. There is no "defaulted" state to observe, because
        // there is none to have (I-9, R-7) — the record is still there, it just does not count.
        assert!(!round.is_reached(100));
        assert_eq!(round.pledged_total(100), Ok(Msat::ZERO));
        assert_eq!(round.len(), 1);
        assert!(round.live_pledges(100).is_empty());
    }

    #[test]
    fn an_already_expired_pledge_is_refused_rather_than_recorded() {
        let mut round = FundingRound::new(criterion(9), Msat::from_u64(10_000));
        assert_eq!(
            round.admit(&sign(pledge(1, 9, 10_000, 100, 1), 1), 100),
            Err(PledgeError::Expired)
        );
        assert!(round.is_empty());
    }

    #[test]
    fn reaching_the_target_needs_the_sum_and_nothing_about_who_pledged() {
        // Ten pledges from ten identities and one pledge from one identity reach the same target
        // identically: counting identities would be a Sybil measure, and this is not one (I-10).
        let mut many = FundingRound::new(criterion(9), Msat::from_u64(10_000));
        for seed in 1..=10_u8 {
            many.admit(&sign(pledge(seed, 9, 1_000, 100, 1), seed), 0)
                .unwrap();
        }
        let mut one = FundingRound::new(criterion(9), Msat::from_u64(10_000));
        one.admit(&sign(pledge(1, 9, 10_000, 100, 1), 1), 0)
            .unwrap();

        assert!(many.is_reached(0));
        assert!(one.is_reached(0));
        assert_eq!(many.pledged_total(0), one.pledged_total(0));
    }

    #[test]
    fn a_total_that_would_overflow_is_refused_and_is_reached_says_false() {
        let mut round = FundingRound::new(criterion(9), Msat::from_u64(1));
        round
            .admit(&sign(pledge(1, 9, u64::MAX, 100, 1), 1), 0)
            .unwrap();
        round
            .admit(&sign(pledge(2, 9, u64::MAX, 100, 1), 2), 0)
            .unwrap();
        assert_eq!(round.pledged_total(0), Err(PledgeError::TotalOverflow));
        // Refused rather than saturated, and `is_reached` does not guess `true` from a failure.
        assert!(!round.is_reached(0));
    }

    #[test]
    fn a_full_round_refuses_a_new_pledge_rather_than_evicting_an_old_one() {
        // Eviction would let whoever can reach the surface displace other funders' records.
        let mut round = FundingRound::new(criterion(9), Msat::from_u64(1));
        for index in 0..MAX_PLEDGES_PER_ROUND {
            let nonce = u8::try_from(index % 251).unwrap_or(0);
            let seed = u8::try_from(index / 251).unwrap_or(0).saturating_add(1);
            let pledged = Pledge {
                funder: funder(seed),
                criterion: criterion(9),
                amount: Msat::from_u64(1),
                expires_at: 100,
                nonce: {
                    let mut bytes = [nonce; 32];
                    bytes[0] = u8::try_from(index % 256).unwrap_or(0);
                    bytes[1] = u8::try_from(index / 256).unwrap_or(0);
                    bytes
                },
            };
            round.admit(&sign(pledged, seed), 0).unwrap();
        }
        assert_eq!(round.len(), MAX_PLEDGES_PER_ROUND);

        let overflow = sign(pledge(200, 9, 1, 100, 77), 200);
        assert_eq!(round.admit(&overflow, 0), Err(PledgeError::RoundFull));
        assert_eq!(round.len(), MAX_PLEDGES_PER_ROUND);
    }

    #[test]
    fn a_pledge_that_fails_verification_is_never_recorded() {
        let mut round = FundingRound::new(criterion(9), Msat::from_u64(10));
        let wrong = SignedPledge::new(pledge(1, 9, 10, 100, 1), [0; 64]);
        assert!(round.admit(&wrong, 0).is_err());
        assert!(round.is_empty());
        assert!(!round.is_reached(0));
    }
}
