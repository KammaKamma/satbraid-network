//! Contract formation from an accepted negotiation, per
//! [`ADR-0044`](../../../docs/ADR/0044-contract-formation-from-an-accepted-negotiation.md).
//!
//! This is the seam `docs/COMPLETION_PLAN.md` § 1.1 names: before this module, `Contract::new` had
//! no production call site anywhere in the project and a discovered offer had no path to an opened
//! contract. [`form_contract`] is that path, and it is deliberately the *narrowest* one that can
//! be made total and deterministic.
//!
//! # What forming a contract does and does not establish
//!
//! [`form_contract`] is a **pure fold** over messages the caller already holds. It has no clock, no
//! network and no randomness, so two parties folding the same transcript derive byte-identical
//! contract bodies and therefore the identical [`satbraid_protocol::ContractId`] (`docs/PROTOCOL_ENCODING_V0.md`
//! § 3.2). That determinism is the whole mechanism: there is no negotiation over *which* contract
//! an accepted negotiation produced, because the answer is a function of the transcript.
//!
//! Forming a contract establishes **nothing** about the parties:
//!
//! - It does not authenticate the messages. Authentication is
//!   [`satbraid_protocol::encoding::verify_accept_signature`] and its siblings, which the caller
//!   runs first — see [`AgreedContract`] for the two-signature agreement rule.
//! - Two distinct [`AgentId`]s are not two economic actors (I-10, I-11). Refusing self-acceptance
//!   ([`FormationError::SelfAcceptance`]) is a structural check on one transcript, not a Sybil
//!   defence, and this module does not pretend otherwise.
//! - A formed contract is not a funded one, and carries no exposure decision. `satbraid-risk`
//!   decides whether the buyer may take this on.
//!
//! # The conservative floor, stated once
//!
//! A negotiation carries a price and a free-text description. It carries no statement about how
//! delivery could be *checked*. So every milestone this module derives requires
//! [`EvidenceRequirement::Subjective`] evidence, which
//! [`EvidenceRequirement::permits_automatic_settlement`] answers `false` for. Formation therefore
//! cannot manufacture a contract that settles automatically: widening a milestone to an objective
//! requirement takes an explicit agreement that says how, which a bare negotiation is not (I-1,
//! I-6, `docs/security/REJECTED_MECHANISMS.md` R-6).

use satbraid_protocol::encoding::hash::content_digest;
use satbraid_protocol::encoding::{
    derive_contract_id, verify_contract_signature, VerificationError,
};
use satbraid_protocol::{
    Accept, AgentId, Contract, Counter, Deadline, DeliverableRef, EvidenceRequirement, Milestone,
    MilestoneId, Msat, NegotiationRef, Offer, ProposalId, Quote, Withdraw,
};
use thiserror::Error;

use crate::event::{ContractEvent, EventKind};

/// One message in a [`NegotiationTranscript`], after the root [`Offer`].
///
/// [`Accept`] is deliberately absent: an accept is what [`form_contract`] is *given*, not part of
/// the transcript it folds. Putting one here would let a transcript carry its own conclusion.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NegotiationMessage {
    /// A priced response to the transcript's offer.
    Quote(Quote),
    /// A counter-proposal responding to a prior quote or counter.
    Counter(Counter),
    /// A withdrawal of an earlier offer or proposal.
    Withdraw(Withdraw),
}

/// The messages of one negotiation, in the order the holder observed them.
///
/// **Untrusted and possibly incomplete.** A transcript is one party's record; the other party may
/// have seen different messages, in a different order, or a withdrawal this one never received
/// (I-9: not receiving a withdrawal is not evidence that none was sent). Everything
/// [`form_contract`] concludes is conditional on this record, which is exactly why the two parties
/// exchange signatures over the *result* ([`AgreedContract`]) rather than trusting each other's
/// transcripts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiationTranscript {
    offer: Offer,
    messages: Vec<NegotiationMessage>,
}

impl NegotiationTranscript {
    /// A transcript rooted at `offer`, with no further messages.
    #[must_use]
    pub const fn new(offer: Offer) -> Self {
        Self {
            offer,
            messages: Vec::new(),
        }
    }

    /// Appends one message. Performs no validation — every structural rule is checked in
    /// [`form_contract`], once, against the specific acceptance being folded.
    #[must_use]
    pub fn with_message(mut self, message: NegotiationMessage) -> Self {
        self.messages.push(message);
        self
    }

    /// The offer this negotiation is rooted at.
    #[must_use]
    pub const fn offer(&self) -> &Offer {
        &self.offer
    }

    /// The messages, in the order supplied.
    #[must_use]
    pub fn messages(&self) -> &[NegotiationMessage] {
        &self.messages
    }
}

/// Why a negotiation could not be folded into a contract.
///
/// Every variant is a refusal to form, never a finding of fault: none of these says a party
/// misbehaved, and none has an economic consequence of its own.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum FormationError {
    /// The acceptance names an offer id that is not this transcript's offer.
    #[error("the acceptance names an offer that is not this transcript's root offer")]
    UnknownOffer,
    /// The acceptance, or a counter's `responds_to`, names a proposal absent from the transcript.
    #[error("the negotiation references a proposal that is not in this transcript")]
    UnknownProposal,
    /// Two messages in the transcript claim the same [`ProposalId`]. Which one was accepted is
    /// then genuinely unknowable, so nothing is formed.
    #[error("two messages in this transcript claim the same proposal id")]
    AmbiguousProposal,
    /// A message's stated id does not equal the id recomputed from its own body
    /// (`docs/PROTOCOL_ENCODING_V0.md` § 3.2's "a recipient MUST recompute and MUST reject").
    #[error("a message's stated id does not match its own body")]
    IdNotSelfCertifying,
    /// A quote in the accepted chain responds to some other offer than this transcript's root.
    #[error("a quote in the accepted chain responds to a different offer")]
    ChainNotRootedAtOffer,
    /// A counter's `responds_to` does not point strictly backwards in the transcript, so the chain
    /// either cycles or is not derivable. Refused rather than traversed.
    #[error("the accepted chain does not terminate at the offer")]
    ChainNotWellFounded,
    /// The accepted terms were withdrawn by the party that authored them, somewhere in this
    /// transcript. Says only that this holder saw a withdrawal, never that the other party did.
    #[error("the accepted terms were withdrawn by their own author in this transcript")]
    TermsWithdrawn,
    /// The accepting party authored the very terms it accepts. A contract's two roles would then
    /// both be filled from one message chain by one identity, which is not an agreement between
    /// counterparties at all.
    #[error("a party cannot accept terms it authored itself")]
    SelfAcceptance,
    /// More than two identities appear across the offer and the accepted chain, or the accepting
    /// party is not one of them. A contract has exactly two parties; which two is then undecidable.
    #[error("the accepted chain does not name exactly two parties, one of them the accepting one")]
    PartiesNotResolvable,
    /// Canonical encoding of the derived contract body failed. See
    /// [`satbraid_protocol::encoding::EncodeError`].
    #[error("could not canonically encode the derived contract: {0}")]
    Encode(#[from] satbraid_protocol::encoding::EncodeError),
}

/// The terms one message in the chain names.
#[derive(Debug, Clone, Copy)]
struct Terms {
    author: AgentId,
    amount: Msat,
    reference: NegotiationRef,
}

/// Folds a negotiation and one acceptance into the contract they determine.
///
/// The derived contract has exactly one milestone (id `0`) for the accepted amount, requiring
/// [`EvidenceRequirement::Subjective`] evidence and carrying [`Deadline::Unspecified`], with the
/// deliverable bound by content digest to the offer's description — see the module docs for why
/// that floor is deliberate and why no verifier is ever named.
///
/// The seller is always the offering party of the transcript's root offer: an offer is a claim
/// about work someone can do, so its author is the side that performs. The buyer is the other
/// party on the accepted chain.
///
/// # Errors
///
/// See [`FormationError`]. A refusal forms nothing and has no effect of any kind.
pub fn form_contract(
    transcript: &NegotiationTranscript,
    accept: &Accept,
) -> Result<Contract, FormationError> {
    let chain = accepted_chain(transcript, accept.accepted())?;
    let accepted = *chain.first().ok_or(FormationError::UnknownProposal)?;

    if refute_if_withdrawn(transcript, &chain) {
        return Err(FormationError::TermsWithdrawn);
    }

    let accepting = *accept.accepting_party();
    if accepting == accepted.author {
        return Err(FormationError::SelfAcceptance);
    }

    let seller = *transcript.offer().offering_party();
    let buyer = resolve_buyer(&chain, seller, accepting)?;

    let milestones = vec![Milestone::new(
        MilestoneId::from_u32(0),
        accepted.amount,
        DeliverableRef::new(content_digest(transcript.offer().description().as_bytes())),
        EvidenceRequirement::Subjective,
        Deadline::Unspecified,
    )];

    let id = derive_contract_id(&buyer, &seller, &milestones, None)?;
    Ok(Contract::new(id, buyer, seller, milestones))
}

/// The chain of accepted terms, from the accepted message back to the root offer.
///
/// Walking backwards is bounded by the transcript length twice over: each step moves strictly
/// earlier in `messages`, and the loop itself is capped. A chain that does not terminate at the
/// offer is refused, never followed.
fn accepted_chain(
    transcript: &NegotiationTranscript,
    accepted: NegotiationRef,
) -> Result<Vec<Terms>, FormationError> {
    let mut chain = Vec::new();
    let mut cursor = accepted;
    // One step per message, plus the terminating offer. Any longer walk would have revisited a
    // message, which `resolve_proposal`'s strictly-decreasing index rule already forbids.
    for _ in 0..=transcript.messages().len() {
        match cursor {
            NegotiationRef::Offer(id) => {
                if id != transcript.offer().id() {
                    return Err(FormationError::UnknownOffer);
                }
                verify_offer_id(transcript.offer())?;
                chain.push(Terms {
                    author: *transcript.offer().offering_party(),
                    amount: transcript.offer().price(),
                    reference: cursor,
                });
                return Ok(chain);
            }
            NegotiationRef::Proposal(id) => {
                let (index, message) = resolve_proposal(transcript, id)?;
                match message {
                    NegotiationMessage::Quote(quote) => {
                        if quote.offer() != transcript.offer().id() {
                            return Err(FormationError::ChainNotRootedAtOffer);
                        }
                        chain.push(Terms {
                            author: *quote.quoting_party(),
                            amount: quote.amount(),
                            reference: cursor,
                        });
                        cursor = NegotiationRef::Offer(quote.offer());
                    }
                    NegotiationMessage::Counter(counter) => {
                        // A counter must respond to something recorded strictly earlier. That is
                        // what makes the walk finite without a visited-set: indices decrease.
                        let (prior, _) = resolve_proposal(transcript, counter.responds_to())?;
                        if prior >= index {
                            return Err(FormationError::ChainNotWellFounded);
                        }
                        chain.push(Terms {
                            author: *counter.countering_party(),
                            amount: counter.amount(),
                            reference: cursor,
                        });
                        cursor = NegotiationRef::Proposal(counter.responds_to());
                    }
                    NegotiationMessage::Withdraw(_) => return Err(FormationError::UnknownProposal),
                }
            }
            // `NegotiationRef` is `#[non_exhaustive]`: a reference kind this crate does not know
            // how to fold is refused, never guessed at.
            _ => return Err(FormationError::UnknownProposal),
        }
    }
    Err(FormationError::ChainNotWellFounded)
}

/// Finds the single message claiming `id`, checking that it is self-certifying and unique.
fn resolve_proposal(
    transcript: &NegotiationTranscript,
    id: ProposalId,
) -> Result<(usize, &NegotiationMessage), FormationError> {
    let mut found: Option<(usize, &NegotiationMessage)> = None;
    for (index, message) in transcript.messages().iter().enumerate() {
        let claimed = match message {
            NegotiationMessage::Quote(quote) => Some(quote.id()),
            NegotiationMessage::Counter(counter) => Some(counter.id()),
            NegotiationMessage::Withdraw(_) => None,
        };
        if claimed == Some(id) {
            if found.is_some() {
                return Err(FormationError::AmbiguousProposal);
            }
            found = Some((index, message));
        }
    }
    let (index, message) = found.ok_or(FormationError::UnknownProposal)?;
    verify_proposal_id(message)?;
    Ok((index, message))
}

fn verify_offer_id(offer: &Offer) -> Result<(), FormationError> {
    match offer.compute_id() {
        Ok(computed) if computed == offer.id() => Ok(()),
        Ok(_) => Err(FormationError::IdNotSelfCertifying),
        Err(error) => Err(FormationError::Encode(error)),
    }
}

fn verify_proposal_id(message: &NegotiationMessage) -> Result<(), FormationError> {
    let (computed, stated) = match message {
        NegotiationMessage::Quote(quote) => (quote.compute_id(), quote.id()),
        NegotiationMessage::Counter(counter) => (counter.compute_id(), counter.id()),
        // Not reachable through `resolve_proposal`, which never selects a withdrawal; refusing
        // rather than asserting keeps this function total.
        NegotiationMessage::Withdraw(_) => return Err(FormationError::UnknownProposal),
    };
    match computed {
        Ok(value) if value == stated => Ok(()),
        Ok(_) => Err(FormationError::IdNotSelfCertifying),
        Err(error) => Err(FormationError::Encode(error)),
    }
}

/// Whether any message on the accepted chain was withdrawn by the party that authored it.
///
/// A withdrawal by anyone else is ignored: withdrawing someone else's terms is not a thing this
/// protocol lets a party do, and treating it as one would let a third identity break a formation
/// it is not part of.
fn refute_if_withdrawn(transcript: &NegotiationTranscript, chain: &[Terms]) -> bool {
    transcript.messages().iter().any(|message| {
        let NegotiationMessage::Withdraw(withdraw) = message else {
            return false;
        };
        chain.iter().any(|terms| {
            terms.reference == withdraw.withdrawn() && &terms.author == withdraw.withdrawing_party()
        })
    })
}

/// The buyer: the one identity on the chain that is not the seller.
fn resolve_buyer(
    chain: &[Terms],
    seller: AgentId,
    accepting: AgentId,
) -> Result<AgentId, FormationError> {
    let mut other: Option<AgentId> = None;
    for author in chain
        .iter()
        .map(|terms| terms.author)
        .chain(core::iter::once(accepting))
    {
        if author == seller {
            continue;
        }
        match other {
            None => other = Some(author),
            Some(existing) if existing == author => {}
            Some(_) => return Err(FormationError::PartiesNotResolvable),
        }
    }
    let buyer = other.ok_or(FormationError::PartiesNotResolvable)?;
    // The accepting party must itself be one of the two: otherwise a bystander could form a
    // contract between two other identities out of their transcript.
    if accepting != buyer && accepting != seller {
        return Err(FormationError::PartiesNotResolvable);
    }
    Ok(buyer)
}

/// The first event of a formed contract's log: `Opened`, sequence `0`.
///
/// `author` must be a party to `contract`; [`crate::state::ContractLog::apply`] rejects anything
/// else, and this function does not duplicate that check — it builds a description, and the state
/// machine remains the only thing that decides legality.
#[must_use]
pub fn opening_event(contract: &Contract, author: AgentId) -> ContractEvent {
    ContractEvent::new(
        *contract.id(),
        0,
        author,
        EventKind::Opened(contract.clone()),
    )
}

/// A formed contract carrying both parties' signatures over its own canonical bytes.
///
/// **The agreement rule ADR-0044 decides:** a contract is *agreed* when, and only when, both the
/// buyer and the seller have signed the contract itself under `satbraid/v0/sig/contract`. Not one
/// signature, and not a signature over the accept: an accept commits its author to terms, but the
/// contract is what the two parties then have to derive identically, and a signature over the
/// derived contract is the only object that proves both sides folded the same transcript to the
/// same result. Divergent folds are self-detecting rather than adjudicated — two parties who
/// derived different bodies derived different [`satbraid_protocol::ContractId`]s, so neither signature verifies
/// against the other's contract and no agreement exists to dispute.
///
/// Construction verifies nothing; [`AgreedContract::verify`] does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgreedContract {
    contract: Contract,
    buyer_signature: [u8; 64],
    seller_signature: [u8; 64],
}

/// Why a claimed agreement did not check out.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AgreementError {
    /// The contract's stated id is not the id its own body derives.
    #[error("the contract's stated id does not match its body")]
    IdNotSelfCertifying,
    /// The buyer's signature does not verify over this contract.
    #[error("the buyer's signature does not authenticate this contract")]
    InvalidBuyerSignature,
    /// The seller's signature does not verify over this contract.
    #[error("the seller's signature does not authenticate this contract")]
    InvalidSellerSignature,
    /// The codec or the BIP-340 verifier rejected malformed input.
    #[error("agreement check failed: {0}")]
    Verification(#[from] VerificationError),
    /// Canonical re-encoding of the contract body failed.
    #[error("could not canonically encode the contract: {0}")]
    Encode(#[from] satbraid_protocol::encoding::EncodeError),
}

impl AgreedContract {
    /// Wraps a contract with the two claimed signatures. Performs no verification.
    #[must_use]
    pub const fn new(
        contract: Contract,
        buyer_signature: [u8; 64],
        seller_signature: [u8; 64],
    ) -> Self {
        Self {
            contract,
            buyer_signature,
            seller_signature,
        }
    }

    /// The contract, as claimed.
    #[must_use]
    pub const fn contract(&self) -> &Contract {
        &self.contract
    }

    /// The buyer's claimed signature.
    #[must_use]
    pub const fn buyer_signature(&self) -> &[u8; 64] {
        &self.buyer_signature
    }

    /// The seller's claimed signature.
    #[must_use]
    pub const fn seller_signature(&self) -> &[u8; 64] {
        &self.seller_signature
    }

    /// Checks self-certification and both signatures.
    ///
    /// Success establishes that both named parties signed *this exact contract body* — and
    /// nothing else. It does not establish that either can perform, that the buyer can pay, or
    /// that the two identities are independent actors (I-10, I-11).
    ///
    /// # Errors
    ///
    /// See [`AgreementError`].
    pub fn verify(&self) -> Result<(), AgreementError> {
        if self.contract.compute_id()? != *self.contract.id() {
            return Err(AgreementError::IdNotSelfCertifying);
        }
        if !verify_contract_signature(&self.contract, self.contract.buyer(), &self.buyer_signature)?
        {
            return Err(AgreementError::InvalidBuyerSignature);
        }
        if !verify_contract_signature(
            &self.contract,
            self.contract.seller(),
            &self.seller_signature,
        )? {
            return Err(AgreementError::InvalidSellerSignature);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{
        form_contract, opening_event, AgreedContract, AgreementError, FormationError,
        NegotiationMessage, NegotiationTranscript,
    };
    use crate::state::ContractLog;
    use satbraid_protocol::encoding::{contract_to_value, encode, tagged_hash};
    use satbraid_protocol::{
        Accept, AgentId, Contract, Counter, EvidenceRequirement, Msat, NegotiationRef, Offer,
        OfferId, ProposalId, Quote, Withdraw,
    };

    fn key(seed: u8) -> k256::schnorr::SigningKey {
        k256::schnorr::SigningKey::from_bytes(&[seed; 32]).unwrap()
    }

    fn agent_of(key: &k256::schnorr::SigningKey) -> AgentId {
        AgentId::from_bytes(key.verifying_key().to_bytes().into())
    }

    fn sign_contract(key: &k256::schnorr::SigningKey, contract: &Contract) -> [u8; 64] {
        use k256::schnorr::signature::hazmat::PrehashSigner;
        let bytes = encode(&contract_to_value(contract)).unwrap();
        let message = tagged_hash(b"satbraid/v0/sig/contract", &bytes);
        key.sign_prehash(&message).unwrap().to_bytes()
    }

    fn agent(fill: u8) -> AgentId {
        AgentId::from_bytes([fill; 32])
    }

    /// A self-certifying offer, built the way a real publisher must build one.
    fn offer(seller: AgentId, description: &str, price: u64) -> Offer {
        let draft = Offer::new(
            OfferId::from_bytes([0; 32]),
            seller,
            description.to_owned(),
            Msat::from_u64(price),
        );
        let id = draft.compute_id().unwrap();
        Offer::new(id, seller, description.to_owned(), Msat::from_u64(price))
    }

    fn quote(offer: &Offer, quoting: AgentId, amount: u64) -> Quote {
        let draft = Quote::new(
            ProposalId::from_bytes([0; 32]),
            offer.id(),
            quoting,
            Msat::from_u64(amount),
        );
        Quote::new(
            draft.compute_id().unwrap(),
            offer.id(),
            quoting,
            Msat::from_u64(amount),
        )
    }

    fn counter(responds_to: ProposalId, countering: AgentId, amount: u64) -> Counter {
        let draft = Counter::new(
            ProposalId::from_bytes([0; 32]),
            responds_to,
            countering,
            Msat::from_u64(amount),
        );
        Counter::new(
            draft.compute_id().unwrap(),
            responds_to,
            countering,
            Msat::from_u64(amount),
        )
    }

    #[test]
    fn accepting_an_offer_directly_forms_a_two_party_contract() {
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "audits a Rust crate", 50_000);
        let transcript = NegotiationTranscript::new(offer.clone());
        let accept = Accept::new(NegotiationRef::Offer(offer.id()), buyer);

        let contract = form_contract(&transcript, &accept).unwrap();

        assert_eq!(contract.buyer(), &buyer);
        assert_eq!(contract.seller(), &seller);
        assert_eq!(contract.verifier(), None);
        assert_eq!(contract.milestones().len(), 1);
        assert_eq!(contract.total_amount(), Ok(Msat::from_u64(50_000)));
        // The conservative floor: never automatically settleable straight out of a negotiation.
        assert_eq!(
            contract.milestones()[0].evidence_requirement(),
            EvidenceRequirement::Subjective
        );
        assert!(!contract.milestones()[0]
            .evidence_requirement()
            .permits_automatic_settlement());
        // Self-certifying, which `ContractLog::apply` independently demands.
        assert_eq!(contract.compute_id(), Ok(*contract.id()));
    }

    #[test]
    fn both_parties_folding_the_same_transcript_derive_the_identical_contract_id() {
        // The property that makes formation need no agreement protocol of its own.
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "renders a scene", 9);
        let quote = quote(&offer, buyer, 7);
        let counter = counter(quote.id(), seller, 8);
        let build = || {
            NegotiationTranscript::new(offer.clone())
                .with_message(NegotiationMessage::Quote(quote.clone()))
                .with_message(NegotiationMessage::Counter(counter.clone()))
        };
        let accept = Accept::new(NegotiationRef::Proposal(counter.id()), buyer);

        let theirs = form_contract(&build(), &accept).unwrap();
        let ours = form_contract(&build(), &accept).unwrap();

        assert_eq!(ours, theirs);
        assert_eq!(ours.id(), theirs.id());
        // Price comes from the accepted counter, not from the offer or the quote.
        assert_eq!(ours.total_amount(), Ok(Msat::from_u64(8)));
    }

    #[test]
    fn the_accepted_message_decides_the_amount_not_the_last_message() {
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "work", 100);
        let quote = quote(&offer, buyer, 60);
        let counter = counter(quote.id(), seller, 90);
        let transcript = NegotiationTranscript::new(offer.clone())
            .with_message(NegotiationMessage::Quote(quote.clone()))
            .with_message(NegotiationMessage::Counter(counter));

        // The seller accepts the buyer's earlier quote, ignoring its own later counter.
        let accept = Accept::new(NegotiationRef::Proposal(quote.id()), seller);
        let contract = form_contract(&transcript, &accept).unwrap();
        assert_eq!(contract.total_amount(), Ok(Msat::from_u64(60)));
        assert_eq!(contract.buyer(), &buyer);
        assert_eq!(contract.seller(), &seller);
    }

    #[test]
    fn a_party_cannot_accept_its_own_terms() {
        let seller = agent(1);
        let offer = offer(seller, "work", 10);
        let transcript = NegotiationTranscript::new(offer.clone());
        let accept = Accept::new(NegotiationRef::Offer(offer.id()), seller);

        assert_eq!(
            form_contract(&transcript, &accept),
            Err(FormationError::SelfAcceptance)
        );
    }

    #[test]
    fn a_third_identity_cannot_form_a_contract_out_of_two_others_negotiation() {
        let seller = agent(1);
        let buyer = agent(2);
        let bystander = agent(3);
        let offer = offer(seller, "work", 10);
        let quote = quote(&offer, buyer, 8);
        let transcript = NegotiationTranscript::new(offer)
            .with_message(NegotiationMessage::Quote(quote.clone()));
        let accept = Accept::new(NegotiationRef::Proposal(quote.id()), bystander);

        assert_eq!(
            form_contract(&transcript, &accept),
            Err(FormationError::PartiesNotResolvable)
        );
    }

    #[test]
    fn withdrawn_terms_do_not_form_a_contract() {
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "work", 10);
        let withdraw = Withdraw::new(NegotiationRef::Offer(offer.id()), seller);
        let transcript = NegotiationTranscript::new(offer.clone())
            .with_message(NegotiationMessage::Withdraw(withdraw));
        let accept = Accept::new(NegotiationRef::Offer(offer.id()), buyer);

        assert_eq!(
            form_contract(&transcript, &accept),
            Err(FormationError::TermsWithdrawn)
        );
    }

    #[test]
    fn a_withdrawal_by_someone_other_than_the_author_is_ignored() {
        // Otherwise any identity could veto a negotiation it is not part of.
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "work", 10);
        let withdraw = Withdraw::new(NegotiationRef::Offer(offer.id()), agent(9));
        let transcript = NegotiationTranscript::new(offer.clone())
            .with_message(NegotiationMessage::Withdraw(withdraw));
        let accept = Accept::new(NegotiationRef::Offer(offer.id()), buyer);

        assert!(form_contract(&transcript, &accept).is_ok());
    }

    #[test]
    fn a_withdrawal_earlier_in_the_chain_also_refuses() {
        // Withdrawing the offer withdraws everything derived from it.
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "work", 10);
        let quote = quote(&offer, buyer, 8);
        let transcript = NegotiationTranscript::new(offer.clone())
            .with_message(NegotiationMessage::Quote(quote.clone()))
            .with_message(NegotiationMessage::Withdraw(Withdraw::new(
                NegotiationRef::Offer(offer.id()),
                seller,
            )));
        let accept = Accept::new(NegotiationRef::Proposal(quote.id()), seller);

        assert_eq!(
            form_contract(&transcript, &accept),
            Err(FormationError::TermsWithdrawn)
        );
    }

    #[test]
    fn an_unknown_reference_forms_nothing() {
        let seller = agent(1);
        let offer = offer(seller, "work", 10);
        let transcript = NegotiationTranscript::new(offer);

        assert_eq!(
            form_contract(
                &transcript,
                &Accept::new(
                    NegotiationRef::Offer(OfferId::from_bytes([7; 32])),
                    agent(2)
                )
            ),
            Err(FormationError::UnknownOffer)
        );
        assert_eq!(
            form_contract(
                &transcript,
                &Accept::new(
                    NegotiationRef::Proposal(ProposalId::from_bytes([7; 32])),
                    agent(2)
                )
            ),
            Err(FormationError::UnknownProposal)
        );
    }

    #[test]
    fn a_message_whose_stated_id_does_not_match_its_body_is_refused() {
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "work", 10);
        // A quote claiming an id it does not derive — the § 3.2 recompute-and-reject rule.
        let forged = Quote::new(
            ProposalId::from_bytes([42; 32]),
            offer.id(),
            buyer,
            Msat::from_u64(1),
        );
        let transcript = NegotiationTranscript::new(offer)
            .with_message(NegotiationMessage::Quote(forged.clone()));
        let accept = Accept::new(NegotiationRef::Proposal(forged.id()), seller);

        assert_eq!(
            form_contract(&transcript, &accept),
            Err(FormationError::IdNotSelfCertifying)
        );
    }

    #[test]
    fn two_messages_claiming_one_proposal_id_are_ambiguous_not_first_wins() {
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "work", 10);
        let quote = quote(&offer, buyer, 8);
        // A second message re-using the same id with different terms: which was accepted cannot
        // be known, so nothing forms.
        let impostor = Quote::new(quote.id(), offer.id(), buyer, Msat::from_u64(1));
        let transcript = NegotiationTranscript::new(offer)
            .with_message(NegotiationMessage::Quote(quote.clone()))
            .with_message(NegotiationMessage::Quote(impostor));
        let accept = Accept::new(NegotiationRef::Proposal(quote.id()), seller);

        assert_eq!(
            form_contract(&transcript, &accept),
            Err(FormationError::AmbiguousProposal)
        );
    }

    #[test]
    fn a_counter_responding_forward_does_not_form_a_chain() {
        // Two counters pointing at each other would loop a naive walker. The strictly-decreasing
        // index rule refuses instead.
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "work", 10);
        let quote = quote(&offer, buyer, 8);
        let later = counter(quote.id(), seller, 9);
        let earlier = counter(later.id(), buyer, 7);
        let transcript = NegotiationTranscript::new(offer)
            .with_message(NegotiationMessage::Quote(quote))
            .with_message(NegotiationMessage::Counter(earlier.clone()))
            .with_message(NegotiationMessage::Counter(later));
        let accept = Accept::new(NegotiationRef::Proposal(earlier.id()), seller);

        assert_eq!(
            form_contract(&transcript, &accept),
            Err(FormationError::ChainNotWellFounded)
        );
    }

    #[test]
    fn a_quote_against_a_different_offer_does_not_form_a_chain() {
        let seller = agent(1);
        let buyer = agent(2);
        let ours = offer(seller, "work", 10);
        let theirs = offer(seller, "other work", 10);
        let stray = quote(&theirs, buyer, 8);
        let transcript =
            NegotiationTranscript::new(ours).with_message(NegotiationMessage::Quote(stray.clone()));
        let accept = Accept::new(NegotiationRef::Proposal(stray.id()), seller);

        assert_eq!(
            form_contract(&transcript, &accept),
            Err(FormationError::ChainNotRootedAtOffer)
        );
    }

    #[test]
    fn a_formed_contract_opens_a_real_contract_log() {
        // The end the whole module exists for: a discovered offer reaching the state machine.
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "work", 10);
        let transcript = NegotiationTranscript::new(offer.clone());
        let accept = Accept::new(NegotiationRef::Offer(offer.id()), buyer);
        let contract = form_contract(&transcript, &accept).unwrap();

        let mut log = ContractLog::new();
        log.apply(&opening_event(&contract, buyer)).unwrap();

        assert_eq!(log.state().unwrap().contract(), &contract);
    }

    #[test]
    fn an_opening_event_from_a_non_party_is_rejected_by_the_state_machine() {
        let seller = agent(1);
        let buyer = agent(2);
        let offer = offer(seller, "work", 10);
        let transcript = NegotiationTranscript::new(offer.clone());
        let accept = Accept::new(NegotiationRef::Offer(offer.id()), buyer);
        let contract = form_contract(&transcript, &accept).unwrap();

        let mut log = ContractLog::new();
        assert!(log.apply(&opening_event(&contract, agent(9))).is_err());
        assert!(log.state().is_none());
    }

    #[test]
    fn an_agreement_needs_both_signatures_over_the_same_body() {
        let seller_key = key(21);
        let buyer_key = key(22);
        let seller = agent_of(&seller_key);
        let buyer = agent_of(&buyer_key);
        let offer = offer(seller, "work", 1_000);
        let transcript = NegotiationTranscript::new(offer.clone());
        let accept = Accept::new(NegotiationRef::Offer(offer.id()), buyer);
        let contract = form_contract(&transcript, &accept).unwrap();

        let agreed = AgreedContract::new(
            contract.clone(),
            sign_contract(&buyer_key, &contract),
            sign_contract(&seller_key, &contract),
        );
        assert_eq!(agreed.verify(), Ok(()));

        // One party's signature twice is not an agreement.
        let one_sided = AgreedContract::new(
            contract.clone(),
            sign_contract(&buyer_key, &contract),
            sign_contract(&buyer_key, &contract),
        );
        assert_eq!(
            one_sided.verify(),
            Err(AgreementError::InvalidSellerSignature)
        );
    }

    #[test]
    fn a_signature_over_a_different_fold_does_not_agree() {
        // Divergent folds are self-detecting: a signature made over another contract body simply
        // fails, with no adjudication step anywhere.
        let seller_key = key(31);
        let buyer_key = key(32);
        let seller = agent_of(&seller_key);
        let buyer = agent_of(&buyer_key);

        let ours = offer(seller, "work", 1_000);
        let theirs = offer(seller, "work", 999);
        let our_contract = form_contract(
            &NegotiationTranscript::new(ours.clone()),
            &Accept::new(NegotiationRef::Offer(ours.id()), buyer),
        )
        .unwrap();
        let their_contract = form_contract(
            &NegotiationTranscript::new(theirs.clone()),
            &Accept::new(NegotiationRef::Offer(theirs.id()), buyer),
        )
        .unwrap();
        assert_ne!(our_contract.id(), their_contract.id());

        let mixed = AgreedContract::new(
            our_contract.clone(),
            sign_contract(&buyer_key, &our_contract),
            sign_contract(&seller_key, &their_contract),
        );
        assert_eq!(mixed.verify(), Err(AgreementError::InvalidSellerSignature));
    }

    #[test]
    fn an_agreement_over_a_contract_with_a_forged_id_is_refused_before_any_signature_check() {
        let seller = agent(1);
        let buyer = agent(2);
        let forged = Contract::new(
            satbraid_protocol::ContractId::from_bytes([0xaa; 32]),
            buyer,
            seller,
            Vec::new(),
        );
        let agreed = AgreedContract::new(forged, [0; 64], [0; 64]);
        assert_eq!(agreed.verify(), Err(AgreementError::IdNotSelfCertifying));
    }
}
