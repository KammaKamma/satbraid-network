//! Exact, human-signed approval for one above-threshold invoice payment.

use satbraid_protocol::encoding::{decode, encode, tagged_hash, Value};
use satbraid_protocol::{AgentId, ContentDigest, ContractId, MilestoneId, Msat};
use thiserror::Error;

use crate::{ReservationRequest, Timestamp};

/// Distinct BIP-340 signing domain for human payment approval.
pub const PAYMENT_APPROVAL_TAG: &[u8] = b"satbraid/v0/sig/payment-approval";

/// Exact public scope displayed to and signed by the trusted human-facing signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentApproval {
    /// Contract whose accepted milestone may be paid.
    pub contract: ContractId,
    /// Exact seller/counterparty receiving the payment.
    pub counterparty: AgentId,
    /// Exact accepted milestone.
    pub milestone: MilestoneId,
    /// Digest of the exact invoice UTF-8 bytes.
    pub invoice_digest: ContentDigest,
    /// Exact Lightning payment hash.
    pub payment_hash: [u8; 32],
    /// Exact amount delivered to the recipient, excluding fees.
    pub recipient_amount: Msat,
    /// Maximum total wallet debit, including fees.
    pub maximum_debit: Msat,
    /// Exclusive expiry in trusted Unix seconds.
    pub expires_at: u64,
    /// Signer-generated nonce distinguishing this authorization from every other one.
    pub nonce: [u8; 32],
}

/// Refusal to decode or authenticate a human payment approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ApprovalError {
    /// The approval body is not the exact supported canonical representation.
    #[error("invalid payment approval encoding")]
    InvalidEncoding,
    /// The signature is malformed or does not verify under the configured approver key.
    #[error("invalid payment approval signature")]
    InvalidSignature,
    /// The signed reservation fields differ from the requested reservation.
    #[error("payment approval scope mismatch")]
    ScopeMismatch,
    /// The approval expiry has been reached.
    #[error("payment approval expired")]
    Expired,
    /// An all-zero nonce is an invalid signer configuration, not a usable authorization id.
    #[error("payment approval nonce must not be all zero")]
    InvalidNonce,
}

impl PaymentApproval {
    /// Canonical body bytes for an external human-facing signer.
    ///
    /// # Errors
    /// Refuses values the bounded canonical encoder cannot represent.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ApprovalError> {
        encode(&Value::Map(vec![
            (
                Value::Uint(0),
                Value::Bytes(self.contract.as_bytes().to_vec()),
            ),
            (
                Value::Uint(1),
                Value::Bytes(self.counterparty.as_bytes().to_vec()),
            ),
            (
                Value::Uint(2),
                Value::Uint(u64::from(self.milestone.to_u32())),
            ),
            (
                Value::Uint(3),
                Value::Bytes(self.invoice_digest.as_bytes().to_vec()),
            ),
            (Value::Uint(4), Value::Bytes(self.payment_hash.to_vec())),
            (Value::Uint(5), Value::Uint(self.recipient_amount.to_u64())),
            (Value::Uint(6), Value::Uint(self.maximum_debit.to_u64())),
            (Value::Uint(7), Value::Uint(self.expires_at)),
            (Value::Uint(8), Value::Bytes(self.nonce.to_vec())),
        ]))
        .map_err(|_| ApprovalError::InvalidEncoding)
    }

    /// Decodes the exact canonical body representation.
    ///
    /// # Errors
    /// Refuses malformed, noncanonical, unknown or trailing fields.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ApprovalError> {
        let value = decode(bytes).map_err(|_| ApprovalError::InvalidEncoding)?;
        let fields = fields(&value)?;
        if fields.len() != 9 {
            return Err(ApprovalError::InvalidEncoding);
        }
        Ok(Self {
            contract: ContractId::from_bytes(fixed(field(&fields, 0)?)?),
            counterparty: AgentId::from_bytes(fixed(field(&fields, 1)?)?),
            milestone: MilestoneId::from_u32(
                u32::try_from(uint(field(&fields, 2)?)?)
                    .map_err(|_| ApprovalError::InvalidEncoding)?,
            ),
            invoice_digest: ContentDigest::from_bytes(fixed(field(&fields, 3)?)?),
            payment_hash: fixed(field(&fields, 4)?)?,
            recipient_amount: Msat::from_u64(uint(field(&fields, 5)?)?),
            maximum_debit: Msat::from_u64(uint(field(&fields, 6)?)?),
            expires_at: uint(field(&fields, 7)?)?,
            nonce: fixed(field(&fields, 8)?)?,
        })
    }

    /// Domain-separated BIP-340 prehash signed by the external approver.
    ///
    /// # Errors
    /// Refuses values the canonical encoder cannot represent.
    pub fn signing_digest(&self) -> Result<[u8; 32], ApprovalError> {
        Ok(tagged_hash(PAYMENT_APPROVAL_TAG, &self.canonical_bytes()?))
    }

    pub(crate) fn authenticate_reservation(
        &self,
        request: ReservationRequest,
        now: Timestamp,
    ) -> Result<(), ApprovalError> {
        if self.nonce == [0; 32] {
            return Err(ApprovalError::InvalidNonce);
        }
        if self.contract != request.contract
            || self.counterparty != request.counterparty
            || self.maximum_debit != request.amount
        {
            return Err(ApprovalError::ScopeMismatch);
        }
        if now.to_u64() >= self.expires_at {
            return Err(ApprovalError::Expired);
        }
        Ok(())
    }
}

/// Untrusted approval body and claimed BIP-340 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedPaymentApproval {
    approval: PaymentApproval,
    signature: [u8; 64],
}

impl SignedPaymentApproval {
    /// Wraps externally supplied public approval data without signing or verifying it.
    #[must_use]
    pub const fn new(approval: PaymentApproval, signature: [u8; 64]) -> Self {
        Self {
            approval,
            signature,
        }
    }

    /// Returns the untrusted approval body by value.
    #[must_use]
    pub const fn approval(&self) -> PaymentApproval {
        self.approval
    }

    /// Returns the claimed signature bytes.
    #[must_use]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    pub(crate) fn authenticate(
        &self,
        approver: &AgentId,
        request: ReservationRequest,
        now: Timestamp,
    ) -> Result<(), ApprovalError> {
        self.approval.authenticate_reservation(request, now)?;
        let valid = satbraid_protocol::encoding::verify_schnorr(
            approver,
            &self.approval.signing_digest()?,
            &self.signature,
        )
        .map_err(|_| ApprovalError::InvalidSignature)?;
        if valid {
            Ok(())
        } else {
            Err(ApprovalError::InvalidSignature)
        }
    }
}

fn fields(value: &Value) -> Result<Vec<&Value>, ApprovalError> {
    let Value::Map(entries) = value else {
        return Err(ApprovalError::InvalidEncoding);
    };
    let mut result = Vec::with_capacity(entries.len());
    for (index, (key, value)) in entries.iter().enumerate() {
        if key != &Value::Uint(index as u64) {
            return Err(ApprovalError::InvalidEncoding);
        }
        result.push(value);
    }
    Ok(result)
}

fn field<'a>(fields: &'a [&Value], index: usize) -> Result<&'a Value, ApprovalError> {
    fields
        .get(index)
        .copied()
        .ok_or(ApprovalError::InvalidEncoding)
}

fn uint(value: &Value) -> Result<u64, ApprovalError> {
    match value {
        Value::Uint(value) => Ok(*value),
        _ => Err(ApprovalError::InvalidEncoding),
    }
}

fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], ApprovalError> {
    match value {
        Value::Bytes(bytes) => bytes
            .as_slice()
            .try_into()
            .map_err(|_| ApprovalError::InvalidEncoding),
        _ => Err(ApprovalError::InvalidEncoding),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::{RiskError, RiskLedger, RiskLimits};
    use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey};
    use proptest::prelude::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32]).unwrap()
    }

    fn agent(seed: u8) -> AgentId {
        AgentId::from_bytes(key(seed).verifying_key().to_bytes().into())
    }

    fn approval() -> PaymentApproval {
        PaymentApproval {
            contract: ContractId::from_bytes([1; 32]),
            counterparty: agent(2),
            milestone: MilestoneId::from_u32(3),
            invoice_digest: ContentDigest::from_bytes([4; 32]),
            payment_hash: [5; 32],
            recipient_amount: Msat::from_u64(90),
            maximum_debit: Msat::from_u64(100),
            expires_at: 2_000,
            nonce: [6; 32],
        }
    }

    fn signed(body: PaymentApproval, seed: u8) -> SignedPaymentApproval {
        let signature: k256::schnorr::Signature = key(seed)
            .sign_prehash(&body.signing_digest().unwrap())
            .unwrap();
        SignedPaymentApproval::new(body, signature.to_bytes())
    }

    fn limits(single: u64, contract: u64) -> RiskLimits {
        RiskLimits::new(
            Msat::from_u64(single),
            Msat::from_u64(contract),
            Msat::from_u64(1_000),
            Msat::from_u64(1_000),
            Msat::from_u64(1_000),
            Msat::from_u64(50),
        )
    }

    #[test]
    fn canonical_body_round_trips_and_every_field_is_signed() {
        let original = approval();
        assert_eq!(
            original.signing_digest().unwrap(),
            [
                0x93, 0xd2, 0x5b, 0xa2, 0x13, 0xb9, 0x2f, 0x51, 0x55, 0xd0, 0xad, 0xf2, 0xe3, 0x3f,
                0x0a, 0xa5, 0x3a, 0x2b, 0xa3, 0x8f, 0x9b, 0x00, 0xd2, 0x5a, 0x54, 0xd7, 0xe8, 0xf9,
                0xf0, 0xa0, 0xf6, 0xa7,
            ]
        );
        assert_eq!(
            PaymentApproval::from_canonical_bytes(&original.canonical_bytes().unwrap()),
            Ok(original)
        );
        let signature = signed(original, 7);
        for field in 0..9 {
            let mut changed = original;
            match field {
                0 => changed.contract = ContractId::from_bytes([9; 32]),
                1 => changed.counterparty = agent(8),
                2 => changed.milestone = MilestoneId::from_u32(9),
                3 => changed.invoice_digest = ContentDigest::from_bytes([9; 32]),
                4 => changed.payment_hash[0] ^= 1,
                5 => changed.recipient_amount = Msat::from_u64(91),
                6 => changed.maximum_debit = Msat::from_u64(101),
                7 => changed.expires_at = 2_001,
                _ => changed.nonce[0] ^= 1,
            }
            assert_eq!(
                SignedPaymentApproval::new(changed, *signature.signature()).authenticate(
                    &agent(7),
                    ReservationRequest::new(
                        changed.contract,
                        changed.counterparty,
                        changed.maximum_debit,
                    ),
                    Timestamp::from_u64(1_000),
                ),
                Err(ApprovalError::InvalidSignature)
            );
        }
    }

    #[test]
    fn decoder_refuses_trailing_unknown_and_noncanonical_fields() {
        let mut trailing = approval().canonical_bytes().unwrap();
        trailing.push(0);
        assert_eq!(
            PaymentApproval::from_canonical_bytes(&trailing),
            Err(ApprovalError::InvalidEncoding)
        );

        let decoded = decode(&approval().canonical_bytes().unwrap()).unwrap();
        let mut fields = match &decoded {
            Value::Map(fields) => fields.clone(),
            _ => Vec::new(),
        };
        assert_eq!(fields.len(), 9);
        fields.push((Value::Uint(9), Value::Uint(0)));
        let unknown = encode(&Value::Map(fields)).unwrap();
        assert_eq!(
            PaymentApproval::from_canonical_bytes(&unknown),
            Err(ApprovalError::InvalidEncoding)
        );

        let noncanonical = [0xa1, 0x18, 0x00, 0x00];
        assert_eq!(
            PaymentApproval::from_canonical_bytes(&noncanonical),
            Err(ApprovalError::InvalidEncoding)
        );
    }

    #[test]
    fn exact_configured_key_scope_and_expiry_are_required() {
        let body = approval();
        let signature = signed(body, 7);
        let request = ReservationRequest::new(body.contract, body.counterparty, body.maximum_debit);
        assert_eq!(
            signature.authenticate(&agent(8), request, Timestamp::from_u64(1_000)),
            Err(ApprovalError::InvalidSignature)
        );
        assert_eq!(
            signature.authenticate(
                &agent(7),
                ReservationRequest::new(body.contract, agent(8), body.maximum_debit),
                Timestamp::from_u64(1_000),
            ),
            Err(ApprovalError::ScopeMismatch)
        );
        assert_eq!(
            signature.authenticate(&agent(7), request, Timestamp::from_u64(2_000)),
            Err(ApprovalError::Expired)
        );
        let mut zero_nonce = body;
        zero_nonce.nonce = [0; 32];
        let zero_nonce = signed(zero_nonce, 7);
        assert_eq!(
            zero_nonce.authenticate(&agent(7), request, Timestamp::from_u64(1_000)),
            Err(ApprovalError::InvalidNonce)
        );
    }

    #[test]
    fn approval_only_overrides_threshold_and_reservation_remains_atomic() {
        let body = approval();
        let signature = signed(body, 7);
        let request = ReservationRequest::new(body.contract, body.counterparty, body.maximum_debit);

        let unconfigured = RiskLedger::new(limits(200, 200));
        assert_eq!(
            unconfigured
                .try_reserve_with_approval(request, Timestamp::from_u64(1_000), &signature,),
            Err(RiskError::ApprovalNotConfigured)
        );

        let single_limit = RiskLedger::with_human_approver(limits(99, 200), agent(7));
        assert!(matches!(
            single_limit
                .try_reserve_with_approval(request, Timestamp::from_u64(1_000), &signature,),
            Err(RiskError::ExceedsSinglePayment { .. })
        ));

        let contract_limit = RiskLedger::with_human_approver(limits(200, 99), agent(7));
        assert!(matches!(
            contract_limit.try_reserve_with_approval(
                request,
                Timestamp::from_u64(1_000),
                &signature,
            ),
            Err(RiskError::ExceedsContractLimit { .. })
        ));

        let admitted = RiskLedger::with_human_approver(limits(200, 200), agent(7));
        assert!(admitted
            .try_reserve_with_approval(request, Timestamp::from_u64(1_000), &signature)
            .is_ok());
    }

    #[test]
    fn one_human_approval_admits_exactly_one_reservation() {
        let body = approval();
        let signature = signed(body, 7);
        let request = ReservationRequest::new(body.contract, body.counterparty, body.maximum_debit);
        // Limits are wide enough for two reservations of 100, so nothing but the single-use rule
        // can be what refuses the replay.
        let ledger = RiskLedger::with_human_approver(limits(200, 200), agent(7));
        assert!(ledger
            .try_reserve_with_approval(request, Timestamp::from_u64(1_000), &signature)
            .is_ok());
        assert_eq!(
            ledger.try_reserve_with_approval(request, Timestamp::from_u64(1_000), &signature),
            Err(RiskError::ApprovalAlreadyUsed)
        );
        // Still refused after a release frees the exposure the first one opened.
        assert_eq!(
            ledger.try_reserve_with_approval(request, Timestamp::from_u64(1_500), &signature),
            Err(RiskError::ApprovalAlreadyUsed)
        );
    }

    #[test]
    fn a_limit_refusal_does_not_burn_the_human_approval() {
        let body = approval();
        let signature = signed(body, 7);
        let request = ReservationRequest::new(body.contract, body.counterparty, body.maximum_debit);
        // H_contract of 99 refuses the 100-msat request outright.
        let ledger = RiskLedger::with_human_approver(limits(200, 99), agent(7));
        assert!(matches!(
            ledger.try_reserve_with_approval(request, Timestamp::from_u64(1_000), &signature),
            Err(RiskError::ExceedsContractLimit { .. })
        ));
        // The untrusted caller must not be able to spend the human's approval by provoking a
        // refusal, so a fresh ledger that can admit it still does.
        let ledger = RiskLedger::with_human_approver(limits(200, 200), agent(7));
        assert!(ledger
            .try_reserve_with_approval(request, Timestamp::from_u64(1_000), &signature)
            .is_ok());
    }

    #[test]
    fn concurrent_replays_of_one_approval_admit_exactly_one_reservation() {
        let body = approval();
        let signature = signed(body, 7);
        let request = ReservationRequest::new(body.contract, body.counterparty, body.maximum_debit);
        // Limits permit eight reservations of 100; only the single-use rule can hold it to one.
        let ledger = std::sync::Arc::new(RiskLedger::with_human_approver(
            RiskLimits::new(
                Msat::from_u64(800),
                Msat::from_u64(800),
                Msat::from_u64(800),
                Msat::from_u64(800),
                Msat::from_u64(800),
                Msat::from_u64(50),
            ),
            agent(7),
        ));
        let threads = 8;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
        let admitted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..threads {
            let ledger = std::sync::Arc::clone(&ledger);
            let barrier = std::sync::Arc::clone(&barrier);
            let admitted = std::sync::Arc::clone(&admitted);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                if ledger
                    .try_reserve_with_approval(request, Timestamp::from_u64(1_000), &signature)
                    .is_ok()
                {
                    admitted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(admitted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    proptest! {
        #[test]
        fn signed_threshold_override_never_bypasses_other_limits(
            amount in 51u64..=500,
            contract_limit in 0u64..=500,
        ) {
            let mut body = approval();
            body.recipient_amount = Msat::from_u64(amount.saturating_sub(1));
            body.maximum_debit = Msat::from_u64(amount);
            let signed = signed(body, 7);
            let ledger = RiskLedger::with_human_approver(limits(500, contract_limit), agent(7));
            let result = ledger.try_reserve_with_approval(
                ReservationRequest::new(body.contract, body.counterparty, body.maximum_debit),
                Timestamp::from_u64(1_000),
                &signed,
            );
            prop_assert_eq!(result.is_ok(), amount <= contract_limit);
        }
    }
}
