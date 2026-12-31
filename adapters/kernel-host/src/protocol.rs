#![cfg_attr(not(unix), allow(dead_code))]

use satbraid_contracts::encoding::event_body_to_value;
#[cfg(unix)]
use satbraid_contracts::encoding::event_from_value;
use satbraid_contracts::SignedContractEvent;
#[cfg(unix)]
use satbraid_payments::PaymentBinding;
use satbraid_payments::SignedPaymentBinding;
#[cfg(unix)]
use satbraid_protocol::encoding::decode;
use satbraid_protocol::encoding::{encode, Value};
#[cfg(unix)]
use satbraid_protocol::ContentDigest;
use satbraid_protocol::{AgentId, ContractId, MilestoneId, Msat};
#[cfg(unix)]
use satbraid_risk::budget_command::BudgetCommand;
use satbraid_risk::budget_command::SignedBudgetCommand;
use satbraid_risk::seller::WorkCost;
#[cfg(unix)]
use satbraid_risk::PaymentApproval;
use satbraid_risk::SignedPaymentApproval;
use thiserror::Error;

pub(crate) const PROTOCOL_VERSION: u64 = 1;

/// Maximum allowed request payload size in bytes (128 KiB).
pub const MAX_REQUEST_BYTES: usize = 128 * 1024;
#[cfg(unix)]
pub(crate) const AUTH_MAGIC: &[u8; 8] = b"SBKH\0\0\0\x01";

/// Fixed-size bearer credential for local transport authentication only.
///
/// The supervising host must generate all 32 bytes with a cryptographically secure source and
/// deliver them out of band. This type has no `Debug` or display implementation and is not wallet,
/// signing or economic authority. All-zero input is refused as an obvious configuration failure.
#[derive(Clone, Copy)]
pub struct TransportCapability([u8; 32]);

impl TransportCapability {
    /// Imports host-generated capability bytes.
    ///
    /// # Errors
    /// Refuses an all-zero value, which cannot satisfy the host's high-entropy requirement.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, HostProtocolError> {
        if constant_time_eq(&bytes, &[0; 32]) {
            Err(HostProtocolError::InvalidCapability)
        } else {
            Ok(Self(bytes))
        }
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches(&self, candidate: &[u8]) -> bool {
        constant_time_eq(&self.0, candidate)
    }
}

/// Coarse payment state returned over IPC without receipt preimages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentStatus {
    /// No admission exists for this contract milestone.
    NotAdmitted,
    /// A permit may be in use; never retry.
    InFlight,
    /// The result is inconclusive; never retry.
    Uncertain,
    /// A validated success is durably recorded.
    Succeeded,
}

/// Strict framing or canonical-message refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum HostProtocolError {
    /// Transport capability was an invalid fixed value.
    #[error("invalid transport capability configuration")]
    InvalidCapability,
    /// Version, type, fields or canonical encoding were invalid.
    #[error("invalid kernel host message")]
    InvalidMessage,
    /// Request exceeded the fixed protocol bound.
    #[error("kernel host message is too large")]
    TooLarge,
}

/// Protocol request payload variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Applies a signed contract event.
    ApplyEvent(SignedContractEvent),
    /// Submits a payment request for a seller-signed invoice binding.
    PayInvoice {
        /// Signed payment binding.
        signed: SignedPaymentBinding,
        /// Payment invoice string.
        invoice: String,
    },
    /// Submits a payment request with explicit human approval.
    PayInvoiceWithApproval {
        /// Signed payment binding.
        signed: SignedPaymentBinding,
        /// Payment invoice string.
        invoice: String,
        /// Signed human payment approval envelope.
        approval: Box<SignedPaymentApproval>,
    },
    /// Queries the payment status for a contract milestone.
    PaymentStatus {
        /// Target contract ID.
        contract: ContractId,
        /// Target milestone ID.
        milestone: MilestoneId,
    },
    /// Requests payment reconciliation for a contract milestone.
    Reconcile {
        /// Target contract ID.
        contract: ContractId,
        /// Target milestone ID.
        milestone: MilestoneId,
    },
    /// Reserves one unit of seller-side work against the host's seller budget, bound to the
    /// exact settlement expected to release it later. See ADR-0036.
    BeginSellerWork {
        /// Contract this work is performed under.
        contract: ContractId,
        /// The buyer whose acceptance/payment is being worked toward.
        counterparty: AgentId,
        /// Owner-approved cost ceiling for this unit of work.
        cost: WorkCost,
        /// Payment hash the eventual settlement must preimage-prove.
        payment_hash: [u8; 32],
        /// Exact recipient amount the settlement must carry.
        amount: Msat,
    },
    /// Applies one owner-signed operating-budget command (ADR-0054 § 5). The daemon performs no
    /// authorization of its own here: the command carries the owner's BIP-340 signature and the
    /// kernel refuses anything else, so relaying it grants the caller no authority it lacked.
    ApplyBudgetCommand(Box<SignedBudgetCommand>),
    /// Reads conserved budget totals. Read-only: no reserve key, no mutation handle, and no
    /// wallet liquidity claim — these are accounting figures.
    BudgetStatus,
    /// Presents settlement evidence for a previously reserved seller-side work commitment.
    /// Only an exact preimage/amount match releases budget; every other case refuses and
    /// leaves the reservation pending. See ADR-0036.
    NoteSellerSettlement {
        /// Payment hash of the outstanding reservation being settled.
        payment_hash: [u8; 32],
        /// Claimed preimage of `payment_hash`.
        preimage: [u8; 32],
        /// Claimed recipient amount actually paid.
        amount_paid: Msat,
        /// Claimed total debit (amount plus routing fee).
        total_debit: Msat,
    },
}

/// Protocol response payload variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    /// State updated.
    Updated,
    /// Request accepted.
    Accepted,
    /// Coarse payment status result.
    Payment(PaymentStatus),
    /// Request refused by kernel host policy.
    Refused,
    /// Seller-side work was admitted; carries its commitment id.
    SellerWorkAdmitted(u64),
    /// Seller-side work was released on authenticated settlement; carries the released cost
    /// in millisatoshis.
    SellerWorkReleased(u64),
    /// Conserved budget totals in millisatoshis, plus the sequence the owner's next command must
    /// carry. `None` totals mean no budget is configured on this host.
    Budget(Option<BudgetTotalsWire>),
}

/// Budget totals as they cross the IPC boundary: plain accounting numbers, no handle and no
/// authority. Mirrors `satbraid_risk::budget::BudgetTotals` without re-exporting kernel types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetTotalsWire {
    /// Owner-attributed endowment, conserved across every transition.
    pub endowed: u64,
    /// Owner-only reserve, with no spending path.
    pub reserve: u64,
    /// Sum of all parent/child unallocated operating balances.
    pub operating: u64,
    /// Earmarked for contracts but not yet charged.
    pub earmarked: u64,
    /// Unresolved fee-inclusive charges; never released because of a timeout.
    pub held: u64,
    /// Verified completed debit, including actual fees.
    pub spent: u64,
    /// Sequence the owner's next signed command must carry.
    pub next_sequence: u64,
}

impl Response {
    /// Encodes the response into canonical CBOR bytes.
    ///
    /// # Errors
    /// Returns [`HostProtocolError::InvalidMessage`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, HostProtocolError> {
        if let Self::Budget(totals) = self {
            let mut fields = vec![
                (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
                (Value::Uint(1), Value::Uint(6)),
            ];
            if let Some(totals) = totals {
                for (key, amount) in [
                    (2, totals.endowed),
                    (3, totals.reserve),
                    (4, totals.operating),
                    (5, totals.earmarked),
                    (6, totals.held),
                    (7, totals.spent),
                    (8, totals.next_sequence),
                ] {
                    fields.push((Value::Uint(key), Value::Uint(amount)));
                }
            }
            return encode(&Value::Map(fields)).map_err(|_| HostProtocolError::InvalidMessage);
        }
        let (kind, extra) = match self {
            Self::Updated => (0, None),
            Self::Accepted => (1, None),
            Self::Payment(status) => (2, Some(status_code(*status))),
            Self::Refused => (3, None),
            Self::SellerWorkAdmitted(id) => (4, Some(*id)),
            Self::SellerWorkReleased(cost) => (5, Some(*cost)),
            Self::Budget(_) => (6, None),
        };
        let mut fields = vec![
            (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
            (Value::Uint(1), Value::Uint(kind)),
        ];
        if let Some(extra) = extra {
            fields.push((Value::Uint(2), Value::Uint(extra)));
        }
        encode(&Value::Map(fields)).map_err(|_| HostProtocolError::InvalidMessage)
    }

    /// Decodes a response from canonical CBOR bytes.
    ///
    /// # Errors
    /// Returns [`HostProtocolError::InvalidMessage`] if formatting or fields are invalid.
    #[cfg(unix)]
    pub fn decode(bytes: &[u8]) -> Result<Self, HostProtocolError> {
        let value = decode(bytes).map_err(|_| HostProtocolError::InvalidMessage)?;
        let fields = fields(&value)?;
        if fields.len() < 2 || uint(field(&fields, 0)?)? != PROTOCOL_VERSION {
            return Err(HostProtocolError::InvalidMessage);
        }
        if uint(field(&fields, 1)?)? == 6 {
            return match fields.len() {
                2 => Ok(Self::Budget(None)),
                9 => Ok(Self::Budget(Some(BudgetTotalsWire {
                    endowed: uint(field(&fields, 2)?)?,
                    reserve: uint(field(&fields, 3)?)?,
                    operating: uint(field(&fields, 4)?)?,
                    earmarked: uint(field(&fields, 5)?)?,
                    held: uint(field(&fields, 6)?)?,
                    spent: uint(field(&fields, 7)?)?,
                    next_sequence: uint(field(&fields, 8)?)?,
                }))),
                _ => Err(HostProtocolError::InvalidMessage),
            };
        }
        if fields.len() > 3 {
            return Err(HostProtocolError::InvalidMessage);
        }
        match uint(field(&fields, 1)?)? {
            0 if fields.len() == 2 => Ok(Self::Updated),
            1 if fields.len() == 2 => Ok(Self::Accepted),
            2 if fields.len() == 3 => Ok(Self::Payment(payment_status(uint(field(&fields, 2)?)?)?)),
            3 if fields.len() == 2 => Ok(Self::Refused),
            4 if fields.len() == 3 => Ok(Self::SellerWorkAdmitted(uint(field(&fields, 2)?)?)),
            5 if fields.len() == 3 => Ok(Self::SellerWorkReleased(uint(field(&fields, 2)?)?)),
            _ => Err(HostProtocolError::InvalidMessage),
        }
    }
}

fn status_code(status: PaymentStatus) -> u64 {
    match status {
        PaymentStatus::NotAdmitted => 0,
        PaymentStatus::InFlight => 1,
        PaymentStatus::Uncertain => 2,
        PaymentStatus::Succeeded => 3,
    }
}

#[cfg(unix)]
fn payment_status(code: u64) -> Result<PaymentStatus, HostProtocolError> {
    match code {
        0 => Ok(PaymentStatus::NotAdmitted),
        1 => Ok(PaymentStatus::InFlight),
        2 => Ok(PaymentStatus::Uncertain),
        3 => Ok(PaymentStatus::Succeeded),
        _ => Err(HostProtocolError::InvalidMessage),
    }
}

impl Request {
    /// Encodes the request into canonical CBOR bytes.
    ///
    /// # Errors
    /// Returns [`HostProtocolError::TooLarge`] if output exceeds [`MAX_REQUEST_BYTES`],
    /// or [`HostProtocolError::InvalidMessage`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, HostProtocolError> {
        let value = match self {
            Self::ApplyEvent(signed) => Value::Map(vec![
                (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
                (Value::Uint(1), Value::Uint(0)),
                (
                    Value::Uint(2),
                    Value::Bytes(
                        encode(&event_body_to_value(signed.event()))
                            .map_err(|_| HostProtocolError::InvalidMessage)?,
                    ),
                ),
                (Value::Uint(3), Value::Bytes(signed.signature().to_vec())),
            ]),
            Self::PayInvoice { signed, invoice } => Value::Map(vec![
                (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
                (Value::Uint(1), Value::Uint(1)),
                (
                    Value::Uint(2),
                    Value::Bytes(
                        signed
                            .binding()
                            .canonical_bytes()
                            .map_err(|_| HostProtocolError::InvalidMessage)?,
                    ),
                ),
                (Value::Uint(3), Value::Bytes(signed.signature().to_vec())),
                (Value::Uint(4), Value::Text(invoice.clone())),
            ]),
            Self::PayInvoiceWithApproval {
                signed,
                invoice,
                approval,
            } => Value::Map(vec![
                (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
                (Value::Uint(1), Value::Uint(4)),
                (
                    Value::Uint(2),
                    Value::Bytes(
                        signed
                            .binding()
                            .canonical_bytes()
                            .map_err(|_| HostProtocolError::InvalidMessage)?,
                    ),
                ),
                (Value::Uint(3), Value::Bytes(signed.signature().to_vec())),
                (Value::Uint(4), Value::Text(invoice.clone())),
                (
                    Value::Uint(5),
                    Value::Bytes(
                        approval
                            .approval()
                            .canonical_bytes()
                            .map_err(|_| HostProtocolError::InvalidMessage)?,
                    ),
                ),
                (Value::Uint(6), Value::Bytes(approval.signature().to_vec())),
            ]),
            Self::PaymentStatus {
                contract,
                milestone,
            } => query_value(2, *contract, *milestone),
            Self::Reconcile {
                contract,
                milestone,
            } => query_value(3, *contract, *milestone),
            Self::BeginSellerWork {
                contract,
                counterparty,
                cost,
                payment_hash,
                amount,
            } => Value::Map(vec![
                (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
                (Value::Uint(1), Value::Uint(5)),
                (Value::Uint(2), Value::Bytes(contract.as_bytes().to_vec())),
                (
                    Value::Uint(3),
                    Value::Bytes(counterparty.as_bytes().to_vec()),
                ),
                (Value::Uint(4), Value::Uint(cost.to_msat().to_u64())),
                (Value::Uint(5), Value::Bytes(payment_hash.to_vec())),
                (Value::Uint(6), Value::Uint(amount.to_u64())),
            ]),
            Self::ApplyBudgetCommand(signed) => Value::Map(vec![
                (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
                (Value::Uint(1), Value::Uint(7)),
                (
                    Value::Uint(2),
                    Value::Bytes(
                        signed
                            .command
                            .canonical_bytes()
                            .map_err(|_| HostProtocolError::InvalidMessage)?,
                    ),
                ),
                (Value::Uint(3), Value::Bytes(signed.signature.to_vec())),
            ]),
            Self::BudgetStatus => Value::Map(vec![
                (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
                (Value::Uint(1), Value::Uint(8)),
            ]),
            Self::NoteSellerSettlement {
                payment_hash,
                preimage,
                amount_paid,
                total_debit,
            } => Value::Map(vec![
                (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
                (Value::Uint(1), Value::Uint(6)),
                (Value::Uint(2), Value::Bytes(payment_hash.to_vec())),
                (Value::Uint(3), Value::Bytes(preimage.to_vec())),
                (Value::Uint(4), Value::Uint(amount_paid.to_u64())),
                (Value::Uint(5), Value::Uint(total_debit.to_u64())),
            ]),
        };
        let bytes = encode(&value).map_err(|_| HostProtocolError::InvalidMessage)?;
        if bytes.len() > MAX_REQUEST_BYTES {
            Err(HostProtocolError::TooLarge)
        } else {
            Ok(bytes)
        }
    }

    /// Decodes a request from canonical CBOR bytes.
    ///
    /// # Errors
    /// Returns [`HostProtocolError::TooLarge`] if bytes exceed [`MAX_REQUEST_BYTES`],
    /// or [`HostProtocolError::InvalidMessage`] if formatting or fields are invalid.
    #[cfg(unix)]
    pub fn decode(bytes: &[u8]) -> Result<Self, HostProtocolError> {
        if bytes.is_empty() || bytes.len() > MAX_REQUEST_BYTES {
            return Err(if bytes.len() > MAX_REQUEST_BYTES {
                HostProtocolError::TooLarge
            } else {
                HostProtocolError::InvalidMessage
            });
        }
        let value = decode(bytes).map_err(|_| HostProtocolError::InvalidMessage)?;
        let fields = fields(&value)?;
        if uint(field(&fields, 0)?)? != PROTOCOL_VERSION {
            return Err(HostProtocolError::InvalidMessage);
        }
        match uint(field(&fields, 1)?)? {
            0 if fields.len() == 4 => {
                let body = decode(byte_string(field(&fields, 2)?)?)
                    .map_err(|_| HostProtocolError::InvalidMessage)?;
                let event =
                    event_from_value(&body).map_err(|_| HostProtocolError::InvalidMessage)?;
                Ok(Self::ApplyEvent(SignedContractEvent::new(
                    event,
                    fixed(field(&fields, 3)?)?,
                )))
            }
            1 if fields.len() == 5 => {
                let binding = decode_payment_binding(byte_string(field(&fields, 2)?)?)?;
                let invoice = match field(&fields, 4)? {
                    Value::Text(value) => value.clone(),
                    _ => return Err(HostProtocolError::InvalidMessage),
                };
                Ok(Self::PayInvoice {
                    signed: SignedPaymentBinding::new(binding, fixed(field(&fields, 3)?)?),
                    invoice,
                })
            }
            4 if fields.len() == 7 => {
                let binding = decode_payment_binding(byte_string(field(&fields, 2)?)?)?;
                let invoice = match field(&fields, 4)? {
                    Value::Text(value) => value.clone(),
                    _ => return Err(HostProtocolError::InvalidMessage),
                };
                let approval =
                    PaymentApproval::from_canonical_bytes(byte_string(field(&fields, 5)?)?)
                        .map_err(|_| HostProtocolError::InvalidMessage)?;
                Ok(Self::PayInvoiceWithApproval {
                    signed: SignedPaymentBinding::new(binding, fixed(field(&fields, 3)?)?),
                    invoice,
                    approval: Box::new(SignedPaymentApproval::new(
                        approval,
                        fixed(field(&fields, 6)?)?,
                    )),
                })
            }
            kind @ (2 | 3) if fields.len() == 4 => {
                let contract = ContractId::from_bytes(fixed(field(&fields, 2)?)?);
                let milestone_raw = uint(field(&fields, 3)?)?;
                let milestone = MilestoneId::from_u32(
                    u32::try_from(milestone_raw).map_err(|_| HostProtocolError::InvalidMessage)?,
                );
                if kind == 2 {
                    Ok(Self::PaymentStatus {
                        contract,
                        milestone,
                    })
                } else {
                    Ok(Self::Reconcile {
                        contract,
                        milestone,
                    })
                }
            }
            5 if fields.len() == 7 => Ok(Self::BeginSellerWork {
                contract: ContractId::from_bytes(fixed(field(&fields, 2)?)?),
                counterparty: AgentId::from_bytes(fixed(field(&fields, 3)?)?),
                cost: WorkCost::from_msat(Msat::from_u64(uint(field(&fields, 4)?)?)),
                payment_hash: fixed(field(&fields, 5)?)?,
                amount: Msat::from_u64(uint(field(&fields, 6)?)?),
            }),
            6 if fields.len() == 6 => Ok(Self::NoteSellerSettlement {
                payment_hash: fixed(field(&fields, 2)?)?,
                preimage: fixed(field(&fields, 3)?)?,
                amount_paid: Msat::from_u64(uint(field(&fields, 4)?)?),
                total_debit: Msat::from_u64(uint(field(&fields, 5)?)?),
            }),
            7 if fields.len() == 4 => {
                let command = BudgetCommand::from_canonical_bytes(byte_string(field(&fields, 2)?)?)
                    .map_err(|_| HostProtocolError::InvalidMessage)?;
                Ok(Self::ApplyBudgetCommand(Box::new(SignedBudgetCommand {
                    command,
                    signature: fixed(field(&fields, 3)?)?,
                })))
            }
            8 if fields.len() == 2 => Ok(Self::BudgetStatus),
            _ => Err(HostProtocolError::InvalidMessage),
        }
    }
}

fn query_value(kind: u64, contract: ContractId, milestone: MilestoneId) -> Value {
    Value::Map(vec![
        (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
        (Value::Uint(1), Value::Uint(kind)),
        (Value::Uint(2), Value::Bytes(contract.as_bytes().to_vec())),
        (Value::Uint(3), Value::Uint(u64::from(milestone.to_u32()))),
    ])
}

/// Decodes a payment binding from canonical CBOR bytes.
///
/// # Errors
/// Returns [`HostProtocolError::InvalidMessage`] if formatting or fields are invalid.
#[cfg(unix)]
pub fn decode_payment_binding(bytes: &[u8]) -> Result<PaymentBinding, HostProtocolError> {
    let value = decode(bytes).map_err(|_| HostProtocolError::InvalidMessage)?;
    let fields = fields(&value)?;
    if fields.len() != 8 {
        return Err(HostProtocolError::InvalidMessage);
    }
    Ok(PaymentBinding {
        contract: ContractId::from_bytes(fixed(field(&fields, 0)?)?),
        contract_digest: ContentDigest::from_bytes(fixed(field(&fields, 1)?)?),
        milestone: MilestoneId::from_u32(
            u32::try_from(uint(field(&fields, 2)?)?)
                .map_err(|_| HostProtocolError::InvalidMessage)?,
        ),
        seller: AgentId::from_bytes(fixed(field(&fields, 3)?)?),
        amount: Msat::from_u64(uint(field(&fields, 4)?)?),
        invoice_digest: ContentDigest::from_bytes(fixed(field(&fields, 5)?)?),
        payment_hash: fixed(field(&fields, 6)?)?,
        expires_at: uint(field(&fields, 7)?)?,
    })
}

#[cfg(unix)]
fn fields(value: &Value) -> Result<Vec<&Value>, HostProtocolError> {
    let Value::Map(entries) = value else {
        return Err(HostProtocolError::InvalidMessage);
    };
    let mut result = Vec::with_capacity(entries.len());
    for (expected, (key, value)) in entries.iter().enumerate() {
        if key
            != &Value::Uint(u64::try_from(expected).map_err(|_| HostProtocolError::InvalidMessage)?)
        {
            return Err(HostProtocolError::InvalidMessage);
        }
        result.push(value);
    }
    Ok(result)
}

#[cfg(unix)]
fn field<'a>(fields: &'a [&Value], index: usize) -> Result<&'a Value, HostProtocolError> {
    fields
        .get(index)
        .copied()
        .ok_or(HostProtocolError::InvalidMessage)
}

#[cfg(unix)]
fn uint(value: &Value) -> Result<u64, HostProtocolError> {
    match value {
        Value::Uint(value) => Ok(*value),
        _ => Err(HostProtocolError::InvalidMessage),
    }
}

#[cfg(unix)]
fn byte_string(value: &Value) -> Result<&[u8], HostProtocolError> {
    match value {
        Value::Bytes(value) => Ok(value),
        _ => Err(HostProtocolError::InvalidMessage),
    }
}

#[cfg(unix)]
fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], HostProtocolError> {
    byte_string(value)?
        .try_into()
        .map_err(|_| HostProtocolError::InvalidMessage)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn capability_refuses_zero_and_compares_exactly() {
        assert!(matches!(
            TransportCapability::from_bytes([0; 32]),
            Err(HostProtocolError::InvalidCapability)
        ));
        let capability = TransportCapability::from_bytes([7; 32]).unwrap();
        assert!(constant_time_eq(capability.as_bytes(), &[7; 32]));
        assert!(!constant_time_eq(capability.as_bytes(), &[7; 31]));
        assert!(!constant_time_eq(capability.as_bytes(), &[8; 32]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn query_and_response_round_trip_through_canonical_codec() {
        let contract = ContractId::from_bytes([4; 32]);
        let request = Request::PaymentStatus {
            contract,
            milestone: MilestoneId::from_u32(9),
        };
        let encoded = request.encode().unwrap();
        assert!(matches!(
            Request::decode(&encoded),
            Ok(Request::PaymentStatus {
                contract: decoded_contract,
                milestone: decoded_milestone,
            }) if decoded_contract == contract && decoded_milestone == MilestoneId::from_u32(9)
        ));

        for status in [
            PaymentStatus::NotAdmitted,
            PaymentStatus::InFlight,
            PaymentStatus::Uncertain,
            PaymentStatus::Succeeded,
        ] {
            let encoded = Response::Payment(status).encode().unwrap();
            assert!(matches!(
                Response::decode(&encoded),
                Ok(Response::Payment(decoded)) if decoded == status
            ));
        }

        let binding = PaymentBinding {
            contract,
            contract_digest: ContentDigest::from_bytes([5; 32]),
            milestone: MilestoneId::from_u32(9),
            seller: AgentId::from_bytes([6; 32]),
            amount: Msat::from_u64(700),
            invoice_digest: ContentDigest::from_bytes([7; 32]),
            payment_hash: [8; 32],
            expires_at: 2_000,
        };
        let approval_body = PaymentApproval {
            contract,
            counterparty: binding.seller,
            milestone: binding.milestone,
            invoice_digest: binding.invoice_digest,
            payment_hash: binding.payment_hash,
            recipient_amount: binding.amount,
            maximum_debit: Msat::from_u64(710),
            expires_at: 1_500,
            nonce: [10; 32],
        };
        let approved = Request::PayInvoiceWithApproval {
            signed: SignedPaymentBinding::new(binding, [11; 64]),
            invoice: "lnbc-approved".to_owned(),
            approval: Box::new(SignedPaymentApproval::new(approval_body, [12; 64])),
        };
        assert!(matches!(
            Request::decode(&approved.encode().unwrap()),
            Ok(Request::PayInvoiceWithApproval {
                signed,
                invoice,
                approval,
            }) if signed.binding() == binding
                && signed.signature() == &[11; 64]
                && invoice == "lnbc-approved"
                && approval.approval() == approval_body
                && approval.signature() == &[12; 64]
        ));

        let begin = Request::BeginSellerWork {
            contract,
            counterparty: AgentId::from_bytes([13; 32]),
            cost: WorkCost::from_msat(Msat::from_u64(700)),
            payment_hash: [14; 32],
            amount: Msat::from_u64(700),
        };
        assert!(matches!(
            Request::decode(&begin.encode().unwrap()),
            Ok(Request::BeginSellerWork {
                contract: decoded_contract,
                counterparty,
                cost,
                payment_hash,
                amount,
            }) if decoded_contract == contract
                && counterparty == AgentId::from_bytes([13; 32])
                && cost == WorkCost::from_msat(Msat::from_u64(700))
                && payment_hash == [14; 32]
                && amount == Msat::from_u64(700)
        ));

        let note = Request::NoteSellerSettlement {
            payment_hash: [15; 32],
            preimage: [16; 32],
            amount_paid: Msat::from_u64(700),
            total_debit: Msat::from_u64(710),
        };
        assert!(matches!(
            Request::decode(&note.encode().unwrap()),
            Ok(Request::NoteSellerSettlement {
                payment_hash,
                preimage,
                amount_paid,
                total_debit,
            }) if payment_hash == [15; 32]
                && preimage == [16; 32]
                && amount_paid == Msat::from_u64(700)
                && total_debit == Msat::from_u64(710)
        ));

        assert!(matches!(
            Response::decode(&Response::SellerWorkAdmitted(42).encode().unwrap()),
            Ok(Response::SellerWorkAdmitted(42))
        ));
        assert!(matches!(
            Response::decode(&Response::SellerWorkReleased(700).encode().unwrap()),
            Ok(Response::SellerWorkReleased(700))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn decoder_refuses_unknown_duplicate_noncanonical_and_trailing_fields() {
        let unknown_kind = encode(&Value::Map(vec![
            (Value::Uint(0), Value::Uint(PROTOCOL_VERSION)),
            (Value::Uint(1), Value::Uint(99)),
        ]))
        .unwrap();
        assert!(matches!(
            Request::decode(&unknown_kind),
            Err(HostProtocolError::InvalidMessage)
        ));

        let duplicate = [0xa2, 0x00, 0x01, 0x00, 0x02];
        assert!(matches!(
            Request::decode(&duplicate),
            Err(HostProtocolError::InvalidMessage)
        ));
        let noncanonical = [0xa2, 0x18, 0x00, 0x01, 0x01, 0x02];
        assert!(matches!(
            Request::decode(&noncanonical),
            Err(HostProtocolError::InvalidMessage)
        ));
        let mut trailing = unknown_kind;
        trailing.push(0);
        assert!(matches!(
            Request::decode(&trailing),
            Err(HostProtocolError::InvalidMessage)
        ));
        assert!(matches!(
            Request::decode(&vec![0; MAX_REQUEST_BYTES.saturating_add(1)]),
            Err(HostProtocolError::TooLarge)
        ));
    }
}
