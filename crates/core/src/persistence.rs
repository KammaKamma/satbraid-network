//! Versioned, append-only payment journal from ADR-0022.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

use fs2::FileExt;
use satbraid_contracts::encoding::{event_body_to_value, event_from_value};
use satbraid_contracts::SignedContractEvent;
use satbraid_payments::{
    PaymentBinding, SignedPaymentBinding, SignedSparkPaymentBinding, SparkPaymentBinding,
};
use satbraid_protocol::encoding::{decode, encode, Value};
use satbraid_protocol::{AgentId, ContentDigest, ContractId, MilestoneId, Msat};
use satbraid_risk::{PaymentApproval, SignedPaymentApproval, Timestamp};
use sha2::{Digest, Sha256};
use thiserror::Error;

const HEADER: &[u8] = b"SATBRAID-PAYJ\0\x01";
const DIGEST_LEN: usize = 32;
const MAX_RECORD_BYTES: usize = 1 << 20;

/// Why a persistent kernel could not safely open, replay or synchronize its journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PersistenceError {
    /// The journal is already owned by another live kernel process.
    #[error("payment journal already has a live writer")]
    Locked,
    /// Filesystem I/O or durable synchronization failed.
    #[error("payment journal I/O failed")]
    Io,
    /// Header, frame, digest, canonical payload or typed fields are invalid.
    #[error("payment journal is corrupt or unsupported")]
    Corrupt,
    /// A previous append failed; this instance refuses further journal changes.
    #[error("payment journal is poisoned after a failed append")]
    Poisoned,
    /// The independently durable rollback anchor could not be read or advanced.
    #[error("payment journal rollback anchor is unavailable")]
    AnchorUnavailable,
    /// The rollback anchor and local journal do not name the same exact checkpoint.
    #[error("payment journal rollback anchor does not match local continuity")]
    AnchorMismatch,
    /// Atomic anchor advancement found a different current checkpoint.
    #[error("payment journal rollback anchor compare-and-advance conflicted")]
    AnchorConflict,
}

/// Exact public commitment to one synchronized journal prefix.
///
/// This contains no journal payload, invoice, preimage, key or credential. An anchor
/// implementation must persist it outside the journal's rollback domain and scope its storage
/// exclusively to that journal. A checkpoint stored beside the journal on the same rollbackable
/// filesystem does not provide the guarantee this interface is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JournalCheckpoint {
    record_count: u64,
    chain_digest: [u8; DIGEST_LEN],
}

impl JournalCheckpoint {
    /// Constructs a checkpoint read from an external anchor implementation.
    #[must_use]
    pub const fn from_parts(record_count: u64, chain_digest: [u8; DIGEST_LEN]) -> Self {
        Self {
            record_count,
            chain_digest,
        }
    }

    /// Number of complete journal records committed by this checkpoint.
    #[must_use]
    pub const fn record_count(self) -> u64 {
        self.record_count
    }

    /// Hash-chain digest of the last committed record, or all zeroes for an empty journal.
    #[must_use]
    pub const fn chain_digest(self) -> [u8; DIGEST_LEN] {
        self.chain_digest
    }
}

/// Failure reported by an independently durable rollback anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AnchorError {
    /// The anchor cannot currently prove its state.
    #[error("rollback anchor unavailable")]
    Unavailable,
    /// The exact expected checkpoint was not current, so no update occurred.
    #[error("rollback anchor compare-and-advance conflict")]
    Conflict,
}

/// Independently durable monotone storage for a journal checkpoint.
///
/// Implementations are an explicit trust assumption. `compare_and_advance` must be atomic: it may
/// store `next` only if its current value is exactly `expected`, including `None`, and must return
/// [`AnchorError::Conflict`] without changing state otherwise. The host must give one logical
/// anchor slot exclusively to one journal.
pub trait RollbackAnchor: Send {
    /// Loads the exact current checkpoint, or `None` only for a never-initialized anchor slot.
    fn load(&mut self) -> Result<Option<JournalCheckpoint>, AnchorError>;

    /// Atomically replaces the exact expected checkpoint with its synchronized successor.
    fn compare_and_advance(
        &mut self,
        expected: Option<JournalCheckpoint>,
        next: JournalCheckpoint,
    ) -> Result<(), AnchorError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JournalRecord {
    BudgetConfigured(satbraid_risk::budget_command::BudgetConfig),
    BudgetCommand {
        signed: satbraid_risk::budget_command::SignedBudgetCommand,
        applied_at: Timestamp,
    },
    ContractEvent(SignedContractEvent),
    PaymentAdmitted {
        signed: SignedPaymentBinding,
        reserved_amount: Msat,
        admitted_at: Timestamp,
    },
    PaymentAdmittedWithApproval {
        signed: SignedPaymentBinding,
        reserved_amount: Msat,
        admitted_at: Timestamp,
        approval: Box<SignedPaymentApproval>,
    },
    PaymentSucceeded {
        contract: ContractId,
        milestone: MilestoneId,
        payment_hash: [u8; 32],
        total_debit: Msat,
    },
    /// Fee-inclusive Spark payment admission, reserved before rail dispatch. Field-for-field
    /// parallel to `PaymentAdmitted`, but over a `SignedSparkPaymentBinding` rather than a BOLT11
    /// `SignedPaymentBinding` (ADR-0038). Spark admission has no human-approval flow yet, so there
    /// is deliberately no `SparkPaymentAdmittedWithApproval` counterpart to
    /// `PaymentAdmittedWithApproval` — adding one ahead of that design existing would invent policy
    /// this crate does not own. `PaymentSucceeded` above is reused unchanged for a settled Spark
    /// attempt: its fields (contract, milestone, payment_hash, total_debit) carry no BOLT11-specific
    /// meaning and `Kernel::replay_journal` already dispatches on which `AttemptRecord` variant the
    /// admission produced, not on which journal record type followed it.
    SparkPaymentAdmitted {
        signed: SignedSparkPaymentBinding,
        reserved_amount: Msat,
        admitted_at: Timestamp,
    },
}

struct JournalState {
    file: File,
    last_digest: [u8; DIGEST_LEN],
    record_count: u64,
    anchor: Option<Box<dyn RollbackAnchor>>,
    poisoned: bool,
}

/// Lifetime-held single-writer journal handle.
pub(crate) struct PaymentJournal {
    state: Mutex<JournalState>,
}

impl PaymentJournal {
    pub(crate) fn ensure_writable(&self) -> Result<(), PersistenceError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.poisoned {
            Err(PersistenceError::Poisoned)
        } else {
            Ok(())
        }
    }

    pub(crate) fn open(path: &Path) -> Result<(Self, Vec<JournalRecord>), PersistenceError> {
        Self::open_inner(path, None)
    }

    pub(crate) fn open_anchored(
        path: &Path,
        anchor: Box<dyn RollbackAnchor>,
    ) -> Result<(Self, Vec<JournalRecord>), PersistenceError> {
        Self::open_inner(path, Some(anchor))
    }

    fn open_inner(
        path: &Path,
        mut anchor: Option<Box<dyn RollbackAnchor>>,
    ) -> Result<(Self, Vec<JournalRecord>), PersistenceError> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|_| PersistenceError::Io)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .map_err(|_| PersistenceError::Io)?;
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => {}
            // Platforms report contention with different OS error kinds. Unsupported locking
            // must also refuse startup; proceeding without exclusivity is unsafe.
            Err(_) => return Err(PersistenceError::Locked),
        }

        let len = file.metadata().map_err(|_| PersistenceError::Io)?.len();
        if len == 0 {
            file.write_all(HEADER).map_err(|_| PersistenceError::Io)?;
            file.flush().map_err(|_| PersistenceError::Io)?;
            file.sync_data().map_err(|_| PersistenceError::Io)?;
        } else {
            let mut header = vec![0; HEADER.len()];
            file.read_exact(&mut header)
                .map_err(|_| PersistenceError::Corrupt)?;
            if header != HEADER {
                return Err(PersistenceError::Corrupt);
            }
        }

        file.seek(SeekFrom::Start(HEADER.len() as u64))
            .map_err(|_| PersistenceError::Io)?;
        let mut records = Vec::new();
        let mut previous = [0; DIGEST_LEN];
        let mut record_count = 0u64;
        loop {
            let frame_start = file.stream_position().map_err(|_| PersistenceError::Io)?;
            let file_remaining = file
                .metadata()
                .map_err(|_| PersistenceError::Io)?
                .len()
                .saturating_sub(frame_start);
            if file_remaining == 0 {
                break;
            }
            let mut length_bytes = [0; 4];
            let first = file
                .read(&mut length_bytes)
                .map_err(|_| PersistenceError::Io)?;
            if first == 0 {
                break;
            }
            if first < length_bytes.len() {
                truncate_tail(&mut file, frame_start)?;
                break;
            }
            let length = u32::from_be_bytes(length_bytes) as usize;
            let total_frame_bytes = match length.checked_add(4 + DIGEST_LEN) {
                Some(total) => total as u64,
                None => {
                    truncate_tail(&mut file, frame_start)?;
                    break;
                }
            };
            if file_remaining < total_frame_bytes {
                truncate_tail(&mut file, frame_start)?;
                break;
            }
            if length == 0 || length > MAX_RECORD_BYTES {
                return Err(PersistenceError::Corrupt);
            }
            let mut payload = vec![0; length];
            if !read_exact_tail(&mut file, &mut payload)? {
                truncate_tail(&mut file, frame_start)?;
                break;
            }
            let mut stored_digest = [0; DIGEST_LEN];
            if !read_exact_tail(&mut file, &mut stored_digest)? {
                truncate_tail(&mut file, frame_start)?;
                break;
            }
            let digest = chained_digest(previous, &payload);
            if digest != stored_digest {
                return Err(PersistenceError::Corrupt);
            }
            records.push(JournalRecord::decode(&payload)?);
            previous = digest;
            record_count = record_count
                .checked_add(1)
                .ok_or(PersistenceError::Corrupt)?;
        }
        file.seek(SeekFrom::End(0))
            .map_err(|_| PersistenceError::Io)?;
        let checkpoint = JournalCheckpoint::from_parts(record_count, previous);
        if let Some(external) = anchor.as_mut() {
            match external.load().map_err(map_anchor_error)? {
                Some(anchored) if anchored == checkpoint => {}
                Some(_) => return Err(PersistenceError::AnchorMismatch),
                None if record_count == 0 => external
                    .compare_and_advance(None, checkpoint)
                    .map_err(map_anchor_error)?,
                None => return Err(PersistenceError::AnchorMismatch),
            }
        }
        Ok((
            Self {
                state: Mutex::new(JournalState {
                    file,
                    last_digest: previous,
                    record_count,
                    anchor,
                    poisoned: false,
                }),
            },
            records,
        ))
    }

    pub(crate) fn append(&self, record: &JournalRecord) -> Result<(), PersistenceError> {
        let payload = record.encode()?;
        let length = u32::try_from(payload.len()).map_err(|_| PersistenceError::Corrupt)?;
        if payload.is_empty() || payload.len() > MAX_RECORD_BYTES {
            return Err(PersistenceError::Corrupt);
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.poisoned {
            return Err(PersistenceError::Poisoned);
        }
        let previous_checkpoint =
            JournalCheckpoint::from_parts(state.record_count, state.last_digest);
        let next_record_count = state
            .record_count
            .checked_add(1)
            .ok_or(PersistenceError::Corrupt)?;
        let digest = chained_digest(state.last_digest, &payload);
        let result = (|| -> io::Result<()> {
            state.file.write_all(&length.to_be_bytes())?;
            state.file.write_all(&payload)?;
            state.file.write_all(&digest)?;
            state.file.flush()?;
            state.file.sync_data()
        })();
        if result.is_err() {
            state.poisoned = true;
            return Err(PersistenceError::Io);
        }
        state.last_digest = digest;
        state.record_count = next_record_count;
        let next_checkpoint = JournalCheckpoint::from_parts(next_record_count, digest);
        if let Some(anchor) = state.anchor.as_mut() {
            if let Err(error) =
                anchor.compare_and_advance(Some(previous_checkpoint), next_checkpoint)
            {
                state.poisoned = true;
                return Err(map_anchor_error(error));
            }
        }
        Ok(())
    }
}

fn map_anchor_error(error: AnchorError) -> PersistenceError {
    match error {
        AnchorError::Unavailable => PersistenceError::AnchorUnavailable,
        AnchorError::Conflict => PersistenceError::AnchorConflict,
    }
}

fn read_exact_tail(file: &mut File, bytes: &mut [u8]) -> Result<bool, PersistenceError> {
    match file.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(_) => Err(PersistenceError::Io),
    }
}

fn truncate_tail(file: &mut File, start: u64) -> Result<(), PersistenceError> {
    file.set_len(start).map_err(|_| PersistenceError::Io)?;
    file.seek(SeekFrom::End(0))
        .map_err(|_| PersistenceError::Io)?;
    file.sync_data().map_err(|_| PersistenceError::Io)
}

fn chained_digest(previous: [u8; DIGEST_LEN], payload: &[u8]) -> [u8; DIGEST_LEN] {
    let mut hash = Sha256::new();
    hash.update(previous);
    hash.update(payload);
    hash.finalize().into()
}

impl JournalRecord {
    fn encode(&self) -> Result<Vec<u8>, PersistenceError> {
        let value = match self {
            Self::BudgetConfigured(config) => Value::Map(vec![
                (Value::Uint(0), Value::Uint(5)),
                (
                    Value::Uint(1),
                    Value::Bytes(
                        config
                            .canonical_bytes()
                            .map_err(|_| PersistenceError::Corrupt)?,
                    ),
                ),
            ]),
            Self::BudgetCommand { signed, applied_at } => Value::Map(vec![
                (Value::Uint(0), Value::Uint(6)),
                (
                    Value::Uint(1),
                    Value::Bytes(
                        signed
                            .command
                            .canonical_bytes()
                            .map_err(|_| PersistenceError::Corrupt)?,
                    ),
                ),
                (Value::Uint(2), Value::Bytes(signed.signature.to_vec())),
                (Value::Uint(3), Value::Uint(applied_at.to_u64())),
            ]),
            Self::ContractEvent(signed) => Value::Map(vec![
                (Value::Uint(0), Value::Uint(0)),
                (
                    Value::Uint(1),
                    Value::Bytes(
                        encode(&event_body_to_value(signed.event()))
                            .map_err(|_| PersistenceError::Corrupt)?,
                    ),
                ),
                (Value::Uint(2), Value::Bytes(signed.signature().to_vec())),
            ]),
            Self::PaymentAdmitted {
                signed,
                reserved_amount,
                admitted_at,
            } => Value::Map(vec![
                (Value::Uint(0), Value::Uint(1)),
                (
                    Value::Uint(1),
                    Value::Bytes(
                        signed
                            .binding()
                            .canonical_bytes()
                            .map_err(|_| PersistenceError::Corrupt)?,
                    ),
                ),
                (Value::Uint(2), Value::Bytes(signed.signature().to_vec())),
                (Value::Uint(3), Value::Uint(reserved_amount.to_u64())),
                (Value::Uint(4), Value::Uint(admitted_at.to_u64())),
            ]),
            Self::PaymentSucceeded {
                contract,
                milestone,
                payment_hash,
                total_debit,
            } => Value::Map(vec![
                (Value::Uint(0), Value::Uint(2)),
                (Value::Uint(1), Value::Bytes(contract.as_bytes().to_vec())),
                (Value::Uint(2), Value::Uint(u64::from(milestone.to_u32()))),
                (Value::Uint(3), Value::Bytes(payment_hash.to_vec())),
                (Value::Uint(4), Value::Uint(total_debit.to_u64())),
            ]),
            Self::PaymentAdmittedWithApproval {
                signed,
                reserved_amount,
                admitted_at,
                approval,
            } => Value::Map(vec![
                (Value::Uint(0), Value::Uint(3)),
                (
                    Value::Uint(1),
                    Value::Bytes(
                        signed
                            .binding()
                            .canonical_bytes()
                            .map_err(|_| PersistenceError::Corrupt)?,
                    ),
                ),
                (Value::Uint(2), Value::Bytes(signed.signature().to_vec())),
                (Value::Uint(3), Value::Uint(reserved_amount.to_u64())),
                (Value::Uint(4), Value::Uint(admitted_at.to_u64())),
                (
                    Value::Uint(5),
                    Value::Bytes(
                        approval
                            .approval()
                            .canonical_bytes()
                            .map_err(|_| PersistenceError::Corrupt)?,
                    ),
                ),
                (Value::Uint(6), Value::Bytes(approval.signature().to_vec())),
            ]),
            Self::SparkPaymentAdmitted {
                signed,
                reserved_amount,
                admitted_at,
            } => Value::Map(vec![
                (Value::Uint(0), Value::Uint(4)),
                (
                    Value::Uint(1),
                    Value::Bytes(
                        signed
                            .binding()
                            .canonical_bytes()
                            .map_err(|_| PersistenceError::Corrupt)?,
                    ),
                ),
                (Value::Uint(2), Value::Bytes(signed.signature().to_vec())),
                (Value::Uint(3), Value::Uint(reserved_amount.to_u64())),
                (Value::Uint(4), Value::Uint(admitted_at.to_u64())),
            ]),
        };
        encode(&value).map_err(|_| PersistenceError::Corrupt)
    }

    fn decode(payload: &[u8]) -> Result<Self, PersistenceError> {
        let value = decode(payload).map_err(|_| PersistenceError::Corrupt)?;
        let fields = fields(&value)?;
        let kind = uint(field(&fields, 0)?)?;
        match kind {
            5 if fields.len() == 2 => Ok(Self::BudgetConfigured(
                satbraid_risk::budget_command::BudgetConfig::from_canonical_bytes(bytes(field(
                    &fields, 1,
                )?)?)
                .map_err(|_| PersistenceError::Corrupt)?,
            )),
            6 if fields.len() == 4 => Ok(Self::BudgetCommand {
                signed: satbraid_risk::budget_command::SignedBudgetCommand {
                    command: satbraid_risk::budget_command::BudgetCommand::from_canonical_bytes(
                        bytes(field(&fields, 1)?)?,
                    )
                    .map_err(|_| PersistenceError::Corrupt)?,
                    signature: fixed::<64>(field(&fields, 2)?)?,
                },
                applied_at: Timestamp::from_u64(uint(field(&fields, 3)?)?),
            }),
            0 if fields.len() == 3 => {
                let event_bytes = bytes(field(&fields, 1)?)?;
                let event_value = decode(event_bytes).map_err(|_| PersistenceError::Corrupt)?;
                let event =
                    event_from_value(&event_value).map_err(|_| PersistenceError::Corrupt)?;
                let signature = fixed::<64>(field(&fields, 2)?)?;
                Ok(Self::ContractEvent(SignedContractEvent::new(
                    event, signature,
                )))
            }
            1 if fields.len() == 5 => {
                let binding_value =
                    decode(bytes(field(&fields, 1)?)?).map_err(|_| PersistenceError::Corrupt)?;
                let binding = payment_binding(&binding_value)?;
                let signature = fixed::<64>(field(&fields, 2)?)?;
                Ok(Self::PaymentAdmitted {
                    signed: SignedPaymentBinding::new(binding, signature),
                    reserved_amount: Msat::from_u64(uint(field(&fields, 3)?)?),
                    admitted_at: Timestamp::from_u64(uint(field(&fields, 4)?)?),
                })
            }
            2 if fields.len() == 5 => Ok(Self::PaymentSucceeded {
                contract: ContractId::from_bytes(fixed::<32>(field(&fields, 1)?)?),
                milestone: MilestoneId::from_u32(
                    u32::try_from(uint(field(&fields, 2)?)?)
                        .map_err(|_| PersistenceError::Corrupt)?,
                ),
                payment_hash: fixed::<32>(field(&fields, 3)?)?,
                total_debit: Msat::from_u64(uint(field(&fields, 4)?)?),
            }),
            3 if fields.len() == 7 => {
                let binding_value =
                    decode(bytes(field(&fields, 1)?)?).map_err(|_| PersistenceError::Corrupt)?;
                let binding = payment_binding(&binding_value)?;
                let approval = PaymentApproval::from_canonical_bytes(bytes(field(&fields, 5)?)?)
                    .map_err(|_| PersistenceError::Corrupt)?;
                Ok(Self::PaymentAdmittedWithApproval {
                    signed: SignedPaymentBinding::new(binding, fixed::<64>(field(&fields, 2)?)?),
                    reserved_amount: Msat::from_u64(uint(field(&fields, 3)?)?),
                    admitted_at: Timestamp::from_u64(uint(field(&fields, 4)?)?),
                    approval: Box::new(SignedPaymentApproval::new(
                        approval,
                        fixed::<64>(field(&fields, 6)?)?,
                    )),
                })
            }
            4 if fields.len() == 5 => {
                let binding_value =
                    decode(bytes(field(&fields, 1)?)?).map_err(|_| PersistenceError::Corrupt)?;
                let binding = spark_payment_binding(&binding_value)?;
                let signature = fixed::<64>(field(&fields, 2)?)?;
                Ok(Self::SparkPaymentAdmitted {
                    signed: SignedSparkPaymentBinding::new(binding, signature),
                    reserved_amount: Msat::from_u64(uint(field(&fields, 3)?)?),
                    admitted_at: Timestamp::from_u64(uint(field(&fields, 4)?)?),
                })
            }
            _ => Err(PersistenceError::Corrupt),
        }
    }
}

fn fields(value: &Value) -> Result<Vec<&Value>, PersistenceError> {
    let Value::Map(entries) = value else {
        return Err(PersistenceError::Corrupt);
    };
    let mut result = Vec::with_capacity(entries.len());
    for (index, (key, value)) in entries.iter().enumerate() {
        if key != &Value::Uint(index as u64) {
            return Err(PersistenceError::Corrupt);
        }
        result.push(value);
    }
    Ok(result)
}

fn field<'a>(fields: &'a [&Value], index: usize) -> Result<&'a Value, PersistenceError> {
    fields.get(index).copied().ok_or(PersistenceError::Corrupt)
}

fn uint(value: &Value) -> Result<u64, PersistenceError> {
    match value {
        Value::Uint(value) => Ok(*value),
        _ => Err(PersistenceError::Corrupt),
    }
}

fn bytes(value: &Value) -> Result<&[u8], PersistenceError> {
    match value {
        Value::Bytes(value) => Ok(value),
        _ => Err(PersistenceError::Corrupt),
    }
}

fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], PersistenceError> {
    bytes(value)?
        .try_into()
        .map_err(|_| PersistenceError::Corrupt)
}

fn payment_binding(value: &Value) -> Result<PaymentBinding, PersistenceError> {
    let fields = fields(value)?;
    if fields.len() != 8 {
        return Err(PersistenceError::Corrupt);
    }
    Ok(PaymentBinding {
        contract: ContractId::from_bytes(fixed::<32>(field(&fields, 0)?)?),
        contract_digest: ContentDigest::from_bytes(fixed::<32>(field(&fields, 1)?)?),
        milestone: MilestoneId::from_u32(
            u32::try_from(uint(field(&fields, 2)?)?).map_err(|_| PersistenceError::Corrupt)?,
        ),
        seller: AgentId::from_bytes(fixed::<32>(field(&fields, 3)?)?),
        amount: Msat::from_u64(uint(field(&fields, 4)?)?),
        invoice_digest: ContentDigest::from_bytes(fixed::<32>(field(&fields, 5)?)?),
        payment_hash: fixed::<32>(field(&fields, 6)?)?,
        expires_at: uint(field(&fields, 7)?)?,
    })
}

/// Field-for-field parallel to [`payment_binding`], over [`SparkPaymentBinding`]'s
/// `canonical_bytes` layout (ADR-0038): identical field count and types, only field 5's meaning
/// differs (a Spark destination digest rather than an invoice digest) and field 6 is a raw HTLC
/// payment hash rather than an invoice's own payment hash field — both are bare `[u8; 32]` on the
/// wire either way, so no decoder change is needed beyond the target type.
fn spark_payment_binding(value: &Value) -> Result<SparkPaymentBinding, PersistenceError> {
    let fields = fields(value)?;
    if fields.len() != 8 {
        return Err(PersistenceError::Corrupt);
    }
    Ok(SparkPaymentBinding {
        contract: ContractId::from_bytes(fixed::<32>(field(&fields, 0)?)?),
        contract_digest: ContentDigest::from_bytes(fixed::<32>(field(&fields, 1)?)?),
        milestone: MilestoneId::from_u32(
            u32::try_from(uint(field(&fields, 2)?)?).map_err(|_| PersistenceError::Corrupt)?,
        ),
        seller: AgentId::from_bytes(fixed::<32>(field(&fields, 3)?)?),
        amount: Msat::from_u64(uint(field(&fields, 4)?)?),
        destination_digest: ContentDigest::from_bytes(fixed::<32>(field(&fields, 5)?)?),
        payment_hash: fixed::<32>(field(&fields, 6)?)?,
        expires_at: uint(field(&fields, 7)?)?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

    fn path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "satbraid-payment-journal-{}-{}",
            std::process::id(),
            NEXT_PATH.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn admission() -> JournalRecord {
        JournalRecord::PaymentAdmitted {
            signed: SignedPaymentBinding::new(
                PaymentBinding {
                    contract: ContractId::from_bytes([1; 32]),
                    contract_digest: ContentDigest::from_bytes([2; 32]),
                    milestone: MilestoneId::from_u32(3),
                    seller: AgentId::from_bytes([4; 32]),
                    amount: Msat::from_u64(5),
                    invoice_digest: ContentDigest::from_bytes([6; 32]),
                    payment_hash: [7; 32],
                    expires_at: 8,
                },
                [9; 64],
            ),
            reserved_amount: Msat::from_u64(10),
            admitted_at: Timestamp::from_u64(11),
        }
    }

    fn spark_admission() -> JournalRecord {
        JournalRecord::SparkPaymentAdmitted {
            signed: SignedSparkPaymentBinding::new(
                SparkPaymentBinding {
                    contract: ContractId::from_bytes([21; 32]),
                    contract_digest: ContentDigest::from_bytes([22; 32]),
                    milestone: MilestoneId::from_u32(23),
                    seller: AgentId::from_bytes([24; 32]),
                    amount: Msat::from_u64(25),
                    destination_digest: ContentDigest::from_bytes([26; 32]),
                    payment_hash: [27; 32],
                    expires_at: 28,
                },
                [29; 64],
            ),
            reserved_amount: Msat::from_u64(30),
            admitted_at: Timestamp::from_u64(31),
        }
    }

    #[test]
    fn spark_admission_records_round_trip() {
        let path = path();
        let (journal, records) = PaymentJournal::open(&path).unwrap();
        assert!(records.is_empty());
        journal.append(&spark_admission()).unwrap();
        // A mixed sequence of both journal record shapes must decode back exactly, in order,
        // proving the new variant coexists with the existing BOLT11-shaped ones rather than
        // colliding on the shared `kind` discriminant.
        journal.append(&admission()).unwrap();
        drop(journal);

        let (journal, records) = PaymentJournal::open(&path).unwrap();
        assert_eq!(records, vec![spark_admission(), admission()]);
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[derive(Default)]
    struct AnchorState {
        checkpoint: Option<JournalCheckpoint>,
        load_error: bool,
        advance_error: Option<AnchorError>,
    }

    struct TestAnchor {
        state: Arc<Mutex<AnchorState>>,
    }

    impl RollbackAnchor for TestAnchor {
        fn load(&mut self) -> Result<Option<JournalCheckpoint>, AnchorError> {
            let state = self.state.lock().unwrap();
            if state.load_error {
                Err(AnchorError::Unavailable)
            } else {
                Ok(state.checkpoint)
            }
        }

        fn compare_and_advance(
            &mut self,
            expected: Option<JournalCheckpoint>,
            next: JournalCheckpoint,
        ) -> Result<(), AnchorError> {
            let mut state = self.state.lock().unwrap();
            if let Some(error) = state.advance_error {
                return Err(error);
            }
            if state.checkpoint != expected {
                return Err(AnchorError::Conflict);
            }
            state.checkpoint = Some(next);
            Ok(())
        }
    }

    fn anchor(state: &Arc<Mutex<AnchorState>>) -> Box<dyn RollbackAnchor> {
        Box::new(TestAnchor {
            state: Arc::clone(state),
        })
    }

    #[test]
    fn records_round_trip_and_second_writer_is_refused() {
        let path = path();
        let (journal, records) = PaymentJournal::open(&path).unwrap();
        assert!(records.is_empty());
        journal.append(&admission()).unwrap();
        assert!(matches!(
            PaymentJournal::open(&path),
            Err(PersistenceError::Locked)
        ));
        drop(journal);

        let (journal, records) = PaymentJournal::open(&path).unwrap();
        assert_eq!(records, vec![admission()]);
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn only_an_incomplete_final_frame_is_truncated() {
        let path = path();
        let (journal, _) = PaymentJournal::open(&path).unwrap();
        journal.append(&admission()).unwrap();
        drop(journal);
        let complete_len = std::fs::metadata(&path).unwrap().len();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&20u32.to_be_bytes()).unwrap();
        file.write_all(&[1, 2, 3]).unwrap();
        file.sync_data().unwrap();
        drop(file);

        let (journal, records) = PaymentJournal::open(&path).unwrap();
        assert_eq!(records, vec![admission()]);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), complete_len);
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_complete_digest_mismatch_fails_closed() {
        let path = path();
        let (journal, _) = PaymentJournal::open(&path).unwrap();
        journal.append(&admission()).unwrap();
        drop(journal);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.seek(SeekFrom::End(-1)).unwrap();
        file.write_all(&[0xff]).unwrap();
        file.sync_data().unwrap();
        drop(file);

        assert!(matches!(
            PaymentJournal::open(&path),
            Err(PersistenceError::Corrupt)
        ));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn anchored_journal_initializes_advances_and_restarts_at_exact_checkpoint() {
        let path = path();
        let state = Arc::new(Mutex::new(AnchorState::default()));
        let (journal, records) = PaymentJournal::open_anchored(&path, anchor(&state)).unwrap();
        assert!(records.is_empty());
        assert_eq!(
            state.lock().unwrap().checkpoint,
            Some(JournalCheckpoint::from_parts(0, [0; DIGEST_LEN]))
        );
        journal.append(&admission()).unwrap();
        let committed = state.lock().unwrap().checkpoint.unwrap();
        assert_eq!(committed.record_count(), 1);
        assert_ne!(committed.chain_digest(), [0; DIGEST_LEN]);
        drop(journal);

        let (journal, records) = PaymentJournal::open_anchored(&path, anchor(&state)).unwrap();
        assert_eq!(records, vec![admission()]);
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn old_valid_prefix_and_divergent_or_ahead_anchor_all_fail_closed() {
        let path = path();
        let state = Arc::new(Mutex::new(AnchorState::default()));
        let (journal, _) = PaymentJournal::open_anchored(&path, anchor(&state)).unwrap();
        journal.append(&admission()).unwrap();
        drop(journal);
        let old_prefix = std::fs::read(&path).unwrap();

        let (journal, _) = PaymentJournal::open_anchored(&path, anchor(&state)).unwrap();
        journal.append(&admission()).unwrap();
        drop(journal);
        let newest = std::fs::read(&path).unwrap();
        std::fs::write(&path, old_prefix).unwrap();
        assert!(matches!(
            PaymentJournal::open_anchored(&path, anchor(&state)),
            Err(PersistenceError::AnchorMismatch)
        ));

        std::fs::write(&path, newest).unwrap();
        let actual_count = state.lock().unwrap().checkpoint.unwrap().record_count();
        state.lock().unwrap().checkpoint =
            Some(JournalCheckpoint::from_parts(actual_count, [99; 32]));
        assert!(matches!(
            PaymentJournal::open_anchored(&path, anchor(&state)),
            Err(PersistenceError::AnchorMismatch)
        ));
        state.lock().unwrap().checkpoint = Some(JournalCheckpoint::from_parts(
            actual_count.saturating_add(1),
            [88; 32],
        ));
        assert!(matches!(
            PaymentJournal::open_anchored(&path, anchor(&state)),
            Err(PersistenceError::AnchorMismatch)
        ));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unavailable_load_and_concurrent_initialization_conflict_are_typed_refusals() {
        let unavailable_path = path();
        let unavailable = Arc::new(Mutex::new(AnchorState {
            load_error: true,
            ..AnchorState::default()
        }));
        assert!(matches!(
            PaymentJournal::open_anchored(&unavailable_path, anchor(&unavailable)),
            Err(PersistenceError::AnchorUnavailable)
        ));
        std::fs::remove_file(unavailable_path).unwrap();

        let conflict_path = path();
        let conflict = Arc::new(Mutex::new(AnchorState {
            advance_error: Some(AnchorError::Conflict),
            ..AnchorState::default()
        }));
        assert!(matches!(
            PaymentJournal::open_anchored(&conflict_path, anchor(&conflict)),
            Err(PersistenceError::AnchorConflict)
        ));
        std::fs::remove_file(conflict_path).unwrap();
    }

    #[test]
    fn failed_advancement_poisons_instance_and_journal_ahead_refuses_restart() {
        let path = path();
        let state = Arc::new(Mutex::new(AnchorState::default()));
        let (journal, _) = PaymentJournal::open_anchored(&path, anchor(&state)).unwrap();
        state.lock().unwrap().advance_error = Some(AnchorError::Unavailable);
        assert_eq!(
            journal.append(&admission()),
            Err(PersistenceError::AnchorUnavailable)
        );
        assert_eq!(
            journal.append(&admission()),
            Err(PersistenceError::Poisoned)
        );
        drop(journal);
        state.lock().unwrap().advance_error = None;
        assert!(matches!(
            PaymentJournal::open_anchored(&path, anchor(&state)),
            Err(PersistenceError::AnchorMismatch)
        ));
        std::fs::remove_file(path).unwrap();
    }

    use proptest::prelude::*;

    proptest! {
        /// JournalCheckpoint constructor and getter invariant: from_parts preserves count and digest.
        #[test]
        fn checkpoint_from_parts_preserves_count_and_digest(
            count in 0u64..u64::MAX,
            digest in prop::array::uniform32(any::<u8>()),
        ) {
            let cp = JournalCheckpoint::from_parts(count, digest);
            prop_assert_eq!(cp.record_count(), count);
            prop_assert_eq!(cp.chain_digest(), digest);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        /// Model property test for anchored journal multi-step append and rollback detection.
        /// Randomized appends advance record count and chain digest in exact synchronization.
        /// Any rollback of the file on disk or anchor state to an earlier step M < N fails closed with AnchorMismatch.
        #[test]
        fn anchored_journal_sequence_advances_and_refuses_rollback(
            step_count in 1u64..20u64,
            tamper_byte in any::<u8>(),
        ) {
            let p = path();
            let state = Arc::new(Mutex::new(AnchorState::default()));
            let (journal, records) = PaymentJournal::open_anchored(&p, anchor(&state)).unwrap();
            prop_assert!(records.is_empty());

            let mut prefix_lengths = Vec::new();

            for step in 1..=step_count {
                let rec = JournalRecord::PaymentSucceeded {
                    contract: ContractId::from_bytes([step as u8; 32]),
                    milestone: MilestoneId::from_u32(step as u32),
                    payment_hash: [step as u8; 32],
                    total_debit: Msat::from_u64(step.saturating_mul(10)),
                };
                journal.append(&rec).unwrap();
                let current_cp = state.lock().unwrap().checkpoint.unwrap();
                prop_assert_eq!(current_cp.record_count(), step);

                let len = std::fs::metadata(&p).unwrap().len();
                prefix_lengths.push(len);
            }
            drop(journal);

            // Reopen against matching anchor state succeeds
            let (reopened, recs) = PaymentJournal::open_anchored(&p, anchor(&state)).unwrap();
            prop_assert_eq!(recs.len() as u64, step_count);
            drop(reopened);

            // Rollback test 1: truncate file to an earlier prefix, keep anchor at full step_count -> AnchorMismatch
            if step_count > 1 {
                let full_file = std::fs::read(&p).unwrap();
                let earlier_len = prefix_lengths[0];
                let file = OpenOptions::new().write(true).open(&p).unwrap();
                file.set_len(earlier_len).unwrap();
                drop(file);

                prop_assert!(matches!(
                    PaymentJournal::open_anchored(&p, anchor(&state)),
                    Err(PersistenceError::AnchorMismatch)
                ));

                // Restore full file
                std::fs::write(&p, full_file).unwrap();
            }

            // Rollback test 2: rewind anchor to earlier count -> AnchorMismatch
            if step_count > 1 {
                let real_cp = state.lock().unwrap().checkpoint.unwrap();
                state.lock().unwrap().checkpoint = Some(JournalCheckpoint::from_parts(1, [0; 32]));
                prop_assert!(matches!(
                    PaymentJournal::open_anchored(&p, anchor(&state)),
                    Err(PersistenceError::AnchorMismatch)
                ));
                state.lock().unwrap().checkpoint = Some(real_cp);
            }

            // Tamper test: corrupt anchor chain digest -> AnchorMismatch
            let real_cp = state.lock().unwrap().checkpoint.unwrap();
            let mut tampered_digest = real_cp.chain_digest();
            tampered_digest[0] ^= tamper_byte.max(1);
            state.lock().unwrap().checkpoint = Some(JournalCheckpoint::from_parts(step_count, tampered_digest));
            prop_assert!(matches!(
                PaymentJournal::open_anchored(&p, anchor(&state)),
                Err(PersistenceError::AnchorMismatch)
            ));
            state.lock().unwrap().checkpoint = Some(real_cp);

            std::fs::remove_file(p).unwrap();
        }
    }
}
