//! Append-only, checksummed, single-writer persistent journal (ADR-0022).
//!
//! Synchronizes authenticated contract transitions, exact payment admissions and
//! successful settlement before external effects or adapter execution.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use fs2::FileExt;
use satbraid_contracts::encoding::{event_body_to_value, event_from_value};
use satbraid_contracts::SignedContractEvent;
use satbraid_payments::{PaymentBinding, SignedPaymentBinding};
use satbraid_protocol::encoding::{decode, encode, DomainDecodeError, EncodeError, Value};
use satbraid_protocol::{AgentId, ContentDigest, ContractId, MilestoneId, Msat};
use satbraid_risk::Timestamp;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Fixed magic header bytes identifying a SatBraid core journal file.
pub const JOURNAL_MAGIC: &[u8; 16] = b"SATBRAID_JOURNAL";
/// Supported journal format version.
pub const JOURNAL_VERSION: u32 = 1;
/// Header size: 16 bytes magic + 4 bytes version.
pub const HEADER_SIZE: usize = 20;
/// Frame header size: 4 bytes payload len + 4 bytes record kind + 32 bytes prev digest + 32 bytes frame digest.
pub const FRAME_HEADER_SIZE: usize = 72;
/// Maximum allowed payload size per record (1 MiB).
pub const MAX_RECORD_PAYLOAD_BYTES: usize = 1_048_576;

/// Typed refusal for journal creation, append or recovery operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum JournalError {
    /// Exclusive OS file lock could not be acquired (file locked by another process).
    #[error("concurrent owner: journal file is locked by another process")]
    ConcurrentOwner,
    /// Header magic string is invalid or file header is corrupted.
    #[error("invalid journal header magic or format")]
    HeaderInvalid,
    /// Journal version is unsupported by this build.
    #[error("unsupported journal version: {0}")]
    UnsupportedVersion(u32),
    /// Complete frame is corrupted, checksum mismatch, or payload violates bounds.
    #[error("corrupt journal frame: {0}")]
    CorruptFrame(&'static str),
    /// System file I/O error.
    #[error("journal I/O error: {0}")]
    Io(String),
    /// Canonical CBOR encoding failed.
    #[error("canonical encoding error: {0}")]
    Encoding(#[from] EncodeError),
    /// Canonical CBOR decoding failed.
    #[error("canonical decoding error: {0}")]
    Decoding(#[from] DomainDecodeError),
}

impl From<std::io::Error> for JournalError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// One authority-bearing economic record persisted in the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalRecord {
    /// Authenticated contract event transition.
    ContractEvent(SignedContractEvent),
    /// Fee-inclusive payment admission reserved before rail dispatch.
    PaymentAdmitted {
        /// Seller-signed payment binding.
        signed_binding: SignedPaymentBinding,
        /// Reserved total debit ceiling (amount + max fee).
        reserved_amount: Msat,
        /// Admission time in Unix seconds.
        admitted_at: Timestamp,
    },
    /// Settlement confirmed by a valid rail receipt.
    PaymentSucceeded {
        /// Contract identifier.
        contract: ContractId,
        /// Milestone identifier.
        milestone: MilestoneId,
        /// Payment hash.
        payment_hash: [u8; 32],
        /// Reported actual debit.
        reported_debit: Msat,
        /// Settlement time in Unix seconds.
        succeeded_at: Timestamp,
    },
}

/// Append-only, checksummed single-writer journal file handle.
pub struct Journal {
    file: File,
    last_digest: [u8; 32],
}

impl Journal {
    /// Opens or creates a journal at `path`, acquires an exclusive OS lock, and recovers records.
    ///
    /// # Errors
    /// Returns [`JournalError::ConcurrentOwner`] if another process holds the file lock.
    /// Returns [`JournalError::HeaderInvalid`] or [`JournalError::UnsupportedVersion`] for invalid headers.
    /// Returns [`JournalError::CorruptFrame`] if a complete frame contains checksum, length, or data errors.
    /// Truncates incomplete crash tails cleanly at the end of the file.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<(Self, Vec<JournalRecord>), JournalError> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;

        file.try_lock_exclusive()
            .map_err(|_| JournalError::ConcurrentOwner)?;

        let file_len = file.seek(SeekFrom::End(0))?;

        if file_len == 0 {
            file.seek(SeekFrom::Start(0))?;
            let mut header = Vec::with_capacity(HEADER_SIZE);
            header.extend_from_slice(JOURNAL_MAGIC);
            header.extend_from_slice(&JOURNAL_VERSION.to_le_bytes());
            file.write_all(&header)?;
            file.flush()?;
            file.sync_data()?;

            let initial_digest = compute_hash(&header);
            return Ok((
                Self {
                    file,
                    last_digest: initial_digest,
                },
                Vec::new(),
            ));
        }

        if file_len < HEADER_SIZE as u64 {
            // Incomplete header crash tail: truncate and reinitialize
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            let mut header = Vec::with_capacity(HEADER_SIZE);
            header.extend_from_slice(JOURNAL_MAGIC);
            header.extend_from_slice(&JOURNAL_VERSION.to_le_bytes());
            file.write_all(&header)?;
            file.flush()?;
            file.sync_data()?;

            let initial_digest = compute_hash(&header);
            return Ok((
                Self {
                    file,
                    last_digest: initial_digest,
                },
                Vec::new(),
            ));
        }

        file.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; HEADER_SIZE];
        file.read_exact(&mut header)?;

        if &header[..16] != JOURNAL_MAGIC {
            return Err(JournalError::HeaderInvalid);
        }

        let version = u32::from_le_bytes(
            header[16..20]
                .try_into()
                .map_err(|_| JournalError::HeaderInvalid)?,
        );
        if version != JOURNAL_VERSION {
            return Err(JournalError::UnsupportedVersion(version));
        }

        let mut last_digest = compute_hash(&header);
        let mut records = Vec::new();
        let mut current_offset = HEADER_SIZE as u64;

        loop {
            if current_offset == file_len {
                break;
            }

            let remaining = file_len.saturating_sub(current_offset);
            if remaining < FRAME_HEADER_SIZE as u64 {
                // Incomplete frame header crash tail: truncate to current_offset
                file.set_len(current_offset)?;
                file.flush()?;
                file.sync_data()?;
                break;
            }

            file.seek(SeekFrom::Start(current_offset))?;
            let mut frame_hdr = [0u8; FRAME_HEADER_SIZE];
            if let Err(err) = file.read_exact(&mut frame_hdr) {
                if err.kind() == std::io::ErrorKind::UnexpectedEof {
                    file.set_len(current_offset)?;
                    file.flush()?;
                    file.sync_data()?;
                    break;
                }
                return Err(JournalError::Io(err.to_string()));
            }

            let payload_len = u32::from_le_bytes(
                frame_hdr[0..4]
                    .try_into()
                    .map_err(|_| JournalError::CorruptFrame("invalid header len"))?,
            ) as usize;
            let record_kind = u32::from_le_bytes(
                frame_hdr[4..8]
                    .try_into()
                    .map_err(|_| JournalError::CorruptFrame("invalid record kind"))?,
            );
            let prev_digest: [u8; 32] = frame_hdr[8..40]
                .try_into()
                .map_err(|_| JournalError::CorruptFrame("invalid prev digest"))?;
            let frame_digest: [u8; 32] = frame_hdr[40..72]
                .try_into()
                .map_err(|_| JournalError::CorruptFrame("invalid frame digest"))?;

            if payload_len > MAX_RECORD_PAYLOAD_BYTES {
                return Err(JournalError::CorruptFrame(
                    "payload length exceeds maximum bound",
                ));
            }

            let total_frame_len = (FRAME_HEADER_SIZE as u64)
                .checked_add(payload_len as u64)
                .ok_or(JournalError::CorruptFrame("frame length overflow"))?;

            if remaining < total_frame_len {
                // Incomplete payload crash tail: truncate at current_offset
                file.set_len(current_offset)?;
                file.flush()?;
                file.sync_data()?;
                break;
            }

            let mut payload = vec![0u8; payload_len];
            if let Err(err) = file.read_exact(&mut payload) {
                if err.kind() == std::io::ErrorKind::UnexpectedEof {
                    file.set_len(current_offset)?;
                    file.flush()?;
                    file.sync_data()?;
                    break;
                }
                return Err(JournalError::Io(err.to_string()));
            }

            if prev_digest != last_digest {
                return Err(JournalError::CorruptFrame("previous digest chain mismatch"));
            }

            let calculated_digest =
                calculate_frame_digest(&prev_digest, record_kind, payload_len as u32, &payload);
            if frame_digest != calculated_digest {
                return Err(JournalError::CorruptFrame("frame checksum digest mismatch"));
            }

            let record = decode_record(record_kind, &payload)?;
            records.push(record);

            last_digest = frame_digest;
            current_offset = current_offset
                .checked_add(total_frame_len)
                .ok_or(JournalError::CorruptFrame("offset overflow"))?;
        }

        file.seek(SeekFrom::Start(current_offset))?;

        Ok((Self { file, last_digest }, records))
    }

    /// Appends a record to the journal and flushes/syncs data to disk before returning.
    ///
    /// # Errors
    /// Returns [`JournalError::Encoding`] if CBOR encoding fails.
    /// Returns [`JournalError::Io`] on file write/sync failure.
    pub fn append(&mut self, record: &JournalRecord) -> Result<(), JournalError> {
        let (record_kind, payload) = encode_record(record)?;
        if payload.len() > MAX_RECORD_PAYLOAD_BYTES {
            return Err(JournalError::CorruptFrame("payload length exceeds bound"));
        }

        let payload_len = payload.len() as u32;
        let frame_digest =
            calculate_frame_digest(&self.last_digest, record_kind, payload_len, &payload);

        let mut frame_hdr = Vec::with_capacity(FRAME_HEADER_SIZE);
        frame_hdr.extend_from_slice(&payload_len.to_le_bytes());
        frame_hdr.extend_from_slice(&record_kind.to_le_bytes());
        frame_hdr.extend_from_slice(&self.last_digest);
        frame_hdr.extend_from_slice(&frame_digest);

        self.file.write_all(&frame_hdr)?;
        self.file.write_all(&payload)?;
        self.file.flush()?;
        self.file.sync_data()?;

        self.last_digest = frame_digest;
        Ok(())
    }
}

fn compute_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn calculate_frame_digest(
    prev_digest: &[u8; 32],
    record_kind: u32,
    payload_len: u32,
    payload: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prev_digest);
    hasher.update(record_kind.to_le_bytes());
    hasher.update(payload_len.to_le_bytes());
    hasher.update(payload);
    hasher.finalize().into()
}

fn encode_record(record: &JournalRecord) -> Result<(u32, Vec<u8>), EncodeError> {
    match record {
        JournalRecord::ContractEvent(signed) => {
            let val = Value::Map(vec![
                (Value::Uint(0), event_body_to_value(signed.event())),
                (Value::Uint(1), Value::Bytes(signed.signature().to_vec())),
            ]);
            let bytes = encode(&val)?;
            Ok((1, bytes))
        }
        JournalRecord::PaymentAdmitted {
            signed_binding,
            reserved_amount,
            admitted_at,
        } => {
            let binding_val = signed_binding_to_value(signed_binding)?;
            let val = Value::Map(vec![
                (Value::Uint(0), binding_val),
                (Value::Uint(1), Value::Uint(reserved_amount.to_u64())),
                (Value::Uint(2), Value::Uint(admitted_at.to_u64())),
            ]);
            let bytes = encode(&val)?;
            Ok((2, bytes))
        }
        JournalRecord::PaymentSucceeded {
            contract,
            milestone,
            payment_hash,
            reported_debit,
            succeeded_at,
        } => {
            let val = Value::Map(vec![
                (Value::Uint(0), Value::Bytes(contract.as_bytes().to_vec())),
                (Value::Uint(1), Value::Uint(u64::from(milestone.to_u32()))),
                (Value::Uint(2), Value::Bytes(payment_hash.to_vec())),
                (Value::Uint(3), Value::Uint(reported_debit.to_u64())),
                (Value::Uint(4), Value::Uint(succeeded_at.to_u64())),
            ]);
            let bytes = encode(&val)?;
            Ok((3, bytes))
        }
    }
}

fn decode_record(record_kind: u32, payload: &[u8]) -> Result<JournalRecord, DomainDecodeError> {
    let val = decode(payload).map_err(|_| DomainDecodeError::NotAMap)?;
    match record_kind {
        1 => {
            let signed = signed_event_from_value(&val)?;
            Ok(JournalRecord::ContractEvent(signed))
        }
        2 => {
            let Value::Map(ref entries) = val else {
                return Err(DomainDecodeError::NotAMap);
            };
            if entries.len() != 3 {
                return Err(DomainDecodeError::UnexpectedFields);
            }
            let mut signed_binding = None;
            let mut reserved_amount = None;
            let mut admitted_at = None;
            for (k, v) in entries {
                match k {
                    Value::Uint(0) if signed_binding.is_none() => {
                        signed_binding = Some(signed_binding_from_value(v)?);
                    }
                    Value::Uint(1) if reserved_amount.is_none() => {
                        let Value::Uint(amt) = v else {
                            return Err(DomainDecodeError::WrongType { field: 1 });
                        };
                        reserved_amount = Some(Msat::from_u64(*amt));
                    }
                    Value::Uint(2) if admitted_at.is_none() => {
                        let Value::Uint(ts) = v else {
                            return Err(DomainDecodeError::WrongType { field: 2 });
                        };
                        admitted_at = Some(Timestamp::from_u64(*ts));
                    }
                    _ => return Err(DomainDecodeError::UnexpectedFields),
                }
            }
            let (Some(signed_binding), Some(reserved_amount), Some(admitted_at)) =
                (signed_binding, reserved_amount, admitted_at)
            else {
                return Err(DomainDecodeError::UnexpectedFields);
            };
            Ok(JournalRecord::PaymentAdmitted {
                signed_binding,
                reserved_amount,
                admitted_at,
            })
        }
        3 => {
            let Value::Map(ref entries) = val else {
                return Err(DomainDecodeError::NotAMap);
            };
            if entries.len() != 5 {
                return Err(DomainDecodeError::UnexpectedFields);
            }
            let mut contract = None;
            let mut milestone = None;
            let mut payment_hash = None;
            let mut reported_debit = None;
            let mut succeeded_at = None;
            for (k, v) in entries {
                match k {
                    Value::Uint(0) if contract.is_none() => {
                        let Value::Bytes(ref b) = v else {
                            return Err(DomainDecodeError::WrongType { field: 0 });
                        };
                        let arr: [u8; 32] = b.as_slice().try_into().map_err(|_| {
                            DomainDecodeError::WrongLength {
                                field: 0,
                                expected: 32,
                                actual: b.len(),
                            }
                        })?;
                        contract = Some(ContractId::from_bytes(arr));
                    }
                    Value::Uint(1) if milestone.is_none() => {
                        let Value::Uint(m) = v else {
                            return Err(DomainDecodeError::WrongType { field: 1 });
                        };
                        let m_u32 = u32::try_from(*m)
                            .map_err(|_| DomainDecodeError::OutOfRange { field: 1 })?;
                        milestone = Some(MilestoneId::from_u32(m_u32));
                    }
                    Value::Uint(2) if payment_hash.is_none() => {
                        let Value::Bytes(ref b) = v else {
                            return Err(DomainDecodeError::WrongType { field: 2 });
                        };
                        let arr: [u8; 32] = b.as_slice().try_into().map_err(|_| {
                            DomainDecodeError::WrongLength {
                                field: 2,
                                expected: 32,
                                actual: b.len(),
                            }
                        })?;
                        payment_hash = Some(arr);
                    }
                    Value::Uint(3) if reported_debit.is_none() => {
                        let Value::Uint(amt) = v else {
                            return Err(DomainDecodeError::WrongType { field: 3 });
                        };
                        reported_debit = Some(Msat::from_u64(*amt));
                    }
                    Value::Uint(4) if succeeded_at.is_none() => {
                        let Value::Uint(ts) = v else {
                            return Err(DomainDecodeError::WrongType { field: 4 });
                        };
                        succeeded_at = Some(Timestamp::from_u64(*ts));
                    }
                    _ => return Err(DomainDecodeError::UnexpectedFields),
                }
            }
            let (
                Some(contract),
                Some(milestone),
                Some(payment_hash),
                Some(reported_debit),
                Some(succeeded_at),
            ) = (
                contract,
                milestone,
                payment_hash,
                reported_debit,
                succeeded_at,
            )
            else {
                return Err(DomainDecodeError::UnexpectedFields);
            };
            Ok(JournalRecord::PaymentSucceeded {
                contract,
                milestone,
                payment_hash,
                reported_debit,
                succeeded_at,
            })
        }
        _ => Err(DomainDecodeError::UnknownVariant {
            field: 0,
            code: u64::from(record_kind),
        }),
    }
}

fn signed_event_from_value(val: &Value) -> Result<SignedContractEvent, DomainDecodeError> {
    let Value::Map(ref entries) = val else {
        return Err(DomainDecodeError::NotAMap);
    };
    if entries.len() != 2 {
        return Err(DomainDecodeError::UnexpectedFields);
    }
    let mut event = None;
    let mut sig = None;
    for (k, v) in entries {
        match k {
            Value::Uint(0) if event.is_none() => {
                event = Some(event_from_value(v)?);
            }
            Value::Uint(1) if sig.is_none() => {
                let Value::Bytes(ref b) = v else {
                    return Err(DomainDecodeError::WrongType { field: 1 });
                };
                let arr: [u8; 64] =
                    b.as_slice()
                        .try_into()
                        .map_err(|_| DomainDecodeError::WrongLength {
                            field: 1,
                            expected: 64,
                            actual: b.len(),
                        })?;
                sig = Some(arr);
            }
            _ => return Err(DomainDecodeError::UnexpectedFields),
        }
    }
    let (Some(event), Some(sig)) = (event, sig) else {
        return Err(DomainDecodeError::UnexpectedFields);
    };
    Ok(SignedContractEvent::new(event, sig))
}

fn signed_binding_to_value(signed: &SignedPaymentBinding) -> Result<Value, EncodeError> {
    let b = signed.binding();
    let binding_val = Value::Map(vec![
        (Value::Uint(0), Value::Bytes(b.contract.as_bytes().to_vec())),
        (
            Value::Uint(1),
            Value::Bytes(b.contract_digest.as_bytes().to_vec()),
        ),
        (Value::Uint(2), Value::Uint(u64::from(b.milestone.to_u32()))),
        (Value::Uint(3), Value::Bytes(b.seller.as_bytes().to_vec())),
        (Value::Uint(4), Value::Uint(b.amount.to_u64())),
        (
            Value::Uint(5),
            Value::Bytes(b.invoice_digest.as_bytes().to_vec()),
        ),
        (Value::Uint(6), Value::Bytes(b.payment_hash.to_vec())),
        (Value::Uint(7), Value::Uint(b.expires_at)),
    ]);
    Ok(Value::Map(vec![
        (Value::Uint(0), binding_val),
        (Value::Uint(1), Value::Bytes(signed.signature().to_vec())),
    ]))
}

fn signed_binding_from_value(val: &Value) -> Result<SignedPaymentBinding, DomainDecodeError> {
    let Value::Map(ref entries) = val else {
        return Err(DomainDecodeError::NotAMap);
    };
    if entries.len() != 2 {
        return Err(DomainDecodeError::UnexpectedFields);
    }
    let mut binding = None;
    let mut sig = None;
    for (k, v) in entries {
        match k {
            Value::Uint(0) if binding.is_none() => {
                binding = Some(payment_binding_from_value(v)?);
            }
            Value::Uint(1) if sig.is_none() => {
                let Value::Bytes(ref b) = v else {
                    return Err(DomainDecodeError::WrongType { field: 1 });
                };
                let arr: [u8; 64] =
                    b.as_slice()
                        .try_into()
                        .map_err(|_| DomainDecodeError::WrongLength {
                            field: 1,
                            expected: 64,
                            actual: b.len(),
                        })?;
                sig = Some(arr);
            }
            _ => return Err(DomainDecodeError::UnexpectedFields),
        }
    }
    let (Some(binding), Some(sig)) = (binding, sig) else {
        return Err(DomainDecodeError::UnexpectedFields);
    };
    Ok(SignedPaymentBinding::new(binding, sig))
}

fn payment_binding_from_value(val: &Value) -> Result<PaymentBinding, DomainDecodeError> {
    let Value::Map(ref entries) = val else {
        return Err(DomainDecodeError::NotAMap);
    };
    if entries.len() != 8 {
        return Err(DomainDecodeError::UnexpectedFields);
    }
    let mut contract = None;
    let mut contract_digest = None;
    let mut milestone = None;
    let mut seller = None;
    let mut amount = None;
    let mut invoice_digest = None;
    let mut payment_hash = None;
    let mut expires_at = None;

    for (k, v) in entries {
        match k {
            Value::Uint(0) if contract.is_none() => {
                let Value::Bytes(ref b) = v else {
                    return Err(DomainDecodeError::WrongType { field: 0 });
                };
                let arr: [u8; 32] =
                    b.as_slice()
                        .try_into()
                        .map_err(|_| DomainDecodeError::WrongLength {
                            field: 0,
                            expected: 32,
                            actual: b.len(),
                        })?;
                contract = Some(ContractId::from_bytes(arr));
            }
            Value::Uint(1) if contract_digest.is_none() => {
                let Value::Bytes(ref b) = v else {
                    return Err(DomainDecodeError::WrongType { field: 1 });
                };
                let arr: [u8; 32] =
                    b.as_slice()
                        .try_into()
                        .map_err(|_| DomainDecodeError::WrongLength {
                            field: 1,
                            expected: 32,
                            actual: b.len(),
                        })?;
                contract_digest = Some(ContentDigest::from_bytes(arr));
            }
            Value::Uint(2) if milestone.is_none() => {
                let Value::Uint(m) = v else {
                    return Err(DomainDecodeError::WrongType { field: 2 });
                };
                let m_u32 =
                    u32::try_from(*m).map_err(|_| DomainDecodeError::OutOfRange { field: 2 })?;
                milestone = Some(MilestoneId::from_u32(m_u32));
            }
            Value::Uint(3) if seller.is_none() => {
                let Value::Bytes(ref b) = v else {
                    return Err(DomainDecodeError::WrongType { field: 3 });
                };
                let arr: [u8; 32] =
                    b.as_slice()
                        .try_into()
                        .map_err(|_| DomainDecodeError::WrongLength {
                            field: 3,
                            expected: 32,
                            actual: b.len(),
                        })?;
                seller = Some(AgentId::from_bytes(arr));
            }
            Value::Uint(4) if amount.is_none() => {
                let Value::Uint(amt) = v else {
                    return Err(DomainDecodeError::WrongType { field: 4 });
                };
                amount = Some(Msat::from_u64(*amt));
            }
            Value::Uint(5) if invoice_digest.is_none() => {
                let Value::Bytes(ref b) = v else {
                    return Err(DomainDecodeError::WrongType { field: 5 });
                };
                let arr: [u8; 32] =
                    b.as_slice()
                        .try_into()
                        .map_err(|_| DomainDecodeError::WrongLength {
                            field: 5,
                            expected: 32,
                            actual: b.len(),
                        })?;
                invoice_digest = Some(ContentDigest::from_bytes(arr));
            }
            Value::Uint(6) if payment_hash.is_none() => {
                let Value::Bytes(ref b) = v else {
                    return Err(DomainDecodeError::WrongType { field: 6 });
                };
                let arr: [u8; 32] =
                    b.as_slice()
                        .try_into()
                        .map_err(|_| DomainDecodeError::WrongLength {
                            field: 6,
                            expected: 32,
                            actual: b.len(),
                        })?;
                payment_hash = Some(arr);
            }
            Value::Uint(7) if expires_at.is_none() => {
                let Value::Uint(exp) = v else {
                    return Err(DomainDecodeError::WrongType { field: 7 });
                };
                expires_at = Some(*exp);
            }
            _ => return Err(DomainDecodeError::UnexpectedFields),
        }
    }

    let (
        Some(contract),
        Some(contract_digest),
        Some(milestone),
        Some(seller),
        Some(amount),
        Some(invoice_digest),
        Some(payment_hash),
        Some(expires_at),
    ) = (
        contract,
        contract_digest,
        milestone,
        seller,
        amount,
        invoice_digest,
        payment_hash,
        expires_at,
    )
    else {
        return Err(DomainDecodeError::UnexpectedFields);
    };

    Ok(PaymentBinding {
        contract,
        contract_digest,
        milestone,
        seller,
        amount,
        invoice_digest,
        payment_hash,
        expires_at,
    })
}
