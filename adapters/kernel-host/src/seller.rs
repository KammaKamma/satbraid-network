//! Trusted-host seller ledger: durable work reservations bound to exact settlements.
//!
//! See ADR-0036 for the placement decision. This module is the host half of the production
//! contract: [`SellerWorkGuard`](satbraid_core::SellerWorkGuard) admits and releases in memory,
//! while [`SellerLedger`] journals every reservation together with its settlement binding and
//! replays the journal on restart, so outstanding work survives a restart instead of being
//! silently forgotten (which would reopen budget without settlement, against I-9).
//!
//! # What releases, exactly
//!
//! Only [`SellerLedger::note_settlement_observed`], and only when all three hold for one
//! journaled binding: the payment hash is bound to an outstanding commitment, the presented
//! receipt's preimage hashes to that payment hash, and its amount equals the bound amount.
//! Unknown hashes, wrong preimages, amount mismatches, partial settlement, paid-messages,
//! timeouts and FAIL verdicts release nothing and leave the binding pending. A second note
//! for an already released commitment finds no binding and is refused — never double-counted.
//!
//! # Crash consistency (read before changing the write order)
//!
//! - Reserve path: guard admission first (assigns the id, enforces limits), then journal
//!   append with fsync, then binding insert — all under one lock. If the journal append
//!   fails, the call returns [`SellerHostError::Io`] and the caller must not perform the
//!   work; the in-memory commitment lingers until restart and keeps consuming budget
//!   (fail-closed direction). There is deliberately no rollback release: only settlement
//!   releases, even from internal errors.
//! - Release path: journal append first, then guard release, then binding removal. A crash
//!   between append and release still converges: replay excludes released ids, so the
//!   commitment stays released.
//! - Replay: `Reserved`-minus-`Released` is outstanding. A torn trailing record (crash
//!   mid-write) is truncated; any other corruption — bad magic, version, checksum, a
//!   release for an unknown id, a duplicate reservation id — fails the open outright.
//!
//! # Platform notes
//!
//! File modes (0600 journal) and symlink refusal are enforced on Unix; elsewhere the journal
//! logic is identical and the weaker OS enforcement is documented, not silent. The process
//! model is one [`SellerLedger`] per host process holding an exclusive file lock, which is
//! what makes the single writer single. Cost metering and runtime kill on overrun live with
//! the executing sandbox where the platform supports them (see ADR-0036), not here: the
//! admission bound is enforced always, the kill best-effort.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fs2::FileExt;
use satbraid_core::SellerWorkGuard;
use satbraid_payments::InvoiceReceipt;
use satbraid_protocol::{AgentId, ContractId, Msat};
use satbraid_risk::seller::{
    RestoredCommitment, SellerError, SellerLimits, WorkCommitmentId, WorkCost,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// File name of the seller journal inside the host state directory.
pub const SELLER_JOURNAL_FILE_NAME: &str = "seller.journal";

const JOURNAL_MAGIC: &[u8; 16] = b"SatBraid-SellJ01";
const JOURNAL_VERSION: u16 = 1;
const KIND_RESERVED: u8 = 1;
const KIND_RELEASED: u8 = 2;
/// kind(1) + id(8) + contract(32) + counterparty(32) + payment_hash(32) + amount(8) + cost(8).
const RESERVED_BODY_LEN: usize = 120;
/// Bodies exclude the kind byte, which is read separately: id(8).
const RELEASED_BODY_LEN: usize = 8;
const DIGEST_LEN: usize = 32;

/// The settlement a work reservation is bound to, fixed at reservation time.
///
/// The binding is the whole release policy: a settlement observation must present this
/// exact payment hash (via preimage) and this exact amount. Cost and price are different
/// quantities (ADR-0029) — the bound amount is the agreed settlement figure, never the cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementBinding {
    /// Payment hash the settlement must preimage-prove.
    pub payment_hash: [u8; 32],
    /// Exact recipient amount the settlement must carry.
    pub amount: Msat,
}

/// What one journal replay recovered, for operator observability and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayReport {
    /// `Reserved` records replayed.
    pub reserved: usize,
    /// `Released` records replayed (matched to a reservation).
    pub released: usize,
    /// Commitments outstanding after replay (`reserved` minus `released`).
    pub outstanding: usize,
}

/// Why a seller-ledger operation failed.
///
/// Refusals state rules, never accusations: an exhausted budget or an unauthenticated
/// settlement note says nothing about anyone's intent.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SellerHostError {
    /// Filesystem failure reading, writing or syncing the journal.
    #[error("seller journal I/O failure: {0}")]
    Io(String),
    /// Journal content failed verification; the ledger refuses to open.
    #[error("seller journal corrupt: {0}")]
    Corrupt(String),
    /// Journal version newer than this build understands.
    #[error("seller journal version {0} unsupported")]
    UnsupportedVersion(u16),
    /// Another process holds the journal lock.
    #[error("seller journal already owned by another process")]
    ConcurrentOwner,
    /// State path unsafe (missing directory, symlink, or wrong mode on Unix).
    #[error("seller state unsafe: {0}")]
    UnsafeState(String),
    /// No outstanding commitment is bound to this payment hash (unknown, or already
    /// released — a second note is refused rather than double-counted).
    #[error("no outstanding work bound to this payment hash")]
    UnknownBinding,
    /// A reservation already exists for this payment hash: one hash settles one
    /// commitment, so attribution stays exact.
    #[error("payment hash already bound to outstanding work")]
    BindingInUse,
    /// Presented receipt does not match the journaled binding (wrong preimage or amount).
    #[error("settlement evidence does not match the bound payment hash and amount")]
    BindingMismatch,
    /// Guard refusal (exhausted budget, unknown id, id-space exhaustion).
    #[error(transparent)]
    Refused(#[from] SellerError),
}

impl From<std::io::Error> for SellerHostError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

#[derive(Debug, Clone, Copy)]
struct OutstandingEntry {
    id: WorkCommitmentId,
    amount: Msat,
}

struct SellerState {
    guard: SellerWorkGuard,
    bindings: HashMap<[u8; 32], OutstandingEntry>,
    file: File,
    last_digest: [u8; 32],
}

/// Durable seller-side work ledger for one host process.
///
/// Owns a [`SellerWorkGuard`](satbraid_core::SellerWorkGuard) for budget enforcement and a
/// checksummed single-writer journal for restart survival, behind one lock so admission,
/// journaling and binding stay in one critical section. Construct with
/// [`SellerLedger::open`]; at most one instance per state directory (exclusive lock).
pub struct SellerLedger {
    state: Mutex<SellerState>,
}

fn genesis_digest() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(JOURNAL_MAGIC);
    hasher.update(JOURNAL_VERSION.to_le_bytes());
    hasher.finalize().into()
}

fn frame_digest(prev: &[u8; 32], kind: u8, body: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prev);
    hasher.update([kind]);
    hasher.update(body);
    hasher.finalize().into()
}

fn encode_reserved(
    id: u64,
    contract: &ContractId,
    counterparty: &AgentId,
    binding: &SettlementBinding,
    cost: WorkCost,
) -> [u8; RESERVED_BODY_LEN] {
    let mut body = [0u8; RESERVED_BODY_LEN];
    body[0..8].copy_from_slice(&id.to_le_bytes());
    body[8..40].copy_from_slice(contract.as_bytes());
    body[40..72].copy_from_slice(counterparty.as_bytes());
    body[72..104].copy_from_slice(&binding.payment_hash);
    body[104..112].copy_from_slice(&binding.amount.to_u64().to_le_bytes());
    body[112..120].copy_from_slice(&cost.to_msat().to_u64().to_le_bytes());
    body
}

fn decode_reserved(
    body: &[u8; RESERVED_BODY_LEN],
) -> (u64, ContractId, AgentId, SettlementBinding, WorkCost) {
    let mut id_bytes = [0u8; 8];
    id_bytes.copy_from_slice(&body[0..8]);
    let mut contract_bytes = [0u8; 32];
    contract_bytes.copy_from_slice(&body[8..40]);
    let mut counterparty_bytes = [0u8; 32];
    counterparty_bytes.copy_from_slice(&body[40..72]);
    let mut hash_bytes = [0u8; 32];
    hash_bytes.copy_from_slice(&body[72..104]);
    let mut amount_bytes = [0u8; 8];
    amount_bytes.copy_from_slice(&body[104..112]);
    let mut cost_bytes = [0u8; 8];
    cost_bytes.copy_from_slice(&body[112..120]);
    (
        u64::from_le_bytes(id_bytes),
        ContractId::from_bytes(contract_bytes),
        AgentId::from_bytes(counterparty_bytes),
        SettlementBinding {
            payment_hash: hash_bytes,
            amount: Msat::from_u64(u64::from_le_bytes(amount_bytes)),
        },
        WorkCost::from_msat(Msat::from_u64(u64::from_le_bytes(cost_bytes))),
    )
}

fn write_frame(
    file: &mut File,
    digest: &mut [u8; 32],
    kind: u8,
    body: &[u8],
) -> std::io::Result<()> {
    let frame_digest = frame_digest(digest, kind, body);
    file.write_all(&[kind])?;
    file.write_all(body)?;
    file.write_all(&frame_digest)?;
    file.sync_all()?;
    *digest = frame_digest;
    Ok(())
}

fn refuse_symlink(path: &Path) -> Result<(), SellerHostError> {
    if std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(SellerHostError::UnsafeState(format!(
            "refusing symlink at {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn enforce_private_file_mode(path: &Path) -> Result<(), SellerHostError> {
    use std::os::unix::fs::MetadataExt;
    let mode = std::fs::symlink_metadata(path)
        .map_err(|_| SellerHostError::UnsafeState(format!("cannot stat {}", path.display())))?
        .mode()
        & 0o777;
    if mode != 0o600 {
        return Err(SellerHostError::UnsafeState(format!(
            "journal at {} must be mode 0600",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_private_file_mode(_path: &Path) -> Result<(), SellerHostError> {
    // No portable mode enforcement: documented in the module docs, not silent.
    Ok(())
}

struct JournaledReservation {
    contract: ContractId,
    counterparty: AgentId,
    binding: SettlementBinding,
    cost: WorkCost,
}

struct Replay {
    reserved: HashMap<u64, JournaledReservation>,
    released: HashSet<u64>,
    last_digest: [u8; 32],
    torn_truncated: bool,
}

/// Replays the journal: reserved records by id, matched released ids, and the verified
/// chain head for subsequent appends. Refuses duplicate reservation ids and releases of
/// unknown ids; truncates a torn trailing record (crash mid-write).
fn replay(file: &mut File) -> Result<Replay, SellerHostError> {
    file.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 16];
    match file.read_exact(&mut magic) {
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            // Fresh empty file: write the header.
            file.seek(SeekFrom::Start(0))?;
            file.write_all(JOURNAL_MAGIC)?;
            file.write_all(&JOURNAL_VERSION.to_le_bytes())?;
            file.sync_all()?;
            return Ok(Replay {
                reserved: HashMap::new(),
                released: HashSet::new(),
                last_digest: genesis_digest(),
                torn_truncated: false,
            });
        }
        Err(err) => return Err(SellerHostError::Io(err.to_string())),
        Ok(()) => {}
    }
    if magic != *JOURNAL_MAGIC {
        return Err(SellerHostError::Corrupt("bad magic".to_owned()));
    }
    let mut version_bytes = [0u8; 2];
    file.read_exact(&mut version_bytes)
        .map_err(SellerHostError::from)?;
    if u16::from_le_bytes(version_bytes) != JOURNAL_VERSION {
        return Err(SellerHostError::UnsupportedVersion(u16::from_le_bytes(
            version_bytes,
        )));
    }

    let mut digest = genesis_digest();
    let mut reserved: HashMap<u64, JournaledReservation> = HashMap::new();
    let mut released: HashSet<u64> = HashSet::new();
    let mut torn_truncated = false;
    loop {
        let frame_start = file.stream_position()?;
        let mut kind = [0u8; 1];
        match file.read_exact(&mut kind) {
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(SellerHostError::Io(err.to_string())),
            Ok(()) => {}
        }
        let body_len = match kind[0] {
            KIND_RESERVED => RESERVED_BODY_LEN,
            KIND_RELEASED => RELEASED_BODY_LEN,
            other => {
                return Err(SellerHostError::Corrupt(format!(
                    "unknown record kind {other}"
                )))
            }
        };
        let mut body = vec![0u8; body_len];
        let mut stored = [0u8; DIGEST_LEN];
        let torn = match file.read_exact(&mut body) {
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => true,
            Err(err) => return Err(SellerHostError::Io(err.to_string())),
            Ok(()) => match file.read_exact(&mut stored) {
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => true,
                Err(err) => return Err(SellerHostError::Io(err.to_string())),
                Ok(()) => false,
            },
        };
        if torn {
            // Crash mid-write: truncate the partial tail; everything before it verified.
            file.set_len(frame_start)?;
            torn_truncated = true;
            break;
        }
        if frame_digest(&digest, kind[0], &body) != stored {
            return Err(SellerHostError::Corrupt("checksum mismatch".to_owned()));
        }
        digest = stored;
        match kind[0] {
            KIND_RESERVED => {
                let mut fixed = [0u8; RESERVED_BODY_LEN];
                fixed.copy_from_slice(&body);
                let (id, contract, counterparty, binding, cost) = decode_reserved(&fixed);
                if reserved.contains_key(&id) {
                    return Err(SellerHostError::Corrupt(format!(
                        "duplicate reservation id {id}"
                    )));
                }
                reserved.insert(
                    id,
                    JournaledReservation {
                        contract,
                        counterparty,
                        binding,
                        cost,
                    },
                );
            }
            KIND_RELEASED => {
                let mut id_bytes = [0u8; 8];
                id_bytes.copy_from_slice(&body);
                let id = u64::from_le_bytes(id_bytes);
                if !reserved.contains_key(&id) {
                    return Err(SellerHostError::Corrupt(format!(
                        "release of unknown id {id}"
                    )));
                }
                released.insert(id);
            }
            // Unreachable: unknown kinds refused above.
            _ => {
                return Err(SellerHostError::Corrupt(
                    "unreachable record kind".to_owned(),
                ))
            }
        }
    }
    Ok(Replay {
        reserved,
        released,
        last_digest: digest,
        torn_truncated,
    })
}

impl SellerLedger {
    /// Opens (or creates) the seller journal in `state_dir` and replays it.
    ///
    /// `state_dir` must already exist; the journal file is created mode 0600 on Unix and
    /// refused unless exactly that. Fails closed on any verification failure, and refuses
    /// a second concurrent owner via an exclusive lock. Returns the ledger with its
    /// replay report.
    ///
    /// # Errors
    ///
    /// Returns [`SellerHostError`] for unsafe state, lock contention, an unreadable or
    /// corrupt journal, or a replay the guard refuses (duplicate ids).
    pub fn open(
        state_dir: &Path,
        limits: SellerLimits,
    ) -> Result<(Self, ReplayReport), SellerHostError> {
        if !state_dir.is_dir() {
            return Err(SellerHostError::UnsafeState(format!(
                "state dir {} missing",
                state_dir.display()
            )));
        }
        let path: PathBuf = state_dir.join(SELLER_JOURNAL_FILE_NAME);
        refuse_symlink(&path)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        refuse_symlink(&path)?;
        enforce_private_file_mode(&path)?;
        file.try_lock_exclusive()
            .map_err(|_| SellerHostError::ConcurrentOwner)?;

        let replayed = replay(&mut file)?;
        if replayed.torn_truncated {
            file.sync_all().map_err(SellerHostError::from)?;
        }

        let mut outstanding: Vec<(u64, &JournaledReservation)> = replayed
            .reserved
            .iter()
            .filter(|(id, _)| !replayed.released.contains(id))
            .map(|(id, record)| (*id, record))
            .collect();
        outstanding.sort_by_key(|(id, _)| *id);
        let released_count = replayed.reserved.len().saturating_sub(outstanding.len());
        let guard_records: Vec<RestoredCommitment> = outstanding
            .iter()
            .map(|(id, record)| RestoredCommitment {
                id: *id,
                contract: record.contract,
                counterparty: record.counterparty,
                cost: record.cost,
            })
            .collect();
        let (guard, ids) = SellerWorkGuard::restore(limits, &guard_records)
            .map_err(|err| SellerHostError::Corrupt(format!("journal replay refused: {err}")))?;
        let mut bindings = HashMap::with_capacity(outstanding.len());
        for ((_, record), id) in outstanding.iter().zip(ids) {
            if bindings
                .insert(
                    record.binding.payment_hash,
                    OutstandingEntry {
                        id,
                        amount: record.binding.amount,
                    },
                )
                .is_some()
            {
                return Err(SellerHostError::Corrupt(
                    "duplicate payment-hash binding".to_owned(),
                ));
            }
        }
        let report = ReplayReport {
            reserved: replayed.reserved.len(),
            released: released_count,
            outstanding: bindings.len(),
        };
        Ok((
            Self {
                state: Mutex::new(SellerState {
                    guard,
                    bindings,
                    file,
                    last_digest: replayed.last_digest,
                }),
            },
            report,
        ))
    }

    /// Reserves one unit of work, journaled with its settlement binding, atomically.
    ///
    /// `cost` must be the owner-approved ceiling for this unit; `binding` fixes the exact
    /// settlement that may later release it. One payment hash settles one commitment: a
    /// second reservation for an already bound hash is refused so attribution stays exact.
    /// A refusal commits and journals nothing.
    ///
    /// # Errors
    ///
    /// Returns the guard refusal (exhausted budget first),
    /// [`SellerHostError::BindingInUse`] for a doubly bound hash, or I/O failure when the
    /// reservation cannot be persisted — in which case the caller must not perform the work.
    pub fn begin_work(
        &self,
        contract: ContractId,
        counterparty: AgentId,
        cost: WorkCost,
        binding: SettlementBinding,
    ) -> Result<WorkCommitmentId, SellerHostError> {
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let SellerState {
            guard,
            bindings,
            file,
            last_digest,
        } = &mut *state;
        if bindings.contains_key(&binding.payment_hash) {
            return Err(SellerHostError::BindingInUse);
        }
        let id = guard.try_begin_work(contract, counterparty, cost)?;
        let body = encode_reserved(id.to_u64(), &contract, &counterparty, &binding, cost);
        if let Err(err) = write_frame(file, last_digest, KIND_RESERVED, &body) {
            // No rollback release exists by design (only settlement releases): the
            // in-memory commitment lingers and keeps consuming budget until restart, which
            // drops it because the journal never recorded it. Fail-closed direction.
            return Err(SellerHostError::Io(err.to_string()));
        }
        bindings.insert(
            binding.payment_hash,
            OutstandingEntry {
                id,
                amount: binding.amount,
            },
        );
        Ok(id)
    }

    /// Releases exactly the commitment bound to `payment_hash` on real settlement evidence.
    ///
    /// Verifies `SHA256(receipt.preimage) == payment_hash` and
    /// `receipt.amount == bound amount` before touching anything: unknown hashes, wrong
    /// preimages, amount mismatches, partial settlement, paid-messages, timeouts and FAIL
    /// verdicts all refuse with the binding left pending. Never logs the preimage.
    ///
    /// # Errors
    ///
    /// Returns [`SellerHostError::UnknownBinding`] (covers already-released: a second note
    /// is refused, never double-counted), [`SellerHostError::BindingMismatch`], journal
    /// I/O failure, or the guard refusal on internal inconsistency.
    pub fn note_settlement_observed(
        &self,
        payment_hash: [u8; 32],
        receipt: &InvoiceReceipt,
    ) -> Result<WorkCost, SellerHostError> {
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let SellerState {
            guard,
            bindings,
            file,
            last_digest,
        } = &mut *state;
        let entry = match bindings.get(&payment_hash) {
            Some(entry) => *entry,
            None => return Err(SellerHostError::UnknownBinding),
        };
        let preimage_hash: [u8; 32] = Sha256::digest(receipt.preimage()).into();
        if preimage_hash != payment_hash || receipt.amount_paid() != entry.amount {
            return Err(SellerHostError::BindingMismatch);
        }
        let id_bytes = entry.id.to_u64().to_le_bytes();
        if let Err(err) = write_frame(file, last_digest, KIND_RELEASED, &id_bytes) {
            return Err(SellerHostError::Io(err.to_string()));
        }
        // Journal-first: even if the release below ever failed, replay already excludes
        // this id, so the outcome converges instead of double-releasing.
        let cost = guard.release_on_authenticated_settlement(entry.id)?;
        bindings.remove(&payment_hash);
        Ok(cost)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::sync::Arc;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "satbraid-seller-host-tests-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn contract(byte: u8) -> ContractId {
        ContractId::from_bytes([byte; 32])
    }

    fn agent(byte: u8) -> AgentId {
        AgentId::from_bytes([byte; 32])
    }

    fn cost(v: u64) -> WorkCost {
        WorkCost::from_msat(Msat::from_u64(v))
    }

    fn limits(global: u64) -> SellerLimits {
        SellerLimits::new(cost(u64::MAX), cost(u64::MAX), cost(global))
    }

    fn binding(hash: [u8; 32], amount: u64) -> SettlementBinding {
        SettlementBinding {
            payment_hash: hash,
            amount: Msat::from_u64(amount),
        }
    }

    fn receipt(preimage: [u8; 32], amount: u64) -> InvoiceReceipt {
        InvoiceReceipt::new(preimage, Msat::from_u64(amount), Msat::from_u64(amount))
    }

    fn open(dir: &Path, global: u64) -> (SellerLedger, ReplayReport) {
        SellerLedger::open(dir, limits(global)).unwrap()
    }

    #[test]
    fn reserve_release_roundtrip() {
        let dir = test_dir("roundtrip");
        let (ledger, report) = open(&dir, 1_000);
        assert_eq!(
            report,
            ReplayReport {
                reserved: 0,
                released: 0,
                outstanding: 0,
            }
        );
        let hash: [u8; 32] = Sha256::digest([7u8; 32]).into();
        ledger
            .begin_work(contract(1), agent(2), cost(1_000), binding(hash, 500))
            .unwrap();
        // Budget exhausted: silence never reopens it.
        assert!(ledger
            .begin_work(contract(1), agent(2), cost(1), binding([8u8; 32], 1))
            .is_err());
        let released = ledger
            .note_settlement_observed(hash, &receipt([7u8; 32], 500))
            .unwrap();
        assert_eq!(released.to_msat().to_u64(), 1_000);
        // Only the real settlement reopened capacity.
        ledger
            .begin_work(contract(1), agent(2), cost(1_000), binding([9u8; 32], 1))
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_wrong_and_replayed_notes_all_refuse() {
        let dir = test_dir("refusals");
        let (ledger, _) = open(&dir, 1_000);
        let hash: [u8; 32] = Sha256::digest([7u8; 32]).into();
        ledger
            .begin_work(contract(1), agent(2), cost(1_000), binding(hash, 500))
            .unwrap();
        // Unknown hash: nothing bound, nothing released.
        assert!(matches!(
            ledger.note_settlement_observed([99u8; 32], &receipt([7u8; 32], 500)),
            Err(SellerHostError::UnknownBinding)
        ));
        // Wrong preimage: does not hash to the bound hash.
        assert!(matches!(
            ledger.note_settlement_observed(hash, &receipt([8u8; 32], 500)),
            Err(SellerHostError::BindingMismatch)
        ));
        // Right preimage, wrong amount: partial settlement is not settlement.
        assert!(matches!(
            ledger.note_settlement_observed(hash, &receipt([7u8; 32], 499)),
            Err(SellerHostError::BindingMismatch)
        ));
        // The binding survived every refusal.
        ledger
            .note_settlement_observed(hash, &receipt([7u8; 32], 500))
            .unwrap();
        // Second note: already released, refused — never double-counted.
        assert!(matches!(
            ledger.note_settlement_observed(hash, &receipt([7u8; 32], 500)),
            Err(SellerHostError::UnknownBinding)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_hash_settles_one_commitment() {
        let dir = test_dir("binding-reuse");
        let (ledger, _) = open(&dir, 10_000);
        let hash: [u8; 32] = Sha256::digest([7u8; 32]).into();
        ledger
            .begin_work(contract(1), agent(2), cost(100), binding(hash, 500))
            .unwrap();
        assert!(matches!(
            ledger.begin_work(contract(2), agent(3), cost(100), binding(hash, 500)),
            Err(SellerHostError::BindingInUse)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_keeps_outstanding_and_releases_afterwards() {
        let dir = test_dir("restart");
        let hash: [u8; 32] = Sha256::digest([7u8; 32]).into();
        {
            let (ledger, _) = open(&dir, 1_000);
            ledger
                .begin_work(contract(1), agent(2), cost(1_000), binding(hash, 500))
                .unwrap();
        }
        let (reopened, report) = open(&dir, 1_000);
        assert_eq!(report.outstanding, 1);
        assert_eq!(report.reserved, 1);
        assert_eq!(report.released, 0);
        // Replay holds the budget: still refused without settlement.
        assert!(reopened
            .begin_work(contract(1), agent(2), cost(1), binding([8u8; 32], 1))
            .is_err());
        reopened
            .note_settlement_observed(hash, &receipt([7u8; 32], 500))
            .unwrap();
        reopened
            .begin_work(contract(1), agent(2), cost(1_000), binding([9u8; 32], 1))
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn released_stays_released_across_restart() {
        let dir = test_dir("released-restart");
        let hash: [u8; 32] = Sha256::digest([7u8; 32]).into();
        {
            let (ledger, _) = open(&dir, 1_000);
            ledger
                .begin_work(contract(1), agent(2), cost(1_000), binding(hash, 500))
                .unwrap();
            ledger
                .note_settlement_observed(hash, &receipt([7u8; 32], 500))
                .unwrap();
        }
        let (reopened, report) = open(&dir, 1_000);
        assert_eq!(report.outstanding, 0);
        assert_eq!(report.released, 1);
        // No double release after restart either.
        assert!(matches!(
            reopened.note_settlement_observed(hash, &receipt([7u8; 32], 500)),
            Err(SellerHostError::UnknownBinding)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_journal_fails_open_and_torn_tail_truncates() {
        let dir = test_dir("corrupt");
        let (ledger, _) = open(&dir, 1_000);
        let hash: [u8; 32] = Sha256::digest([7u8; 32]).into();
        ledger
            .begin_work(contract(1), agent(2), cost(100), binding(hash, 500))
            .unwrap();
        drop(ledger);
        let journal = dir.join(SELLER_JOURNAL_FILE_NAME);
        // Flip a checksum byte: fail-closed, never silently accepted.
        let mut bytes = std::fs::read(&journal).unwrap();
        if let Some(byte) = bytes.last_mut() {
            *byte ^= 0xFF;
        }
        std::fs::write(&journal, &bytes).unwrap();
        assert!(matches!(
            SellerLedger::open(&dir, limits(1_000)),
            Err(SellerHostError::Corrupt(_))
        ));
        // Torn tail instead: two reservations, then truncate mid-record of the last
        // one. Only the verified prefix survives. (A torn frame means its writer never
        // got `Ok` — write+fsync precede the return — so nothing forgotten was ever
        // acted on. This test replays the byte mechanics, not a crash.)
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hash_b: [u8; 32] = Sha256::digest([11u8; 32]).into();
        let (ledger, _) = open(&dir, 1_000);
        ledger
            .begin_work(contract(1), agent(2), cost(100), binding(hash, 500))
            .unwrap();
        ledger
            .begin_work(contract(2), agent(3), cost(100), binding(hash_b, 500))
            .unwrap();
        drop(ledger);
        let mut bytes = std::fs::read(&journal).unwrap();
        bytes.truncate(bytes.len().saturating_sub(10));
        std::fs::write(&journal, &bytes).unwrap();
        let (reopened, report) = SellerLedger::open(&dir, limits(1_000)).unwrap();
        assert_eq!(report.outstanding, 1);
        assert_eq!(report.reserved, 1);
        reopened
            .note_settlement_observed(hash, &receipt([7u8; 32], 500))
            .unwrap();
        // The torn record never journaled: correctly unknown, not silently kept.
        assert!(matches!(
            reopened.note_settlement_observed(hash_b, &receipt([11u8; 32], 500)),
            Err(SellerHostError::UnknownBinding)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_begins_hold_the_global_budget() {
        let dir = test_dir("concurrent");
        let (ledger, _) = open(&dir, 500);
        let ledger = Arc::new(ledger);
        let mut handles = Vec::new();
        for t in 0..8u8 {
            let ledger = Arc::clone(&ledger);
            handles.push(std::thread::spawn(move || {
                let hash: [u8; 32] = Sha256::digest([t, 9, 9, 9]).into();
                ledger
                    .begin_work(contract(t), agent(2), cost(100), binding(hash, 1))
                    .is_ok()
            }));
        }
        let mut admitted = 0usize;
        for handle in handles {
            if handle.join().unwrap() {
                admitted = admitted.saturating_add(1);
            }
        }
        // Exactly five units of 100 fit 500; the sixth would exceed it jointly.
        assert_eq!(admitted, 5);
        assert!(ledger
            .begin_work(contract(9), agent(2), cost(1), binding([77u8; 32], 1))
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
