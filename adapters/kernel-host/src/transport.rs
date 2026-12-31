#[cfg(unix)]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::time::Duration;

use satbraid_contracts::SignedContractEvent;
use satbraid_core::HardenedKernel;
#[cfg(target_os = "linux")]
use satbraid_core::{InvoicePaymentStatus, KernelOutcome};
#[cfg(target_os = "linux")]
use satbraid_payments::InvoiceReceipt;
use satbraid_payments::SignedPaymentBinding;
use satbraid_protocol::{AgentId, ContractId, MilestoneId, Msat};
use satbraid_risk::budget_command::SignedBudgetCommand;
use satbraid_risk::seller::{SellerLimits, WorkCost};
use satbraid_risk::SignedPaymentApproval;
use thiserror::Error;

use crate::protocol::{
    BudgetTotalsWire, HostProtocolError, PaymentStatus, Request, Response, TransportCapability,
};
#[cfg(unix)]
use crate::protocol::{AUTH_MAGIC, MAX_REQUEST_BYTES};
#[cfg(target_os = "linux")]
use crate::seller::{SellerLedger, SettlementBinding};

/// Fixed journal name inside the host-owned state directory.
pub const JOURNAL_FILE_NAME: &str = "payment.journal";
/// Fixed Unix socket name inside the host-owned state directory.
pub const SOCKET_FILE_NAME: &str = "kernel.sock";

#[cfg(target_os = "linux")]
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Local host/client transport refusal with no invoice, capability or private path text.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HostError {
    /// This build cannot provide the required Unix local-socket boundary.
    #[error("hardened kernel host requires supported Unix peer credentials")]
    UnsupportedPlatform,
    /// Local socket setup or bounded I/O failed.
    #[error("kernel host local transport failed")]
    Transport,
    /// State directory, journal or socket ownership/type/mode was unsafe.
    #[error("kernel host private state validation failed")]
    UnsafeState,
    /// The hardened kernel could not be initialized after state validation.
    #[error("hardened kernel initialization failed")]
    Initialization,
    /// Peer identity or transport capability was refused.
    #[error("kernel host authentication failed")]
    Authentication,
    /// Canonical request or response was invalid.
    #[error("kernel host protocol refused: {0}")]
    Protocol(#[from] HostProtocolError),
    /// The economic kernel refused the request. Details remain server-local.
    #[error("hardened economic request was refused")]
    EconomicRefusal,
}

/// Agent-facing client for the bounded local economic-request surface.
///
/// It owns only a socket path and transport capability. It has no kernel, wallet, anchor, trusted
/// time, node executor or receipt-preimage accessor.
pub struct KernelClient {
    socket_path: PathBuf,
    capability: TransportCapability,
}

impl KernelClient {
    /// Creates a client for an already configured local host socket.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, capability: TransportCapability) -> Self {
        Self {
            socket_path: socket_path.into(),
            capability,
        }
    }

    /// Submits a signed contract event.
    ///
    /// # Errors
    /// Refuses local transport, authentication, protocol or economic-policy failures.
    pub fn apply_event(&self, event: &SignedContractEvent) -> Result<(), HostError> {
        match self.call(Request::ApplyEvent(event.clone()))? {
            Response::Updated | Response::Accepted => Ok(()),
            Response::Refused => Err(HostError::EconomicRefusal),
            Response::Payment(_)
            | Response::SellerWorkAdmitted(_)
            | Response::SellerWorkReleased(_)
            | Response::Budget(_) => Err(HostProtocolError::InvalidMessage.into()),
        }
    }

    /// Requests the exact seller-signed invoice payment. Disconnect is an uncertain outcome and
    /// must be followed by status/reconciliation, never by another payment call.
    ///
    /// # Errors
    /// Refuses local transport, authentication, protocol or economic-policy failures.
    pub fn pay_invoice(
        &self,
        signed: &SignedPaymentBinding,
        invoice: &str,
    ) -> Result<PaymentStatus, HostError> {
        match self.call(Request::PayInvoice {
            signed: *signed,
            invoice: invoice.to_owned(),
        })? {
            Response::Payment(status) => Ok(status),
            Response::Refused => Err(HostError::EconomicRefusal),
            Response::Updated
            | Response::Accepted
            | Response::SellerWorkAdmitted(_)
            | Response::SellerWorkReleased(_)
            | Response::Budget(_) => Err(HostProtocolError::InvalidMessage.into()),
        }
    }

    /// Relays an exact public human approval with its seller-signed invoice payment request.
    ///
    /// # Errors
    /// Refuses local transport, authentication, protocol or economic-policy failures.
    pub fn pay_invoice_with_approval(
        &self,
        signed: &SignedPaymentBinding,
        invoice: &str,
        approval: &SignedPaymentApproval,
    ) -> Result<PaymentStatus, HostError> {
        match self.call(Request::PayInvoiceWithApproval {
            signed: *signed,
            invoice: invoice.to_owned(),
            approval: Box::new(*approval),
        })? {
            Response::Payment(status) => Ok(status),
            Response::Refused => Err(HostError::EconomicRefusal),
            Response::Updated
            | Response::Accepted
            | Response::SellerWorkAdmitted(_)
            | Response::SellerWorkReleased(_)
            | Response::Budget(_) => Err(HostProtocolError::InvalidMessage.into()),
        }
    }

    /// Queries durable payment status without dispatch.
    ///
    /// # Errors
    /// Refuses local transport, authentication or protocol failures.
    pub fn payment_status(
        &self,
        contract: ContractId,
        milestone: MilestoneId,
    ) -> Result<PaymentStatus, HostError> {
        self.expect_payment(Request::PaymentStatus {
            contract,
            milestone,
        })
    }

    /// Requests non-dispatching reconciliation by the already admitted payment hash.
    ///
    /// # Errors
    /// Refuses local transport, authentication, protocol or economic-policy failures.
    pub fn reconcile(
        &self,
        contract: ContractId,
        milestone: MilestoneId,
    ) -> Result<PaymentStatus, HostError> {
        self.expect_payment(Request::Reconcile {
            contract,
            milestone,
        })
    }

    fn expect_payment(&self, request: Request) -> Result<PaymentStatus, HostError> {
        match self.call(request)? {
            Response::Payment(status) => Ok(status),
            Response::Refused => Err(HostError::EconomicRefusal),
            Response::Updated
            | Response::Accepted
            | Response::SellerWorkAdmitted(_)
            | Response::SellerWorkReleased(_)
            | Response::Budget(_) => Err(HostProtocolError::InvalidMessage.into()),
        }
    }

    /// Reserves one unit of seller-side work against the host's seller budget. See ADR-0036.
    ///
    /// # Errors
    /// Refuses local transport, authentication or protocol failures, or an economic refusal if
    /// the host has no seller ledger configured or the budget is exhausted.
    pub fn begin_seller_work(
        &self,
        contract: ContractId,
        counterparty: AgentId,
        cost: WorkCost,
        payment_hash: [u8; 32],
        amount: Msat,
    ) -> Result<u64, HostError> {
        match self.call(Request::BeginSellerWork {
            contract,
            counterparty,
            cost,
            payment_hash,
            amount,
        })? {
            Response::SellerWorkAdmitted(id) => Ok(id),
            Response::Refused => Err(HostError::EconomicRefusal),
            Response::Updated
            | Response::Accepted
            | Response::Payment(_)
            | Response::SellerWorkReleased(_)
            | Response::Budget(_) => Err(HostProtocolError::InvalidMessage.into()),
        }
    }

    /// Presents settlement evidence for a previously reserved seller-side work commitment.
    /// Returns the released cost in millisatoshis only on an exact preimage/amount match.
    ///
    /// # Errors
    /// Refuses local transport, authentication or protocol failures, or an economic refusal if
    /// the binding is unknown, already released, or the evidence does not match.
    pub fn note_seller_settlement(
        &self,
        payment_hash: [u8; 32],
        preimage: [u8; 32],
        amount_paid: Msat,
        total_debit: Msat,
    ) -> Result<u64, HostError> {
        match self.call(Request::NoteSellerSettlement {
            payment_hash,
            preimage,
            amount_paid,
            total_debit,
        })? {
            Response::SellerWorkReleased(cost) => Ok(cost),
            Response::Refused => Err(HostError::EconomicRefusal),
            Response::Updated
            | Response::Accepted
            | Response::Payment(_)
            | Response::SellerWorkAdmitted(_)
            | Response::Budget(_) => Err(HostProtocolError::InvalidMessage.into()),
        }
    }

    /// Relays one owner-signed operating-budget command to the daemon (ADR-0054 § 5).
    ///
    /// The command authenticates itself: holding the transport capability is not authority to
    /// move an allocation, and a caller that edits a byte of it produces a refusal, not a
    /// different budget.
    ///
    /// # Errors
    /// Refuses local transport, authentication or protocol failures, or an economic refusal if
    /// no budget is configured, the signature is not the owner's, or the sequence is stale.
    pub fn apply_budget_command(&self, signed: &SignedBudgetCommand) -> Result<(), HostError> {
        match self.call(Request::ApplyBudgetCommand(Box::new(*signed)))? {
            Response::Updated => Ok(()),
            Response::Refused => Err(HostError::EconomicRefusal),
            Response::Accepted
            | Response::Payment(_)
            | Response::SellerWorkAdmitted(_)
            | Response::SellerWorkReleased(_)
            | Response::Budget(_) => Err(HostProtocolError::InvalidMessage.into()),
        }
    }

    /// Reads the daemon's conserved budget totals. `None` means no budget is configured.
    ///
    /// # Errors
    /// Refuses local transport, authentication or protocol failures.
    pub fn budget_status(&self) -> Result<Option<BudgetTotalsWire>, HostError> {
        match self.call(Request::BudgetStatus)? {
            Response::Budget(totals) => Ok(totals),
            Response::Refused => Err(HostError::EconomicRefusal),
            Response::Updated
            | Response::Accepted
            | Response::Payment(_)
            | Response::SellerWorkAdmitted(_)
            | Response::SellerWorkReleased(_) => Err(HostProtocolError::InvalidMessage.into()),
        }
    }

    fn call(&self, request: Request) -> Result<Response, HostError> {
        let payload = request.encode()?;
        #[cfg(unix)]
        {
            let mut stream = std::os::unix::net::UnixStream::connect(&self.socket_path)
                .map_err(|_| HostError::Transport)?;
            stream
                .write_all(AUTH_MAGIC)
                .map_err(|_| HostError::Transport)?;
            stream
                .write_all(self.capability.as_bytes())
                .map_err(|_| HostError::Transport)?;
            write_frame(&mut stream, &payload)?;
            Response::decode(&read_frame(&mut stream)?).map_err(HostError::from)
        }
        #[cfg(not(unix))]
        {
            let _ = (&self.socket_path, self.capability.as_bytes(), payload);
            Err(HostError::UnsupportedPlatform)
        }
    }
}

/// Relays one owner-signed budget command. Deliberately platform-independent — unlike the rest
/// of the request handler it needs no Unix socket — so that it is compiled and tested on every
/// host this repository builds on, not only the supported Linux target (ADR-0046).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn apply_budget_command(kernel: &HardenedKernel, signed: &SignedBudgetCommand) -> Response {
    match kernel.apply_budget_command(signed) {
        Ok(()) => Response::Updated,
        // A refusal states a rule (wrong signer, stale sequence, exhausted allocation); it is
        // never an accusation, and it never says which of those it was.
        Err(_) => Response::Refused,
    }
}

/// Projects the kernel's conserved totals onto the wire type. No handle, key or permit crosses.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn budget_response(kernel: &HardenedKernel) -> Response {
    match kernel.budget_status() {
        Ok(Some(status)) => Response::Budget(Some(BudgetTotalsWire {
            endowed: status.totals.endowed.to_u64(),
            reserve: status.totals.reserve.to_u64(),
            operating: status.totals.operating.to_u64(),
            earmarked: status.totals.earmarked.to_u64(),
            held: status.totals.held.to_u64(),
            spent: status.totals.spent.to_u64(),
            next_sequence: status.next_sequence,
        })),
        Ok(None) => Response::Budget(None),
        Err(_) => Response::Refused,
    }
}

/// Single-kernel local socket host. Each `serve_once` handles one authenticated bounded request.
pub struct KernelHost {
    #[cfg(target_os = "linux")]
    listener: std::os::unix::net::UnixListener,
    #[cfg(target_os = "linux")]
    kernel: HardenedKernel,
    #[cfg(target_os = "linux")]
    capability: TransportCapability,
    #[cfg(target_os = "linux")]
    allowed_peer_uid: u32,
    #[cfg(target_os = "linux")]
    socket_path: PathBuf,
    /// Present only when this host process is also authorized to admit and settle its own
    /// seller-side work (ADR-0036). `None` means every `BeginSellerWork`/`NoteSellerSettlement`
    /// request is refused: a buyer-only host carries no seller budget to consult.
    #[cfg(target_os = "linux")]
    seller: Option<SellerLedger>,
}

impl KernelHost {
    /// Validates the private state directory, creates or validates its fixed journal, constructs
    /// the hardened kernel with that journal, opens the seller-work ledger if `seller_limits` is
    /// given, then binds the fixed local socket. `allowed_peer_uid` is trusted host configuration;
    /// with the required 0700 directory and 0600 socket it will normally be the server account's
    /// UID, while the independent capability distinguishes the authorized client process.
    ///
    /// # Errors
    /// Refuses unsupported platforms, unsafe state, an existing socket path, kernel or seller
    /// ledger construction, or local socket failure. The factory's concrete error is deliberately
    /// not exposed.
    pub fn bind<E, F>(
        state_dir: &Path,
        capability: TransportCapability,
        allowed_peer_uid: u32,
        seller_limits: Option<SellerLimits>,
        make_kernel: F,
    ) -> Result<Self, HostError>
    where
        F: FnOnce(&Path) -> Result<HardenedKernel, E>,
    {
        #[cfg(target_os = "linux")]
        {
            validate_state_dir(state_dir)?;
            let socket_path = state_dir.join(SOCKET_FILE_NAME);
            refuse_existing_socket_path(&socket_path)?;
            let journal_path = state_dir.join(JOURNAL_FILE_NAME);
            prepare_private_journal(&journal_path)?;
            let kernel = make_kernel(&journal_path).map_err(|_| HostError::Initialization)?;
            validate_private_regular_file(&journal_path)?;
            let seller = seller_limits
                .map(|limits| SellerLedger::open(state_dir, limits).map(|(ledger, _report)| ledger))
                .transpose()
                .map_err(|_| HostError::Initialization)?;

            let listener = std::os::unix::net::UnixListener::bind(&socket_path)
                .map_err(|_| HostError::Transport)?;
            set_private_mode(&socket_path)?;
            validate_private_socket(&socket_path)?;
            Ok(Self {
                listener,
                kernel,
                capability,
                allowed_peer_uid,
                socket_path,
                seller,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                state_dir,
                capability,
                allowed_peer_uid,
                seller_limits,
                make_kernel,
            );
            Err(HostError::UnsupportedPlatform)
        }
    }

    /// Accepts and handles exactly one connection.
    ///
    /// # Errors
    /// Refuses authentication before reading an economic frame, malformed/bounded I/O and socket
    /// errors. Economic refusals are returned to the client as one coarse result.
    pub fn serve_once(&mut self) -> Result<(), HostError> {
        #[cfg(target_os = "linux")]
        {
            let (mut stream, _) = self.listener.accept().map_err(|_| HostError::Transport)?;
            authenticate_peer(&stream, self.allowed_peer_uid)?;
            stream
                .set_read_timeout(Some(IO_TIMEOUT))
                .and_then(|_| stream.set_write_timeout(Some(IO_TIMEOUT)))
                .map_err(|_| HostError::Transport)?;
            let mut magic = [0; AUTH_MAGIC.len()];
            stream
                .read_exact(&mut magic)
                .map_err(|_| HostError::Authentication)?;
            let mut candidate = [0; 32];
            stream
                .read_exact(&mut candidate)
                .map_err(|_| HostError::Authentication)?;
            if &magic != AUTH_MAGIC || !self.capability.matches(&candidate) {
                return Err(HostError::Authentication);
            }
            let request = Request::decode(&read_frame(&mut stream)?)?;
            let response = self.handle(request);
            write_frame(&mut stream, &response.encode()?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(HostError::UnsupportedPlatform)
        }
    }

    #[cfg(target_os = "linux")]
    fn handle(&self, request: Request) -> Response {
        match request {
            Request::ApplyEvent(event) => match self.kernel.apply_event(&event) {
                Ok(KernelOutcome::ContractUpdated) => Response::Updated,
                Ok(KernelOutcome::MilestoneAccepted { .. }) => Response::Accepted,
                Ok(KernelOutcome::MilestonePaid { .. }) | Err(_) => Response::Refused,
            },
            Request::PayInvoice { signed, invoice } => {
                match self.kernel.pay_invoice(&signed, &invoice) {
                    Ok(_) => Response::Payment(PaymentStatus::Succeeded),
                    Err(_) => Response::Refused,
                }
            }
            Request::PayInvoiceWithApproval {
                signed,
                invoice,
                approval,
            } => match self
                .kernel
                .pay_invoice_with_approval(&signed, &invoice, approval.as_ref())
            {
                Ok(_) => Response::Payment(PaymentStatus::Succeeded),
                Err(_) => Response::Refused,
            },
            Request::PaymentStatus {
                contract,
                milestone,
            } => Response::Payment(
                self.kernel
                    .invoice_payment(contract, milestone)
                    .map(|record| map_status(record.status))
                    .unwrap_or(PaymentStatus::NotAdmitted),
            ),
            Request::Reconcile {
                contract,
                milestone,
            } => match self.kernel.reconcile_invoice_payment(contract, milestone) {
                Ok(status) => Response::Payment(map_status(status)),
                Err(_) => Response::Refused,
            },
            Request::BeginSellerWork {
                contract,
                counterparty,
                cost,
                payment_hash,
                amount,
            } => match &self.seller {
                Some(seller) => match seller.begin_work(
                    contract,
                    counterparty,
                    cost,
                    SettlementBinding {
                        payment_hash,
                        amount,
                    },
                ) {
                    Ok(id) => Response::SellerWorkAdmitted(id.to_u64()),
                    Err(_) => Response::Refused,
                },
                None => Response::Refused,
            },
            Request::ApplyBudgetCommand(signed) => {
                apply_budget_command(&self.kernel, signed.as_ref())
            }
            Request::BudgetStatus => budget_response(&self.kernel),
            Request::NoteSellerSettlement {
                payment_hash,
                preimage,
                amount_paid,
                total_debit,
            } => match &self.seller {
                Some(seller) => {
                    let receipt = InvoiceReceipt::new(preimage, amount_paid, total_debit);
                    match seller.note_settlement_observed(payment_hash, &receipt) {
                        Ok(cost) => Response::SellerWorkReleased(cost.to_msat().to_u64()),
                        Err(_) => Response::Refused,
                    }
                }
                None => Response::Refused,
            },
        }
    }
}

#[cfg(target_os = "linux")]
fn map_status(status: InvoicePaymentStatus) -> PaymentStatus {
    match status {
        InvoicePaymentStatus::InFlight => PaymentStatus::InFlight,
        InvoicePaymentStatus::Uncertain => PaymentStatus::Uncertain,
        InvoicePaymentStatus::Succeeded => PaymentStatus::Succeeded,
    }
}

#[cfg(unix)]
fn write_frame(stream: &mut impl Write, payload: &[u8]) -> Result<(), HostError> {
    let length = u32::try_from(payload.len())
        .map_err(|_| HostError::Protocol(HostProtocolError::TooLarge))?;
    if payload.is_empty() || payload.len() > MAX_REQUEST_BYTES {
        return Err(HostProtocolError::TooLarge.into());
    }
    stream
        .write_all(&length.to_be_bytes())
        .and_then(|_| stream.write_all(payload))
        .and_then(|_| stream.flush())
        .map_err(|_| HostError::Transport)
}

#[cfg(unix)]
fn read_frame(stream: &mut impl Read) -> Result<Vec<u8>, HostError> {
    let mut length = [0; 4];
    stream
        .read_exact(&mut length)
        .map_err(|_| HostError::Transport)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_REQUEST_BYTES {
        return Err(HostProtocolError::TooLarge.into());
    }
    let mut payload = vec![0; length];
    stream
        .read_exact(&mut payload)
        .map_err(|_| HostError::Transport)?;
    Ok(payload)
}

#[cfg(target_os = "linux")]
fn authenticate_peer(
    stream: &std::os::unix::net::UnixStream,
    allowed_uid: u32,
) -> Result<(), HostError> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};

    let credentials = getsockopt(stream, PeerCredentials).map_err(|_| HostError::Authentication)?;
    if credentials.uid() == allowed_uid {
        Ok(())
    } else {
        Err(HostError::Authentication)
    }
}

#[cfg(target_os = "linux")]
fn validate_state_dir(path: &Path) -> Result<(), HostError> {
    use std::os::unix::fs::MetadataExt;

    let metadata = std::fs::symlink_metadata(path).map_err(|_| HostError::UnsafeState)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(HostError::UnsafeState);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn prepare_private_journal(path: &Path) -> Result<(), HostError> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    match std::fs::symlink_metadata(path) {
        Ok(_) => validate_private_regular_file(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|_| HostError::UnsafeState)?;
            file.sync_all().map_err(|_| HostError::UnsafeState)?;
            validate_private_regular_file(path)
        }
        Err(_) => Err(HostError::UnsafeState),
    }
}

#[cfg(target_os = "linux")]
fn validate_private_regular_file(path: &Path) -> Result<(), HostError> {
    use std::os::unix::fs::MetadataExt;

    let metadata = std::fs::symlink_metadata(path).map_err(|_| HostError::UnsafeState)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(HostError::UnsafeState);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn refuse_existing_socket_path(path: &Path) -> Result<(), HostError> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(HostError::UnsafeState),
    }
}

#[cfg(target_os = "linux")]
fn set_private_mode(path: &Path) -> Result<(), HostError> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| HostError::UnsafeState)
}

#[cfg(target_os = "linux")]
fn validate_private_socket(path: &Path) -> Result<(), HostError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let metadata = std::fs::symlink_metadata(path).map_err(|_| HostError::UnsafeState)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(HostError::UnsafeState);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
impl Drop for KernelHost {
    fn drop(&mut self) {
        if validate_private_socket(&self.socket_path).is_ok() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    /// A stand-in delivered-artifact digest (ADR-0047): a delivery names what it delivered. Nothing
    /// below inspects it — comparing it against the agreed deliverable is verification, not delivery.
    fn delivered_digest() -> satbraid_protocol::DeliverableRef {
        satbraid_protocol::DeliverableRef::new(satbraid_protocol::ContentDigest::from_bytes(
            [7; 32],
        ))
    }

    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use k256::schnorr::signature::hazmat::PrehashSigner;
    use satbraid_contracts::{ContractEvent, EventKind};
    use satbraid_core::{
        AnchorError, HardenedKernelConfig, JournalCheckpoint, KernelError, RollbackAnchor,
        TrustedTimeAnchor, TrustedTimeError, TrustedTimeSource,
    };
    use satbraid_payments::{
        AuthenticatedPaymentBinding, InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentError,
    };
    use satbraid_protocol::contract::{Deadline, DeliverableRef, EvidenceRequirement, Milestone};
    use satbraid_protocol::encoding::{encode, tagged_hash};
    use satbraid_protocol::{AgentId, ContentDigest, Contract, Msat};
    use satbraid_risk::{PaymentApproval, RiskLimits, SignedPaymentApproval, Timestamp};
    use satbraid_wallet_policy::PaymentPermit;
    use sha2::{Digest, Sha256};

    use super::*;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    fn private_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "satbraid-kernel-host-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn capability(byte: u8) -> TransportCapability {
        TransportCapability::from_bytes([byte; 32]).unwrap()
    }

    fn no_kernel(_: &Path) -> Result<HardenedKernel, ()> {
        Err(())
    }

    #[derive(Default)]
    struct JournalAnchorState(Option<JournalCheckpoint>);

    struct MemoryJournalAnchor(Arc<Mutex<JournalAnchorState>>);

    impl RollbackAnchor for MemoryJournalAnchor {
        fn load(&mut self) -> Result<Option<JournalCheckpoint>, AnchorError> {
            Ok(self.0.lock().unwrap().0)
        }

        fn compare_and_advance(
            &mut self,
            expected: Option<JournalCheckpoint>,
            next: JournalCheckpoint,
        ) -> Result<(), AnchorError> {
            let mut state = self.0.lock().unwrap();
            if state.0 != expected {
                return Err(AnchorError::Conflict);
            }
            state.0 = Some(next);
            Ok(())
        }
    }

    #[derive(Default)]
    struct TimeAnchorState(Option<u64>);

    struct MemoryTimeAnchor(Arc<Mutex<TimeAnchorState>>);

    impl TrustedTimeAnchor for MemoryTimeAnchor {
        fn load(&mut self) -> Result<Option<u64>, TrustedTimeError> {
            Ok(self.0.lock().unwrap().0)
        }

        fn compare_and_advance(
            &mut self,
            expected: Option<u64>,
            next: u64,
        ) -> Result<(), TrustedTimeError> {
            let mut state = self.0.lock().unwrap();
            if state.0 != expected {
                return Err(TrustedTimeError::AnchorConflict);
            }
            state.0 = Some(next);
            Ok(())
        }
    }

    struct CountingTime {
        calls: Arc<AtomicUsize>,
    }

    impl TrustedTimeSource for CountingTime {
        fn unix_seconds(&mut self) -> Result<u64, TrustedTimeError> {
            let offset = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(1_000u64.saturating_add(offset as u64))
        }
    }

    struct NoPaymentRail;

    impl InvoiceRail for NoPaymentRail {
        fn validate_invoice(
            &self,
            _: &str,
            _: &AuthenticatedPaymentBinding,
            _: Timestamp,
        ) -> Result<Timestamp, PaymentError> {
            Err(PaymentError::InvalidInvoice)
        }

        fn pay_invoice(&self, _: PaymentPermit, _: &str) -> Result<InvoiceReceipt, PaymentError> {
            Err(PaymentError::Timeout)
        }

        fn lookup_payment(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
            Ok(InvoiceLookup::NotFound)
        }
    }

    struct SuccessfulRail {
        calls: Arc<AtomicUsize>,
        preimage: [u8; 32],
    }

    impl InvoiceRail for SuccessfulRail {
        fn validate_invoice(
            &self,
            _: &str,
            _: &AuthenticatedPaymentBinding,
            _: Timestamp,
        ) -> Result<Timestamp, PaymentError> {
            Ok(Timestamp::from_u64(2_000))
        }

        fn pay_invoice(
            &self,
            permit: PaymentPermit,
            _: &str,
        ) -> Result<InvoiceReceipt, PaymentError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let scope = permit.scope();
            Ok(InvoiceReceipt::new(
                self.preimage,
                scope.recipient_amount,
                permit.maximum_debit(),
            ))
        }

        fn lookup_payment(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
            Ok(InvoiceLookup::NotFound)
        }
    }

    fn hardened_kernel(
        path: &Path,
        time_calls: Arc<AtomicUsize>,
    ) -> Result<HardenedKernel, KernelError> {
        hardened_kernel_with_rail(path, time_calls, Box::new(NoPaymentRail))
    }

    fn hardened_kernel_with_rail(
        path: &Path,
        time_calls: Arc<AtomicUsize>,
        rail: Box<dyn InvoiceRail>,
    ) -> Result<HardenedKernel, KernelError> {
        let large = Msat::from_u64(u64::MAX / 4);
        HardenedKernel::open(
            path,
            Box::new(MemoryJournalAnchor(Arc::new(Mutex::new(
                JournalAnchorState::default(),
            )))),
            Box::new(CountingTime { calls: time_calls }),
            Box::new(MemoryTimeAnchor(Arc::new(Mutex::new(
                TimeAnchorState::default(),
            )))),
            HardenedKernelConfig::new(
                60,
                RiskLimits::new(large, large, large, large, large, large),
                Msat::from_u64(10),
            ),
            rail,
        )
    }

    fn approved_hardened_kernel(
        path: &Path,
        time_calls: Arc<AtomicUsize>,
        rail_calls: Arc<AtomicUsize>,
        preimage: [u8; 32],
    ) -> Result<HardenedKernel, KernelError> {
        let large = Msat::from_u64(1_000);
        HardenedKernel::open(
            path,
            Box::new(MemoryJournalAnchor(Arc::new(Mutex::new(
                JournalAnchorState::default(),
            )))),
            Box::new(CountingTime { calls: time_calls }),
            Box::new(MemoryTimeAnchor(Arc::new(Mutex::new(
                TimeAnchorState::default(),
            )))),
            HardenedKernelConfig::new(
                60,
                RiskLimits::new(large, large, large, large, large, Msat::from_u64(100)),
                Msat::from_u64(10),
            )
            .with_human_approver(agent(7)),
            Box::new(SuccessfulRail {
                calls: rail_calls,
                preimage,
            }),
        )
    }

    fn signing_key(seed: u8) -> k256::schnorr::SigningKey {
        k256::schnorr::SigningKey::from_bytes(&[seed; 32]).unwrap()
    }

    fn agent(seed: u8) -> AgentId {
        AgentId::from_bytes(signing_key(seed).verifying_key().to_bytes().into())
    }

    fn sample_contract() -> Contract {
        let buyer = agent(1);
        let seller = agent(2);
        let milestones = vec![Milestone::new(
            MilestoneId::from_u32(0),
            Msat::from_u64(500),
            DeliverableRef::new(ContentDigest::from_bytes([3; 32])),
            EvidenceRequirement::Deterministic,
            Deadline::Unspecified,
        )];
        let id = satbraid_protocol::encoding::domain::derive_contract_id(
            &buyer,
            &seller,
            &milestones,
            None,
        )
        .unwrap();
        Contract::new(id, buyer, seller, milestones)
    }

    fn sign_event(event: ContractEvent, seed: u8) -> SignedContractEvent {
        let body = encode(&satbraid_contracts::encoding::event_body_to_value(&event)).unwrap();
        let signature = signing_key(seed)
            .sign_prehash(&tagged_hash(b"satbraid/v0/sig/event", &body))
            .unwrap();
        SignedContractEvent::new(event, signature.to_bytes())
    }

    fn opened_event(contract: &Contract) -> SignedContractEvent {
        sign_event(
            ContractEvent::new(
                *contract.id(),
                1,
                *contract.buyer(),
                EventKind::Opened(contract.clone()),
            ),
            1,
        )
    }

    fn delivered_event(contract: &Contract) -> SignedContractEvent {
        sign_event(
            ContractEvent::new(
                *contract.id(),
                2,
                *contract.seller(),
                EventKind::MilestoneDelivered(MilestoneId::from_u32(0), delivered_digest()),
            ),
            2,
        )
    }

    fn accepted_event(contract: &Contract) -> SignedContractEvent {
        sign_event(
            ContractEvent::new(
                *contract.id(),
                3,
                *contract.buyer(),
                EventKind::MilestoneAccepted(MilestoneId::from_u32(0)),
            ),
            1,
        )
    }

    fn signed_binding(
        contract: &Contract,
        invoice: &str,
        preimage: [u8; 32],
    ) -> SignedPaymentBinding {
        let binding = satbraid_payments::PaymentBinding {
            contract: *contract.id(),
            contract_digest: satbraid_payments::PaymentBinding::document_digest(contract).unwrap(),
            milestone: MilestoneId::from_u32(0),
            seller: *contract.seller(),
            amount: contract.milestones()[0].amount(),
            invoice_digest: satbraid_protocol::encoding::content_digest(invoice.as_bytes()),
            payment_hash: Sha256::digest(preimage).into(),
            expires_at: 2_000,
        };
        let signature = signing_key(2)
            .sign_prehash(&binding.signing_digest().unwrap())
            .unwrap();
        SignedPaymentBinding::new(binding, signature.to_bytes())
    }

    fn signed_approval(binding: SignedPaymentBinding) -> SignedPaymentApproval {
        let binding = binding.binding();
        let approval = PaymentApproval {
            contract: binding.contract,
            counterparty: binding.seller,
            milestone: binding.milestone,
            invoice_digest: binding.invoice_digest,
            payment_hash: binding.payment_hash,
            recipient_amount: binding.amount,
            maximum_debit: Msat::from_u64(510),
            expires_at: 1_500,
            nonce: [72; 32],
        };
        let signature = signing_key(7)
            .sign_prehash(&approval.signing_digest().unwrap())
            .unwrap();
        SignedPaymentApproval::new(approval, signature.to_bytes())
    }

    #[test]
    fn startup_enforces_private_owned_artifacts_and_exclusive_socket() {
        let state = private_dir();
        let calls = Arc::new(AtomicUsize::new(0));
        let host = KernelHost::bind(
            &state,
            capability(1),
            nix::unistd::Uid::effective().as_raw(),
            None,
            |path| hardened_kernel(path, Arc::clone(&calls)),
        )
        .unwrap();
        assert_eq!(
            std::fs::symlink_metadata(state.join(JOURNAL_FILE_NAME))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::symlink_metadata(state.join(SOCKET_FILE_NAME))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        assert!(matches!(
            KernelHost::bind(
                &state,
                capability(2),
                nix::unistd::Uid::effective().as_raw(),
                None,
                |path| hardened_kernel(path, Arc::new(AtomicUsize::new(0)))
            ),
            Err(HostError::UnsafeState)
        ));
        drop(host);
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn startup_refuses_permissive_and_symlink_state() {
        let permissive = private_dir();
        std::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            KernelHost::bind(&permissive, capability(1), 0, None, no_kernel),
            Err(HostError::UnsafeState)
        ));

        let parent = private_dir();
        let target = parent.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = parent.join("link");
        symlink(&target, &link).unwrap();
        assert!(matches!(
            KernelHost::bind(&link, capability(1), 0, None, no_kernel),
            Err(HostError::UnsafeState)
        ));
        std::fs::remove_dir_all(permissive).unwrap();
        std::fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn startup_refuses_unsafe_journal_and_existing_socket_paths() {
        let permissive_journal = private_dir();
        let journal = permissive_journal.join(JOURNAL_FILE_NAME);
        std::fs::write(&journal, []).unwrap();
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            KernelHost::bind(&permissive_journal, capability(1), 0, None, no_kernel),
            Err(HostError::UnsafeState)
        ));

        let linked_journal = private_dir();
        let target = linked_journal.join("target");
        std::fs::write(&target, []).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, linked_journal.join(JOURNAL_FILE_NAME)).unwrap();
        assert!(matches!(
            KernelHost::bind(&linked_journal, capability(1), 0, None, no_kernel),
            Err(HostError::UnsafeState)
        ));

        let occupied_socket = private_dir();
        std::fs::write(occupied_socket.join(SOCKET_FILE_NAME), []).unwrap();
        assert!(matches!(
            KernelHost::bind(&occupied_socket, capability(1), 0, None, no_kernel),
            Err(HostError::UnsafeState)
        ));
        assert!(!occupied_socket.join(JOURNAL_FILE_NAME).exists());

        std::fs::remove_dir_all(permissive_journal).unwrap();
        std::fs::remove_dir_all(linked_journal).unwrap();
        std::fs::remove_dir_all(occupied_socket).unwrap();
    }

    #[test]
    fn authentication_and_framing_fail_before_economic_decode_or_time() {
        let state = private_dir();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut host = KernelHost::bind(
            &state,
            capability(7),
            nix::unistd::Uid::effective().as_raw(),
            None,
            |path| hardened_kernel(path, Arc::clone(&calls)),
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let socket = state.join(SOCKET_FILE_NAME);
        let server = std::thread::spawn(move || {
            let results: Vec<_> = (0..4).map(|_| host.serve_once()).collect();
            results
        });

        let mut bad = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        bad.write_all(AUTH_MAGIC).unwrap();
        bad.write_all(&[8; 32]).unwrap();
        drop(bad);

        let mut malformed = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        malformed.write_all(AUTH_MAGIC).unwrap();
        malformed.write_all(&[7; 32]).unwrap();
        write_frame(&mut malformed, &[0xff]).unwrap();
        drop(malformed);

        let mut oversized = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        oversized.write_all(AUTH_MAGIC).unwrap();
        oversized.write_all(&[7; 32]).unwrap();
        oversized
            .write_all(
                &u32::try_from(MAX_REQUEST_BYTES.saturating_add(1))
                    .unwrap()
                    .to_be_bytes(),
            )
            .unwrap();
        drop(oversized);

        let client = KernelClient::new(&socket, capability(7));
        client
            .apply_event(&opened_event(&sample_contract()))
            .unwrap();
        let results = server.join().unwrap();
        assert!(matches!(results[0], Err(HostError::Authentication)));
        assert!(matches!(results[1], Err(HostError::Protocol(_))));
        assert!(matches!(
            results[2],
            Err(HostError::Protocol(HostProtocolError::TooLarge))
        ));
        assert!(results[3].is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn wrong_peer_uid_is_refused_before_capability_read() {
        let state = private_dir();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut host = KernelHost::bind(&state, capability(4), u32::MAX, None, |path| {
            hardened_kernel(path, Arc::clone(&calls))
        })
        .unwrap();
        let socket = state.join(SOCKET_FILE_NAME);
        let server = std::thread::spawn(move || host.serve_once());
        let _stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
        assert!(matches!(
            server.join().unwrap(),
            Err(HostError::Authentication)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn disconnect_after_payment_cannot_redispatch() {
        let state = private_dir();
        let time_calls = Arc::new(AtomicUsize::new(0));
        let rail_calls = Arc::new(AtomicUsize::new(0));
        let preimage = [42; 32];
        let mut host = KernelHost::bind(
            &state,
            capability(6),
            nix::unistd::Uid::effective().as_raw(),
            None,
            |path| {
                hardened_kernel_with_rail(
                    path,
                    Arc::clone(&time_calls),
                    Box::new(SuccessfulRail {
                        calls: Arc::clone(&rail_calls),
                        preimage,
                    }),
                )
            },
        )
        .unwrap();
        let socket = state.join(SOCKET_FILE_NAME);
        let server = std::thread::spawn(move || {
            let results: Vec<_> = (0..6).map(|_| host.serve_once()).collect();
            results
        });
        let client = KernelClient::new(&socket, capability(6));
        let contract = sample_contract();
        client.apply_event(&opened_event(&contract)).unwrap();
        client.apply_event(&delivered_event(&contract)).unwrap();
        client.apply_event(&accepted_event(&contract)).unwrap();

        let invoice = "synthetic process-boundary invoice";
        let binding = signed_binding(&contract, invoice, preimage);
        let payload = Request::PayInvoice {
            signed: binding,
            invoice: invoice.to_owned(),
        }
        .encode()
        .unwrap();
        let mut disconnected = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        disconnected.write_all(AUTH_MAGIC).unwrap();
        disconnected.write_all(&[6; 32]).unwrap();
        write_frame(&mut disconnected, &payload).unwrap();
        disconnected.shutdown(std::net::Shutdown::Both).unwrap();
        drop(disconnected);

        assert_eq!(
            client
                .payment_status(*contract.id(), MilestoneId::from_u32(0))
                .unwrap(),
            PaymentStatus::Succeeded
        );
        assert!(matches!(
            client.pay_invoice(&binding, invoice),
            Err(HostError::EconomicRefusal)
        ));
        let results = server.join().unwrap();
        assert_eq!(results.len(), 6);
        assert_eq!(rail_calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn exact_human_approval_crosses_ipc_and_dispatches_once() {
        let state = private_dir();
        let time_calls = Arc::new(AtomicUsize::new(0));
        let rail_calls = Arc::new(AtomicUsize::new(0));
        let preimage = [42; 32];
        let mut host = KernelHost::bind(
            &state,
            capability(9),
            nix::unistd::Uid::effective().as_raw(),
            None,
            |path| {
                approved_hardened_kernel(
                    path,
                    Arc::clone(&time_calls),
                    Arc::clone(&rail_calls),
                    preimage,
                )
            },
        )
        .unwrap();
        let socket = state.join(SOCKET_FILE_NAME);
        let server = std::thread::spawn(move || {
            let results: Vec<_> = (0..6).map(|_| host.serve_once()).collect();
            results
        });
        let client = KernelClient::new(socket, capability(9));
        let contract = sample_contract();
        client.apply_event(&opened_event(&contract)).unwrap();
        client.apply_event(&delivered_event(&contract)).unwrap();
        client.apply_event(&accepted_event(&contract)).unwrap();
        let invoice = "synthetic approved process-boundary invoice";
        let binding = signed_binding(&contract, invoice, preimage);
        assert!(matches!(
            client.pay_invoice(&binding, invoice),
            Err(HostError::EconomicRefusal)
        ));
        let approval = signed_approval(binding);
        assert_eq!(
            client
                .pay_invoice_with_approval(&binding, invoice, &approval)
                .unwrap(),
            PaymentStatus::Succeeded
        );
        assert!(matches!(
            client.pay_invoice_with_approval(&binding, invoice, &approval),
            Err(HostError::EconomicRefusal)
        ));
        let results = server.join().unwrap();
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(rail_calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn seller_work_admission_and_settlement_cross_ipc() {
        let state = private_dir();
        let time_calls = Arc::new(AtomicUsize::new(0));
        let unit_cost = WorkCost::from_msat(Msat::from_u64(700));
        let seller_limits = SellerLimits::new(unit_cost, unit_cost, unit_cost);
        let mut host = KernelHost::bind(
            &state,
            capability(20),
            nix::unistd::Uid::effective().as_raw(),
            Some(seller_limits),
            |path| hardened_kernel(path, Arc::clone(&time_calls)),
        )
        .unwrap();
        let socket = state.join(SOCKET_FILE_NAME);
        let server = std::thread::spawn(move || {
            let results: Vec<_> = (0..5).map(|_| host.serve_once()).collect();
            results
        });
        let client = KernelClient::new(socket, capability(20));
        let contract = ContractId::from_bytes([9; 32]);
        let counterparty = agent(2);
        let amount = Msat::from_u64(700);

        // Admits the first unit against the whole (per-contract == per-counterparty == global)
        // budget.
        let preimage_one = [1u8; 32];
        let hash_one: [u8; 32] = Sha256::digest(preimage_one).into();
        client
            .begin_seller_work(contract, counterparty, unit_cost, hash_one, amount)
            .unwrap();

        // Budget is exhausted: a second unit is refused before any settlement narrows it back.
        let hash_two: [u8; 32] = Sha256::digest([2u8; 32]).into();
        assert!(matches!(
            client.begin_seller_work(contract, counterparty, unit_cost, hash_two, amount),
            Err(HostError::EconomicRefusal)
        ));

        // An unbound payment hash releases nothing.
        assert!(matches!(
            client.note_seller_settlement([9u8; 32], preimage_one, amount, amount),
            Err(HostError::EconomicRefusal)
        ));

        // The real preimage and amount release exactly the reserved cost.
        assert_eq!(
            client
                .note_seller_settlement(hash_one, preimage_one, amount, amount)
                .unwrap(),
            700
        );

        // Budget reopened: a fresh unit is admitted again.
        let hash_three: [u8; 32] = Sha256::digest([3u8; 32]).into();
        client
            .begin_seller_work(contract, counterparty, unit_cost, hash_three, amount)
            .unwrap();

        let results = server.join().unwrap();
        assert!(results.iter().all(Result::is_ok));
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn seller_requests_refused_when_no_seller_ledger_configured() {
        let state = private_dir();
        let time_calls = Arc::new(AtomicUsize::new(0));
        let mut host = KernelHost::bind(
            &state,
            capability(21),
            nix::unistd::Uid::effective().as_raw(),
            None,
            |path| hardened_kernel(path, Arc::clone(&time_calls)),
        )
        .unwrap();
        let socket = state.join(SOCKET_FILE_NAME);
        let server = std::thread::spawn(move || host.serve_once());
        let client = KernelClient::new(socket, capability(21));
        let contract = ContractId::from_bytes([9; 32]);
        let counterparty = agent(2);
        let unit_cost = WorkCost::from_msat(Msat::from_u64(700));
        assert!(matches!(
            client.begin_seller_work(
                contract,
                counterparty,
                unit_cost,
                [1u8; 32],
                Msat::from_u64(700),
            ),
            Err(HostError::EconomicRefusal)
        ));
        server.join().unwrap().unwrap();
        std::fs::remove_dir_all(state).unwrap();
    }
}

/// Budget relaying is the one part of the request handler that is not Unix-socket-bound, so it is
/// tested on every platform this repository builds on rather than on Linux alone (ADR-0046).
#[cfg(test)]
mod budget_relay_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use k256::schnorr::signature::hazmat::PrehashSigner;
    use satbraid_core::{
        AnchorError, HardenedKernelConfig, JournalCheckpoint, RollbackAnchor, TrustedTimeAnchor,
        TrustedTimeError, TrustedTimeSource,
    };
    use satbraid_payments::{
        AuthenticatedPaymentBinding, InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentError,
    };
    #[cfg(unix)]
    use satbraid_risk::budget::ContractBudget;
    use satbraid_risk::budget_command::{BudgetAction, BudgetCommand, BudgetConfig, ReserveLayout};
    use satbraid_risk::{RiskLimits, Timestamp};
    use satbraid_wallet_policy::PaymentPermit;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    const LEDGER: [u8; 32] = [6; 32];
    const OWNER_SEED: u8 = 8;

    struct NoRail;

    impl InvoiceRail for NoRail {
        fn validate_invoice(
            &self,
            _: &str,
            _: &AuthenticatedPaymentBinding,
            _: Timestamp,
        ) -> Result<Timestamp, PaymentError> {
            Err(PaymentError::InvalidInvoice)
        }

        fn pay_invoice(&self, _: PaymentPermit, _: &str) -> Result<InvoiceReceipt, PaymentError> {
            Err(PaymentError::NodeUnreachable)
        }

        fn lookup_payment(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
            Ok(InvoiceLookup::NotFound)
        }
    }

    struct MemoryAnchor(Mutex<Option<JournalCheckpoint>>);

    impl RollbackAnchor for MemoryAnchor {
        fn load(&mut self) -> Result<Option<JournalCheckpoint>, AnchorError> {
            Ok(*self.0.lock().unwrap())
        }

        fn compare_and_advance(
            &mut self,
            expected: Option<JournalCheckpoint>,
            next: JournalCheckpoint,
        ) -> Result<(), AnchorError> {
            let mut state = self.0.lock().unwrap();
            if *state != expected {
                return Err(AnchorError::Conflict);
            }
            *state = Some(next);
            Ok(())
        }
    }

    struct StepTime(Arc<AtomicU64>);

    impl TrustedTimeSource for StepTime {
        fn unix_seconds(&mut self) -> Result<u64, TrustedTimeError> {
            Ok(self.0.fetch_add(1, Ordering::SeqCst))
        }
    }

    struct MemoryTimeAnchor(Mutex<Option<u64>>);

    impl TrustedTimeAnchor for MemoryTimeAnchor {
        fn load(&mut self) -> Result<Option<u64>, TrustedTimeError> {
            Ok(*self.0.lock().unwrap())
        }

        fn compare_and_advance(
            &mut self,
            expected: Option<u64>,
            next: u64,
        ) -> Result<(), TrustedTimeError> {
            let mut state = self.0.lock().unwrap();
            if *state != expected {
                return Err(TrustedTimeError::AnchorConflict);
            }
            *state = Some(next);
            Ok(())
        }
    }

    fn signing_key(seed: u8) -> k256::schnorr::SigningKey {
        k256::schnorr::SigningKey::from_bytes(&[seed; 32]).unwrap()
    }

    fn agent(seed: u8) -> AgentId {
        AgentId::from_bytes(signing_key(seed).verifying_key().to_bytes().into())
    }

    fn kernel() -> (HardenedKernel, PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "satbraid-budget-relay-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        let large = Msat::from_u64(u64::MAX / 4);
        let kernel = HardenedKernel::open(
            path.join(JOURNAL_FILE_NAME),
            Box::new(MemoryAnchor(Mutex::new(None))),
            Box::new(StepTime(Arc::new(AtomicU64::new(1_000)))),
            Box::new(MemoryTimeAnchor(Mutex::new(None))),
            HardenedKernelConfig::new(
                60,
                RiskLimits::new(large, large, large, large, large, large),
                Msat::from_u64(10),
            ),
            Box::new(NoRail),
        )
        .unwrap();
        (kernel, path)
    }

    fn signed(sequence: u64, action: BudgetAction, seed: u8) -> SignedBudgetCommand {
        let command = BudgetCommand {
            ledger_id: LEDGER,
            sequence,
            expires_at: Timestamp::from_u64(100_000),
            action,
        };
        let signature: k256::schnorr::Signature = signing_key(seed)
            .sign_prehash(&command.signing_digest().unwrap())
            .unwrap();
        SignedBudgetCommand {
            command,
            signature: signature.to_bytes(),
        }
    }

    #[test]
    fn an_unconfigured_host_reports_no_budget_and_applies_nothing() {
        let (kernel, path) = kernel();
        assert_eq!(budget_response(&kernel), Response::Budget(None));
        assert_eq!(
            apply_budget_command(
                &kernel,
                &signed(
                    0,
                    BudgetAction::Refill {
                        account: agent(1),
                        amount: Msat::from_u64(10),
                    },
                    OWNER_SEED,
                )
            ),
            Response::Refused
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn an_owner_command_moves_money_and_a_forged_one_does_not() {
        let (kernel, path) = kernel();
        kernel
            .configure_budget(BudgetConfig {
                ledger_id: LEDGER,
                owner: agent(OWNER_SEED),
                root: agent(1),
                endowed: Msat::from_u64(10_000),
                layout: ReserveLayout::SharedWallet,
            })
            .unwrap();
        let refill = BudgetAction::Refill {
            account: agent(1),
            amount: Msat::from_u64(1_000),
        };
        assert_eq!(
            apply_budget_command(&kernel, &signed(0, refill, OWNER_SEED)),
            Response::Updated
        );
        // Same command, a non-owner signer: holding the transport capability is not authority.
        assert_eq!(
            apply_budget_command(&kernel, &signed(1, refill, 2)),
            Response::Refused
        );
        // Replaying the owner's own first command is refused too: the sequence has moved on.
        assert_eq!(
            apply_budget_command(&kernel, &signed(0, refill, OWNER_SEED)),
            Response::Refused
        );
        let Response::Budget(Some(totals)) = budget_response(&kernel) else {
            panic!("a configured host must report totals");
        };
        assert_eq!(totals.endowed, 10_000);
        assert_eq!(totals.reserve, 9_000);
        assert_eq!(totals.operating, 1_000);
        assert_eq!(totals.next_sequence, 1);
        assert_eq!(totals.held, 0);
        assert_eq!(totals.spent, 0);
        let _ = std::fs::remove_dir_all(path);
    }

    // `Request`/`Response::decode` are the server side of the wire and are compiled on Unix
    // only, so these two run on the supported target rather than on the development host.
    #[cfg(unix)]
    #[test]
    fn budget_requests_survive_a_round_trip_through_the_wire_codec() {
        let command = signed(
            3,
            BudgetAction::Grant(ContractBudget {
                account: agent(1),
                contract: ContractId::from_bytes([9; 32]),
                seller: agent(2),
                cap: Msat::from_u64(510),
                expires_at: Timestamp::from_u64(4_000),
            }),
            OWNER_SEED,
        );
        let request = Request::ApplyBudgetCommand(Box::new(command));
        assert_eq!(
            Request::decode(&request.encode().unwrap()).unwrap(),
            request
        );
        assert_eq!(
            Request::decode(&Request::BudgetStatus.encode().unwrap()).unwrap(),
            Request::BudgetStatus
        );
        let totals = BudgetTotalsWire {
            endowed: 10_000,
            reserve: 9_000,
            operating: 400,
            earmarked: 510,
            held: 0,
            spent: 90,
            next_sequence: 4,
        };
        for response in [Response::Budget(Some(totals)), Response::Budget(None)] {
            assert_eq!(
                Response::decode(&response.encode().unwrap()).unwrap(),
                response
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_mutated_budget_command_frame_is_refused_rather_than_reinterpreted() {
        let request = Request::ApplyBudgetCommand(Box::new(signed(
            0,
            BudgetAction::Refill {
                account: agent(1),
                amount: Msat::from_u64(1_000),
            },
            OWNER_SEED,
        )));
        let encoded = request.encode().unwrap();
        for index in 0..encoded.len() {
            let mut mutated = encoded.clone();
            mutated[index] ^= 0x01;
            match Request::decode(&mutated) {
                Err(_) => {}
                Ok(decoded) => assert_ne!(
                    decoded, request,
                    "a flipped bit decoded back to the original command"
                ),
            }
        }
    }
}
