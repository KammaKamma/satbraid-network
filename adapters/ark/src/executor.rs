//! [`ArkExecutor`]: a `satbraid_lightning::InvoiceExecutor` backed by `bark-wallet`.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bark::ark::lightning::{Invoice, PaymentHash};
use bark::bip39::Mnemonic;
use bark::lightning_invoice::Bolt11Invoice;
use bark::movement::{Movement, MovementStatus};
use bark::subsystem::Subsystem;
use bark::{Config, OpenWalletArgs, Wallet, WalletSeed};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::Network as BitcoinNetwork;
use satbraid_lightning::InvoiceExecutor;
use satbraid_payments::{InvoiceLookup, InvoiceReceipt, PaymentError};
use satbraid_primitives::money::{Msat, Sat};
use satbraid_wallet_policy::PaymentPermit;
use thiserror::Error;

/// The one network this executor can ever be opened on. Hard-coded, never caller-selectable:
/// `bark-wallet`'s own guidance is "signet or testnet only", stricter than this project's usual
/// regtest-or-better default (see `docs/ADR/0039-ark-bark-integration-proposal.md`).
const NETWORK: BitcoinNetwork = BitcoinNetwork::Signet;

/// Upper bound on how long one [`ArkExecutor::execute`] call waits for a send to settle, in
/// seconds. Not an Ark protocol value: this rail's own dispatch-policy choice, matching the order
/// of magnitude `adapters/breez` uses. A send still in flight at the deadline is reported as
/// [`PaymentError::Timeout`], never as a failure — bark keeps driving it.
const COMPLETION_TIMEOUT_SECS: u64 = 30;

/// How often [`ArkExecutor::execute`] re-reads a send's state while waiting.
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Refusal constructing an [`ArkExecutor`]. Never carries the mnemonic, a server URL or any
/// wallet detail that could leak secret material into a log line.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ArkExecutorError {
    /// The mnemonic did not parse as BIP-39. The mnemonic itself is never echoed.
    #[error("invalid mnemonic")]
    InvalidMnemonic,
    /// `bark-wallet` refused to open or connect. The underlying cause stays server-local.
    #[error("ark wallet connection failed")]
    Connect,
    /// The blocking Tokio runtime bridging this synchronous executor to the async wallet could
    /// not be created.
    #[error("could not start the local async runtime")]
    Runtime,
}

/// Lightning payment executor backed by an open `bark-wallet` [`Wallet`], paying BOLT11 invoices
/// out of Ark vTXOs via the Ark server's Lightning gateway.
///
/// Every call is synchronous (matching [`InvoiceExecutor`]'s contract) and internally blocks on
/// its own dedicated Tokio runtime — the wallet is fully async. **Signet only**; see the crate
/// docs for why no other network is reachable from this type, and for the trust posture
/// (seed-based, in-process custody; `bark-wallet`'s own beta/corruption warning).
pub struct ArkExecutor {
    wallet: Wallet,
    runtime: tokio::runtime::Runtime,
}

impl ArkExecutor {
    /// Opens (creating if absent) a signet `bark-wallet` from a BIP-39 mnemonic. See the crate
    /// docs' "Trust posture" section: this hands full signing authority to `bark-wallet`, in this
    /// process, and `bark-wallet` states that updating it may corrupt the wallet.
    ///
    /// `server_address` (the Ark server) and `esplora_address` (the chain source) are the
    /// caller's own choices — this crate defaults to neither and names no hosted service
    /// (`CLAUDE.md` mission, ADR-0034). `datadir` is a private, caller-owned directory bark may
    /// persist wallet state and its lock file under; it is never created or defaulted here beyond
    /// what `bark-wallet` itself does with it.
    ///
    /// # Errors
    /// [`ArkExecutorError::InvalidMnemonic`] if the mnemonic does not parse,
    /// [`ArkExecutorError::Runtime`] if the local async runtime cannot start, or
    /// [`ArkExecutorError::Connect`] if `bark-wallet` refuses to open or reach its servers.
    pub fn connect(
        mnemonic: &str,
        server_address: String,
        esplora_address: String,
        datadir: PathBuf,
    ) -> Result<Self, ArkExecutorError> {
        let mnemonic: Mnemonic = mnemonic
            .parse()
            .map_err(|_| ArkExecutorError::InvalidMnemonic)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|_| ArkExecutorError::Runtime)?;

        // Hard-coded, never caller-selectable: this executor never reaches any other network.
        let config = Config {
            server_address,
            esplora_address: Some(esplora_address),
            ..Config::network_default(NETWORK)
        };
        let seed = WalletSeed::new_from_mnemonic(NETWORK, &mnemonic);

        let wallet = runtime
            .block_on(Wallet::open(
                NETWORK,
                seed,
                config,
                OpenWalletArgs {
                    datadir: Some(datadir),
                    ..Default::default()
                },
            ))
            .map_err(|_| ArkExecutorError::Connect)?;

        Ok(Self { wallet, runtime })
    }

    fn unix_seconds() -> Result<u64, PaymentError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(|_| PaymentError::NodeUnreachable)
    }
}

/// The scalar facts of an invoice this executor cross-checks against the permit's scope, pulled
/// out of the parsed BOLT11 so the comparison is a pure function testable without a wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InvoiceFacts {
    network: BitcoinNetwork,
    payment_hash: [u8; 32],
    amount_msat: Option<u64>,
    /// Absolute expiry in Unix seconds; `None` if it overflowed (treated as unusable).
    expires_at_secs: Option<u64>,
}

impl InvoiceFacts {
    fn of(invoice: &Bolt11Invoice) -> Self {
        Self {
            network: invoice.network(),
            payment_hash: *invoice.payment_hash().as_ref(),
            amount_msat: invoice.amount_milli_satoshis(),
            expires_at_secs: invoice.expires_at().map(|at| at.as_secs()),
        }
    }
}

/// Re-checks, inside the executor and independently of the `InvoiceAdapter` in front of it, that
/// the invoice about to be dispatched is exactly the one the permit authorizes: signet, the
/// scoped payment hash, the scoped amount (exactly — `bark-wallet` pays whole sats, so a
/// sub-satoshi or amountless invoice cannot be paid exactly and is refused), and not yet expired.
///
/// Expiry is a strict boundary: `now == expires_at` is expired. Returns the exact whole-sat
/// amount to pay and the invoice's expiry.
fn check_invoice_against_scope(
    facts: &InvoiceFacts,
    scope_hash: [u8; 32],
    scope_amount: Msat,
    now: u64,
) -> Result<(u64, u64), PaymentError> {
    if facts.network != NETWORK
        || facts.payment_hash != scope_hash
        || facts.amount_msat != Some(scope_amount.to_u64())
    {
        return Err(PaymentError::InvalidInvoice);
    }
    let expires_at = facts.expires_at_secs.ok_or(PaymentError::InvalidInvoice)?;
    if now >= expires_at {
        return Err(PaymentError::InvalidInvoice);
    }
    let amount_sat = scope_amount
        .to_sat_exact()
        .map_err(|_| PaymentError::InvalidInvoice)?
        .to_u64();
    if amount_sat == 0 {
        return Err(PaymentError::InvalidInvoice);
    }
    Ok((amount_sat, expires_at))
}

/// Seconds `execute` may wait for settlement: the shortest of this rail's own cap, the remaining
/// permit-authorization window and the remaining invoice lifetime. Zero remaining time on either
/// bound is a refusal, not "wait zero seconds" — an off-by-one here would dispatch a payment the
/// permit no longer covers.
fn completion_window_secs(
    now: u64,
    authorization_expires_at: u64,
    invoice_expires_at: u64,
) -> Result<u64, PaymentError> {
    let authorization_left = authorization_expires_at
        .checked_sub(now)
        .filter(|left| *left > 0)
        .ok_or(PaymentError::InvalidInvoice)?;
    let invoice_left = invoice_expires_at
        .checked_sub(now)
        .filter(|left| *left > 0)
        .ok_or(PaymentError::InvalidInvoice)?;
    Ok(authorization_left
        .min(invoice_left)
        .min(COMPLETION_TIMEOUT_SECS))
}

/// Refuses a send whose server-quoted fee exceeds the fee headroom the permit leaves
/// (`maximum_debit - recipient_amount`). The bound is inclusive: a fee exactly equal to the
/// headroom is allowed, one satoshi more is not.
fn check_fee_within_headroom(fee_sat: u64, max_fee: Msat) -> Result<(), PaymentError> {
    let fee = Sat::from_u64(fee_sat)
        .to_msat()
        .map_err(|_| PaymentError::InvalidInvoice)?;
    if fee > max_fee {
        return Err(PaymentError::InvalidInvoice);
    }
    Ok(())
}

/// What `execute` should do given what the wallet already remembers about a payment hash.
/// Keying everything on the payment hash is the idempotency mechanism: `bark-wallet` itself keys
/// its send checkpoint and paid-invoice record on the hash and refuses a second start, and this
/// executor never starts a send for a hash the wallet already knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendPlan {
    /// Already paid: build the receipt from the durable record, dispatch nothing.
    ReturnPaid,
    /// A send is already in flight for this hash: resume waiting on it, never start another.
    Resume,
    /// The wallet has never seen this hash: quote the fee, then start one send.
    Start,
}

/// A coarse, comparable view of the wallet's per-hash send state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Observed {
    Unknown,
    InProgress { amount_sat: u64, fee_sat: u64 },
    Paid,
}

/// Decides the plan for an observed state. An in-flight send whose amount differs from the
/// scoped amount, or whose already-fixed fee exceeds the headroom, is *not* resumed — it is
/// reported as [`PaymentError::Uncertain`] (a payment for this hash exists that this permit does
/// not exactly cover; the kernel must reconcile by lookup, never dispatch anew).
fn plan_send(
    observed: Observed,
    scope_amount_sat: u64,
    max_fee: Msat,
) -> Result<SendPlan, PaymentError> {
    match observed {
        Observed::Paid => Ok(SendPlan::ReturnPaid),
        Observed::Unknown => Ok(SendPlan::Start),
        Observed::InProgress {
            amount_sat,
            fee_sat,
        } => {
            if amount_sat != scope_amount_sat
                || check_fee_within_headroom(fee_sat, max_fee).is_err()
            {
                return Err(PaymentError::Uncertain);
            }
            Ok(SendPlan::Resume)
        }
    }
}

/// The wallet-side accounting of one successful send, read from its movement record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SendFacts {
    amount_sat: u64,
    fee_sat: u64,
    /// Magnitude of the wallet balance's actual decrease, when the wallet reports one that is a
    /// decrease.
    effective_debit_sat: Option<u64>,
}

/// Finds the single successful Lightning-send movement for `hash` and extracts its accounting.
/// Zero matches, more than one success (ambiguous), or an empty/overflowing recipient list are
/// all [`PaymentError::InvalidReceipt`] — never guessed around.
fn send_facts_from_movements(
    movements: &[Movement],
    hash: [u8; 32],
) -> Result<SendFacts, PaymentError> {
    let wanted = PaymentHash::from(hash).to_string();
    let mut matches = movements.iter().filter(|movement| {
        movement.subsystem.is_subsystem(Subsystem::LIGHTNING_SEND)
            && movement.status == MovementStatus::Successful
            && movement
                .metadata
                .get("payment_hash")
                .and_then(serde_json_str)
                .is_some_and(|found| found == wanted)
    });
    let movement = matches.next().ok_or(PaymentError::InvalidReceipt)?;
    if matches.next().is_some() {
        return Err(PaymentError::InvalidReceipt);
    }
    let mut amount_sat = 0u64;
    for destination in &movement.sent_to {
        amount_sat = amount_sat
            .checked_add(destination.amount.to_sat())
            .ok_or(PaymentError::InvalidReceipt)?;
    }
    if amount_sat == 0 {
        return Err(PaymentError::InvalidReceipt);
    }
    let effective = movement.effective_balance.to_sat();
    Ok(SendFacts {
        amount_sat,
        fee_sat: movement.offchain_fee.to_sat(),
        effective_debit_sat: if effective < 0 {
            Some(effective.unsigned_abs())
        } else {
            None
        },
    })
}

/// Reads a string out of a movement-metadata JSON value.
fn serde_json_str(value: &serde_json::Value) -> Option<&str> {
    value.as_str()
}

/// Builds the receipt for a settled send, re-deriving everything rather than trusting the
/// wallet's claim of success: the preimage must hash to the expected payment hash; the amount
/// paid is the wallet's own recorded recipient amount (later compared to the scope by
/// `InvoiceReceipt::check`); the total debit is the *larger* of `amount + fee` and the wallet's
/// actual balance decrease, so an under-reported fee cannot slip under the debit ceiling.
fn receipt_from_parts(
    preimage: [u8; 32],
    expected_hash: [u8; 32],
    facts: SendFacts,
) -> Result<InvoiceReceipt, PaymentError> {
    if sha256::Hash::hash(&preimage).to_byte_array() != expected_hash {
        return Err(PaymentError::InvalidReceipt);
    }
    let amount = Sat::from_u64(facts.amount_sat)
        .to_msat()
        .map_err(|_| PaymentError::InvalidReceipt)?;
    let fee = Sat::from_u64(facts.fee_sat)
        .to_msat()
        .map_err(|_| PaymentError::InvalidReceipt)?;
    let mut total_debit = amount
        .checked_add(fee)
        .map_err(|_| PaymentError::InvalidReceipt)?;
    if let Some(effective) = facts.effective_debit_sat {
        let effective = Sat::from_u64(effective)
            .to_msat()
            .map_err(|_| PaymentError::InvalidReceipt)?;
        if effective > total_debit {
            total_debit = effective;
        }
    }
    Ok(InvoiceReceipt::new(preimage, amount, total_debit))
}

/// Maps any wallet-level failure to this project's rail vocabulary. Every failure stays equally
/// uninformative about counterparty conduct (`docs/security/WALLET_SECURITY.md` § 7, I-9):
/// nothing here claims to identify *why* a send failed.
fn map_wallet_error(_: anyhow::Error) -> PaymentError {
    PaymentError::NodeUnreachable
}

/// Coarse observed state plus, for a paid hash, the preimage bytes.
enum Snapshot {
    Unknown,
    InProgress { amount_sat: u64, fee_sat: u64 },
    Paid([u8; 32]),
}

impl Snapshot {
    fn observed(&self) -> Observed {
        match self {
            Snapshot::Unknown => Observed::Unknown,
            Snapshot::InProgress {
                amount_sat,
                fee_sat,
            } => Observed::InProgress {
                amount_sat: *amount_sat,
                fee_sat: *fee_sat,
            },
            Snapshot::Paid(_) => Observed::Paid,
        }
    }
}

impl ArkExecutor {
    /// Reads the wallet's memory of one payment hash without driving anything.
    async fn snapshot(&self, hash: [u8; 32]) -> Result<Snapshot, PaymentError> {
        use bark::actions::lightning::pay::LightningSendState;
        let state = self
            .wallet
            .lightning_send_state(PaymentHash::from(hash))
            .await
            .map_err(map_wallet_error)?;
        Ok(match state {
            LightningSendState::Unknown => Snapshot::Unknown,
            LightningSendState::InProgress(send) => Snapshot::InProgress {
                amount_sat: send.payment_amount.to_sat(),
                fee_sat: send.fee.to_sat(),
            },
            LightningSendState::Paid(paid) => Snapshot::Paid(paid.preimage.into()),
        })
    }

    /// Builds the receipt for a hash the wallet reports as paid.
    async fn paid_receipt(
        &self,
        hash: [u8; 32],
        preimage: [u8; 32],
    ) -> Result<InvoiceReceipt, PaymentError> {
        let movements = self
            .wallet
            .history()
            .await
            .map_err(|_| PaymentError::InvalidReceipt)?;
        let facts = send_facts_from_movements(&movements, hash)?;
        receipt_from_parts(preimage, hash, facts)
    }

    /// Whether the wallet has a failed/cancelled Lightning-send movement for this hash.
    async fn has_failed_movement(&self, hash: [u8; 32]) -> Result<bool, PaymentError> {
        let wanted = PaymentHash::from(hash).to_string();
        let movements = self.wallet.history().await.map_err(map_wallet_error)?;
        Ok(movements.iter().any(|movement| {
            movement.subsystem.is_subsystem(Subsystem::LIGHTNING_SEND)
                && matches!(
                    movement.status,
                    MovementStatus::Failed | MovementStatus::Canceled
                )
                && movement
                    .metadata
                    .get("payment_hash")
                    .and_then(serde_json_str)
                    .is_some_and(|found| found == wanted)
        }))
    }
}

impl InvoiceExecutor for ArkExecutor {
    fn now(&self) -> Result<u64, PaymentError> {
        Self::unix_seconds()
    }

    fn execute(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        let scope = permit.scope();
        let max_fee = permit
            .maximum_debit()
            .checked_sub(scope.recipient_amount)
            .map_err(|_| PaymentError::InvalidInvoice)?;

        // Re-derive, never trust: parse the exact bytes we are about to hand the wallet as a
        // BOLT11 invoice (a BOLT12 invoice or offer is refused here), then compare against scope.
        let bolt11: Bolt11Invoice = invoice.parse().map_err(|_| PaymentError::InvalidInvoice)?;
        let now = Self::unix_seconds()?;
        let authorization_expires_at = permit.authorization().expires_at().to_u64();
        if now >= authorization_expires_at {
            return Err(PaymentError::InvalidInvoice);
        }
        let (amount_sat, invoice_expires_at) = check_invoice_against_scope(
            &InvoiceFacts::of(&bolt11),
            scope.payment_hash,
            scope.recipient_amount,
            now,
        )?;
        let window = completion_window_secs(now, authorization_expires_at, invoice_expires_at)?;
        let hash = scope.payment_hash;

        let outcome = self.runtime.block_on(async {
            let plan = plan_send(self.snapshot(hash).await?.observed(), amount_sat, max_fee)?;
            match plan {
                SendPlan::ReturnPaid => {}
                SendPlan::Resume => {}
                SendPlan::Start => {
                    // Quote the fee before anything is dispatched: once bark starts a send the
                    // fee is fixed in its checkpoint and cannot be capped by us any more.
                    let estimate = self
                        .wallet
                        .estimate_lightning_send_fee(bitcoin::Amount::from_sat(amount_sat))
                        .await
                        .map_err(map_wallet_error)?;
                    check_fee_within_headroom(estimate.fee.to_sat(), max_fee)?;
                    let dispatch = self
                        .wallet
                        .pay_lightning_invoice(Invoice::from(bolt11.clone()), None, false)
                        .await;
                    if dispatch.is_err() {
                        // An error does not say whether anything was started. Ask the wallet:
                        // nothing recorded means nothing was started; anything recorded means
                        // the outcome is the polling loop's to establish, never assumed.
                        if matches!(self.snapshot(hash).await?, Snapshot::Unknown) {
                            return Err(PaymentError::RouteNotFound);
                        }
                    }
                }
            }

            let deadline = tokio::time::Instant::now()
                .checked_add(Duration::from_secs(window))
                .ok_or(PaymentError::Timeout)?;
            loop {
                match self.snapshot(hash).await? {
                    Snapshot::Paid(preimage) => return Ok(preimage),
                    Snapshot::Unknown => {
                        // The checkpoint is gone without a paid record: the wallet revoked the
                        // send. Report a plain failure, claiming no reason.
                        return Err(PaymentError::RouteNotFound);
                    }
                    Snapshot::InProgress { .. } => {
                        if tokio::time::Instant::now() >= deadline {
                            // Still in flight: not a failure, and not evidence of anything.
                            return Err(PaymentError::Timeout);
                        }
                        // Drive one step (idempotent, lock-guarded inside bark); errors are not
                        // conclusive either way and only mean "look again".
                        let _ = self
                            .wallet
                            .check_lightning_payment(PaymentHash::from(hash), false)
                            .await;
                        tokio::time::sleep(POLL_INTERVAL).await;
                    }
                }
            }
        })?;

        let receipt = self.runtime.block_on(self.paid_receipt(hash, outcome))?;
        receipt.check(scope, permit.maximum_debit())?;
        Ok(receipt)
    }

    fn lookup(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        self.runtime.block_on(async {
            match self.snapshot(payment_hash).await? {
                Snapshot::Paid(preimage) => Ok(InvoiceLookup::Succeeded(
                    self.paid_receipt(payment_hash, preimage).await?,
                )),
                Snapshot::InProgress { .. } => Ok(InvoiceLookup::Pending),
                Snapshot::Unknown => {
                    if self.has_failed_movement(payment_hash).await? {
                        Ok(InvoiceLookup::Failed)
                    } else {
                        Ok(InvoiceLookup::NotFound)
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use bark::movement::{MovementDestination, MovementId, PaymentMethod};
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};

    const PREIMAGE: [u8; 32] = [42; 32];

    fn hash() -> [u8; 32] {
        sha256::Hash::hash(&PREIMAGE).to_byte_array()
    }

    fn facts() -> InvoiceFacts {
        InvoiceFacts {
            network: BitcoinNetwork::Signet,
            payment_hash: hash(),
            amount_msat: Some(50_000),
            expires_at_secs: Some(2_000),
        }
    }

    fn signed_invoice(currency: Currency, amount_msat: Option<u64>) -> String {
        let builder = InvoiceBuilder::new(currency)
            .payment_hash(sha256::Hash::hash(&PREIMAGE))
            .payment_secret(PaymentSecret([7; 32]))
            .duration_since_epoch(Duration::from_secs(1_000))
            .expiry_time(Duration::from_secs(60))
            .min_final_cltv_expiry_delta(18)
            .description("SatBraid synthetic fixture".to_owned());
        let builder = match amount_msat {
            Some(amount) => builder.amount_milli_satoshis(amount),
            None => builder,
        };
        builder
            .build_signed(|message| {
                Secp256k1::new()
                    .sign_ecdsa_recoverable(message, &SecretKey::from_slice(&[1; 32]).unwrap())
            })
            .unwrap()
            .to_string()
    }

    #[test]
    fn invoice_facts_extract_network_hash_amount_and_absolute_expiry() {
        let parsed: Bolt11Invoice = signed_invoice(Currency::Signet, Some(50_000))
            .parse()
            .unwrap();
        let extracted = InvoiceFacts::of(&parsed);
        assert_eq!(extracted.network, BitcoinNetwork::Signet);
        assert_eq!(extracted.payment_hash, hash());
        assert_eq!(extracted.amount_msat, Some(50_000));
        assert_eq!(extracted.expires_at_secs, Some(1_060));
    }

    #[test]
    fn invoice_facts_distinguish_a_regtest_invoice_from_a_signet_one() {
        let parsed: Bolt11Invoice = signed_invoice(Currency::Regtest, Some(50_000))
            .parse()
            .unwrap();
        assert_ne!(InvoiceFacts::of(&parsed).network, NETWORK);
    }

    #[test]
    fn scope_check_accepts_the_exact_invoice_and_returns_sats_and_expiry() {
        assert_eq!(
            check_invoice_against_scope(&facts(), hash(), Msat::from_u64(50_000), 1_500).unwrap(),
            (50, 2_000)
        );
    }

    #[test]
    fn scope_check_refuses_every_single_field_mismatch() {
        let ok = facts();
        let amt = Msat::from_u64(50_000);
        for bad in [
            InvoiceFacts {
                network: BitcoinNetwork::Regtest,
                ..ok
            },
            InvoiceFacts {
                network: BitcoinNetwork::Bitcoin,
                ..ok
            },
            InvoiceFacts {
                payment_hash: [9; 32],
                ..ok
            },
            InvoiceFacts {
                amount_msat: Some(50_001),
                ..ok
            },
            InvoiceFacts {
                amount_msat: Some(49_999),
                ..ok
            },
            InvoiceFacts {
                amount_msat: None,
                ..ok
            },
            InvoiceFacts {
                expires_at_secs: None,
                ..ok
            },
        ] {
            assert!(matches!(
                check_invoice_against_scope(&bad, hash(), amt, 1_500),
                Err(PaymentError::InvalidInvoice)
            ));
        }
    }

    #[test]
    fn scope_check_expiry_is_a_strict_boundary() {
        let amt = Msat::from_u64(50_000);
        assert!(check_invoice_against_scope(&facts(), hash(), amt, 1_999).is_ok());
        // now == expires_at is already expired.
        assert!(matches!(
            check_invoice_against_scope(&facts(), hash(), amt, 2_000),
            Err(PaymentError::InvalidInvoice)
        ));
        assert!(matches!(
            check_invoice_against_scope(&facts(), hash(), amt, 2_001),
            Err(PaymentError::InvalidInvoice)
        ));
    }

    #[test]
    fn scope_check_refuses_sub_satoshi_and_zero_amounts_instead_of_rounding() {
        let sub = InvoiceFacts {
            amount_msat: Some(1_500),
            ..facts()
        };
        assert!(matches!(
            check_invoice_against_scope(&sub, hash(), Msat::from_u64(1_500), 1_500),
            Err(PaymentError::InvalidInvoice)
        ));
        let zero = InvoiceFacts {
            amount_msat: Some(0),
            ..facts()
        };
        assert!(matches!(
            check_invoice_against_scope(&zero, hash(), Msat::from_u64(0), 1_500),
            Err(PaymentError::InvalidInvoice)
        ));
    }

    #[test]
    fn scope_amount_must_equal_invoice_amount_even_when_scope_is_whole_sats() {
        // Scope says 2000 msat, invoice says 50000 msat: refused, not paid-and-hoped.
        assert!(matches!(
            check_invoice_against_scope(&facts(), hash(), Msat::from_u64(2_000), 1_500),
            Err(PaymentError::InvalidInvoice)
        ));
    }

    #[test]
    fn completion_window_is_the_minimum_of_all_three_bounds() {
        assert_eq!(
            completion_window_secs(1_000, 10_000, 10_000).unwrap(),
            COMPLETION_TIMEOUT_SECS
        );
        assert_eq!(completion_window_secs(1_000, 1_010, 10_000).unwrap(), 10);
        assert_eq!(completion_window_secs(1_000, 10_000, 1_005).unwrap(), 5);
    }

    #[test]
    fn completion_window_refuses_exact_expiry_and_past_expiry_on_either_bound() {
        for (auth, inv) in [(1_000, 5_000), (5_000, 1_000), (999, 5_000), (5_000, 999)] {
            assert!(matches!(
                completion_window_secs(1_000, auth, inv),
                Err(PaymentError::InvalidInvoice)
            ));
        }
        assert_eq!(completion_window_secs(1_000, 1_001, 1_001).unwrap(), 1);
    }

    #[test]
    fn fee_headroom_is_inclusive_at_the_boundary_and_exclusive_above() {
        // Headroom 3 sat = 3000 msat.
        let max_fee = Msat::from_u64(3_000);
        assert!(check_fee_within_headroom(0, max_fee).is_ok());
        assert!(check_fee_within_headroom(3, max_fee).is_ok());
        assert!(matches!(
            check_fee_within_headroom(4, max_fee),
            Err(PaymentError::InvalidInvoice)
        ));
        // A headroom that is not a whole number of sats still bounds correctly.
        assert!(check_fee_within_headroom(3, Msat::from_u64(3_999)).is_ok());
        assert!(check_fee_within_headroom(4, Msat::from_u64(3_999)).is_err());
    }

    #[test]
    fn fee_headroom_refuses_a_fee_that_overflows_msat_conversion() {
        assert!(matches!(
            check_fee_within_headroom(u64::MAX, Msat::from_u64(u64::MAX)),
            Err(PaymentError::InvalidInvoice)
        ));
    }

    #[test]
    fn plan_send_never_starts_a_second_send_for_a_known_hash() {
        let fee = Msat::from_u64(3_000);
        assert_eq!(
            plan_send(Observed::Unknown, 50, fee).unwrap(),
            SendPlan::Start
        );
        assert_eq!(
            plan_send(Observed::Paid, 50, fee).unwrap(),
            SendPlan::ReturnPaid
        );
        assert_eq!(
            plan_send(
                Observed::InProgress {
                    amount_sat: 50,
                    fee_sat: 3
                },
                50,
                fee
            )
            .unwrap(),
            SendPlan::Resume
        );
    }

    #[test]
    fn plan_send_refuses_to_resume_a_send_this_permit_does_not_exactly_cover() {
        let fee = Msat::from_u64(3_000);
        // Wrong amount already in flight for this hash.
        assert!(matches!(
            plan_send(
                Observed::InProgress {
                    amount_sat: 51,
                    fee_sat: 0
                },
                50,
                fee
            ),
            Err(PaymentError::Uncertain)
        ));
        // Fee already fixed above the headroom.
        assert!(matches!(
            plan_send(
                Observed::InProgress {
                    amount_sat: 50,
                    fee_sat: 4
                },
                50,
                fee
            ),
            Err(PaymentError::Uncertain)
        ));
    }

    fn movement(status: MovementStatus, hash_hex: &str, amount: u64, fee: u64) -> Movement {
        let mut m = Movement::new(
            MovementId(1),
            status,
            &bark::movement::MovementSubsystem {
                name: Subsystem::LIGHTNING_SEND.as_name().to_owned(),
                kind: "send".to_owned(),
            },
            chrono::Local::now(),
        );
        m.metadata.insert(
            "payment_hash".to_owned(),
            serde_json_value(hash_hex.to_owned()),
        );
        m.sent_to = vec![MovementDestination::new(
            PaymentMethod::Custom("test".to_owned()),
            bitcoin::Amount::from_sat(amount),
        )];
        m.offchain_fee = bitcoin::Amount::from_sat(fee);
        m.effective_balance = bitcoin::SignedAmount::from_sat(
            0i64.checked_sub(i64::try_from(amount.checked_add(fee).unwrap()).unwrap())
                .unwrap(),
        );
        m
    }

    fn serde_json_value(s: String) -> serde_json::Value {
        serde_json::Value::String(s)
    }

    #[test]
    fn send_facts_are_read_from_the_single_successful_matching_movement() {
        let h = PaymentHash::from(hash()).to_string();
        let movements = vec![
            movement(MovementStatus::Failed, &h, 50, 9), // an earlier failed attempt: ignored
            movement(MovementStatus::Successful, &h, 50, 2),
            movement(
                MovementStatus::Successful,
                &PaymentHash::from([5; 32]).to_string(),
                1,
                0,
            ),
        ];
        let facts = send_facts_from_movements(&movements, hash()).unwrap();
        assert_eq!(
            facts,
            SendFacts {
                amount_sat: 50,
                fee_sat: 2,
                effective_debit_sat: Some(52)
            }
        );
    }

    #[test]
    fn send_facts_refuse_missing_ambiguous_or_recipientless_movements() {
        let h = PaymentHash::from(hash()).to_string();
        // None successful.
        assert!(matches!(
            send_facts_from_movements(&[movement(MovementStatus::Pending, &h, 50, 1)], hash()),
            Err(PaymentError::InvalidReceipt)
        ));
        // Two successes: ambiguous, never guessed.
        assert!(matches!(
            send_facts_from_movements(
                &[
                    movement(MovementStatus::Successful, &h, 50, 1),
                    movement(MovementStatus::Successful, &h, 50, 1)
                ],
                hash()
            ),
            Err(PaymentError::InvalidReceipt)
        ));
        // No recipients recorded.
        let mut empty = movement(MovementStatus::Successful, &h, 50, 1);
        empty.sent_to.clear();
        assert!(matches!(
            send_facts_from_movements(&[empty], hash()),
            Err(PaymentError::InvalidReceipt)
        ));
        // Wrong subsystem.
        let mut other = movement(MovementStatus::Successful, &h, 50, 1);
        other.subsystem.name = "bark.something_else".to_owned();
        assert!(matches!(
            send_facts_from_movements(&[other], hash()),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    #[test]
    fn receipt_accepts_a_matching_preimage_and_reports_msat_amounts() {
        let receipt = receipt_from_parts(
            PREIMAGE,
            hash(),
            SendFacts {
                amount_sat: 50,
                fee_sat: 2,
                effective_debit_sat: Some(52),
            },
        )
        .unwrap();
        assert_eq!(*receipt.preimage(), PREIMAGE);
        assert_eq!(receipt.amount_paid(), Msat::from_u64(50_000));
        assert_eq!(receipt.total_debit(), Msat::from_u64(52_000));
    }

    #[test]
    fn receipt_refuses_a_preimage_that_does_not_hash_to_the_payment_hash() {
        assert!(matches!(
            receipt_from_parts(
                [1; 32],
                hash(),
                SendFacts {
                    amount_sat: 50,
                    fee_sat: 0,
                    effective_debit_sat: None
                }
            ),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    #[test]
    fn receipt_debit_takes_the_larger_of_recorded_fee_and_actual_balance_decrease() {
        // The wallet's fee field under-reports (0) but the balance really fell by 55 sat.
        let receipt = receipt_from_parts(
            PREIMAGE,
            hash(),
            SendFacts {
                amount_sat: 50,
                fee_sat: 0,
                effective_debit_sat: Some(55),
            },
        )
        .unwrap();
        assert_eq!(receipt.total_debit(), Msat::from_u64(55_000));
        // And it never goes *below* amount + fee because of a smaller effective figure.
        let receipt = receipt_from_parts(
            PREIMAGE,
            hash(),
            SendFacts {
                amount_sat: 50,
                fee_sat: 2,
                effective_debit_sat: Some(10),
            },
        )
        .unwrap();
        assert_eq!(receipt.total_debit(), Msat::from_u64(52_000));
    }

    #[test]
    fn receipt_refuses_sat_amounts_that_overflow_msat() {
        assert!(matches!(
            receipt_from_parts(
                PREIMAGE,
                hash(),
                SendFacts {
                    amount_sat: u64::MAX,
                    fee_sat: 0,
                    effective_debit_sat: None
                }
            ),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    #[test]
    fn wallet_errors_map_to_one_uninformative_variant() {
        assert!(matches!(
            map_wallet_error(anyhow_stub("insufficient funds")),
            PaymentError::NodeUnreachable
        ));
        assert!(matches!(
            map_wallet_error(anyhow_stub("route not found")),
            PaymentError::NodeUnreachable
        ));
    }

    fn anyhow_stub(message: &str) -> anyhow::Error {
        anyhow::anyhow!(message.to_owned())
    }

    /// The unit-test half of "signet only by construction": the one network constant is Signet.
    #[test]
    fn the_only_network_is_signet() {
        assert_eq!(NETWORK, BitcoinNetwork::Signet);
    }
}
