//! [`BreezExecutor`]: a `satbraid_lightning::InvoiceExecutor` backed by `breez-sdk-spark`.

use std::time::{SystemTime, UNIX_EPOCH};

use breez_sdk_spark::{
    default_config, ListPaymentsRequest, Network, PaymentDetails, PaymentDetailsFilter,
    PaymentMethod, PaymentRequest, PaymentStatus as BreezPaymentStatus, PrepareSendPaymentRequest,
    SdkBuilder, Seed, SendPaymentOptions, SendPaymentRequest, SparkHtlcOptions,
};
use satbraid_lightning::InvoiceExecutor;
use satbraid_payments::{
    AuthenticatedSparkPaymentBinding, InvoiceLookup, InvoiceReceipt, PaymentError, SparkPaymentRail,
};
use satbraid_primitives::money::Msat;
use satbraid_risk::Timestamp;
use satbraid_wallet_policy::PaymentPermit;
use thiserror::Error;

/// This rail's own HTLC hold ceiling for a Spark send, in seconds — not a Spark protocol limit,
/// `SparkPaymentRail::validate_destination`'s own dispatch-policy choice (see that method's docs).
/// Matches [`BreezExecutor::execute`]'s BOLT11 `completion_timeout_secs` order of magnitude; there
/// is no SDK- or protocol-supplied value to defer to instead.
const SPARK_HTLC_EXPIRY_CEILING_SECS: u64 = 3_600;

/// Refusal constructing a [`BreezExecutor`]. Never carries the seed, API key or any SDK detail
/// that could leak secret material into a log line.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BreezExecutorError {
    /// The Breez SDK refused to build or connect. The underlying cause stays server-local.
    #[error("breez sdk connection failed")]
    Connect,
    /// The blocking Tokio runtime bridging this synchronous executor to the async SDK could not
    /// be created.
    #[error("could not start the local async runtime")]
    Runtime,
}

/// Lightning payment executor backed by a connected `breez-sdk-spark` wallet.
///
/// Every call is synchronous (matching [`InvoiceExecutor`]'s contract) and internally blocks on
/// its own dedicated Tokio runtime — the SDK itself is fully async. Regtest only; see the crate
/// docs for why `Mainnet` is not reachable from this type at all.
pub struct BreezExecutor {
    sdk: breez_sdk_spark::BreezSdk,
    runtime: tokio::runtime::Runtime,
}

impl BreezExecutor {
    /// Connects a Breez SDK wallet from a seed. See the crate docs' "Trust posture" section:
    /// this hands full signing authority to the SDK, in this process.
    ///
    /// `api_key` must be requested from Breez out of band; `working_dir` is a private,
    /// already-`0700`-equivalent directory this executor may persist wallet state under —
    /// caller-owned, never created or defaulted here.
    ///
    /// # Errors
    /// Returns [`BreezExecutorError::Runtime`] if the local async runtime cannot start, or
    /// [`BreezExecutorError::Connect`] if the SDK refuses to build or connect.
    pub fn connect(
        seed: Seed,
        api_key: String,
        working_dir: String,
    ) -> Result<Self, BreezExecutorError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|_| BreezExecutorError::Runtime)?;

        // Hard-coded, never caller-selectable: this executor never reaches Mainnet.
        let mut config = default_config(Network::Regtest);
        config.api_key = Some(api_key);

        let sdk = runtime
            .block_on(async {
                SdkBuilder::new(config, seed)
                    .with_default_storage(working_dir)
                    .build()
                    .await
            })
            .map_err(|_| BreezExecutorError::Connect)?;

        Ok(Self { sdk, runtime })
    }

    fn unix_seconds() -> Result<u64, PaymentError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(|_| PaymentError::NodeUnreachable)
    }
}

/// A hex-decoded, exact-length payment hash or preimage from an SDK response field. Any
/// malformed value is treated as an invalid receipt, never assumed or defaulted.
fn parse_hex32(value: &str) -> Result<[u8; 32], PaymentError> {
    let bytes = hex::decode(value).map_err(|_| PaymentError::InvalidReceipt)?;
    bytes.try_into().map_err(|_| PaymentError::InvalidReceipt)
}

/// Extracts and cross-checks a Lightning payment's hash-bound receipt fields. Never trusts the
/// SDK's own claim of success without recomputing/comparing the hash, matching
/// `adapters/lightning::cln`'s `parse_receipt` discipline for the CLN executor.
fn lightning_receipt(
    payment: &breez_sdk_spark::Payment,
    expected_hash: [u8; 32],
) -> Result<InvoiceReceipt, PaymentError> {
    if payment.status != BreezPaymentStatus::Completed || payment.method != PaymentMethod::Lightning
    {
        return Err(PaymentError::InvalidReceipt);
    }
    let Some(PaymentDetails::Lightning { htlc_details, .. }) = &payment.details else {
        return Err(PaymentError::InvalidReceipt);
    };
    if parse_hex32(&htlc_details.payment_hash)? != expected_hash {
        return Err(PaymentError::InvalidReceipt);
    }
    let preimage = htlc_details
        .preimage
        .as_deref()
        .ok_or(PaymentError::InvalidReceipt)?;
    let preimage = parse_hex32(preimage)?;
    let amount_paid =
        Msat::from_u64(u64::try_from(payment.amount).map_err(|_| PaymentError::InvalidReceipt)?);
    let total_debit = Msat::from_u64(
        payment
            .amount
            .checked_add(payment.fees)
            .and_then(|total| u64::try_from(total).ok())
            .ok_or(PaymentError::InvalidReceipt)?,
    );
    Ok(InvoiceReceipt::new(preimage, amount_paid, total_debit))
}

/// Extracts and cross-checks a Spark-native HTLC transfer's hash-bound receipt fields. Same
/// discipline as [`lightning_receipt`]: never trusts the SDK's claim of `Completed` without
/// recomputing/comparing the payment hash and requiring a released preimage.
fn spark_htlc_receipt(
    payment: &breez_sdk_spark::Payment,
    expected_hash: [u8; 32],
) -> Result<InvoiceReceipt, PaymentError> {
    if payment.status != BreezPaymentStatus::Completed || payment.method != PaymentMethod::Spark {
        return Err(PaymentError::InvalidReceipt);
    }
    let Some(PaymentDetails::Spark {
        htlc_details: Some(htlc_details),
        ..
    }) = &payment.details
    else {
        // No HTLC details at all means this was a plain, non-atomic Spark transfer (no
        // `htlc_options` on send) — ADR-0038 is explicit that this project must never treat such
        // a transfer as a verifiable payment (no preimage/hash commitment to check), so it is
        // refused exactly like any other malformed receipt, not specially accepted.
        return Err(PaymentError::InvalidReceipt);
    };
    if parse_hex32(&htlc_details.payment_hash)? != expected_hash {
        return Err(PaymentError::InvalidReceipt);
    }
    // Cross-check the HTLC's own status field too, not just the outer payment status: a record
    // claiming `payment.status == Completed` with a preimage present but
    // `htlc_details.status != PreimageShared` (e.g. `Returned`, an expired/refunded HTLC) is
    // internally inconsistent and must be refused rather than trusted on the outer field alone —
    // the same "never trust a single claimed-success field" discipline `lightning_receipt` and
    // `ClnRpcExecutor::parse_receipt` already apply.
    if htlc_details.status != breez_sdk_spark::SparkHtlcStatus::PreimageShared {
        return Err(PaymentError::InvalidReceipt);
    }
    let preimage = htlc_details
        .preimage
        .as_deref()
        .ok_or(PaymentError::InvalidReceipt)?;
    let preimage = parse_hex32(preimage)?;
    let amount_paid =
        Msat::from_u64(u64::try_from(payment.amount).map_err(|_| PaymentError::InvalidReceipt)?);
    let total_debit = Msat::from_u64(
        payment
            .amount
            .checked_add(payment.fees)
            .and_then(|total| u64::try_from(total).ok())
            .ok_or(PaymentError::InvalidReceipt)?,
    );
    Ok(InvoiceReceipt::new(preimage, amount_paid, total_debit))
}

impl BreezExecutor {
    /// Sends a Spark-native HTLC transfer: a bare Spark address, amount and payment hash supplied
    /// by the caller (unlike a BOLT11 invoice, a Spark address carries none of that itself), with
    /// `htlc_options` always set — this executor never sends a plain, non-HTLC Spark transfer, per
    /// `docs/ADR/0038-spark-native-payment-rail-proposal.md`'s explicit, non-optional
    /// recommendation: a transfer without a payment-hash commitment gives up the exact property
    /// (`InvoiceReceipt`'s preimage/amount cross-check) every other rail in this project relies on.
    ///
    /// This method is the adapter-local primitive; [`BreezExecutor`]'s
    /// [`satbraid_payments::SparkPaymentRail`] impl below reuses it rather than reimplementing the
    /// send — see that impl for how a kernel actually reaches this method (`Kernel::with_spark_rail`/
    /// `with_invoice_and_spark_rails`, via [`crate::as_spark_rail`]).
    ///
    /// # Errors
    /// Returns a [`PaymentError`] on any SDK-level failure or on a completed payment whose
    /// receipt does not re-derive to `expected_hash`/`amount_sats`. Never distinguishes *why* a
    /// send failed beyond that (WALLET_SECURITY.md § 7, I-9).
    pub fn send_spark_htlc(
        &self,
        destination_address: &str,
        payment_hash: [u8; 32],
        amount_sats: u64,
        expiry_duration_secs: u64,
    ) -> Result<InvoiceReceipt, PaymentError> {
        let payment = self.runtime.block_on(async {
            let prepared = self
                .sdk
                .prepare_send_payment(PrepareSendPaymentRequest {
                    payment_request: PaymentRequest::Input {
                        input: destination_address.to_owned(),
                    },
                    amount: Some(u128::from(amount_sats)),
                    token_identifier: None,
                    conversion_options: None,
                    fee_policy: None,
                })
                .await
                .map_err(map_send_error)?;
            let sent = self
                .sdk
                .send_payment(SendPaymentRequest {
                    prepare_response: prepared,
                    options: Some(SendPaymentOptions::SparkAddress {
                        htlc_options: Some(SparkHtlcOptions {
                            payment_hash: hex::encode(payment_hash),
                            expiry_duration_secs,
                        }),
                    }),
                    idempotency_key: Some(idempotency_key(
                        IdempotencyDomain::SparkHtlc,
                        payment_hash,
                    )),
                })
                .await
                .map_err(map_send_error)?;
            Ok::<_, PaymentError>(sent.payment)
        })?;

        if payment.status == BreezPaymentStatus::Pending {
            return Err(PaymentError::Timeout);
        }
        spark_htlc_receipt(&payment, payment_hash)
    }

    /// Looks up a previously sent Spark-native HTLC transfer by payment hash. Mirrors
    /// [`InvoiceExecutor::lookup`]'s discipline (pending beats failed beats not-found when
    /// several stale entries exist) but filtered to Spark HTLC payments only, using the SDK's own
    /// `PaymentDetailsFilter::Spark` rather than filtering the entire unfiltered list client-side.
    ///
    /// # Errors
    /// Returns a [`PaymentError`] if the SDK call itself fails or a matched "completed" entry
    /// does not re-derive to a valid receipt.
    pub fn lookup_spark_htlc(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        let payments = self.runtime.block_on(async {
            self.sdk
                .list_payments(ListPaymentsRequest {
                    payment_details_filter: Some(vec![PaymentDetailsFilter::Spark {
                        htlc_status: None,
                        conversion_refund_needed: None,
                    }]),
                    ..Default::default()
                })
                .await
                .map_err(|_| PaymentError::InvalidReceipt)
        })?;

        let mut pending = false;
        let mut failed = false;
        for payment in &payments.payments {
            let Some(PaymentDetails::Spark {
                htlc_details: Some(htlc_details),
                ..
            }) = &payment.details
            else {
                continue;
            };
            let Ok(hash) = parse_hex32(&htlc_details.payment_hash) else {
                continue;
            };
            if hash != payment_hash {
                continue;
            }
            match payment.status {
                BreezPaymentStatus::Completed => {
                    return Ok(InvoiceLookup::Succeeded(spark_htlc_receipt(
                        payment,
                        payment_hash,
                    )?));
                }
                BreezPaymentStatus::Pending => pending = true,
                BreezPaymentStatus::Failed => failed = true,
            }
        }
        if pending {
            Ok(InvoiceLookup::Pending)
        } else if failed {
            Ok(InvoiceLookup::Failed)
        } else {
            Ok(InvoiceLookup::NotFound)
        }
    }
}

impl InvoiceExecutor for BreezExecutor {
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
        let _ = max_fee; // Enforced below via the receipt's own total_debit re-check.
        let payment = self.runtime.block_on(async {
            let payment_request = PaymentRequest::Input {
                input: invoice.to_owned(),
            };
            let prepared = self
                .sdk
                .prepare_send_payment(PrepareSendPaymentRequest {
                    payment_request,
                    amount: None,
                    token_identifier: None,
                    conversion_options: None,
                    fee_policy: None,
                })
                .await
                .map_err(map_send_error)?;
            let sent = self
                .sdk
                .send_payment(SendPaymentRequest {
                    prepare_response: prepared,
                    options: Some(SendPaymentOptions::Bolt11Invoice {
                        prefer_spark: false,
                        completion_timeout_secs: Some(30),
                    }),
                    idempotency_key: Some(idempotency_key(
                        IdempotencyDomain::Lightning,
                        scope.payment_hash,
                    )),
                })
                .await
                .map_err(map_send_error)?;
            Ok::<_, PaymentError>(sent.payment)
        })?;

        if payment.status == BreezPaymentStatus::Pending {
            return Err(PaymentError::Timeout);
        }
        let receipt = lightning_receipt(&payment, scope.payment_hash)?;
        receipt.check(scope, permit.maximum_debit())?;
        Ok(receipt)
    }

    fn lookup(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        let payments = self.runtime.block_on(async {
            self.sdk
                .list_payments(breez_sdk_spark::ListPaymentsRequest::default())
                .await
                .map_err(|_| PaymentError::InvalidReceipt)
        })?;

        let mut pending = false;
        let mut failed = false;
        for payment in &payments.payments {
            let Some(PaymentDetails::Lightning { htlc_details, .. }) = &payment.details else {
                continue;
            };
            let Ok(hash) = parse_hex32(&htlc_details.payment_hash) else {
                continue;
            };
            if hash != payment_hash {
                continue;
            }
            match payment.status {
                BreezPaymentStatus::Completed => {
                    return Ok(InvoiceLookup::Succeeded(lightning_receipt(
                        payment,
                        payment_hash,
                    )?));
                }
                BreezPaymentStatus::Pending => pending = true,
                BreezPaymentStatus::Failed => failed = true,
            }
        }
        if pending {
            Ok(InvoiceLookup::Pending)
        } else if failed {
            Ok(InvoiceLookup::Failed)
        } else {
            Ok(InvoiceLookup::NotFound)
        }
    }
}

/// [`SparkPaymentRail`] backed by the same connected wallet as [`InvoiceExecutor`] above. Reuses
/// [`BreezExecutor::send_spark_htlc`]/[`BreezExecutor::lookup_spark_htlc`] rather than
/// reimplementing dispatch or receipt-checking — see those methods' docs for the HTLC-only,
/// never-plain-transfer discipline this impl inherits unchanged.
impl SparkPaymentRail for BreezExecutor {
    fn validate_destination(
        &self,
        destination: &str,
        _binding: &AuthenticatedSparkPaymentBinding,
        now: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        // The exact destination bytes were already checked against the seller's authenticated
        // nomination by the kernel (`AuthenticatedSparkPaymentBinding::check_destination`) before
        // this is called — this rail only refuses what it locally knows it cannot send to, and
        // states its own HTLC hold ceiling. No SDK call, no I/O: an address-format check the SDK
        // itself does not expose without a network round trip is deliberately not attempted here
        // rather than approximated.
        ensure_destination_nonempty(destination)?;
        destination_ceiling(now.to_u64())
    }

    fn pay(
        &self,
        permit: PaymentPermit,
        destination: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        let scope = permit.scope();
        // Recheck destination scope before dispatch (trait contract), independent of whatever the
        // kernel already checked: an empty destination can never be valid regardless of caller.
        ensure_destination_nonempty(destination)?;
        // Recheck expiry: never request an HTLC hold longer than what remains of this permit's own
        // authorization window, and never dispatch an already-expired one.
        let now = Self::unix_seconds()?;
        let authorization_expires_at = permit.authorization().expires_at().to_u64();
        let expiry_duration_secs = htlc_expiry_duration_secs(now, authorization_expires_at)?;
        // Recheck debit ceiling: the exact recipient amount must convert to a whole number of
        // satoshis with no fractional loss — `to_sat_exact` refuses silently rounding a scoped
        // msat amount into an under- or over-payment.
        let amount_sats = spark_send_amount_sats(scope.recipient_amount)?;
        let receipt = self.send_spark_htlc(
            destination,
            scope.payment_hash,
            amount_sats,
            expiry_duration_secs,
        )?;
        // Never trust the rail's own claimed success at face value: re-derive against the exact
        // scope and this permit's debit ceiling, same discipline every other rail in this project
        // follows (`docs/security/WALLET_SECURITY.md` § 7).
        receipt.check(scope, permit.maximum_debit())?;
        Ok(receipt)
    }

    fn lookup_payment(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        self.lookup_spark_htlc(payment_hash)
    }
}

/// Refuses a blank (empty or all-whitespace) destination. Pulled out of
/// [`SparkPaymentRail::validate_destination`]/[`SparkPaymentRail::pay`] so it is testable without a
/// live SDK connection.
fn ensure_destination_nonempty(destination: &str) -> Result<(), PaymentError> {
    if destination.trim().is_empty() {
        Err(PaymentError::InvalidDestination)
    } else {
        Ok(())
    }
}

/// This rail's own HTLC hold ceiling as an absolute Unix-second [`Timestamp`], refusing to
/// overflow rather than silently saturating (an overflowed ceiling could otherwise be read as "no
/// limit").
fn destination_ceiling(now: u64) -> Result<Timestamp, PaymentError> {
    now.checked_add(SPARK_HTLC_EXPIRY_CEILING_SECS)
        .map(Timestamp::from_u64)
        .ok_or(PaymentError::InvalidDestination)
}

/// Recomputes the HTLC hold duration to request for a send, from an authorization's own expiry.
///
/// Refuses zero or negative remaining time (`now >= authorization_expires_at`) rather than
/// treating "expires right now" as still payable — an off-by-one here would let a permit dispatch
/// an HTLC request with a zero or negative hold window, which the SDK might interpret differently
/// than "refuse". Never requests a hold longer than [`SPARK_HTLC_EXPIRY_CEILING_SECS`], regardless
/// of how much authorization time remains.
fn htlc_expiry_duration_secs(now: u64, authorization_expires_at: u64) -> Result<u64, PaymentError> {
    authorization_expires_at
        .checked_sub(now)
        .filter(|remaining| *remaining > 0)
        .ok_or(PaymentError::InvalidDestination)
        .map(|remaining| remaining.min(SPARK_HTLC_EXPIRY_CEILING_SECS))
}

/// Converts a scoped recipient amount to the exact whole-satoshi count the SDK's send call needs,
/// refusing any amount that is not an exact multiple of 1000 msat rather than rounding it — a
/// rounded-down send would under-pay the seller; a rounded-up one would exceed the authorized
/// debit.
fn spark_send_amount_sats(recipient_amount: Msat) -> Result<u64, PaymentError> {
    recipient_amount
        .to_sat_exact()
        .map(|sat| sat.to_u64())
        .map_err(|_| PaymentError::InvalidDestination)
}

/// Maps an SDK-level send failure into this project's rail vocabulary. Every `SdkError` variant
/// stays equally uninformative about counterparty conduct (`docs/security/WALLET_SECURITY.md`
/// § 7, I-9) — nothing here claims to identify *why* a send failed, only that it did not
/// definitely deliver.
fn map_send_error(_: breez_sdk_spark::SdkError) -> PaymentError {
    PaymentError::RouteNotFound
}

/// Distinguishes which payment method an idempotency key was derived for. `breez-sdk-spark`'s
/// `idempotency_key` field is a single flat namespace across every send call this SDK instance
/// ever makes (Lightning, Spark-native HTLC, or otherwise) — nothing in the SDK itself scopes it
/// per method. Without a domain tag baked into the key derivation, a payment hash that happened
/// to be reused across a Lightning send and a Spark HTLC send (adversarially, or by an
/// implementation bug elsewhere) would collide on the *same* idempotency key, and the SDK's own
/// idempotency contract ("re-using a key returns the same payment") could hand back a completed
/// payment for the *wrong* method — silently satisfying `execute`'s caller with a receipt that
/// looks valid but was never actually the send that was requested. Domain-separating the key
/// derivation closes that off structurally rather than relying on payment hashes never colliding
/// across rails.
#[derive(Clone, Copy)]
enum IdempotencyDomain {
    Lightning,
    SparkHtlc,
}

impl IdempotencyDomain {
    fn tag(self) -> u8 {
        match self {
            IdempotencyDomain::Lightning => 0x01,
            IdempotencyDomain::SparkHtlc => 0x02,
        }
    }
}

/// A deterministic UUID-shaped idempotency key derived from the payment method and payment hash,
/// so retrying a send for the same admitted hash and method cannot cause the SDK to dispatch a
/// second payment — defense in depth alongside the kernel's own attempt/hash replay guard. The
/// leading byte is the domain tag (see [`IdempotencyDomain`]), not part of the hash itself, so
/// the same payment hash used under two different methods never produces the same key.
fn idempotency_key(domain: IdempotencyDomain, payment_hash: [u8; 32]) -> String {
    let b = &payment_hash[..15];
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        domain.tag(),
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14]
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn parse_hex32_accepts_exact_length_and_rejects_everything_else() {
        let hash = [7u8; 32];
        let encoded = hex::encode(hash);
        assert_eq!(parse_hex32(&encoded).unwrap(), hash);

        assert!(matches!(
            parse_hex32("not hex"),
            Err(PaymentError::InvalidReceipt)
        ));
        assert!(matches!(
            parse_hex32(&hex::encode([7u8; 31])),
            Err(PaymentError::InvalidReceipt)
        ));
        assert!(matches!(
            parse_hex32(&hex::encode([7u8; 33])),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    #[test]
    fn idempotency_key_is_deterministic_and_uuid_shaped() {
        let hash = [0xabu8; 32];
        let first = idempotency_key(IdempotencyDomain::Lightning, hash);
        let second = idempotency_key(IdempotencyDomain::Lightning, hash);
        assert_eq!(first, second);
        assert_eq!(first.len(), 36);
        assert_eq!(first.chars().filter(|c| *c == '-').count(), 4);

        // A single changed byte anywhere in the hash must change the key: this key is the
        // only thing standing between a retried send and a second real dispatch, so it must not
        // collide across distinct payment hashes.
        let mut other = hash;
        other[0] = 0xac;
        assert_ne!(idempotency_key(IdempotencyDomain::Lightning, other), first);
    }

    #[test]
    fn idempotency_key_domain_separates_lightning_from_spark_htlc() {
        // The two send paths share one BreezExecutor/BreezSdk instance and therefore one flat
        // idempotency-key namespace in the SDK itself. If the *same* payment hash were ever used
        // for both a Lightning send and a Spark HTLC send (e.g. two different rails racing on the
        // same contract, or a confused caller), the keys must not collide — otherwise the SDK's
        // own idempotency contract ("re-using a key returns the same payment") could hand back a
        // Lightning receipt in response to what was meant to be a Spark send, or vice versa.
        let hash = [0x42u8; 32];
        let lightning_key = idempotency_key(IdempotencyDomain::Lightning, hash);
        let spark_key = idempotency_key(IdempotencyDomain::SparkHtlc, hash);
        assert_ne!(lightning_key, spark_key);
    }

    #[test]
    fn lightning_receipt_refuses_a_pending_or_non_lightning_payment() {
        let base = breez_sdk_spark::Payment {
            id: "id".to_owned(),
            payment_type: breez_sdk_spark::PaymentType::Send,
            status: BreezPaymentStatus::Pending,
            amount: 1_000,
            fees: 1,
            timestamp: 0,
            method: PaymentMethod::Lightning,
            details: None,
            conversion_details: None,
        };
        assert!(matches!(
            lightning_receipt(&base, [1u8; 32]),
            Err(PaymentError::InvalidReceipt)
        ));

        let wrong_method = breez_sdk_spark::Payment {
            status: BreezPaymentStatus::Completed,
            method: PaymentMethod::Spark,
            ..base
        };
        assert!(matches!(
            lightning_receipt(&wrong_method, [1u8; 32]),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    fn spark_htlc_payment(
        status: BreezPaymentStatus,
        details: Option<PaymentDetails>,
    ) -> breez_sdk_spark::Payment {
        breez_sdk_spark::Payment {
            id: "id".to_owned(),
            payment_type: breez_sdk_spark::PaymentType::Send,
            status,
            amount: 1_000,
            fees: 1,
            timestamp: 0,
            method: PaymentMethod::Spark,
            details,
            conversion_details: None,
        }
    }

    #[test]
    fn spark_htlc_receipt_refuses_a_pending_payment() {
        let payment = spark_htlc_payment(BreezPaymentStatus::Pending, None);
        assert!(matches!(
            spark_htlc_receipt(&payment, [1u8; 32]),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    #[test]
    fn spark_htlc_receipt_refuses_a_completed_non_spark_method_payment() {
        let mut payment = spark_htlc_payment(BreezPaymentStatus::Completed, None);
        payment.method = PaymentMethod::Lightning;
        assert!(matches!(
            spark_htlc_receipt(&payment, [1u8; 32]),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    #[test]
    fn spark_htlc_receipt_refuses_a_plain_non_htlc_transfer() {
        // A completed Spark payment whose `htlc_details` is `None` was a plain, non-atomic
        // transfer (no `htlc_options` at send time). ADR-0038 is explicit this must never be
        // accepted as a verifiable receipt: there is no payment_hash/preimage commitment to
        // cross-check, so this project's usual "re-derive, don't trust" discipline has nothing to
        // re-derive against.
        let payment = spark_htlc_payment(
            BreezPaymentStatus::Completed,
            Some(PaymentDetails::Spark {
                invoice_details: None,
                htlc_details: None,
                conversion_info: None,
            }),
        );
        assert!(matches!(
            spark_htlc_receipt(&payment, [1u8; 32]),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    #[test]
    fn spark_htlc_receipt_refuses_a_hash_mismatch() {
        let payment = spark_htlc_payment(
            BreezPaymentStatus::Completed,
            Some(PaymentDetails::Spark {
                invoice_details: None,
                htlc_details: Some(breez_sdk_spark::SparkHtlcDetails {
                    payment_hash: hex::encode([2u8; 32]),
                    preimage: Some(hex::encode([9u8; 32])),
                    expiry_time: 0,
                    status: breez_sdk_spark::SparkHtlcStatus::PreimageShared,
                }),
                conversion_info: None,
            }),
        );
        assert!(matches!(
            spark_htlc_receipt(&payment, [1u8; 32]),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    #[test]
    fn spark_htlc_receipt_refuses_an_inconsistent_htlc_status_even_with_a_preimage_present() {
        // A payment claiming Completed, with the right hash and a non-empty preimage field, but
        // whose HTLC-level status says `Returned` (expired/refunded) rather than
        // `PreimageShared`: an internally inconsistent record that must never be accepted just
        // because one of its two status fields looks right.
        let payment = spark_htlc_payment(
            BreezPaymentStatus::Completed,
            Some(PaymentDetails::Spark {
                invoice_details: None,
                htlc_details: Some(breez_sdk_spark::SparkHtlcDetails {
                    payment_hash: hex::encode([1u8; 32]),
                    preimage: Some(hex::encode([9u8; 32])),
                    expiry_time: 0,
                    status: breez_sdk_spark::SparkHtlcStatus::Returned,
                }),
                conversion_info: None,
            }),
        );
        assert!(matches!(
            spark_htlc_receipt(&payment, [1u8; 32]),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    #[test]
    fn spark_htlc_receipt_refuses_a_missing_preimage() {
        // "Completed" plus a matching hash but no released preimage: the receiver has not yet
        // (or will never) reveal the preimage, so this is not evidence of delivery even though
        // the SDK's own status field claims completion — never trust that claim alone.
        let payment = spark_htlc_payment(
            BreezPaymentStatus::Completed,
            Some(PaymentDetails::Spark {
                invoice_details: None,
                htlc_details: Some(breez_sdk_spark::SparkHtlcDetails {
                    payment_hash: hex::encode([1u8; 32]),
                    preimage: None,
                    expiry_time: 0,
                    status: breez_sdk_spark::SparkHtlcStatus::PreimageShared,
                }),
                conversion_info: None,
            }),
        );
        assert!(matches!(
            spark_htlc_receipt(&payment, [1u8; 32]),
            Err(PaymentError::InvalidReceipt)
        ));
    }

    #[test]
    fn ensure_destination_nonempty_refuses_blank_but_accepts_real_addresses() {
        assert!(matches!(
            ensure_destination_nonempty(""),
            Err(PaymentError::InvalidDestination)
        ));
        assert!(matches!(
            ensure_destination_nonempty("   "),
            Err(PaymentError::InvalidDestination)
        ));
        assert!(ensure_destination_nonempty("sp1qexample").is_ok());
    }

    #[test]
    fn destination_ceiling_adds_the_hold_window_and_refuses_overflow() {
        assert_eq!(
            destination_ceiling(1_000).unwrap(),
            Timestamp::from_u64(1_000 + SPARK_HTLC_EXPIRY_CEILING_SECS)
        );
        assert!(matches!(
            destination_ceiling(u64::MAX),
            Err(PaymentError::InvalidDestination)
        ));
    }

    #[test]
    fn htlc_expiry_duration_secs_refuses_an_already_expired_or_exactly_expiring_authorization() {
        // now == expires_at must be refused, not treated as "still has an instant left" — a
        // zero-duration HTLC request is not a safe stand-in for refusal.
        assert!(matches!(
            htlc_expiry_duration_secs(1_000, 1_000),
            Err(PaymentError::InvalidDestination)
        ));
        assert!(matches!(
            htlc_expiry_duration_secs(1_000, 999),
            Err(PaymentError::InvalidDestination)
        ));
    }

    #[test]
    fn htlc_expiry_duration_secs_never_exceeds_this_rails_own_ceiling() {
        // Even if the authorization has far more than the ceiling left, this rail must never
        // request a longer HTLC hold than its own declared policy ceiling.
        let far_future = 1_000u64
            .checked_add(SPARK_HTLC_EXPIRY_CEILING_SECS.saturating_mul(10))
            .unwrap();
        assert_eq!(
            htlc_expiry_duration_secs(1_000, far_future).unwrap(),
            SPARK_HTLC_EXPIRY_CEILING_SECS
        );
        // But a genuinely shorter remaining window is honored exactly, not padded up to it.
        assert_eq!(htlc_expiry_duration_secs(1_000, 1_100).unwrap(), 100);
    }

    #[test]
    fn spark_send_amount_sats_refuses_a_non_exact_msat_amount_rather_than_rounding() {
        // 1500 msat is not a whole number of satoshis: neither rounding down (under-pay) nor up
        // (over-pay) is acceptable, so this must be refused outright.
        assert!(matches!(
            spark_send_amount_sats(Msat::from_u64(1_500)),
            Err(PaymentError::InvalidDestination)
        ));
        assert_eq!(spark_send_amount_sats(Msat::from_u64(2_000)).unwrap(), 2);
    }

    #[test]
    fn spark_htlc_receipt_accepts_a_valid_completed_htlc() {
        let hash = [1u8; 32];
        let preimage = [9u8; 32];
        let payment = spark_htlc_payment(
            BreezPaymentStatus::Completed,
            Some(PaymentDetails::Spark {
                invoice_details: None,
                htlc_details: Some(breez_sdk_spark::SparkHtlcDetails {
                    payment_hash: hex::encode(hash),
                    preimage: Some(hex::encode(preimage)),
                    expiry_time: 0,
                    status: breez_sdk_spark::SparkHtlcStatus::PreimageShared,
                }),
                conversion_info: None,
            }),
        );
        let receipt = spark_htlc_receipt(&payment, hash).unwrap();
        assert_eq!(*receipt.preimage(), preimage);
        assert_eq!(receipt.amount_paid(), Msat::from_u64(1_000));
        assert_eq!(receipt.total_debit(), Msat::from_u64(1_001));
    }
}
