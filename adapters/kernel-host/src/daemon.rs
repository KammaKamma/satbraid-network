//! `satbraidd`: configuration, rail selection and the accept loop for a real host process.
//!
//! ADR-0026 specified a separate-process hardened payment host; until this module it existed as a
//! library nothing ran ([`crate::KernelHost`] had no `[[bin]]`). This is P1-3 and P1-4 of
//! `docs/COMPLETION_PLAN.md`: one configuration-driven construction site for the kernel, its
//! anchors and its payment rail, and the loop that serves authenticated local clients.
//!
//! # Refuse rather than default
//!
//! Every economically load-bearing value is required in the configuration file. There is no
//! default state directory, no default limit, no default rail and — per ADR-0034 — no hosted
//! anything: a daemon with an incomplete configuration refuses to start and names the missing key.
//! The one decision this module makes *for* the operator is that mainnet is unrepresentable:
//! `network = mainnet` is refused explicitly, and [`satbraid_lightning::Network`] has no mainnet
//! variant to select even if the check were removed.
//!
//! # The two rails, and what "none" means
//!
//! - `rail = cln` dispatches through [`satbraid_lightning::ClnRpcExecutor`] against a locally
//!   owned Core Lightning node — the first production construction site any rail in this
//!   repository has ever had.
//! - `rail = none` still runs the **real BOLT11 validation boundary**
//!   ([`satbraid_lightning::InvoiceAdapter`]), and then refuses every dispatch with
//!   [`PaymentError::Uncertain`]. It does not fabricate a receipt, because a fabricated receipt is
//!   how a test double becomes a claimed settlement. `Uncertain` is also the honest word: the
//!   kernel retains exposure on it and nothing is ever recorded as paid.
//!
//! Neither rail is reachable without the operator naming it. A daemon that cannot construct its
//! configured rail exits non-zero instead of falling back to the other.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use satbraid_core::{HardenedKernel, HardenedKernelConfig};
use satbraid_lightning::{ClnRpcExecutor, InvoiceAdapter, InvoiceExecutor, Network};
use satbraid_payments::{InvoiceLookup, InvoiceRail, InvoiceReceipt, PaymentError};
use satbraid_protocol::{AgentId, Msat};
use satbraid_risk::budget_command::{BudgetConfig, ReserveLayout};
use satbraid_risk::seller::{SellerLimits, WorkCost};
use satbraid_risk::RiskLimits;
use satbraid_wallet_policy::PaymentPermit;

use crate::anchor::AnchorDirectory;
use crate::{KernelHost, TransportCapability};

/// Why the daemon refused to start, or stopped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DaemonError {
    /// The configuration file could not be read.
    #[error("could not read the configuration file")]
    ConfigUnreadable,
    /// A line in the configuration file is not `key = value` or a comment.
    #[error("configuration line {0} is not `key = value`")]
    ConfigMalformed(usize),
    /// The same key appears twice. Refused rather than last-one-wins: a duplicated limit is far
    /// more likely an editing mistake than an intention, and guessing which was meant is not this
    /// process's call.
    #[error("configuration key `{0}` appears more than once")]
    ConfigDuplicateKey(String),
    /// A required key is absent. There are no defaults for economic values.
    #[error("configuration is missing required key `{0}`")]
    ConfigMissing(&'static str),
    /// A key's value could not be interpreted as its declared type.
    #[error("configuration key `{0}` has an invalid value")]
    ConfigInvalid(&'static str),
    /// A key the daemon does not know. Refused rather than ignored: a typo in a limit name would
    /// otherwise silently apply the wrong policy.
    #[error("configuration key `{0}` is not recognised")]
    ConfigUnknownKey(String),
    /// `network = mainnet`. Mainnet is unrepresentable in this project (P3-3's gate is not
    /// satisfied, and no code path exists for it).
    #[error("mainnet is not supported")]
    MainnetRefused,
    /// The capability file is missing, not private, or does not hold 64 hex characters.
    #[error("the transport capability file is missing, not private, or malformed")]
    CapabilityUnusable,
    /// The anchor directory could not be validated. See [`crate::anchor::AnchorDirectoryError`].
    #[error("the anchor directory could not be used: {0}")]
    Anchor(#[from] crate::anchor::AnchorDirectoryError),
    /// The configured rail could not be constructed. No fallback rail is ever selected.
    #[error("the configured payment rail could not be constructed")]
    RailUnavailable,
    /// The hardened kernel or the local socket could not be opened.
    #[error("the kernel host could not be started")]
    HostUnavailable,
}

/// Which rail the daemon dispatches through.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RailChoice {
    /// Validate invoices, dispatch nothing. See the module docs.
    None,
    /// Core Lightning over its local RPC socket.
    Cln {
        /// Path to the node's `lightning-rpc` Unix socket.
        socket: PathBuf,
        /// RPC timeout, bounding socket reads and writes.
        timeout: Duration,
        /// CLN's own route-retry window, which must fit inside `timeout`.
        retry_for_secs: u32,
    },
}

/// Everything the daemon needs, with nothing defaulted that carries economic weight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonConfig {
    /// Private (0700) directory holding the kernel journal and the local socket.
    pub state_dir: PathBuf,
    /// Private directory holding the rollback and trusted-time anchors. Must be separate from
    /// `state_dir` — see [`crate::anchor`].
    pub anchor_dir: PathBuf,
    /// File holding the 32-byte transport capability, hex-encoded.
    pub capability_file: PathBuf,
    /// The one local UID permitted to connect.
    pub allowed_peer_uid: u32,
    /// Non-mainnet Bitcoin network every invoice is pinned to.
    pub network: Network,
    /// The invoice description this deployment pins, by digest.
    pub invoice_description: String,
    /// The selected rail.
    pub rail: RailChoice,
    /// The maximum routing fee, **added on top of** the recipient amount.
    ///
    /// Not a ceiling on the payment: the kernel reserves `amount + max_fee` and authorizes the
    /// wallet up to that total (`crates/core/src/kernel/invoice.rs`). Setting this to what looks
    /// like a per-payment ceiling therefore reserves roughly twice the intended exposure — which
    /// is exactly the mistake the first draft of this daemon's own example configuration made, and
    /// what `tests/settlement_e2e.rs` caught on its first run.
    pub max_fee: Msat,
    /// Exposure limits handed to the risk engine.
    pub limits: RiskLimits,
    /// How long a wallet authorization stays usable.
    pub authorization_lifetime_secs: u64,
    /// The sole key trusted for above-threshold payment approvals, if any.
    pub human_approver: Option<AgentId>,
    /// Seller-side work limits (ADR-0036), if this host also sells.
    pub seller_limits: Option<SellerLimits>,
    /// Owner-controlled operating budget (ADR-0054), if this host enforces one. Absent means no
    /// allocation ceiling beyond the risk limits — it does **not** mean an unfunded host refuses
    /// to pay, so leaving it out is a deliberate choice, not a safe default.
    pub budget: Option<BudgetConfig>,
}

const REQUIRED_KEYS: &[&str] = &[
    "state_dir",
    "anchor_dir",
    "capability_file",
    "allowed_peer_uid",
    "network",
    "invoice_description",
    "rail",
    "max_fee_msat",
    "max_single_payment_msat",
    "h_contract_msat",
    "h_counterparty_msat",
    "h_global_msat",
    "h_daily_msat",
    "human_approval_threshold_msat",
    "authorization_lifetime_secs",
];

const OPTIONAL_KEYS: &[&str] = &[
    "human_approver",
    "cln_socket",
    "cln_timeout_secs",
    "cln_retry_secs",
    "seller_max_unpaid_per_contract_msat",
    "seller_max_unpaid_per_counterparty_msat",
    "seller_max_unpaid_global_msat",
    "budget_ledger_id",
    "budget_owner",
    "budget_root",
    "budget_endowed_msat",
    "budget_layout",
];

impl DaemonConfig {
    /// Reads and validates a configuration file.
    ///
    /// # Errors
    ///
    /// See [`DaemonError`].
    pub fn load(path: &Path) -> Result<Self, DaemonError> {
        let text = std::fs::read_to_string(path).map_err(|_| DaemonError::ConfigUnreadable)?;
        Self::parse(&text)
    }

    /// Parses configuration text: `key = value` lines, `#` comments, blank lines ignored.
    ///
    /// # Errors
    ///
    /// See [`DaemonError`].
    pub fn parse(text: &str) -> Result<Self, DaemonError> {
        let mut values: BTreeMap<String, String> = BTreeMap::new();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or(DaemonError::ConfigMalformed(index.saturating_add(1)))?;
            let key = key.trim().to_owned();
            if !REQUIRED_KEYS.contains(&key.as_str()) && !OPTIONAL_KEYS.contains(&key.as_str()) {
                return Err(DaemonError::ConfigUnknownKey(key));
            }
            if values
                .insert(key.clone(), value.trim().to_owned())
                .is_some()
            {
                return Err(DaemonError::ConfigDuplicateKey(key));
            }
        }
        for key in REQUIRED_KEYS {
            if !values.contains_key(*key) {
                return Err(DaemonError::ConfigMissing(key));
            }
        }

        let get = |key: &'static str| -> Result<&str, DaemonError> {
            values
                .get(key)
                .map(String::as_str)
                .ok_or(DaemonError::ConfigMissing(key))
        };
        let msat = |key: &'static str| -> Result<Msat, DaemonError> {
            values
                .get(key)
                .and_then(|value| value.parse::<u64>().ok())
                .map(Msat::from_u64)
                .ok_or(DaemonError::ConfigInvalid(key))
        };

        let network = match get("network")? {
            "regtest" => Network::Regtest,
            "signet" => Network::Signet,
            "testnet" => Network::Testnet,
            "mainnet" | "bitcoin" => return Err(DaemonError::MainnetRefused),
            _ => return Err(DaemonError::ConfigInvalid("network")),
        };

        let rail = match get("rail")? {
            "none" => RailChoice::None,
            "cln" => {
                let socket = values
                    .get("cln_socket")
                    .ok_or(DaemonError::ConfigMissing("cln_socket"))?;
                if socket.is_empty() {
                    return Err(DaemonError::ConfigInvalid("cln_socket"));
                }
                let timeout_secs = parse_optional_u64(&values, "cln_timeout_secs")?.unwrap_or(60);
                let retry_secs = parse_optional_u64(&values, "cln_retry_secs")?.unwrap_or(30);
                RailChoice::Cln {
                    socket: PathBuf::from(socket),
                    timeout: Duration::from_secs(timeout_secs),
                    retry_for_secs: u32::try_from(retry_secs)
                        .map_err(|_| DaemonError::ConfigInvalid("cln_retry_secs"))?,
                }
            }
            _ => return Err(DaemonError::ConfigInvalid("rail")),
        };

        let human_approver = match values.get("human_approver") {
            None => None,
            Some(hex) => Some(AgentId::from_bytes(
                decode_hex32(hex).ok_or(DaemonError::ConfigInvalid("human_approver"))?,
            )),
        };

        let seller_limits = match (
            parse_optional_u64(&values, "seller_max_unpaid_per_contract_msat")?,
            parse_optional_u64(&values, "seller_max_unpaid_per_counterparty_msat")?,
            parse_optional_u64(&values, "seller_max_unpaid_global_msat")?,
        ) {
            (None, None, None) => None,
            (Some(contract), Some(counterparty), Some(global)) => Some(SellerLimits {
                max_unpaid_per_contract: WorkCost::from_msat(Msat::from_u64(contract)),
                max_unpaid_per_counterparty: WorkCost::from_msat(Msat::from_u64(counterparty)),
                max_unpaid_global: WorkCost::from_msat(Msat::from_u64(global)),
            }),
            // A partially configured seller budget would silently leave one dimension unbounded.
            _ => return Err(DaemonError::ConfigInvalid("seller_max_unpaid_global_msat")),
        };

        // All five budget keys or none: a partially configured ledger would either refuse every
        // command (wrong owner) or attribute an endowment nobody chose.
        let budget = match (
            values.get("budget_ledger_id"),
            values.get("budget_owner"),
            values.get("budget_root"),
            parse_optional_u64(&values, "budget_endowed_msat")?,
            values.get("budget_layout"),
        ) {
            (None, None, None, None, None) => None,
            (Some(ledger), Some(owner), Some(root), Some(endowed), Some(layout)) => {
                Some(BudgetConfig {
                    ledger_id: decode_hex32(ledger)
                        .ok_or(DaemonError::ConfigInvalid("budget_ledger_id"))?,
                    owner: AgentId::from_bytes(
                        decode_hex32(owner).ok_or(DaemonError::ConfigInvalid("budget_owner"))?,
                    ),
                    root: AgentId::from_bytes(
                        decode_hex32(root).ok_or(DaemonError::ConfigInvalid("budget_root"))?,
                    ),
                    endowed: Msat::from_u64(endowed),
                    layout: match layout.as_str() {
                        "shared_wallet" => ReserveLayout::SharedWallet,
                        "per_agent_wallet" => ReserveLayout::PerAgentWallet,
                        _ => return Err(DaemonError::ConfigInvalid("budget_layout")),
                    },
                })
            }
            _ => return Err(DaemonError::ConfigInvalid("budget_layout")),
        };

        Ok(Self {
            state_dir: PathBuf::from(get("state_dir")?),
            anchor_dir: PathBuf::from(get("anchor_dir")?),
            capability_file: PathBuf::from(get("capability_file")?),
            allowed_peer_uid: values
                .get("allowed_peer_uid")
                .and_then(|value| value.parse::<u32>().ok())
                .ok_or(DaemonError::ConfigInvalid("allowed_peer_uid"))?,
            network,
            invoice_description: get("invoice_description")?.to_owned(),
            rail,
            max_fee: msat("max_fee_msat")?,
            limits: RiskLimits::new(
                msat("max_single_payment_msat")?,
                msat("h_contract_msat")?,
                msat("h_counterparty_msat")?,
                msat("h_global_msat")?,
                msat("h_daily_msat")?,
                msat("human_approval_threshold_msat")?,
            ),
            authorization_lifetime_secs: parse_optional_u64(
                &values,
                "authorization_lifetime_secs",
            )?
            .ok_or(DaemonError::ConfigInvalid("authorization_lifetime_secs"))?,
            human_approver,
            seller_limits,
            budget,
        })
    }
}

fn parse_optional_u64(
    values: &BTreeMap<String, String>,
    key: &'static str,
) -> Result<Option<u64>, DaemonError> {
    match values.get(key) {
        None => Ok(None),
        Some(value) => value
            .parse::<u64>()
            .map(Some)
            .map_err(|_| DaemonError::ConfigInvalid(key)),
    }
}

fn decode_hex32(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, slot) in bytes.iter_mut().enumerate() {
        let start = index.checked_mul(2)?;
        let end = start.checked_add(2)?;
        *slot = u8::from_str_radix(text.get(start..end)?, 16).ok()?;
    }
    Some(bytes)
}

/// A rail that performs the real invoice validation and then dispatches nothing.
///
/// Every method that would move money returns [`PaymentError::Uncertain`]: the kernel keeps the
/// exposure reserved and records no settlement. Deliberately **not** a success-returning test
/// double — see the module docs.
struct NoDispatchExecutor;

impl InvoiceExecutor for NoDispatchExecutor {
    fn now(&self) -> Result<u64, PaymentError> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|_| PaymentError::Uncertain)
    }

    fn execute(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        let _ = (permit, invoice);
        Err(PaymentError::Uncertain)
    }

    fn lookup(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        let _ = payment_hash;
        Err(PaymentError::Uncertain)
    }
}

/// Builds the configured rail. Never falls back to another one.
fn build_rail(config: &DaemonConfig) -> Result<Box<dyn InvoiceRail>, DaemonError> {
    // Plain SHA-256 of the description, because that is what BOLT11 itself carries: an invoice's
    // `h` field is `sha256(description)`, and `ValidatedInvoice::parse` compares against exactly
    // that. This was briefly `satbraid_protocol::encoding::content_digest` — a *tagged* hash — so
    // the pinned value could never equal any real invoice's and every payment would have been
    // refused as a description mismatch. Caught by the settlement end-to-end test, not by review.
    let description_hash: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::digest(config.invoice_description.as_bytes()).into()
    };
    match &config.rail {
        RailChoice::None => Ok(Box::new(InvoiceAdapter::new(
            config.network,
            description_hash,
            NoDispatchExecutor,
        ))),
        RailChoice::Cln {
            socket,
            timeout,
            retry_for_secs,
        } => {
            let executor =
                ClnRpcExecutor::new(socket.clone(), config.network, *timeout, *retry_for_secs)
                    .map_err(|_| DaemonError::RailUnavailable)?;
            Ok(Box::new(InvoiceAdapter::new(
                config.network,
                description_hash,
                executor,
            )))
        }
    }
}

/// Reads the 32-byte transport capability from its private file.
/// Reads the 32-byte transport capability from an operator-owned file.
///
/// On Unix the file must be a regular file with no group or world permission bits: a capability
/// any local user can read is not a capability. Nothing here is economic authority — presenting it
/// authenticates a connection and nothing more.
///
/// # Errors
///
/// [`DaemonError::CapabilityUnusable`] if the file is missing, group/world readable, not 64 hex
/// characters, or all zero.
pub fn read_capability(path: &Path) -> Result<TransportCapability, DaemonError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(path).map_err(|_| DaemonError::CapabilityUnusable)?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(DaemonError::CapabilityUnusable);
        }
    }
    let text = std::fs::read_to_string(path).map_err(|_| DaemonError::CapabilityUnusable)?;
    let bytes = decode_hex32(&text).ok_or(DaemonError::CapabilityUnusable)?;
    TransportCapability::from_bytes(bytes).map_err(|_| DaemonError::CapabilityUnusable)
}

/// Opens everything the daemon needs and binds the local socket.
///
/// # Errors
///
/// See [`DaemonError`]. Nothing is left running on failure.
pub fn bind(config: &DaemonConfig) -> Result<KernelHost, DaemonError> {
    let capability = read_capability(&config.capability_file)?;
    let anchors = AnchorDirectory::open(&config.anchor_dir, &config.state_dir)?;
    let rail = build_rail(config)?;
    let kernel_config = match config.human_approver {
        Some(approver) => HardenedKernelConfig::new(
            config.authorization_lifetime_secs,
            config.limits,
            config.max_fee,
        )
        .with_human_approver(approver),
        None => HardenedKernelConfig::new(
            config.authorization_lifetime_secs,
            config.limits,
            config.max_fee,
        ),
    };

    // `bind` hands the journal path to this closure and validates its privacy afterwards; the
    // anchors are opened here so a failure to reach them stops startup before any socket exists.
    let mut rail_slot = Some(rail);
    let budget = config.budget;
    KernelHost::bind(
        &config.state_dir,
        capability,
        config.allowed_peer_uid,
        config.seller_limits,
        |journal_path| {
            let rail = rail_slot.take().ok_or(())?;
            let kernel = HardenedKernel::open(
                journal_path,
                Box::new(anchors.journal_anchor()),
                Box::new(SystemClockSource),
                Box::new(anchors.time_anchor()),
                kernel_config,
                rail,
            )
            .map_err(|_| ())?;
            // Re-applying the identical setup on every restart is a no-op; a *changed* one is
            // refused, so an operator cannot quietly re-endow a ledger by editing the file.
            if let Some(budget) = budget {
                kernel.configure_budget(budget).map_err(|_| ())?;
            }
            Ok::<HardenedKernel, ()>(kernel)
        },
    )
    .map_err(|_| DaemonError::HostUnavailable)
}

/// The host clock, as a [`satbraid_core::TrustedTimeSource`].
///
/// **Not an authenticated time source.** It reports this machine's clock, which an operator with
/// root can move. What still holds regardless is the anchor: a clock moved *backwards* across a
/// restart is refused (`TrustedTimeError::Rewind`), because the high-water mark outlives the
/// process. Time-source authenticity is one of `DEPLOYMENT_BOUNDARY_REVIEW.md`'s mainnet gates and
/// is explicitly not discharged here.
pub struct SystemClockSource;

impl satbraid_core::TrustedTimeSource for SystemClockSource {
    fn unix_seconds(&mut self) -> Result<u64, satbraid_core::TrustedTimeError> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|_| satbraid_core::TrustedTimeError::SourceUnavailable)
    }
}

/// Serves authenticated clients until `should_continue` answers `false`.
///
/// One misbehaving or disconnecting client must not take the daemon down, so a per-connection
/// error is reported through `on_error` and the loop continues. The error values themselves are
/// already coarse ([`crate::HostError`]) and carry no economic detail.
pub fn serve(
    host: &mut KernelHost,
    mut should_continue: impl FnMut() -> bool,
    mut on_error: impl FnMut(&crate::HostError),
) {
    while should_continue() {
        if let Err(error) = host.serve_once() {
            on_error(&error);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{AgentId, DaemonConfig, DaemonError, Msat, RailChoice, ReserveLayout};
    use satbraid_lightning::Network;

    const MINIMAL: &str = "\
state_dir = /run/satbraid/state
anchor_dir = /var/lib/satbraid/anchors
capability_file = /run/satbraid/capability
allowed_peer_uid = 1000
network = regtest
invoice_description = SatBraid milestone settlement
rail = none
max_fee_msat = 5000
max_single_payment_msat = 100000
h_contract_msat = 200000
h_counterparty_msat = 300000
h_global_msat = 400000
h_daily_msat = 500000
human_approval_threshold_msat = 50000
authorization_lifetime_secs = 60
";

    #[test]
    fn a_complete_configuration_parses_with_nothing_defaulted_that_matters() {
        let config = DaemonConfig::parse(MINIMAL).unwrap();
        assert_eq!(config.network, Network::Regtest);
        assert_eq!(config.rail, RailChoice::None);
        assert_eq!(config.allowed_peer_uid, 1000);
        assert_eq!(config.limits.h_global.to_u64(), 400_000);
        assert_eq!(config.human_approver, None);
        assert_eq!(config.seller_limits, None);
    }

    #[test]
    fn every_required_key_is_actually_required() {
        // Not a spot check: drop each required line in turn and demand a refusal each time.
        for line in MINIMAL.lines() {
            let without: String = MINIMAL
                .lines()
                .filter(|candidate| *candidate != line)
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                DaemonConfig::parse(&without).is_err(),
                "removing `{line}` still parsed"
            );
        }
    }

    #[test]
    fn mainnet_is_refused_by_name() {
        let text = MINIMAL.replace("network = regtest", "network = mainnet");
        assert_eq!(DaemonConfig::parse(&text), Err(DaemonError::MainnetRefused));
        let alias = MINIMAL.replace("network = regtest", "network = bitcoin");
        assert_eq!(
            DaemonConfig::parse(&alias),
            Err(DaemonError::MainnetRefused)
        );
    }

    #[test]
    fn an_unknown_key_is_refused_rather_than_ignored() {
        // A typo in a limit name must not silently leave that limit at whatever the others imply.
        let text = format!("{MINIMAL}h_globl_msat = 1\n");
        assert_eq!(
            DaemonConfig::parse(&text),
            Err(DaemonError::ConfigUnknownKey("h_globl_msat".to_owned()))
        );
    }

    #[test]
    fn a_duplicated_key_is_refused_rather_than_last_one_wins() {
        let text = format!("{MINIMAL}h_global_msat = 1\n");
        assert_eq!(
            DaemonConfig::parse(&text),
            Err(DaemonError::ConfigDuplicateKey("h_global_msat".to_owned()))
        );
    }

    #[test]
    fn the_cln_rail_requires_its_socket() {
        let text = MINIMAL.replace("rail = none", "rail = cln");
        assert_eq!(
            DaemonConfig::parse(&text),
            Err(DaemonError::ConfigMissing("cln_socket"))
        );

        let complete = format!(
            "{}\ncln_socket = /run/lightning/lightning-rpc\ncln_timeout_secs = 90\ncln_retry_secs = 45\n",
            MINIMAL.replace("rail = none", "rail = cln").trim_end()
        );
        let config = DaemonConfig::parse(&complete).unwrap();
        match config.rail {
            RailChoice::Cln {
                socket,
                timeout,
                retry_for_secs,
            } => {
                assert_eq!(socket.to_string_lossy(), "/run/lightning/lightning-rpc");
                assert_eq!(timeout.as_secs(), 90);
                assert_eq!(retry_for_secs, 45);
            }
            RailChoice::None => panic!("expected the cln rail"),
        }
    }

    #[test]
    fn a_partial_or_malformed_operating_budget_is_refused() {
        // One key of five would either refuse every command (no owner) or attribute an
        // endowment nobody chose.
        let partial = format!("{MINIMAL}budget_endowed_msat = 1000000\n");
        assert!(DaemonConfig::parse(&partial).is_err());
        assert_eq!(DaemonConfig::parse(MINIMAL).unwrap().budget, None);

        let keys = |layout: &str, owner: &str| {
            format!(
                "{MINIMAL}budget_ledger_id = {}\nbudget_owner = {owner}\nbudget_root = {}\nbudget_endowed_msat = 1000000\nbudget_layout = {layout}\n",
                "11".repeat(32),
                "33".repeat(32),
            )
        };

        assert_eq!(
            DaemonConfig::parse(&keys("sharedwallet", &"22".repeat(32))),
            Err(DaemonError::ConfigInvalid("budget_layout"))
        );
        assert_eq!(
            DaemonConfig::parse(&keys("shared_wallet", "not-hex")),
            Err(DaemonError::ConfigInvalid("budget_owner"))
        );

        let budget = DaemonConfig::parse(&keys("per_agent_wallet", &"22".repeat(32)))
            .unwrap()
            .budget
            .unwrap();
        assert_eq!(budget.ledger_id, [0x11; 32]);
        assert_eq!(budget.owner, AgentId::from_bytes([0x22; 32]));
        assert_eq!(budget.root, AgentId::from_bytes([0x33; 32]));
        assert_eq!(budget.endowed, Msat::from_u64(1_000_000));
        assert_eq!(budget.layout, ReserveLayout::PerAgentWallet);
        // The endowment is an owner attribution, never a claim about wallet liquidity, so the
        // config layer must not be able to express one without an owner key to authorize moves.
        assert_ne!(budget.owner, budget.root);
    }

    #[test]
    fn a_partial_seller_budget_is_refused() {
        // Two of three limits configured would leave the third dimension unbounded.
        let text = format!("{MINIMAL}seller_max_unpaid_per_contract_msat = 10\n");
        assert!(DaemonConfig::parse(&text).is_err());

        let complete = format!(
            "{MINIMAL}seller_max_unpaid_per_contract_msat = 10\n\
             seller_max_unpaid_per_counterparty_msat = 20\n\
             seller_max_unpaid_global_msat = 30\n"
        );
        let config = DaemonConfig::parse(&complete).unwrap();
        let limits = config.seller_limits.unwrap();
        assert_eq!(limits.max_unpaid_global.to_msat().to_u64(), 30);
    }

    #[test]
    fn an_approver_key_must_be_thirty_two_hex_encoded_bytes() {
        let short = format!("{MINIMAL}human_approver = abcd\n");
        assert_eq!(
            DaemonConfig::parse(&short),
            Err(DaemonError::ConfigInvalid("human_approver"))
        );

        let good = format!("{MINIMAL}human_approver = {}\n", "ab".repeat(32));
        let config = DaemonConfig::parse(&good).unwrap();
        assert_eq!(config.human_approver.unwrap().as_bytes(), &[0xab; 32]);
    }

    /// The shipped example must always be a valid configuration; otherwise the first thing an
    /// operator copies is broken.
    #[test]
    fn the_shipped_example_configuration_parses() {
        let example = include_str!("../deploy/satbraidd.conf.example");
        let config = DaemonConfig::parse(example).unwrap();
        assert_eq!(config.rail, RailChoice::None);
        assert_eq!(config.network, Network::Regtest);
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let text = format!("# a comment\n\n{MINIMAL}\n   # trailing\n");
        assert!(DaemonConfig::parse(&text).is_ok());
    }
}
