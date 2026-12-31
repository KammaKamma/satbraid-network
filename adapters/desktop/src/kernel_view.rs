//! A read-only window onto a running `satbraidd`, opened by running `satbraidctl`.
//!
//! # Why a subprocess and not a client library
//!
//! ADR-0053 decision 1: this crate never links a kernel crate, and `crate::kernel_edge` fails the
//! build if it ever does. That is not a style rule — a GUI is the most attack-exposed process in
//! the project, and the property worth having is that it *cannot* reach keys, exposure accounting
//! or settlement authority, rather than that it currently does not. So the wire knowledge lives in
//! `adapters/kernel-host`'s `satbraidctl`, and this module runs it.
//!
//! # What this can and cannot do
//!
//! Read. `budget-status` and `payment-status`, nothing else. In particular **not**
//! `budget-apply`: applying an allocation needs a command the owner's key signed, the key does not
//! live here, and a GUI that offered to "just sign it for you" would be exactly the wallet wiring
//! ADR-0053 decided against. An owner moves money by signing a command wherever that key lives and
//! running `satbraidctl budget-apply` themselves.
//!
//! Everything this returns is what the daemon said. It is accounting the owner attributed to a
//! ledger, never observed wallet liquidity, and a `Uncertain` payment is an unknown outcome rather
//! than a failure or an accusation (I-6).

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// How often a running `satbraidctl` is checked while waiting for it.
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Maximum bytes read from `satbraidctl`'s stdout. Its answers are small and fixed-shape; a larger
/// one means something other than the tool this module expects is on the other end.
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024;

/// Why a read failed. Deliberately coarse: the daemon does not say why it refused an economic
/// request, and this module does not invent a reason on its behalf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelViewError {
    /// `satbraidctl` could not be started — wrong path, not installed, not executable.
    Unavailable,
    /// It ran and failed. Its stderr is deliberately not surfaced into the UI.
    Refused,
    /// It produced output this module cannot parse, or more than [`MAX_OUTPUT_BYTES`].
    Unreadable,
}

impl std::fmt::Display for KernelViewError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "satbraidctl could not be run",
            Self::Refused => "satbraidctl refused the request",
            Self::Unreadable => "satbraidctl produced unreadable output",
        })
    }
}

impl std::error::Error for KernelViewError {}

/// Conserved budget totals, exactly as the daemon reported them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetTotals {
    /// Owner-attributed endowment. Not a claim that a wallet holds it.
    pub endowed_msat: u64,
    /// Owner-only reserve, with no spending path.
    pub reserve_msat: u64,
    /// Unallocated operating balances.
    pub operating_msat: u64,
    /// Earmarked for contracts, not yet charged.
    pub earmarked_msat: u64,
    /// Charged, with the outcome not yet known. Never released because of a timeout.
    pub held_msat: u64,
    /// Completed debits, including actual fees.
    pub spent_msat: u64,
    /// The sequence the owner's next signed command must carry.
    pub next_sequence: u64,
}

/// How the daemon described one milestone's payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    /// No payment was admitted for this milestone.
    NotAdmitted,
    /// Admitted and dispatched; no result yet.
    InFlight,
    /// The outcome is unknown. Not a failure, not fraud, and the exposure stays open (I-6).
    Uncertain,
    /// A verified receipt settled it.
    Succeeded,
}

/// Where `satbraidctl` and the daemon configuration live. There is no default for either: a GUI
/// that guessed a path could end up reading a different host than the operator meant (ADR-0034).
#[derive(Debug, Clone)]
pub struct KernelView {
    executable: PathBuf,
    config: PathBuf,
    timeout: Duration,
}

impl KernelView {
    /// Names the `satbraidctl` binary and the `satbraidd` configuration it should read.
    #[must_use]
    pub fn new(executable: impl Into<PathBuf>, config: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            config: config.into(),
            timeout: Duration::from_secs(10),
        }
    }

    /// Replaces the wait before a hung call is abandoned.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The daemon's conserved budget totals, or `None` if it has no budget configured.
    ///
    /// # Errors
    /// See [`KernelViewError`].
    pub fn budget(&self) -> Result<Option<BudgetTotals>, KernelViewError> {
        let output = self.run(&["budget-status"])?;
        parse_budget(&output)
    }

    /// One milestone's payment status.
    ///
    /// # Errors
    /// See [`KernelViewError`]. A malformed contract id is [`KernelViewError::Unreadable`] rather
    /// than a request sent to the daemon.
    pub fn payment_status(
        &self,
        contract_hex: &str,
        milestone: u32,
    ) -> Result<PaymentStatus, KernelViewError> {
        if contract_hex.len() != 64
            || !contract_hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(KernelViewError::Unreadable);
        }
        let milestone = milestone.to_string();
        let output = self.run(&[
            "payment-status",
            "--contract",
            contract_hex,
            "--milestone",
            &milestone,
        ])?;
        parse_payment_status(&output)
    }

    fn run(&self, arguments: &[&str]) -> Result<String, KernelViewError> {
        // `budget-apply` is not reachable from here, and this asserts it rather than trusting the
        // three call sites above to stay read-only.
        if arguments.contains(&"budget-apply") {
            return Err(KernelViewError::Refused);
        }
        // Bounded wait, then kill: a GUI thread that blocks forever on an unresponsive daemon is
        // a hang the user reads as the app being broken, and `Command::output` waits forever.
        let mut child = Command::new(&self.executable)
            .arg("--config")
            .arg(&self.config)
            .args(arguments)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|_| KernelViewError::Unavailable)?;
        let deadline = std::time::Instant::now()
            .checked_add(self.timeout)
            .ok_or(KernelViewError::Unavailable)?;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(KernelViewError::Unavailable);
                    }
                    std::thread::sleep(POLL_INTERVAL);
                }
                Err(_) => return Err(KernelViewError::Unavailable),
            }
        };
        let mut stdout = Vec::new();
        if let Some(pipe) = child.stdout.take() {
            use std::io::Read;
            // One byte over the cap is read so that an oversized answer is detected rather than
            // silently truncated into something that happens to parse.
            let capped = u64::try_from(MAX_OUTPUT_BYTES)
                .unwrap_or(u64::MAX)
                .saturating_add(1);
            pipe.take(capped)
                .read_to_end(&mut stdout)
                .map_err(|_| KernelViewError::Unreadable)?;
        }
        let output = std::process::Output {
            status,
            stdout,
            stderr: Vec::new(),
        };
        if !output.status.success() {
            return Err(KernelViewError::Refused);
        }
        if output.stdout.len() > MAX_OUTPUT_BYTES {
            return Err(KernelViewError::Unreadable);
        }
        String::from_utf8(output.stdout).map_err(|_| KernelViewError::Unreadable)
    }
}

fn parse_budget(output: &str) -> Result<Option<BudgetTotals>, KernelViewError> {
    let value: serde_json::Value =
        serde_json::from_str(output).map_err(|_| KernelViewError::Unreadable)?;
    let budget = value
        .get("budget")
        .ok_or(KernelViewError::Unreadable)?
        .clone();
    if budget.is_null() {
        return Ok(None);
    }
    serde_json::from_value(budget)
        .map(Some)
        .map_err(|_| KernelViewError::Unreadable)
}

fn parse_payment_status(output: &str) -> Result<PaymentStatus, KernelViewError> {
    let value: serde_json::Value =
        serde_json::from_str(output).map_err(|_| KernelViewError::Unreadable)?;
    let status = value
        .get("payment_status")
        .ok_or(KernelViewError::Unreadable)?
        .clone();
    serde_json::from_value(status).map_err(|_| KernelViewError::Unreadable)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn budget_totals_are_read_exactly_as_the_daemon_reported_them() {
        let output = r#"{"budget":{"endowed_msat":10000,"reserve_msat":9000,"operating_msat":400,
            "earmarked_msat":510,"held_msat":0,"spent_msat":90,"next_sequence":4},
            "notice":"Accounting, never observed wallet liquidity."}"#;
        let totals = parse_budget(output).unwrap().unwrap();
        assert_eq!(totals.endowed_msat, 10_000);
        assert_eq!(totals.held_msat, 0);
        assert_eq!(totals.spent_msat, 90);
        assert_eq!(totals.next_sequence, 4);
    }

    #[test]
    fn an_unconfigured_budget_is_absent_rather_than_zero() {
        // Zeroes would render as "this host has no money", which is a different statement from
        // "this host does not enforce an allocation at all".
        assert_eq!(parse_budget(r#"{"budget":null}"#).unwrap(), None);
    }

    #[test]
    fn output_that_is_not_the_expected_shape_is_refused_rather_than_partially_believed() {
        for bad in [
            "",
            "not json",
            r#"{"budget":{}}"#,
            r#"{"budget":{"endowed_msat":1}}"#,
            r#"{"budget":{"endowed_msat":-1,"reserve_msat":0,"operating_msat":0,
                "earmarked_msat":0,"held_msat":0,"spent_msat":0,"next_sequence":0}}"#,
            r#"{"totals":{}}"#,
        ] {
            assert!(
                parse_budget(bad).is_err(),
                "{bad:?} was parsed instead of refused"
            );
        }
    }

    #[test]
    fn an_uncertain_payment_reads_as_uncertain_and_not_as_a_failure() {
        assert_eq!(
            parse_payment_status(r#"{"payment_status":"uncertain"}"#).unwrap(),
            PaymentStatus::Uncertain
        );
        assert_eq!(
            parse_payment_status(r#"{"payment_status":"succeeded"}"#).unwrap(),
            PaymentStatus::Succeeded
        );
        // An unknown state is not quietly folded into one of the four this module knows.
        assert!(parse_payment_status(r#"{"payment_status":"failed"}"#).is_err());
        assert!(parse_payment_status(r#"{"payment_status":null}"#).is_err());
    }

    #[test]
    fn a_malformed_contract_id_never_reaches_the_daemon() {
        // The executable does not exist, so any call that actually ran would report Unavailable.
        // Unreadable proves the request was rejected here.
        let view = KernelView::new("satbraidctl-does-not-exist", "satbraidd.conf");
        for bad in ["", "abc", &"gg".repeat(32), &"AA".repeat(32)] {
            assert!(matches!(
                view.payment_status(bad, 0),
                Err(KernelViewError::Unreadable)
            ));
        }
        assert!(matches!(
            view.payment_status(&"aa".repeat(32), 0),
            Err(KernelViewError::Unavailable)
        ));
    }

    #[test]
    fn this_module_cannot_be_talked_into_applying_a_budget_command() {
        let view = KernelView::new("satbraidctl-does-not-exist", "satbraidd.conf");
        assert!(matches!(
            view.run(&["budget-apply", "--command", "/tmp/anything"]),
            Err(KernelViewError::Refused)
        ));
    }
}
