//! `satbraidctl` — the operator's client for a running `satbraidd`.
//!
//! Usage:
//!
//! ```text
//! satbraidctl --config /etc/satbraid/satbraidd.conf budget-status
//! satbraidctl --config /etc/satbraid/satbraidd.conf budget-apply --command <file>
//! satbraidctl --config /etc/satbraid/satbraidd.conf payment-status --contract <hex> --milestone <n>
//! ```
//!
//! # Why this exists as a separate process
//!
//! The owner needs to move operating allocations (ADR-0054) and read what the host thinks it has
//! spent. Every GUI or agent that wants the same thing runs *this*, over the socket, instead of
//! linking the kernel: `adapters/desktop`'s `kernel_edge` test fails the build if that crate ever
//! gains a dependency on a kernel crate (ADR-0053 decision 1), so the process boundary is the
//! supported way across, not a stylistic preference.
//!
//! # What holding this binary does not give you
//!
//! Nothing economic. `budget-apply` transmits a command the **owner's key** signed; this program
//! cannot produce that signature, does not ask for a key, and a command whose bytes are altered in
//! transit is refused by the kernel rather than applied differently. Presenting the transport
//! capability authenticates a connection; it authorizes nothing.
//!
//! Output is JSON on stdout. Refusals are coarse by design — the host does not say *why* it
//! refused, and this program does not invent a reason.

use std::path::PathBuf;
use std::process::ExitCode;

use satbraid_kernel_host::daemon::{self, DaemonConfig};
use satbraid_kernel_host::{KernelClient, SOCKET_FILE_NAME};

const USAGE: &str = "usage:\n\
\x20 satbraidctl --config <path> budget-status\n\
\x20 satbraidctl --config <path> budget-apply --command <file>\n\
\x20 satbraidctl --config <path> payment-status --contract <hex> --milestone <n>";

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("--version" | "-V") => {
            println!("satbraidctl {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some("--help" | "-h") => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    match run() {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("satbraidctl: {message}");
            ExitCode::FAILURE
        }
    }
}

enum Command {
    BudgetStatus,
    BudgetApply { command_file: PathBuf },
    PaymentStatus { contract: [u8; 32], milestone: u32 },
}

struct Arguments {
    config: PathBuf,
    command: Command,
}

fn parse_arguments() -> Result<Arguments, String> {
    let mut config: Option<PathBuf> = None;
    let mut verb: Option<String> = None;
    let mut command_file: Option<PathBuf> = None;
    let mut contract: Option<String> = None;
    let mut milestone: Option<u32> = None;

    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--config" => {
                config = Some(PathBuf::from(
                    arguments.next().ok_or("--config needs a path")?,
                ));
            }
            "--command" => {
                command_file = Some(PathBuf::from(
                    arguments.next().ok_or("--command needs a path")?,
                ));
            }
            "--contract" => contract = Some(arguments.next().ok_or("--contract needs a hex id")?),
            "--milestone" => {
                milestone = Some(
                    arguments
                        .next()
                        .ok_or("--milestone needs a number")?
                        .parse()
                        .map_err(|_| "--milestone must be a non-negative integer")?,
                );
            }
            other if other.starts_with("--") => return Err(format!("unknown option: {other}")),
            other => {
                if verb.is_some() {
                    return Err(format!("unexpected argument: {other}"));
                }
                verb = Some(other.to_owned());
            }
        }
    }

    let config = config.ok_or("--config is required")?;
    let command = match verb.as_deref() {
        Some("budget-status") => Command::BudgetStatus,
        Some("budget-apply") => Command::BudgetApply {
            command_file: command_file.ok_or("budget-apply needs --command <file>")?,
        },
        Some("payment-status") => Command::PaymentStatus {
            contract: decode_hex32(&contract.ok_or("payment-status needs --contract <hex>")?)
                .ok_or("--contract must be 64 hex characters")?,
            milestone: milestone.ok_or("payment-status needs --milestone <n>")?,
        },
        Some(other) => return Err(format!("unknown command: {other}")),
        None => {
            return Err("one of budget-status, budget-apply, payment-status is required".to_owned())
        }
    };
    Ok(Arguments { config, command })
}

fn run() -> Result<String, String> {
    let arguments = parse_arguments()?;
    let config = DaemonConfig::load(&arguments.config).map_err(|err| err.to_string())?;
    let capability =
        daemon::read_capability(&config.capability_file).map_err(|err| err.to_string())?;
    let client = KernelClient::new(config.state_dir.join(SOCKET_FILE_NAME), capability);

    match arguments.command {
        Command::BudgetStatus => match client.budget_status().map_err(|err| err.to_string())? {
            None => Ok(r#"{"budget":null}"#.to_owned()),
            Some(totals) => Ok(format!(
                concat!(
                    r#"{{"budget":{{"endowed_msat":{},"reserve_msat":{},"operating_msat":{},"#,
                    r#""earmarked_msat":{},"held_msat":{},"spent_msat":{},"next_sequence":{}}},"#,
                    r#""notice":"Accounting the owner attributed to this ledger, never observed wallet liquidity."}}"#
                ),
                totals.endowed,
                totals.reserve,
                totals.operating,
                totals.earmarked,
                totals.held,
                totals.spent,
                totals.next_sequence,
            )),
        },
        Command::BudgetApply { command_file } => {
            let signed = read_signed_command(&command_file)?;
            client
                .apply_budget_command(&signed)
                .map_err(|err| err.to_string())?;
            Ok(r#"{"applied":true}"#.to_owned())
        }
        Command::PaymentStatus {
            contract,
            milestone,
        } => {
            let status = client
                .payment_status(
                    satbraid_protocol::ContractId::from_bytes(contract),
                    satbraid_protocol::MilestoneId::from_u32(milestone),
                )
                .map_err(|err| err.to_string())?;
            Ok(format!(
                r#"{{"payment_status":"{}"}}"#,
                match status {
                    satbraid_kernel_host::PaymentStatus::NotAdmitted => "not_admitted",
                    satbraid_kernel_host::PaymentStatus::InFlight => "in_flight",
                    // Uncertain is not failure and not fraud: the outcome is unknown and the
                    // exposure stays open until reconciliation says otherwise (I-6).
                    satbraid_kernel_host::PaymentStatus::Uncertain => "uncertain",
                    satbraid_kernel_host::PaymentStatus::Succeeded => "succeeded",
                }
            ))
        }
    }
}

/// Reads `{"command_hex": "...", "signature_hex": "..."}` — the canonical command bytes and the
/// owner's BIP-340 signature over them, produced wherever the owner key actually lives.
///
/// Deliberately not a command *builder*: a tool that assembled the bytes here would need the key
/// here too, and the whole point of the file format is that signing happens somewhere this binary
/// never runs.
fn read_signed_command(
    path: &std::path::Path,
) -> Result<satbraid_risk::budget_command::SignedBudgetCommand, String> {
    let text = std::fs::read_to_string(path).map_err(|_| "command file is unreadable")?;
    let command_hex =
        extract_field(&text, "command_hex").ok_or("command file needs command_hex")?;
    let signature_hex =
        extract_field(&text, "signature_hex").ok_or("command file needs signature_hex")?;
    let command_bytes = decode_hex(&command_hex).ok_or("command_hex is not hex")?;
    let signature_bytes = decode_hex(&signature_hex).ok_or("signature_hex is not hex")?;
    let signature: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| "signature_hex must be 128 hex characters")?;
    let command =
        satbraid_risk::budget_command::BudgetCommand::from_canonical_bytes(&command_bytes)
            .map_err(|_| "command_hex is not a canonical budget command")?;
    Ok(satbraid_risk::budget_command::SignedBudgetCommand { command, signature })
}

/// Minimal field extraction for the two-key file above.
///
/// A JSON dependency for two hex strings would be a dependency the host library does not have; the
/// format is fixed and documented, and anything that does not match exactly is refused rather than
/// guessed at.
fn extract_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let after_key = text.split_once(&needle)?.1;
    let after_colon = after_key.split_once(':')?.1;
    let start = after_colon.find('"')?.checked_add(1)?;
    let rest = after_colon.get(start..)?;
    let end = rest.find('"')?;
    Some(rest.get(..end)?.to_owned())
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 || text.is_empty() {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len().checked_div(2)?);
    let mut index = 0;
    while index < text.len() {
        let end = index.checked_add(2)?;
        bytes.push(u8::from_str_radix(text.get(index..end)?, 16).ok()?);
        index = end;
    }
    Some(bytes)
}

fn decode_hex32(text: &str) -> Option<[u8; 32]> {
    decode_hex(text)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use satbraid_protocol::{AgentId, Msat};
    use satbraid_risk::budget_command::{BudgetAction, BudgetCommand};
    use satbraid_risk::Timestamp;

    fn command() -> BudgetCommand {
        BudgetCommand {
            ledger_id: [3; 32],
            sequence: 7,
            expires_at: Timestamp::from_u64(90_000),
            action: BudgetAction::Refill {
                account: AgentId::from_bytes([5; 32]),
                amount: Msat::from_u64(1_000),
            },
        }
    }

    fn write_file(name: &str, contents: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("satbraidctl-{}-{name}", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn a_signed_command_file_round_trips_to_the_exact_command() {
        let command = command();
        let body = hex(&command.canonical_bytes().unwrap());
        let path = write_file(
            "good.json",
            &format!(
                r#"{{"command_hex": "{body}", "signature_hex": "{}"}}"#,
                "ab".repeat(64)
            ),
        );
        let signed = read_signed_command(&path).unwrap();
        assert_eq!(signed.command, command);
        assert_eq!(signed.signature, [0xab; 64]);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_command_file_this_program_cannot_read_exactly_is_refused_not_guessed_at() {
        let body = hex(&command().canonical_bytes().unwrap());
        let cases = [
            ("no-signature", format!(r#"{{"command_hex": "{body}"}}"#)),
            (
                "short-signature",
                format!(r#"{{"command_hex": "{body}", "signature_hex": "abcd"}}"#),
            ),
            (
                "not-hex",
                format!(
                    r#"{{"command_hex": "zz", "signature_hex": "{}"}}"#,
                    "ab".repeat(64)
                ),
            ),
            (
                "not-a-command",
                format!(
                    r#"{{"command_hex": "00", "signature_hex": "{}"}}"#,
                    "ab".repeat(64)
                ),
            ),
            (
                "truncated-command",
                format!(
                    r#"{{"command_hex": "{}", "signature_hex": "{}"}}"#,
                    body.get(..body.len() - 2).unwrap(),
                    "ab".repeat(64)
                ),
            ),
        ];
        for (name, contents) in cases {
            let path = write_file(name, &contents);
            assert!(
                read_signed_command(&path).is_err(),
                "{name} was accepted instead of refused"
            );
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn altering_one_byte_of_the_command_produces_a_different_command_not_a_silent_edit() {
        // The signature is checked by the kernel, not here — but the bytes this program transmits
        // must be exactly the bytes the file names, or the owner signed something else.
        let original = command();
        let mut bytes = original.canonical_bytes().unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let path = write_file(
            "altered.json",
            &format!(
                r#"{{"command_hex": "{}", "signature_hex": "{}"}}"#,
                hex(&bytes),
                "ab".repeat(64)
            ),
        );
        match read_signed_command(&path) {
            // Either the altered bytes are not a canonical command at all...
            Err(_) => {}
            // ...or they decode to a *different* command, which the owner's signature will not
            // authenticate. What must never happen is decoding back to the original.
            Ok(signed) => assert_ne!(signed.command, original),
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn field_extraction_does_not_confuse_a_key_with_its_prefix() {
        let text = r#"{"not_command_hex": "00", "command_hex": "11", "signature_hex": "22"}"#;
        // The leading quote in the needle is what keeps "not_command_hex" from matching: a
        // `contains("command_hex")` reading of this file would take "00" for the command.
        assert_eq!(extract_field(text, "command_hex").unwrap(), "11");
        assert_eq!(extract_field(text, "signature_hex").unwrap(), "22");
        assert_eq!(extract_field(text, "missing"), None);
    }

    #[test]
    fn hex_decoding_refuses_everything_that_is_not_exactly_hex() {
        assert_eq!(decode_hex("00ff").unwrap(), vec![0x00, 0xff]);
        assert_eq!(decode_hex("  00ff\n").unwrap(), vec![0x00, 0xff]);
        for bad in ["", "0", "0g", "00 ff", "0x00"] {
            assert!(decode_hex(bad).is_none(), "{bad:?} was decoded");
        }
        assert!(decode_hex32(&"aa".repeat(31)).is_none());
        assert_eq!(decode_hex32(&"aa".repeat(32)).unwrap(), [0xaa; 32]);
    }
}
