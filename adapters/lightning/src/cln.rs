//! Core Lightning JSON-RPC executor for non-mainnet nodes.

use crate::{InvoiceExecutor, Network};
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescriptionRef};
use satbraid_payments::{InvoiceLookup, InvoiceReceipt, PaymentError};
use satbraid_protocol::Msat;
use satbraid_wallet_policy::PaymentPermit;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[cfg(unix)]
const MAX_RPC_BYTES: usize = 1 << 20;

/// Invalid local Core Lightning executor configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ClnConfigError {
    /// Core Lightning's JSON-RPC transport is a Unix domain socket.
    #[error("Core Lightning JSON-RPC requires a Unix platform")]
    UnsupportedPlatform,
    /// The RPC socket path is empty.
    #[error("Core Lightning RPC socket path is empty")]
    EmptySocketPath,
    /// RPC timeout must be nonzero and no greater than one hour.
    #[error("Core Lightning RPC timeout is outside the supported range")]
    InvalidTimeout,
    /// CLN's route-retry window must fit strictly inside the RPC timeout.
    #[error("Core Lightning retry window does not fit inside the RPC timeout")]
    InvalidRetryWindow,
}

/// Direct JSON-RPC client for a locally owned Core Lightning non-mainnet node.
///
/// The executor talks to the node's permission-protected Unix socket without a shell, command-line
/// invoice exposure, remote listener, rune or credential file. Every session checks `getinfo` on
/// the same socket before `xpay`/`listpays` and refuses a network mismatch. Construction cannot name
/// mainnet because [`Network`] has no mainnet variant.
pub struct ClnRpcExecutor {
    socket_path: PathBuf,
    #[cfg(unix)]
    network: Network,
    #[cfg(unix)]
    timeout: Duration,
    retry_for_secs: u32,
    #[cfg(unix)]
    next_id: AtomicU64,
}

impl ClnRpcExecutor {
    /// Configures a direct Core Lightning RPC executor.
    ///
    /// `retry_for_secs` is CLN's route-search window for the one admitted payment hash, not a
    /// kernel retry. It must fit inside `timeout`, which also bounds socket reads and writes.
    ///
    /// # Errors
    /// Refuses unsupported platforms, empty paths and unsafe timeout relationships.
    pub fn new(
        socket_path: impl Into<PathBuf>,
        network: Network,
        timeout: Duration,
        retry_for_secs: u32,
    ) -> Result<Self, ClnConfigError> {
        #[cfg(not(unix))]
        {
            let _ = (socket_path.into(), network, timeout, retry_for_secs);
            Err(ClnConfigError::UnsupportedPlatform)
        }
        #[cfg(unix)]
        {
            let socket_path = socket_path.into();
            if socket_path.as_os_str().is_empty() {
                return Err(ClnConfigError::EmptySocketPath);
            }
            if timeout.is_zero() || timeout > Duration::from_secs(3_600) {
                return Err(ClnConfigError::InvalidTimeout);
            }
            if u64::from(retry_for_secs) >= timeout.as_secs() {
                return Err(ClnConfigError::InvalidRetryWindow);
            }
            Ok(Self {
                socket_path,
                network,
                timeout,
                retry_for_secs,
                next_id: AtomicU64::new(0),
            })
        }
    }

    /// Configured Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    #[cfg(unix)]
    fn expected_network(&self, actual: &str) -> bool {
        match self.network {
            Network::Regtest => actual == "regtest",
            Network::Signet => actual == "signet",
            Network::Testnet => actual == "testnet" || actual == "testnet4",
        }
    }

    #[cfg(unix)]
    fn id(&self, method: &str) -> String {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        format!("satbraid:{method}#{id}")
    }

    fn unix_seconds() -> Result<u64, PaymentError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(|_| PaymentError::NodeUnreachable)
    }

    #[cfg(unix)]
    fn checked_call(
        &self,
        method: &str,
        params: Value,
        expires_at: Option<u64>,
    ) -> Result<Value, PaymentError> {
        let mut session = RpcSession::connect(&self.socket_path, self.timeout)?;
        let info = session.call(&self.id("getinfo"), "getinfo", json!({}))?;
        let actual = info
            .get("network")
            .and_then(Value::as_str)
            .ok_or(PaymentError::InvalidReceipt)?;
        if !self.expected_network(actual) {
            return Err(PaymentError::InvalidInvoice);
        }
        if let Some(expiry) = expires_at {
            if Self::unix_seconds()? >= expiry {
                return Err(PaymentError::InvalidInvoice);
            }
        }
        session.call(&self.id(method), method, params)
    }

    #[cfg(not(unix))]
    fn checked_call(&self, _: &str, _: Value, _: Option<u64>) -> Result<Value, PaymentError> {
        Err(PaymentError::NodeUnreachable)
    }
}

impl InvoiceExecutor for ClnRpcExecutor {
    fn now(&self) -> Result<u64, PaymentError> {
        Self::unix_seconds()
    }

    fn execute(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        let scope = permit.scope();
        let parsed: Bolt11Invoice = invoice.parse().map_err(|_| PaymentError::InvalidInvoice)?;
        if matches!(parsed.description(), Bolt11InvoiceDescriptionRef::Hash(_)) {
            // xpay has no plaintext-description parameter. Refuse before RPC rather than falling
            // back to deprecated pay or pretending a node error proves anything.
            return Err(PaymentError::InvalidInvoice);
        }
        let max_fee = permit
            .maximum_debit()
            .checked_sub(scope.recipient_amount)
            .map_err(|_| PaymentError::InvalidInvoice)?;
        let mut params = serde_json::Map::new();
        params.insert("invstring".to_owned(), Value::String(invoice.to_owned()));
        params.insert(
            "maxfee".to_owned(),
            Value::String(format!("{}msat", max_fee.to_u64())),
        );
        params.insert(
            "retry_for".to_owned(),
            Value::from(u64::from(self.retry_for_secs)),
        );
        let result = self.checked_call(
            "xpay",
            Value::Object(params),
            Some(permit.authorization().expires_at().to_u64()),
        )?;
        parse_xpay_receipt(&result)
    }

    fn lookup(&self, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        let result = self.checked_call(
            "listpays",
            json!({ "payment_hash": encode_hex(&payment_hash) }),
            None,
        )?;
        parse_lookup(&result, payment_hash)
    }
}

fn parse_lookup(result: &Value, payment_hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
    let pays = result
        .get("pays")
        .and_then(Value::as_array)
        .ok_or(PaymentError::InvalidReceipt)?;
    let mut complete = None;
    let mut pending = false;
    let mut failed = false;
    for pay in pays {
        match pay.get("status").and_then(Value::as_str) {
            Some("complete") => {
                if complete.is_some() {
                    return Err(PaymentError::InvalidReceipt);
                }
                complete = Some(parse_receipt(pay, "preimage", payment_hash)?);
            }
            Some("pending") => pending = true,
            Some("failed") => failed = true,
            _ => return Err(PaymentError::InvalidReceipt),
        }
    }
    if let Some(receipt) = complete {
        Ok(InvoiceLookup::Succeeded(receipt))
    } else if pending {
        Ok(InvoiceLookup::Pending)
    } else if failed {
        Ok(InvoiceLookup::Failed)
    } else {
        Ok(InvoiceLookup::NotFound)
    }
}

fn parse_receipt(
    result: &Value,
    preimage_field: &str,
    expected_hash: [u8; 32],
) -> Result<InvoiceReceipt, PaymentError> {
    if result.get("status").and_then(Value::as_str) != Some("complete") {
        return Err(PaymentError::InvalidReceipt);
    }
    let payment_hash = parse_hex32(
        result
            .get("payment_hash")
            .and_then(Value::as_str)
            .ok_or(PaymentError::InvalidReceipt)?,
    )?;
    if payment_hash != expected_hash {
        return Err(PaymentError::InvalidReceipt);
    }
    let preimage = parse_hex32(
        result
            .get(preimage_field)
            .and_then(Value::as_str)
            .ok_or(PaymentError::InvalidReceipt)?,
    )?;
    let amount_paid = parse_msat(
        result
            .get("amount_msat")
            .ok_or(PaymentError::InvalidReceipt)?,
    )?;
    let total_debit = parse_msat(
        result
            .get("amount_sent_msat")
            .ok_or(PaymentError::InvalidReceipt)?,
    )?;
    Ok(InvoiceReceipt::new(preimage, amount_paid, total_debit))
}

fn parse_xpay_receipt(result: &Value) -> Result<InvoiceReceipt, PaymentError> {
    let successful_parts = result
        .get("successful_parts")
        .and_then(Value::as_u64)
        .ok_or(PaymentError::InvalidReceipt)?;
    if successful_parts == 0 {
        return Err(PaymentError::InvalidReceipt);
    }
    let preimage = parse_hex32(
        result
            .get("payment_preimage")
            .and_then(Value::as_str)
            .ok_or(PaymentError::InvalidReceipt)?,
    )?;
    let amount_paid = parse_msat(
        result
            .get("amount_msat")
            .ok_or(PaymentError::InvalidReceipt)?,
    )?;
    let total_debit = parse_msat(
        result
            .get("amount_sent_msat")
            .ok_or(PaymentError::InvalidReceipt)?,
    )?;
    Ok(InvoiceReceipt::new(preimage, amount_paid, total_debit))
}

fn parse_msat(value: &Value) -> Result<Msat, PaymentError> {
    let raw = if let Some(value) = value.as_u64() {
        value
    } else if let Some(value) = value.as_str() {
        value
            .strip_suffix("msat")
            .ok_or(PaymentError::InvalidReceipt)?
            .parse()
            .map_err(|_| PaymentError::InvalidReceipt)?
    } else if let Some(object) = value.as_object() {
        if object.len() != 1 {
            return Err(PaymentError::InvalidReceipt);
        }
        object
            .get("msat")
            .and_then(Value::as_u64)
            .ok_or(PaymentError::InvalidReceipt)?
    } else {
        return Err(PaymentError::InvalidReceipt);
    };
    Ok(Msat::from_u64(raw))
}

fn parse_hex32(value: &str) -> Result<[u8; 32], PaymentError> {
    if value.len() != 64 {
        return Err(PaymentError::InvalidReceipt);
    }
    let mut result = [0; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = hex_nibble(pair[0]).ok_or(PaymentError::InvalidReceipt)?;
        let low = hex_nibble(pair[1]).ok_or(PaymentError::InvalidReceipt)?;
        result[index] = (high << 4) | low;
    }
    Ok(result)
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => value.checked_sub(b'0'),
        b'a'..=b'f' => value
            .checked_sub(b'a')
            .and_then(|digit| digit.checked_add(10)),
        b'A'..=b'F' => value
            .checked_sub(b'A')
            .and_then(|digit| digit.checked_add(10)),
        _ => None,
    }
}

fn encode_hex(value: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(64);
    for byte in value {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    result
}

#[cfg(unix)]
struct RpcSession {
    stream: std::os::unix::net::UnixStream,
}

#[cfg(unix)]
impl RpcSession {
    fn connect(path: &Path, timeout: Duration) -> Result<Self, PaymentError> {
        let stream = std::os::unix::net::UnixStream::connect(path)
            .map_err(|_| PaymentError::NodeUnreachable)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|_| PaymentError::NodeUnreachable)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|_| PaymentError::NodeUnreachable)?;
        Ok(Self { stream })
    }

    fn call(&mut self, id: &str, method: &str, params: Value) -> Result<Value, PaymentError> {
        use std::io::{Read, Write};

        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        serde_json::to_writer(&mut self.stream, &request)
            .map_err(|_| PaymentError::NodeUnreachable)?;
        self.stream.write_all(b"\n\n").map_err(map_io_error)?;
        self.stream.flush().map_err(map_io_error)?;

        let mut response = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            let count = self.stream.read(&mut chunk).map_err(map_io_error)?;
            if count == 0 {
                return Err(PaymentError::NodeUnreachable);
            }
            response.extend_from_slice(&chunk[..count]);
            if response.len() > MAX_RPC_BYTES {
                return Err(PaymentError::InvalidReceipt);
            }
            if response.ends_with(b"\n\n") {
                response.truncate(response.len().saturating_sub(2));
                break;
            }
        }
        let envelope: Value =
            serde_json::from_slice(&response).map_err(|_| PaymentError::InvalidReceipt)?;
        if envelope.get("id").and_then(Value::as_str) != Some(id)
            || envelope.get("error").is_some_and(|error| !error.is_null())
        {
            return Err(PaymentError::NodeUnreachable);
        }
        envelope
            .get("result")
            .cloned()
            .ok_or(PaymentError::InvalidReceipt)
    }
}

#[cfg(unix)]
fn map_io_error(error: std::io::Error) -> PaymentError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => PaymentError::Timeout,
        _ => PaymentError::NodeUnreachable,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use bitcoin::hashes::{sha256, Hash};

    const PREIMAGE: [u8; 32] = [42; 32];

    fn hash() -> [u8; 32] {
        sha256::Hash::hash(&PREIMAGE).to_byte_array()
    }

    fn completed(preimage_field: &str) -> Value {
        let mut value = json!({
            "status": "complete",
            "payment_hash": encode_hex(&hash()),
            "amount_msat": "50000msat",
            "amount_sent_msat": { "msat": 50025 }
        });
        value.as_object_mut().unwrap().insert(
            preimage_field.to_owned(),
            Value::String(encode_hex(&PREIMAGE)),
        );
        value
    }

    fn xpay_completed() -> Value {
        json!({
            "payment_preimage": encode_hex(&PREIMAGE),
            "amount_msat": 50000,
            "amount_sent_msat": 50025,
            "failed_parts": 0,
            "successful_parts": 1
        })
    }

    #[test]
    fn strict_success_and_lookup_parsing() {
        let receipt =
            parse_receipt(&completed("payment_preimage"), "payment_preimage", hash()).unwrap();
        assert_eq!(receipt.amount_paid(), Msat::from_u64(50_000));
        assert_eq!(receipt.total_debit(), Msat::from_u64(50_025));
        let lookup = json!({ "pays": [completed("preimage")] });
        assert!(matches!(
            parse_lookup(&lookup, hash()),
            Ok(InvoiceLookup::Succeeded(_))
        ));
        assert_eq!(
            parse_lookup(&json!({ "pays": [{ "status": "pending" }] }), hash()),
            Ok(InvoiceLookup::Pending)
        );
        assert_eq!(
            parse_lookup(&json!({ "pays": [] }), hash()),
            Ok(InvoiceLookup::NotFound)
        );
        let xpay = parse_xpay_receipt(&xpay_completed()).unwrap();
        assert_eq!(xpay.amount_paid(), Msat::from_u64(50_000));
        assert_eq!(xpay.total_debit(), Msat::from_u64(50_025));
    }

    #[test]
    fn malformed_or_substituted_results_are_rejected() {
        let mut wrong = completed("payment_preimage");
        wrong["payment_hash"] = Value::String(encode_hex(&[9; 32]));
        assert_eq!(
            parse_receipt(&wrong, "payment_preimage", hash()),
            Err(PaymentError::InvalidReceipt)
        );
        let mut no_success = xpay_completed();
        no_success["successful_parts"] = Value::from(0);
        assert_eq!(
            parse_xpay_receipt(&no_success),
            Err(PaymentError::InvalidReceipt)
        );
        assert_eq!(
            parse_msat(&Value::String("5sat".to_owned())),
            Err(PaymentError::InvalidReceipt)
        );
        assert_eq!(
            parse_lookup(
                &json!({ "pays": [completed("preimage"), completed("preimage")] }),
                hash()
            ),
            Err(PaymentError::InvalidReceipt)
        );
    }

    #[cfg(unix)]
    fn socket_path() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "satbraid-cln-rpc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[cfg(unix)]
    fn read_request(stream: &mut std::os::unix::net::UnixStream) -> Value {
        use std::io::Read;
        let mut bytes = Vec::new();
        let mut one = [0; 1];
        while !bytes.ends_with(b"\n\n") {
            stream.read_exact(&mut one).unwrap();
            bytes.push(one[0]);
        }
        bytes.truncate(bytes.len().saturating_sub(2));
        serde_json::from_slice(&bytes).unwrap()
    }

    #[cfg(unix)]
    fn reply(stream: &mut std::os::unix::net::UnixStream, request: &Value, result: Value) {
        use std::io::Write;
        let response = json!({
            "jsonrpc": "2.0",
            "id": request["id"].clone(),
            "result": result,
        });
        serde_json::to_writer(&mut *stream, &response).unwrap();
        stream.write_all(b"\n\n").unwrap();
        stream.flush().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn direct_unix_rpc_checks_network_and_exact_method_on_one_session() {
        let path = socket_path();
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let info = read_request(&mut stream);
            assert_eq!(info["method"], "getinfo");
            reply(&mut stream, &info, json!({ "network": "regtest" }));
            let lookup = read_request(&mut stream);
            assert_eq!(lookup["method"], "listpays");
            assert_eq!(lookup["params"]["payment_hash"], encode_hex(&hash()));
            reply(
                &mut stream,
                &lookup,
                json!({ "pays": [completed("preimage")] }),
            );
        });
        let executor =
            ClnRpcExecutor::new(&path, Network::Regtest, Duration::from_secs(2), 1).unwrap();
        assert!(matches!(
            executor.lookup(hash()),
            Ok(InvoiceLookup::Succeeded(_))
        ));
        server.join().unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn direct_unix_rpc_refuses_mainnet_before_the_requested_method() {
        let path = socket_path();
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let info = read_request(&mut stream);
            reply(&mut stream, &info, json!({ "network": "bitcoin" }));
        });
        let executor =
            ClnRpcExecutor::new(&path, Network::Regtest, Duration::from_secs(2), 1).unwrap();
        assert_eq!(executor.lookup(hash()), Err(PaymentError::InvalidInvoice));
        server.join().unwrap();
        std::fs::remove_file(path).unwrap();
    }
}
