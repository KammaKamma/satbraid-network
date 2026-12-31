//! Talking to relays: publishing an event to all of them, and collecting events from all of them.
//!
//! # Threads, not an async runtime
//!
//! One thread per relay, blocking WebSocket I/O. Relays are contacted in parallel because a slow
//! or dead one must not delay the others, but "a handful of sockets, each doing one short
//! request" does not need an async runtime — and an async runtime is a large dependency and a
//! large amount of new machinery for a crate whose whole job is to send a few hundred bytes.
//! `CLAUDE.md` asks for small modules and no new frameworks; this is that choice applied.
//!
//! Every relay operation is bounded by [`crate::config::Config::timeout`]. That bound is what
//! makes these functions terminate at all: a relay is untrusted and may accept a connection and
//! then say nothing forever.
//!
//! # Partial success is the normal case, not an error
//!
//! [`publish`] returns a per-relay outcome and never fails as a whole. A relay rejecting or
//! ignoring an event is ordinary — it may be full, may rate-limit, may simply dislike the kind,
//! and `docs/EXTERNAL_TECH_STATUS.md` assumes it may also censor deliberately. The caller sees
//! which relays took it and decides what that is worth. Collapsing this into one boolean would
//! throw away the only information a publisher has about censorship.
//!
//! Likewise [`collect`] merges what several relays return and deduplicates by event id. It does
//! **not** cross-check them against each other: relays agreeing proves nothing, because one actor
//! can run all of them (I-11). Agreement is not evidence and this module never treats it as such.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

use crate::config::Config;
use crate::event::SignedEvent;
use crate::hex::encode_hex;

/// Error types for relay URL validation.
///
/// Validation here is lexical only, by design: it runs on relay URLs learned from
/// untrusted NIP-65 events *before* any connection attempt. DNS resolution and the
/// resolved-address check happen at connect time in [`open`], which is the enforcing
/// boundary against DNS-rebinding (resolve-at-check and resolve-at-connect can differ).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkEgressError {
    /// The URL is malformed or invalid.
    InvalidUrl(String),
    /// The URL has no destination host.
    EmptyDestination,
    /// The destination is a prohibited private network or metadata endpoint.
    ProhibitedDestination(String),
    /// The port is restricted (SSH, database, etc.).
    RestrictedPort(u16),
}

/// Checks if a hostname or IP string targets forbidden internal/private networks or cloud metadata.
pub fn is_prohibited_host(host: &str) -> bool {
    let lower = host.trim().to_lowercase();
    // A trailing dot is still the same DNS name (`localhost.` == `localhost`).
    let lower = lower.strip_suffix('.').unwrap_or(&lower);
    // `Url::host_str` may keep the IPv6 brackets (`[::1]`); strip one pair so
    // the literal below parses as an address.
    let lower = lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(lower);

    if lower == "localhost"
        || lower == "host.docker.internal"
        || lower == "gateway.docker.internal"
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return true;
    }

    if let Ok(ip) = lower.parse::<IpAddr>() {
        return is_prohibited_ip(&ip);
    }

    // Non-dotted decimal IPv4 (`ws://2130706433/` == `ws://127.0.0.1/` on resolvers
    // that accept it): reject when it encodes a prohibited address.
    if let Ok(n) = lower.parse::<u32>() {
        return is_prohibited_ip(&IpAddr::V4(Ipv4Addr::from(n)));
    }

    // Hex-encoded IPv4 (`ws://0x7f000001/`): no legitimate relay hostname looks like
    // this, and resolvers may interpret it as an address.
    is_hex_ipv4_literal(lower)
}

/// True for strings of the form `0x` followed only by hex digits and dots.
fn is_hex_ipv4_literal(host: &str) -> bool {
    let hex = host.strip_prefix("0x").or_else(|| host.strip_prefix("0X"));
    match hex {
        Some(rest) => !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit() || c == '.'),
        None => false,
    }
}

/// Returns true if an IP address falls into restricted local/private/metadata ranges.
pub fn is_prohibited_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // Loopback 127.0.0.0/8
            if octets[0] == 127 {
                return true;
            }
            // RFC1918 Private: 10.0.0.0/8
            if octets[0] == 10 {
                return true;
            }
            // RFC1918 Private: 172.16.0.0/12
            if octets[0] == 172 && (16..=31).contains(&octets[1]) {
                return true;
            }
            // RFC1918 Private: 192.168.0.0/16
            if octets[0] == 192 && octets[1] == 168 {
                return true;
            }
            // Link-local / Cloud Metadata 169.254.0.0/16 (including 169.254.169.254)
            if octets[0] == 169 && octets[1] == 254 {
                return true;
            }
            if v4.is_broadcast() || v4.is_unspecified() || v4.is_multicast() {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return true;
            }
            let segments = v6.segments();
            if (segments[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            if (segments[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // IPv4-mapped (`::ffff:127.0.0.1`) and IPv4-compatible (`::127.0.0.1`)
            // forms must be judged as the IPv4 address they embed. Written out on
            // octets rather than `to_ipv4_mapped` so this keeps building on the
            // declared MSRV toolchain.
            let octets = v6.octets();
            let is_mapped = octets[0..10] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                && octets[10] == 0xff
                && octets[11] == 0xff;
            let is_compatible = octets[0..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            if is_mapped || is_compatible {
                let embedded = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
                return is_prohibited_ip(&IpAddr::V4(embedded));
            }
            false
        }
    }
}

/// Restricted ports that should not be reachable through *learned* (untrusted)
/// relay URLs. Only explicit ports are checked: a URL without one (the normal
/// `wss://host` form) is unaffected, so default-port relays keep working.
const BLOCKED_PORTS: &[u16] = &[
    22,    // SSH
    23,    // Telnet
    25,    // SMTP
    53,    // DNS
    80,    // HTTP
    443,   // HTTPS
    445,   // SMB
    465,   // SMTPS
    3389,  // RDP
    8080,  // HTTP Alt
    9200,  // Elasticsearch
    3306,  // MySQL
    5432,  // PostgreSQL
    6379,  // Redis
    27017, // MongoDB
];

/// Checks if a port is restricted.
pub fn is_port_restricted(port: u16) -> bool {
    BLOCKED_PORTS.contains(&port)
}

/// Validates a relay URL to prevent SSRF attacks.
pub fn validate_relay_url(url: &str) -> Result<(), NetworkEgressError> {
    // Parse the URL
    let parsed =
        url::Url::parse(url).map_err(|_| NetworkEgressError::InvalidUrl(url.to_string()))?;

    // Get the host
    let host = parsed
        .host_str()
        .ok_or(NetworkEgressError::EmptyDestination)?;

    // Check if host is prohibited
    if is_prohibited_host(host) {
        return Err(NetworkEgressError::ProhibitedDestination(host.to_string()));
    }

    // Check if port is restricted
    if let Some(port) = parsed.port() {
        if is_port_restricted(port) {
            return Err(NetworkEgressError::RestrictedPort(port));
        }
    }

    // Only ws:// and wss:// targets are relays. (`Url::parse` rejects schemeless
    // input as a relative URL, so there is no schemeless fallthrough here.)
    let scheme = parsed.scheme();
    if !matches!(scheme, "ws" | "wss") {
        return Err(NetworkEgressError::InvalidUrl(format!(
            "Invalid scheme: {}",
            scheme
        )));
    }

    Ok(())
}

/// Renders an untrusted relay URL safe for log output: strips control characters
/// (log injection via embedded newlines) and caps the length. A rejected URL reaching
/// the logs is attacker-controlled raw event content, not a parsed URL, so this must
/// assume arbitrary input, not well-formed input.
pub fn sanitize_url_for_log(url: &str) -> String {
    const MAX_LOG_URL_CHARS: usize = 256;
    url.chars()
        .filter(|c| !c.is_control())
        .take(MAX_LOG_URL_CHARS)
        .collect()
}

/// What one relay did with a published event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    /// The relay replied `OK` with `true`.
    Accepted,
    /// The relay replied `OK` with `false`, and its stated reason.
    Rejected(String),
    /// The relay could not be reached, timed out, or answered something unusable.
    Unreachable(String),
}

/// The x-only public key an event's `p` tag names, if it has exactly one well-formed one.
///
/// Used only to re-check [`Filter::recipient`] locally; a malformed or missing `p` tag simply
/// never matches, the same way [`crate::message::referenced_offer`] treats a malformed `o` tag.
fn tagged_recipient(event: &SignedEvent) -> Option<[u8; 32]> {
    event
        .event()
        .tags
        .iter()
        .find(|tag| tag.first().map(String::as_str) == Some("p"))
        .and_then(|tag| tag.get(1))
        .and_then(|hex| crate::hex::decode_hex_32(hex).ok())
}

/// A filter for [`collect`], mapped onto a NIP-01 `REQ` filter.
#[derive(Debug, Clone)]
pub struct Filter {
    /// Event kinds to request.
    pub kinds: Vec<u32>,
    /// Maximum events to request from each relay.
    pub limit: u32,
    /// Restrict to events carrying the SatBraid marker tag.
    ///
    /// On by default for every SatBraid query, because a public relay holds events of the same
    /// kind belonging to other applications — observed directly against `wss://relay.damus.io`.
    /// Narrowing at the relay is the difference between a discovery request and downloading the
    /// world. Re-checked locally, since a relay may ignore the filter it was sent.
    pub satbraid_only: bool,
    /// If set, restrict to quote events naming this offer id (hex) in their `o` tag.
    ///
    /// Sent to the relay as a `#o` filter *and* re-checked locally on every event received, since
    /// a relay is free to ignore a filter and return whatever it likes.
    pub offer_ref: Option<String>,
    /// If set, restrict to events tagging this x-only public key as recipient (NIP-01's `p` tag) —
    /// what [`crate::dm`]'s gift wrap uses to address a message without a relay needing to decrypt
    /// anything.
    ///
    /// Deliberately independent of `satbraid_only`: a gift wrap is never tagged with the
    /// `t=satbraid` app marker (see `dm`'s module docs on why that tag would defeat part of the
    /// point of using an ephemeral signing key), so filtering for it must not require that tag.
    /// Sent to the relay as a `#p` filter *and* re-checked locally, same discipline as `offer_ref`.
    pub recipient: Option<[u8; 32]>,
}

/// Publishes `event` to every configured relay, in parallel, and reports what each one did.
///
/// Never returns an error: an unreachable relay is a per-relay outcome, not a failure of the
/// operation. See the module docs.
#[must_use]
pub fn publish(config: &Config, event: &SignedEvent) -> BTreeMap<String, PublishOutcome> {
    let payload = serde_json::json!(["EVENT", event.to_json()]).to_string();
    let expected_id = encode_hex(event.id());
    let timeout = config.timeout();
    let allow_unroutable = config.allow_unroutable();

    let (sender, receiver) = mpsc::channel();
    let mut handles = Vec::new();
    for relay in config.relays() {
        let relay = relay.clone();
        let payload = payload.clone();
        let expected_id = expected_id.clone();
        let sender = sender.clone();
        handles.push(thread::spawn(move || {
            let outcome = publish_to_one(&relay, &payload, &expected_id, timeout, allow_unroutable);
            // A send failure means the receiver is gone, which cannot happen while this function
            // holds it; nothing useful to do either way.
            let _ = sender.send((relay, outcome));
        }));
    }
    drop(sender);

    let mut results = BTreeMap::new();
    for (relay, outcome) in receiver {
        results.insert(relay, outcome);
    }
    for handle in handles {
        // A panicking relay thread must not poison the whole publish; its result is simply absent
        // and the relay shows as unreported.
        let _ = handle.join();
    }
    results
}

fn publish_to_one(
    relay: &str,
    payload: &str,
    expected_id: &str,
    timeout: Duration,
    allow_unroutable: bool,
) -> PublishOutcome {
    let mut socket = match open(relay, timeout, allow_unroutable) {
        Ok(socket) => socket,
        Err(err) => return PublishOutcome::Unreachable(err),
    };
    if let Err(err) = socket.send(Message::Text(payload.to_owned())) {
        return PublishOutcome::Unreachable(format!("send failed: {err}"));
    }
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return PublishOutcome::Unreachable("relay did not answer in time".to_owned());
        }
        let message = match socket.read() {
            Ok(Message::Text(text)) => text,
            Ok(Message::Close(_)) => {
                return PublishOutcome::Unreachable("relay closed the connection".to_owned())
            }
            Ok(_) => continue,
            Err(err) => return PublishOutcome::Unreachable(format!("read failed: {err}")),
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&message) else {
            continue;
        };
        let Some(items) = value.as_array() else {
            continue;
        };
        if items.first().and_then(serde_json::Value::as_str) != Some("OK") {
            continue;
        }
        // ["OK", <event id>, <accepted>, <message>]
        if items.get(1).and_then(serde_json::Value::as_str) != Some(expected_id) {
            continue;
        }
        let accepted = items
            .get(2)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let reason = items
            .get(3)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let _ = socket.close(None);
        return if accepted {
            PublishOutcome::Accepted
        } else {
            PublishOutcome::Rejected(reason)
        };
    }
}

/// What one relay did with a subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryOutcome {
    /// The relay answered and delivered this many events (before deduplication).
    Answered {
        /// Events this relay returned.
        events: usize,
        /// Round trip in milliseconds.
        latency_ms: u64,
    },
    /// The relay could not be reached, timed out, or answered something unusable.
    Unreachable(String),
}

/// Everything a discovery pass produced: the merged events, and what each relay did.
#[derive(Debug)]
pub struct Discovery {
    /// Verified, deduplicated events.
    pub events: Vec<SignedEvent>,
    /// Per-relay outcome, so a caller can tell "nobody is offering anything" apart from
    /// "no relay answered". Those look identical in the event list and are completely different
    /// situations — one is an empty market, the other is an agent that is offline and does not
    /// know it.
    pub relays: BTreeMap<String, QueryOutcome>,
}

/// Collects events matching `filter` from every configured relay, deduplicated by event id.
///
/// Every event returned has already passed [`SignedEvent::from_json`], so its id derives from its
/// own contents and its signature is valid for its stated author. Anything that fails those checks
/// is dropped silently rather than surfaced: a relay handing back malformed or forged events is
/// expected behaviour for an untrusted relay, not an exceptional condition the caller must handle.
#[must_use]
pub fn collect(config: &Config, filter: &Filter) -> Vec<SignedEvent> {
    collect_detailed(config, filter).events
}

/// Like [`collect`], but also reports what each relay did. See [`Discovery::relays`].
#[must_use]
pub fn collect_detailed(config: &Config, filter: &Filter) -> Discovery {
    let subscription = "satbraid";
    let mut request = serde_json::Map::new();
    request.insert("kinds".to_owned(), serde_json::json!(filter.kinds));
    request.insert("limit".to_owned(), serde_json::json!(filter.limit));
    if filter.satbraid_only {
        request.insert(
            "#t".to_owned(),
            serde_json::json!([crate::message::APP_TAG]),
        );
    }
    if let Some(offer_ref) = &filter.offer_ref {
        request.insert("#o".to_owned(), serde_json::json!([offer_ref]));
    }
    if let Some(recipient) = &filter.recipient {
        request.insert("#p".to_owned(), serde_json::json!([encode_hex(recipient)]));
    }
    let payload =
        serde_json::json!(["REQ", subscription, serde_json::Value::Object(request)]).to_string();
    let timeout = config.timeout();
    let allow_unroutable = config.allow_unroutable();

    let (sender, receiver) = mpsc::channel();
    let mut handles = Vec::new();
    for relay in config.relays() {
        let relay = relay.clone();
        let payload = payload.clone();
        let sender = sender.clone();
        handles.push(thread::spawn(move || {
            let started = Instant::now();
            let result = collect_from_one(&relay, &payload, timeout, allow_unroutable);
            let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let _ = sender.send((relay, result, latency_ms));
        }));
    }
    drop(sender);

    let mut seen = HashSet::new();
    let mut merged = Vec::new();
    let mut relays: BTreeMap<String, QueryOutcome> = BTreeMap::new();
    for (relay, result, latency_ms) in receiver {
        let events = match result {
            Ok(events) => {
                relays.insert(
                    relay,
                    QueryOutcome::Answered {
                        events: events.len(),
                        latency_ms,
                    },
                );
                events
            }
            Err(reason) => {
                relays.insert(relay, QueryOutcome::Unreachable(reason));
                continue;
            }
        };
        for event in events {
            // Deduplication is by event id, which is a hash of the event's own contents: two
            // relays handing back the same event agree by construction, not by being believed.
            if seen.insert(*event.id()) {
                merged.push(event);
            }
        }
    }
    for handle in handles {
        // A panicking relay thread must be visible. Swallowing it once made a total TLS failure
        // look like an empty marketplace, which is the worst possible way for this to fail.
        if handle.join().is_err() {
            relays.insert(
                "<panicked relay thread>".to_owned(),
                QueryOutcome::Unreachable("relay worker panicked".to_owned()),
            );
        }
    }
    for relay in config.relays() {
        relays
            .entry(relay.clone())
            .or_insert_with(|| QueryOutcome::Unreachable("no answer".to_owned()));
    }
    if filter.satbraid_only {
        merged.retain(|event| {
            event.event().tags.iter().any(|tag| {
                tag.first().map(String::as_str) == Some("t")
                    && tag.get(1).map(String::as_str) == Some(crate::message::APP_TAG)
            })
        });
    }
    merged.retain(|event| match &filter.offer_ref {
        // Re-checked locally: a relay may ignore the filter it was sent.
        Some(wanted) => crate::message::referenced_offer(event).as_ref() == Some(wanted),
        None => true,
    });
    merged.retain(|event| match &filter.recipient {
        Some(wanted) => tagged_recipient(event).as_ref() == Some(wanted),
        None => true,
    });
    Discovery {
        events: merged,
        relays,
    }
}

/// A live subscription handle across configured relays.
///
/// Spawns background worker threads that keep reading events past `EOSE`, forwarding verified,
/// deduplicated events matching the subscription filter to `receiver`.
/// Dropping the handle or calling [`Subscription::close`] stops worker threads and closes relay sockets.
pub struct Subscription {
    shutdown: Arc<AtomicBool>,
    receiver: mpsc::Receiver<SignedEvent>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl Subscription {
    /// Tries to receive the next event from any relay, non-blocking.
    pub fn try_recv(&self) -> Result<SignedEvent, mpsc::TryRecvError> {
        self.receiver.try_recv()
    }

    /// Receives the next event, blocking until one arrives or all relay workers exit.
    pub fn recv(&self) -> Result<SignedEvent, mpsc::RecvError> {
        self.receiver.recv()
    }

    /// Receives the next event with a timeout.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<SignedEvent, mpsc::RecvTimeoutError> {
        self.receiver.recv_timeout(timeout)
    }

    /// Signals all worker threads to stop and close connections.
    pub fn close(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.close();
    }
}

/// Starts a live, streaming subscription to all configured relays matching `filter`.
///
/// Unlike [`collect`], this function does not terminate upon receiving `EOSE`. Instead,
/// background worker threads remain connected and stream incoming matching events continuously.
/// Events are verified, deduplicated by event id, and sent over the returned [`Subscription`]'s channel.
#[must_use]
pub fn subscribe(config: &Config, filter: &Filter) -> Subscription {
    let subscription = "satbraid_live";
    let mut request = serde_json::Map::new();
    request.insert("kinds".to_owned(), serde_json::json!(filter.kinds));
    request.insert("limit".to_owned(), serde_json::json!(filter.limit));
    if filter.satbraid_only {
        request.insert(
            "#t".to_owned(),
            serde_json::json!([crate::message::APP_TAG]),
        );
    }
    if let Some(offer_ref) = &filter.offer_ref {
        request.insert("#o".to_owned(), serde_json::json!([offer_ref]));
    }
    if let Some(recipient) = &filter.recipient {
        request.insert("#p".to_owned(), serde_json::json!([encode_hex(recipient)]));
    }
    let payload =
        serde_json::json!(["REQ", subscription, serde_json::Value::Object(request)]).to_string();
    let timeout = config.timeout();
    let allow_unroutable = config.allow_unroutable();
    let shutdown = Arc::new(AtomicBool::new(false));
    let (raw_sender, raw_receiver) = mpsc::channel();
    let mut handles = Vec::new();

    for relay in config.relays() {
        let relay = relay.clone();
        let payload = payload.clone();
        let raw_sender = raw_sender.clone();
        let shutdown = shutdown.clone();

        handles.push(thread::spawn(move || {
            // Attempt to connect and stream; if disconnects occur, retry while not shut down
            while !shutdown.load(Ordering::Acquire) {
                let Ok(mut socket) = open(&relay, timeout, allow_unroutable) else {
                    thread::sleep(Duration::from_millis(500));
                    continue;
                };
                if socket.send(Message::Text(payload.clone())).is_err() {
                    let _ = socket.close(None);
                    thread::sleep(Duration::from_millis(500));
                    continue;
                }
                while !shutdown.load(Ordering::Acquire) {
                    match socket.read() {
                        Ok(Message::Text(text)) => {
                            let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                                continue;
                            };
                            let Some(items) = value.as_array() else {
                                continue;
                            };
                            match items.first().and_then(serde_json::Value::as_str) {
                                Some("EVENT") => {
                                    if let Some(event_val) = items.get(2) {
                                        if let Ok(signed) = SignedEvent::from_json(event_val) {
                                            if raw_sender.send(signed).is_err() {
                                                let _ = socket.close(None);
                                                return;
                                            }
                                        }
                                    }
                                }
                                Some("EOSE") => {
                                    // Stored events delivered; keep socket open for live events
                                    continue;
                                }
                                _ => continue,
                            }
                        }
                        Ok(Message::Close(_)) | Err(_) => break,
                        Ok(_) => continue,
                    }
                }
                let _ = socket.close(None);
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(Duration::from_millis(500));
            }
        }));
    }
    drop(raw_sender);

    // Dedup and filter thread forwarding to client channel
    let (out_sender, out_receiver) = mpsc::channel();
    let shutdown_forwarder = shutdown.clone();
    let filter_clone = filter.clone();

    handles.push(thread::spawn(move || {
        let mut seen = HashSet::new();
        while let Ok(event) = raw_receiver.recv() {
            if shutdown_forwarder.load(Ordering::Acquire) {
                break;
            }
            if filter_clone.satbraid_only {
                let has_tag = event.event().tags.iter().any(|tag| {
                    tag.first().map(String::as_str) == Some("t")
                        && tag.get(1).map(String::as_str) == Some(crate::message::APP_TAG)
                });
                if !has_tag {
                    continue;
                }
            }
            if let Some(wanted) = &filter_clone.offer_ref {
                if crate::message::referenced_offer(&event).as_ref() != Some(wanted) {
                    continue;
                }
            }
            if let Some(wanted) = &filter_clone.recipient {
                if tagged_recipient(&event).as_ref() != Some(wanted) {
                    continue;
                }
            }
            if seen.insert(*event.id()) && out_sender.send(event).is_err() {
                break;
            }
        }
    }));

    Subscription {
        shutdown,
        receiver: out_receiver,
        handles,
    }
}

/// Queries one relay.
///
/// Returns `Err` when the relay could not be reached at all, which must stay distinguishable from
/// `Ok(vec![])` — "connected and had nothing" and "never answered" look identical in an event list
/// and are entirely different situations. Collapsing them once made a total outage read as an
/// empty marketplace.
fn collect_from_one(
    relay: &str,
    payload: &str,
    timeout: Duration,
    allow_unroutable: bool,
) -> Result<Vec<SignedEvent>, String> {
    let mut events = Vec::new();
    let mut socket = open(relay, timeout, allow_unroutable)?;
    if let Err(err) = socket.send(Message::Text(payload.to_owned())) {
        return Err(format!("send failed: {err}"));
    }
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break;
        }
        let message = match socket.read() {
            Ok(Message::Text(text)) => text,
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(_) => continue,
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&message) else {
            continue;
        };
        let Some(items) = value.as_array() else {
            continue;
        };
        match items.first().and_then(serde_json::Value::as_str) {
            // ["EOSE", <subscription>] — the relay has sent everything it has stored.
            Some("EOSE") => break,
            // ["EVENT", <subscription>, <event>]
            Some("EVENT") => {
                if let Some(event) = items.get(2) {
                    if let Ok(signed) = SignedEvent::from_json(event) {
                        events.push(signed);
                    }
                }
            }
            _ => continue,
        }
    }
    let _ = socket.close(None);
    Ok(events)
}

/// Installs the rustls crypto provider this crate pins.
///
/// rustls 0.23 refuses to guess a provider and panics at first use if it cannot determine one, and
/// tungstenite's TLS feature does not select one on its behalf. Installing it explicitly, once, is
/// what makes `wss://` work at all — which is every public relay. Found the hard way: without it,
/// every connection panicked inside a worker thread, the panic was swallowed, and a total outage
/// looked like an empty marketplace.
///
/// Idempotent: a provider some other part of the process already installed is not an error.
///
/// rustls 0.23.46 marks `ring` deprecated because it has no post-quantum key exchange. The
/// alternative needs a C toolchain on every platform, so the switch is an open item in
/// `docs/ROADMAP.md` rather than a silent change here.
#[allow(deprecated)]
pub fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Opens a bounded connection to `relay`.
///
/// The TCP connect is made explicitly with [`TcpStream::connect_timeout`] rather than letting
/// tungstenite's `connect` do it, because that call blocks on the operating system's own connect
/// timeout — 21 seconds on Windows — before any socket option can be set. A relay that is merely
/// slow to accept would otherwise ignore the configured timeout entirely, which is exactly what
/// was observed against a real public relay under an 8-second bound.
fn open(
    relay: &str,
    timeout: Duration,
    allow_unroutable: bool,
) -> Result<WebSocket<MaybeTlsStream<TcpStream>>, String> {
    install_crypto_provider();
    let parsed = url::Url::parse(relay).map_err(|err| format!("bad relay URL: {err}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "relay URL has no host".to_owned())?;
    let port = parsed.port().unwrap_or(match parsed.scheme() {
        "wss" => 443,
        _ => 80,
    });
    // Resolve exactly once and connect to the selected address. Re-resolving inside the WebSocket
    // client would reopen DNS rebinding. By default, every resolved target must be globally
    // routable; a foreign NIP-65 hostname must never become an SSRF hop into loopback, LAN,
    // link-local, multicast or other special-use ranges.
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|err| format!("connect failed: {err}"))?;
    let address = select_resolved_address(host, addresses, allow_unroutable)
        .ok_or_else(|| "connect failed: host resolved to no address".to_owned())?;
    let stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|err| format!("connect failed: {err}"))?;
    set_timeouts(&stream, timeout)?;

    let (socket, _response) =
        tungstenite::client_tls(relay, stream).map_err(|err| format!("handshake failed: {err}"))?;
    // The handshake wraps the stream; re-apply so the TLS case is bounded too.
    match socket.get_ref() {
        MaybeTlsStream::Plain(stream) => set_timeouts(stream, timeout)?,
        MaybeTlsStream::Rustls(stream) => set_timeouts(stream.get_ref(), timeout)?,
        _ => {}
    }
    Ok(socket)
}

fn select_resolved_address(
    host: &str,
    mut addresses: impl Iterator<Item = std::net::SocketAddr>,
    allow_unroutable: bool,
) -> Option<std::net::SocketAddr> {
    // Literal addresses are explicit configuration or have already passed RelayBook's discovered
    // address filter. A hostname can change after it was learned, so its resolved address must be
    // checked here, immediately before the direct socket connection.
    let literal_address = host.parse::<std::net::IpAddr>().is_ok();
    addresses.find(|address| allow_unroutable || literal_address || is_public_address(address.ip()))
}

fn is_public_address(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(address) => {
            let octets = address.octets();
            !(address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_multicast()
                || address.is_broadcast()
                || address.is_unspecified()
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && matches!(octets[1], 18 | 19))
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                || octets[0] >= 240)
        }
        std::net::IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return is_public_address(std::net::IpAddr::V4(mapped));
            }
            let segments = address.segments();
            !(address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] == 0x2001 && segments[1] == 0x0db8))
        }
    }
}

fn set_timeouts(stream: &TcpStream, timeout: Duration) -> Result<(), String> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| format!("could not set read timeout: {err}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| format!("could not set write timeout: {err}"))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{is_public_address, sanitize_url_for_log, select_resolved_address};
    use std::net::{IpAddr, SocketAddr};

    #[test]
    fn resolved_private_and_special_addresses_are_not_relay_targets() {
        for address in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.2.1",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "2001:db8::1",
        ] {
            let parsed: IpAddr = address.parse().expect("test address parses");
            assert!(!is_public_address(parsed), "unexpectedly allowed {address}");
        }
        for address in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let parsed: IpAddr = address.parse().expect("test address parses");
            assert!(is_public_address(parsed), "unexpectedly refused {address}");
        }
    }

    #[test]
    fn learned_hostname_cannot_resolve_into_a_private_network() {
        let private: SocketAddr = "127.0.0.1:7447".parse().expect("test address parses");
        assert_eq!(
            select_resolved_address("relay.attacker.example", [private].into_iter(), false),
            None
        );
        assert_eq!(
            select_resolved_address("127.0.0.1", [private].into_iter(), false),
            Some(private)
        );
    }

    #[test]
    fn rejected_relay_urls_are_sanitized_for_logs() {
        assert_eq!(
            sanitize_url_for_log("wss://relay.example/x"),
            "wss://relay.example/x"
        );
        assert_eq!(
            sanitize_url_for_log("ws://evil.example/\nINJECTED: yes\r\n"),
            "ws://evil.example/INJECTED: yes"
        );
        let long = "wss://example.com/".to_owned() + &"a".repeat(1000);
        let sanitized = sanitize_url_for_log(&long);
        assert_eq!(sanitized.chars().count(), 256);
        assert!(sanitized.chars().all(|c| !c.is_control()));
    }
}
