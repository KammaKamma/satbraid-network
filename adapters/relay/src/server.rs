//! Relay server implementation for `satbraid-relay`.

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use satbraid_nostr::event::SignedEvent;
use serde_json::Value;
use tungstenite::handshake::server::{Callback, ErrorResponse, Request, Response};
use tungstenite::http::{header, HeaderValue, StatusCode};
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Message, WebSocket};

use crate::cdn::{CdnCache, CdnConfig};
use crate::cluster::ClusterCoordinator;
use crate::config::{
    MAX_CONNECTIONS, MAX_CONTENT_LEN, MAX_EVENT_BYTES, MAX_EVENT_TAGS, MAX_FILTERS_PER_REQ,
    MAX_MESSAGE_BYTES, MAX_STRING_LEN, MAX_SUBS_PER_CONN, MAX_SUB_ID_LEN, MAX_TAG_VALUES,
    SUB_CHANNEL_CAPACITY,
};
use crate::filter::Filter;
use crate::geo::{GeoIpResolver, GeoRouter};
use crate::metrics::RelayMetrics;
use crate::plugin::{HookResult, PluginManager};
use crate::security::{validate_event_timestamp, SecurityManager};
use crate::store::{Accepted, Store};

/// A live subscriber: events matching any of its filters are pushed to it as they arrive.
struct Subscriber {
    id: u64,
    sender: SyncSender<Value>,
}

use crate::backup::BackupManager;
use crate::billing::{BillingEngine, UsageMeter};
use crate::failover::FailoverManager;
use crate::recovery::DisasterRecoveryEngine;

/// State shared by every connection.
pub struct Relay {
    pub store: Mutex<Store>,
    subscribers: Mutex<Vec<Subscriber>>,
    next_subscriber: AtomicU64,
    pub plugins: Arc<PluginManager>,
    pub active_connections: AtomicUsize,
    /// Connection capacity of this instance (default `MAX_CONNECTIONS`, operator-
    /// resolved up to `HARD_MAX_CONNECTIONS` via `ENV_MAX_CONNECTIONS` in `main.rs`).
    pub max_connections: usize,
    /// How long a connection may carry no traffic in either direction before it is closed
    /// (default `config::IDLE_TIMEOUT_SECS`). A field rather than a constant read at the call
    /// site for the same reason `max_connections` is one: it has to be settable to something
    /// short so the behaviour can actually be tested, instead of asserted about.
    pub idle_timeout: Duration,
    /// Shared secret a `CLUSTER_PING` must carry (see `config::ENV_CLUSTER_SECRET`).
    /// `None` means cluster gossip is refused entirely, which is the safe default.
    pub cluster_secret: Option<String>,
    pub security: SecurityManager,
    pub metrics: RelayMetrics,
    pub cluster: Option<ClusterCoordinator>,
    pub backup_manager: Option<Arc<BackupManager>>,
    pub failover_manager: Option<Arc<FailoverManager>>,
    pub recovery_engine: Option<Arc<DisasterRecoveryEngine>>,
    pub usage_meter: UsageMeter,
    pub billing_engine: Option<BillingEngine>,
    pub geo_router: Arc<Mutex<GeoRouter>>,
    pub cdn_cache: Arc<CdnCache>,
    pub geo_resolver: GeoIpResolver,
    pub region: String,
}

impl Relay {
    pub fn new(store: Store) -> Self {
        Self::new_full(store, "us-east".to_string(), None, None, None)
    }

    pub fn new_full(
        store: Store,
        region: String,
        cluster: Option<ClusterCoordinator>,
        geo_router: Option<Arc<Mutex<GeoRouter>>>,
        cdn_cache: Option<Arc<CdnCache>>,
    ) -> Self {
        let metrics = RelayMetrics::new();
        metrics
            .stored_events_count
            .store(store.len(), Ordering::Relaxed);
        metrics
            .stored_bytes_count
            .store(store.total_bytes(), Ordering::Relaxed);

        let geo_router =
            geo_router.unwrap_or_else(|| Arc::new(Mutex::new(GeoRouter::new(&region))));
        let cdn_cache = cdn_cache.unwrap_or_else(|| Arc::new(CdnCache::new(CdnConfig::default())));
        let geo_resolver = GeoIpResolver::new(&region);

        Self {
            store: Mutex::new(store),
            subscribers: Mutex::new(Vec::new()),
            next_subscriber: AtomicU64::new(0),
            active_connections: AtomicUsize::new(0),
            max_connections: MAX_CONNECTIONS,
            idle_timeout: Duration::from_secs(crate::config::IDLE_TIMEOUT_SECS),
            cluster_secret: None,
            plugins: Arc::new(PluginManager::new()),
            security: SecurityManager::new(),
            metrics,
            cluster,
            backup_manager: None,
            failover_manager: None,
            recovery_engine: None,
            usage_meter: UsageMeter::new(),
            billing_engine: None,
            geo_router,
            cdn_cache,
            geo_resolver,
            region,
        }
    }

    pub fn update_store_metrics(&self, store: &Store) {
        self.metrics
            .stored_events_count
            .store(store.len(), Ordering::Relaxed);
        self.metrics
            .stored_bytes_count
            .store(store.total_bytes(), Ordering::Relaxed);
    }

    /// Overrides the connection capacity of this instance.
    ///
    /// Additive builder so existing `Relay::new` / `new_full` call sites keep
    /// working; `main.rs` passes the operator-resolved value here. Values are
    /// expected pre-validated against `HARD_MAX_CONNECTIONS`.
    #[must_use]
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    pub fn broadcast(&self, event: &Value) {
        let mut subscribers = match self.subscribers.lock() {
            Ok(subscribers) => subscribers,
            Err(poisoned) => poisoned.into_inner(),
        };
        subscribers.retain(|subscriber| match subscriber.sender.try_send(event.clone()) {
            Ok(()) => {
                self.metrics
                    .broadcast_events_pushed
                    .fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(mpsc::TrySendError::Full(_)) => {
                self.metrics.broadcast_drops.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "satbraid-relay: subscriber channel full, dropping broadcast event for subscriber {}",
                    subscriber.id
                );
                true
            }
            Err(mpsc::TrySendError::Disconnected(_)) => false,
        });
    }

    pub fn register(&self) -> (u64, mpsc::Receiver<Value>) {
        let id = self.next_subscriber.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = mpsc::sync_channel(SUB_CHANNEL_CAPACITY);
        let mut subscribers = match self.subscribers.lock() {
            Ok(subscribers) => subscribers,
            Err(poisoned) => poisoned.into_inner(),
        };
        subscribers.push(Subscriber { id, sender });
        (id, receiver)
    }

    pub fn unregister(&self, id: u64) {
        let mut subscribers = match self.subscribers.lock() {
            Ok(subscribers) => subscribers,
            Err(poisoned) => poisoned.into_inner(),
        };
        subscribers.retain(|subscriber| subscriber.id != id);
    }
}

pub struct RelayServerCallback {
    pub relay: Arc<Relay>,
    pub client_ip: IpAddr,
}

/// Builds an [`ErrorResponse`] without a fallible builder.
///
/// `Response::builder().…body()` returns `Err` for an invalid status or header value, and four
/// call sites in the HTTP pre-handshake path used `unwrap()` on it — a panic in the relay's accept
/// loop, reachable from an ordinary client request if any header value ever became
/// non-representable. Constructing the response directly and inserting headers afterwards removes
/// the failure mode rather than asserting it away: a header value that cannot be represented is
/// skipped, and the response is still returned.
fn error_response(status: StatusCode, headers: &[(header::HeaderName, &str)]) -> ErrorResponse {
    let mut response = ErrorResponse::new(None);
    *response.status_mut() = status;
    for (name, value) in headers {
        if let Ok(value) = HeaderValue::from_str(value) {
            response.headers_mut().insert(name.clone(), value);
        }
    }
    response
}

impl Callback for RelayServerCallback {
    fn on_request(
        self,
        request: &Request,
        mut response: Response,
    ) -> Result<Response, ErrorResponse> {
        let headers = response.headers_mut();
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );

        let path = request.uri().path();
        let mut request_headers = HashMap::new();
        for (k, v) in request.headers() {
            if let Ok(val_str) = v.to_str() {
                request_headers.insert(k.as_str().to_lowercase(), val_str.to_string());
            }
        }

        let is_nip11 = request_headers
            .get("accept")
            .map(|v| v.contains("application/nostr+json"))
            .unwrap_or(false);

        let if_none_match = request_headers.get("if-none-match").map(|s| s.as_str());

        if path == "/regional-nodes" || path == "/geo" {
            let client_loc = self
                .relay
                .geo_resolver
                .resolve_from_headers_or_ip(&request_headers, self.client_ip);
            let router = self
                .relay
                .geo_router
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let nearest = router.find_nearest_node(&client_loc);
            let all_nodes = router.all_nodes();

            let payload = serde_json::json!({
                "client_location": client_loc,
                "current_node_region": self.relay.region,
                "recommended_node": nearest,
                "all_regional_nodes": all_nodes
            })
            .to_string();

            let etag = CdnCache::calculate_etag(payload.as_bytes());
            if CdnCache::check_conditional_request(if_none_match, &etag) {
                return Err(error_response(
                    StatusCode::NOT_MODIFIED,
                    &[
                        (header::ETAG, etag.as_str()),
                        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                    ],
                ));
            }

            let cdn_headers =
                self.relay
                    .cdn_cache
                    .build_response_headers("application/json", &etag, false);
            let mut builder = Response::builder().status(StatusCode::OK);
            for (k, v) in cdn_headers {
                builder = builder.header(k, v);
            }
            let resp = builder
                .body(Some(payload))
                .map_err(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, &[]))?;
            return Err(resp);
        }

        if is_nip11 || path == "/.well-known/nostr.json" {
            let region = self.relay.region.clone();
            let router = self
                .relay
                .geo_router
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let regional_nodes = router.all_nodes();

            let cached = self.relay.cdn_cache.get_or_compute(
                "nip11_info",
                "application/nostr+json",
                move || {
                    serde_json::json!({
                        "name": "satbraid-relay",
                        "description": "SatBraid NIP-01 Nostr relay",
                        "pubkey": "",
                        "contact": "",
                        "supported_nips": [1, 11, 40],
                        "software": "satbraid-relay",
                        "version": env!("CARGO_PKG_VERSION"),
                        "region": region,
                        "regional_nodes": regional_nodes,
                        "limitation": {
                            "max_message_length": MAX_MESSAGE_BYTES,
                            "max_subscriptions": MAX_SUBS_PER_CONN,
                            "max_filters": MAX_FILTERS_PER_REQ,
                            "max_limit": crate::config::MAX_QUERY_LIMIT,
                            "max_event_bytes": MAX_EVENT_BYTES
                        }
                    })
                    .to_string()
                },
            );

            if CdnCache::check_conditional_request(if_none_match, &cached.etag) {
                return Err(error_response(
                    StatusCode::NOT_MODIFIED,
                    &[
                        (header::ETAG, cached.etag.as_str()),
                        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                    ],
                ));
            }

            let cdn_headers = self.relay.cdn_cache.build_response_headers(
                "application/nostr+json",
                &cached.etag,
                true,
            );
            let mut builder = Response::builder().status(StatusCode::OK);
            for (k, v) in cdn_headers {
                builder = builder.header(k, v);
            }
            let resp = builder
                .body(Some(cached.body))
                .map_err(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, &[]))?;
            return Err(resp);
        }

        Ok(response)
    }
}

/// Runs the TCP accept loop for a relay on a bound listener.
pub fn run_listener(
    listener: TcpListener,
    store: Store,
    stop_flag: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    let relay = Arc::new(Relay::new(store));
    run_listener_with_relay(listener, relay, stop_flag)
}

/// Runs the TCP accept loop with a fully configured `Relay` instance.
pub fn run_listener_with_relay(
    listener: TcpListener,
    relay: Arc<Relay>,
    stop_flag: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    if stop_flag.is_some() {
        let _ = listener.set_nonblocking(true);
    }

    loop {
        if let Some(ref stop) = stop_flag {
            if stop.load(Ordering::Relaxed) {
                break;
            }
        }

        match listener.accept() {
            Ok((stream, addr)) => {
                let ip = addr.ip();

                // macOS hands the listener's non-blocking mode on to accepted sockets, Linux does
                // not. The handshake needs a blocking socket: without this, a client whose first
                // bytes arrive a moment late is dropped.
                if let Err(err) = stream.set_nonblocking(false) {
                    eprintln!("satbraid-relay: cannot configure connection from {ip}: {err}");
                    continue;
                }

                // Plugin veto first: it runs before any connection slot is taken, so a rejection
                // here needs no release and no `on_disconnect`.
                if let HookResult::Reject(reason) = relay.plugins.run_on_connect(&ip) {
                    eprintln!("satbraid-relay: plugin rejected connection from {ip}: {reason}");
                    let _ = send_http_error(stream, StatusCode::FORBIDDEN, "Connection refused");
                    continue;
                }

                if !ip.is_loopback() {
                    if let Err(err) = relay.security.check_and_accept_connection(ip) {
                        eprintln!("satbraid-relay: rejecting connection from {ip}: {err}");
                        // `on_connect` already ran, so pair it with `on_disconnect`.
                        relay.plugins.run_on_disconnect(&ip);
                        let _ = send_http_error(
                            stream,
                            StatusCode::TOO_MANY_REQUESTS,
                            "Rate limit or IP restriction exceeded",
                        );
                        continue;
                    }
                }

                let current = relay.active_connections.load(Ordering::Relaxed);
                if current >= relay.max_connections {
                    relay
                        .metrics
                        .total_connections_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "satbraid-relay: rejecting connection — max connections ({}) reached",
                        relay.max_connections
                    );
                    relay.plugins.run_on_disconnect(&ip);
                    if !ip.is_loopback() {
                        relay.security.release_connection(ip);
                    }
                    let _ = send_http_error(
                        stream,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Server capacity reached",
                    );
                    continue;
                }
                relay.active_connections.fetch_add(1, Ordering::Relaxed);
                relay
                    .metrics
                    .active_connections
                    .fetch_add(1, Ordering::Relaxed);
                relay
                    .metrics
                    .total_connections_accepted
                    .fetch_add(1, Ordering::Relaxed);

                let relay = Arc::clone(&relay);
                thread::spawn(move || {
                    if let Err(err) = serve(stream, ip, &relay) {
                        eprintln!("satbraid-relay: connection ended for {ip}: {err}");
                    }
                    if !ip.is_loopback() {
                        relay.security.release_connection(ip);
                    }
                    relay.plugins.run_on_disconnect(&ip);
                    relay.active_connections.fetch_sub(1, Ordering::Relaxed);
                    relay
                        .metrics
                        .active_connections
                        .fetch_sub(1, Ordering::Relaxed);
                    relay
                        .metrics
                        .total_connections_closed
                        .fetch_add(1, Ordering::Relaxed);
                });
            }
            Err(ref err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                if let Some(ref stop) = stop_flag {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                }
                eprintln!("satbraid-relay: accept failed: {err}");
            }
        }
    }
    Ok(())
}

fn send_http_error(
    mut stream: TcpStream,
    status: StatusCode,
    message: &str,
) -> Result<(), io::Error> {
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\nX-Content-Type-Options: nosniff\r\n\r\n{}",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Error"),
        message
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn serve(stream: TcpStream, client_ip: IpAddr, relay: &Arc<Relay>) -> Result<(), io::Error> {
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;

    let ws_config = WebSocketConfig {
        max_message_size: Some(MAX_MESSAGE_BYTES),
        max_frame_size: Some(MAX_MESSAGE_BYTES),
        ..Default::default()
    };

    let callback = RelayServerCallback {
        relay: Arc::clone(relay),
        client_ip,
    };

    let mut socket = match tungstenite::accept_hdr_with_config(stream, callback, Some(ws_config)) {
        Ok(socket) => socket,
        Err(_) => return Ok(()),
    };
    let (subscriber_id, incoming_events) = relay.register();
    let mut subscriptions: Vec<(String, Vec<Filter>)> = Vec::new();
    // See `config::IDLE_TIMEOUT_SECS`: reset by traffic in either direction, so a quiet
    // subscriber being served events stays connected and only a dead slot ages out.
    let idle_timeout = relay.idle_timeout;
    let mut last_activity = Instant::now();

    let result = loop {
        match socket.read() {
            Ok(Message::Text(text)) => {
                last_activity = Instant::now();
                relay
                    .metrics
                    .messages_received
                    .fetch_add(1, Ordering::Relaxed);
                if handle(&text, client_ip, &mut socket, relay, &mut subscriptions).is_err() {
                    break Ok(());
                }
            }
            Ok(Message::Close(_)) => break Ok(()),
            Ok(_) => {
                last_activity = Instant::now();
            }
            Err(tungstenite::Error::Io(err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if last_activity.elapsed() >= idle_timeout {
                    break Ok(());
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(_) => break Ok(()),
        }
        // Deliver anything published since the last pass.
        for event in incoming_events.try_iter() {
            for (subscription, filters) in &subscriptions {
                if filters.iter().any(|filter| filter.matches(&event)) {
                    let payload =
                        serde_json::json!(["EVENT", subscription, event.clone()]).to_string();
                    if send_text(&mut socket, relay, &payload).is_err() {
                        break;
                    }
                    last_activity = Instant::now();
                }
            }
        }
    };
    if !subscriptions.is_empty() {
        relay
            .metrics
            .active_subscriptions
            .fetch_sub(subscriptions.len(), Ordering::Relaxed);
    }
    relay.unregister(subscriber_id);
    result
}

/// Handles one client message. `Err(())` means the connection should end.
#[allow(clippy::result_unit_err)]
pub fn handle(
    text: &str,
    ip: IpAddr,
    socket: &mut WebSocket<TcpStream>,
    relay: &Arc<Relay>,
    subscriptions: &mut Vec<(String, Vec<Filter>)>,
) -> Result<(), ()> {
    let client_ip = ip;
    if let Err(err_msg) = relay.security.check_message_rate(ip) {
        relay.security.record_violation(ip);
        send_value(
            socket,
            relay,
            &serde_json::json!(["NOTICE", format!("rate-limited: {err_msg}")]),
        )?;
        return Err(());
    }

    let Ok(mut value) = serde_json::from_str::<Value>(text) else {
        relay.security.record_violation(ip);
        return send_value(
            socket,
            relay,
            &serde_json::json!(["NOTICE", "invalid JSON"]),
        );
    };

    match relay.plugins.run_on_event_received(&mut value, &client_ip) {
        HookResult::Reject(reason) => {
            return send_value(
                socket,
                relay,
                &serde_json::json!(["NOTICE", format!("blocked: {reason}")]),
            );
        }
        HookResult::Handled => return Ok(()),
        _ => {}
    }
    let Some(items) = value.as_array() else {
        relay.security.record_violation(ip);
        return send_value(
            socket,
            relay,
            &serde_json::json!(["NOTICE", "message is not an array"]),
        );
    };

    match items.first().and_then(Value::as_str) {
        Some("EVENT") => {
            relay
                .metrics
                .events_received
                .fetch_add(1, Ordering::Relaxed);
            let start = Instant::now();
            let Some(event_val) = items.get(1) else {
                relay.security.record_violation(ip);
                return send_value(
                    socket,
                    relay,
                    &serde_json::json!(["NOTICE", "EVENT without an event"]),
                );
            };
            // Owned so the pre-store plugin hook can rewrite it before validation consumers run.
            let mut event = event_val.clone();
            let id = event
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();

            if let Err(err_msg) = validate_event_structure(&event) {
                relay.security.record_violation(ip);
                relay
                    .metrics
                    .events_invalid_structure
                    .fetch_add(1, Ordering::Relaxed);
                return send_value(
                    socket,
                    relay,
                    &serde_json::json!(["OK", id, false, format!("invalid: {err_msg}")]),
                );
            }

            let created_at = event.get("created_at").and_then(Value::as_u64).unwrap_or(0);
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if let Err(err_msg) = validate_event_timestamp(created_at, now_secs) {
                relay.security.record_violation(ip);
                return send_value(
                    socket,
                    relay,
                    &serde_json::json!(["OK", id, false, format!("invalid: {err_msg}")]),
                );
            }

            if crate::store::is_expired(&event, now_secs) {
                return send_value(
                    socket,
                    relay,
                    &serde_json::json!(["OK", id, false, "invalid: event has expired"]),
                );
            }

            if let Err(err) = SignedEvent::from_json(&event) {
                relay.security.record_violation(ip);
                relay
                    .metrics
                    .events_invalid_signature
                    .fetch_add(1, Ordering::Relaxed);
                return send_value(
                    socket,
                    relay,
                    &serde_json::json!(["OK", id, false, format!("invalid: {err}")]),
                );
            }

            match relay.plugins.run_on_event_pre_store(&mut event, &client_ip) {
                HookResult::Reject(reason) => {
                    return send_value(
                        socket,
                        relay,
                        &serde_json::json!(["OK", id, false, format!("blocked: {reason}")]),
                    );
                }
                HookResult::Handled => return Ok(()),
                HookResult::Modified => {
                    // This hook runs *after* the id and signature were checked, and it is handed
                    // `&mut Value`. A plugin that edits the event here would otherwise have the
                    // relay store — and serve — something whose id and signature no longer match
                    // it: the relay would be manufacturing events under other people's keys, and
                    // only clients that re-derive everything themselves (as `adapters/nostr`
                    // does) would notice. So the edit is re-checked, and a plugin that broke the
                    // event loses, not the author. A relay may narrow what it accepts; it may
                    // never change what an event says.
                    let broken = validate_event_structure(&event)
                        .err()
                        .map(str::to_owned)
                        .or_else(|| SignedEvent::from_json(&event).err().map(|e| e.to_string()));
                    if let Some(reason) = broken {
                        eprintln!(
                            "satbraid-relay: a plugin modified an event at pre_store and the                              result no longer verifies ({reason}); refusing to store it. This is                              a bug in the plugin, not in the event."
                        );
                        relay
                            .metrics
                            .events_invalid_signature
                            .fetch_add(1, Ordering::Relaxed);
                        return send_value(
                            socket,
                            relay,
                            &serde_json::json!([
                                "OK",
                                id,
                                false,
                                "error: a relay plugin modified this event into an unverifiable                                  state; it was not stored"
                            ]),
                        );
                    }
                }
                HookResult::Continue => {}
            }

            relay.metrics.events_valid.fetch_add(1, Ordering::Relaxed);

            // Replicated event check if cluster active
            if let Some(ref cluster) = relay.cluster {
                let mut repl = cluster.replicator.lock().unwrap_or_else(|p| p.into_inner());
                if !repl.should_process_inbound(&event) {
                    // Loop or already processed via replication: do not store or
                    // broadcast again. Answer like the store-path duplicate
                    // (NIP-01: `true` with a `duplicate:`-prefixed message), so a
                    // client does not read this as a rejection and retry.
                    relay
                        .metrics
                        .duplicate_events_skipped
                        .fetch_add(1, Ordering::Relaxed);
                    send_value(
                        socket,
                        relay,
                        &serde_json::json!(["OK", id, true, "duplicate: already have this event"]),
                    )?;
                    return Ok(());
                }
            }

            let outcome = {
                let mut store = match relay.store.lock() {
                    Ok(store) => store,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let outcome = store.insert(event.clone());
                relay.update_store_metrics(&store);

                if outcome == Accepted::Stored {
                    let persist_start = Instant::now();
                    let res = store.persist();
                    let duration = persist_start.elapsed().as_micros() as u64;
                    if let Err(err) = res {
                        relay.metrics.record_persistence(duration, false);
                        eprintln!("satbraid-relay: could not persist: {err}");
                    } else {
                        relay.metrics.record_persistence(duration, true);
                    }
                }
                outcome
            };

            relay
                .plugins
                .run_on_event_post_store(&event, &outcome, &client_ip);
            let duration_micros = start.elapsed().as_micros() as u64;
            relay.metrics.record_event_processing(duration_micros);

            let (success, message) = match outcome {
                Accepted::Stored => {
                    relay.metrics.events_stored.fetch_add(1, Ordering::Relaxed);
                    (true, String::new())
                }
                Accepted::NotStoredEphemeral => {
                    relay
                        .metrics
                        .events_ephemeral
                        .fetch_add(1, Ordering::Relaxed);
                    (true, String::new())
                }
                Accepted::Duplicate => {
                    relay
                        .metrics
                        .events_duplicate
                        .fetch_add(1, Ordering::Relaxed);
                    (true, "duplicate: already have this event".to_owned())
                }
                Accepted::Outdated => {
                    relay
                        .metrics
                        .events_outdated
                        .fetch_add(1, Ordering::Relaxed);
                    (true, "outdated: replaced by a newer event".to_owned())
                }
                Accepted::RejectedStoreFull => {
                    relay
                        .metrics
                        .events_rejected_store_full
                        .fetch_add(1, Ordering::Relaxed);
                    (false, "rate-limited: storage capacity reached".to_owned())
                }
            };

            send_value(
                socket,
                relay,
                &serde_json::json!(["OK", id, success, message]),
            )?;
            if matches!(outcome, Accepted::Stored | Accepted::NotStoredEphemeral) {
                relay.broadcast(&event);
            }
            Ok(())
        }
        Some("REQ") => {
            relay.metrics.req_received.fetch_add(1, Ordering::Relaxed);
            let Some(subscription) = items.get(1).and_then(Value::as_str) else {
                relay.security.record_violation(ip);
                return send_value(
                    socket,
                    relay,
                    &serde_json::json!(["NOTICE", "REQ without an id"]),
                );
            };
            if subscription.len() > MAX_SUB_ID_LEN {
                relay.security.record_violation(ip);
                return send_value(
                    socket,
                    relay,
                    &serde_json::json!(["NOTICE", "subscription ID too long"]),
                );
            }

            let is_existing = subscriptions
                .iter()
                .any(|(existing, _)| existing == subscription);
            if !is_existing && subscriptions.len() >= MAX_SUBS_PER_CONN {
                relay.security.record_violation(ip);
                return send_value(
                    socket,
                    relay,
                    &serde_json::json!([
                        "CLOSED",
                        subscription,
                        "rate-limited: maximum active subscriptions reached"
                    ]),
                );
            }

            let filter_items = items.iter().skip(2).take(MAX_FILTERS_PER_REQ);
            let mut filters: Vec<Filter> = filter_items.map(Filter::from_json).collect();
            if filters.is_empty() {
                filters.push(Filter::default());
            }

            match relay
                .plugins
                .run_on_query_pre_execute(subscription, &mut filters, &client_ip)
            {
                HookResult::Reject(reason) => {
                    return send_value(
                        socket,
                        relay,
                        &serde_json::json!(["CLOSED", subscription, format!("blocked: {reason}")]),
                    );
                }
                HookResult::Handled => return Ok(()),
                _ => {}
            }

            let start_query = Instant::now();
            let stored = {
                let store = match relay.store.lock() {
                    Ok(store) => store,
                    Err(poisoned) => poisoned.into_inner(),
                };
                store.query_filters(&filters)
            };
            let query_duration = start_query.elapsed().as_micros() as u64;
            relay.metrics.record_query_processing(query_duration);

            for event in stored {
                send_value(
                    socket,
                    relay,
                    &serde_json::json!(["EVENT", subscription, event]),
                )?;
            }
            send_value(socket, relay, &serde_json::json!(["EOSE", subscription]))?;

            if let Some(pos) = subscriptions
                .iter()
                .position(|(existing, _)| existing == subscription)
            {
                subscriptions[pos] = (subscription.to_owned(), filters);
            } else {
                subscriptions.push((subscription.to_owned(), filters));
                relay
                    .metrics
                    .active_subscriptions
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        }
        Some("CLOSE") => {
            relay.metrics.close_received.fetch_add(1, Ordering::Relaxed);
            if let Some(subscription) = items.get(1).and_then(Value::as_str) {
                let prev_len = subscriptions.len();
                subscriptions.retain(|(existing, _)| existing != subscription);
                let removed = prev_len.saturating_sub(subscriptions.len());
                if removed > 0 {
                    relay
                        .metrics
                        .active_subscriptions
                        .fetch_sub(removed, Ordering::Relaxed);
                }
            }
            Ok(())
        }
        Some("CLUSTER_PING") => {
            // Gossip is authenticated, or it is refused. Unset secret => no authenticated
            // cluster => refuse, rather than letting any client write PeerDiscovery state that
            // the load balancer then trusts.
            let authenticated = match relay.cluster_secret.as_deref() {
                Some(expected) => items
                    .get(7)
                    .and_then(Value::as_str)
                    .is_some_and(|got| constant_time_eq(got.as_bytes(), expected.as_bytes())),
                None => false,
            };
            if !authenticated {
                relay.security.record_violation(ip);
                return send_value(
                    socket,
                    relay,
                    &serde_json::json!(["NOTICE", "cluster gossip requires authentication"]),
                );
            }
            let Some(node_id) = items.get(1).and_then(Value::as_str) else {
                return Ok(());
            };
            let addr = items.get(2).and_then(Value::as_str).map(str::to_owned);
            let conn = items.get(3).and_then(Value::as_u64).unwrap_or(0) as usize;
            let events = items.get(4).and_then(Value::as_u64).unwrap_or(0) as usize;
            let node_region = items.get(5).and_then(Value::as_str).map(str::to_owned);
            let rtt = items.get(6).and_then(Value::as_u64).unwrap_or(10);

            if let Some(ref cluster) = relay.cluster {
                let mut disc = cluster.discovery.lock().unwrap_or_else(|p| p.into_inner());
                disc.record_heartbeat_full(node_id, addr, conn, events, node_region, rtt);
            }
            send_value(socket, relay, &serde_json::json!(["CLUSTER_PONG", "ok"]))
        }
        _ => {
            relay.security.record_violation(ip);
            send_value(
                socket,
                relay,
                &serde_json::json!(["NOTICE", "unsupported message type"]),
            )
        }
    }
}

/// Length-checked, data-independent byte comparison for the cluster secret.
///
/// Mirrors `adapters/dashboard`'s bearer-token comparison: a byte-by-byte early exit would leak
/// the secret one byte at a time to anyone allowed to keep guessing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

pub fn validate_event_structure(event: &Value) -> Result<(), &'static str> {
    let serialized_len = event.to_string().len();
    if serialized_len > MAX_EVENT_BYTES {
        return Err("event size exceeds maximum allowed bytes");
    }

    if let Some(content) = event.get("content").and_then(Value::as_str) {
        if content.len() > MAX_CONTENT_LEN {
            return Err("event content string length exceeds limit");
        }
    }

    if let Some(id) = event.get("id").and_then(Value::as_str) {
        if id.len() > MAX_STRING_LEN {
            return Err("event id length exceeds limit");
        }
    }

    if let Some(pubkey) = event.get("pubkey").and_then(Value::as_str) {
        if pubkey.len() > MAX_STRING_LEN {
            return Err("event pubkey length exceeds limit");
        }
    }

    if let Some(sig) = event.get("sig").and_then(Value::as_str) {
        if sig.len() > MAX_STRING_LEN {
            return Err("event sig length exceeds limit");
        }
    }

    if let Some(tags) = event.get("tags").and_then(Value::as_array) {
        if tags.len() > MAX_EVENT_TAGS {
            return Err("event tag count exceeds limit");
        }
        for tag in tags {
            let Some(items) = tag.as_array() else {
                return Err("event tag must be an array");
            };
            if items.len() > MAX_TAG_VALUES {
                return Err("event tag item count exceeds limit");
            }
            for item in items {
                let Some(val_str) = item.as_str() else {
                    return Err("event tag value must be a string");
                };
                if val_str.len() > MAX_STRING_LEN {
                    return Err("event tag value string length exceeds limit");
                }
            }
        }
    }

    Ok(())
}

#[allow(clippy::result_unit_err)]
fn send_text(socket: &mut WebSocket<TcpStream>, relay: &Relay, text: &str) -> Result<(), ()> {
    relay.metrics.messages_sent.fetch_add(1, Ordering::Relaxed);
    socket.send(Message::Text(text.to_owned())).map_err(|_| ())
}

#[allow(clippy::result_unit_err)]
fn send_value(socket: &mut WebSocket<TcpStream>, relay: &Relay, value: &Value) -> Result<(), ()> {
    send_text(socket, relay, &value.to_string())
}

/// A handle to a spawned in-process test relay server.
#[allow(dead_code)]
pub struct TestRelayServer {
    pub addr: SocketAddr,
    pub url: String,
    stop_flag: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

#[allow(dead_code)]
impl TestRelayServer {
    /// Spawns an in-memory relay server on `127.0.0.1:0`.
    pub fn spawn_in_memory() -> io::Result<Self> {
        Self::spawn_with_store(Store::in_memory())
    }

    /// Spawns a persistent relay server on `127.0.0.1:0`.
    pub fn spawn_persistent(path: PathBuf) -> io::Result<Self> {
        let store = Store::at(&path)?;
        Self::spawn_with_store(store)
    }

    /// Spawns an in-memory relay whose idle-connection deadline is `idle_timeout`.
    ///
    /// Exists so the deadline can be exercised in a test at a realistic-but-short value instead
    /// of waiting out `config::IDLE_TIMEOUT_SECS`.
    ///
    /// # Errors
    /// Any failure to bind the loopback listener.
    pub fn spawn_with_idle_timeout(idle_timeout: Duration) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_flag_clone = Arc::clone(&stop_flag);

        let mut relay = Relay::new(Store::in_memory());
        relay.idle_timeout = idle_timeout;
        let relay = Arc::new(relay);

        let handle = thread::spawn(move || {
            let _ = run_listener_with_relay(listener, relay, Some(stop_flag_clone));
        });

        let url = format!("ws://{addr}");
        Ok(Self {
            addr,
            url,
            stop_flag,
            handle: Some(handle),
        })
    }

    /// Spawns an in-memory relay with `plugin` registered, for exercising the plugin hooks.
    ///
    /// # Errors
    /// Any failure to bind the loopback listener.
    /// Spawns a clustered relay, optionally with a gossip secret, returning the live `Relay` so
    /// a test can observe whether a `CLUSTER_PING` actually mutated `PeerDiscovery`.
    ///
    /// Returns the relay itself rather than a separate coordinator on purpose: handing back a
    /// second `ClusterCoordinator` would let a test assert against state the server never
    /// touches, which passes whatever the server does.
    ///
    /// # Errors
    /// Any failure to bind the loopback listener.
    pub fn spawn_clustered(secret: Option<&str>) -> io::Result<(Self, Arc<Relay>)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_flag_clone = Arc::clone(&stop_flag);

        let mut relay = Relay::new_full(
            Store::in_memory(),
            "us-east".to_owned(),
            Some(crate::cluster::ClusterCoordinator::new_with_region(
                "test-node".to_owned(),
                format!("{addr}"),
                "us-east".to_owned(),
                true,
                crate::cluster::LoadBalanceStrategy::RoundRobin,
                crate::config::CLUSTER_HEARTBEAT_TIMEOUT_SECS,
                crate::config::MAX_RETAINED_REPLICATED_EVENTS,
            )),
            None,
            None,
        );
        relay.cluster_secret = secret.map(str::to_owned);
        let relay = Arc::new(relay);
        let observed = Arc::clone(&relay);

        let handle = thread::spawn(move || {
            let _ = run_listener_with_relay(listener, relay, Some(stop_flag_clone));
        });

        let url = format!("ws://{addr}");
        Ok((
            Self {
                addr,
                url,
                stop_flag,
                handle: Some(handle),
            },
            observed,
        ))
    }

    pub fn spawn_with_plugin(plugin: Arc<dyn crate::plugin::RelayPlugin>) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_flag_clone = Arc::clone(&stop_flag);

        let relay = Relay::new(Store::in_memory());
        relay.plugins.register_plugin(plugin);
        let relay = Arc::new(relay);

        let handle = thread::spawn(move || {
            let _ = run_listener_with_relay(listener, relay, Some(stop_flag_clone));
        });

        let url = format!("ws://{addr}");
        Ok(Self {
            addr,
            url,
            stop_flag,
            handle: Some(handle),
        })
    }

    fn spawn_with_store(store: Store) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_flag_clone = Arc::clone(&stop_flag);

        let handle = thread::spawn(move || {
            let _ = run_listener(listener, store, Some(stop_flag_clone));
        });

        let url = format!("ws://{addr}");
        Ok(Self {
            addr,
            url,
            stop_flag,
            handle: Some(handle),
        })
    }
}

impl Drop for TestRelayServer {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
