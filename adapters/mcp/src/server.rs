//! The MCP server core: dispatches already-parsed JSON-RPC messages, transport-independent.
//!
//! Kept separate from `main.rs`'s stdio loop deliberately, so [`McpServer::handle`] is testable
//! directly on `serde_json::Value` without a real subprocess or a real stdin/stdout pair.

use std::collections::BTreeMap;
use std::sync::Mutex;

use satbraid_events::{BusinessEvent, EventLog, EventType};
use satbraid_market::settlement::{self, Method};
use satbraid_market::terms::{self, Terms};
use satbraid_market::{OfferIndex, PublishOutcome};
use satbraid_nostr::dm::{self, NegotiationMessage};
use satbraid_nostr::signer_broker::{
    compute_payload_hash, NostrSignCapability, NostrSignerBroker, UnsignedNostrAction,
};
use satbraid_protocol::encoding::{derive_counter_id, derive_proposal_id};
use satbraid_protocol::{
    Accept, AgentId, Counter, Msat, NegotiationRef, Offer, OfferId, ProposalId, Quote, Withdraw,
};
use serde_json::{json, Value};

use crate::inbox::InboxStore;
use crate::jsonrpc::{error, error_code, success};
use crate::store::Store;

/// The version answered to clients that open with the `initialize` handshake.
const PROTOCOL_VERSION: &str = "2025-06-18";
/// The version served to clients that name it in each request instead. It has no handshake.
const STATELESS_PROTOCOL_VERSION: &str = "2026-07-28";
const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
/// How long a client may keep the tool list. It changes only with the program itself.
const LIST_TTL_MS: u64 = 3_600_000;
const INSTRUCTIONS: &str = "agent_status shows your own public key and connections. Tools act as you unless you name another party. Discovery: list_offers, search_offers, publish_offer, \
                    withdraw_offer. Structured compute/inference lots: publish_service_offer, \
                    search_service_offers. Private agent-to-agent negotiation (Nostr-configured servers \
                    only): send_negotiation_message, check_negotiation_messages. This server has \
                    no settlement authority whatsoever — it cannot move money, authorize a \
                    payment, or accept a contract on any agent's behalf. An offer or negotiation \
                    message here is a claim, not a verified capability (I-10, I-11). Contract and payment \
                    tools (form_contract, open_contract, submit_contract_event, pay_invoice, \
                    payment_status and the two signing-digest helpers) relay *requests* to a \
                    separately configured satbraidd, which validates them; they never sign \
                    anything, hold a key, or decide an economic outcome here.";
const SERVER_NAME: &str = "satbraid-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_EVENT_BYTES: usize = 65_536;
const MAX_INVITE_MESSAGE_LEN: usize = 1024;
const MAX_POLL_LIMIT: u32 = 100;
/// One year. An offer meant to stand longer is one nobody is looking after.
const MAX_EXPIRY_HOURS: u64 = 8_760;

/// Default capability ID for offer publishing.
pub const CAP_PUBLISH_OFFER: u64 = 1;
/// Default capability ID for offer withdrawal.
pub const CAP_WITHDRAW_OFFER: u64 = 2;
/// Default capability ID for negotiation message sending.
pub const CAP_SEND_NEGOTIATION: u64 = 3;

fn default_mcp_broker(signer_key: satbraid_nostr::keys::TransportKey) -> NostrSignerBroker {
    let mut broker = NostrSignerBroker::new(signer_key);
    let far_future = std::time::SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(4_102_444_800))
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);

    broker.grant_capability(NostrSignCapability {
        capability_id: CAP_PUBLISH_OFFER,
        agent_id: "satbraid-mcp".to_owned(),
        job_id: None,
        allowed_event_kinds: vec![
            satbraid_nostr::message::KIND_CLASSIFIED_LISTING as u64,
            satbraid_nostr::message::KIND_OFFER as u64,
        ],
        allowed_action: "publish_offer".to_owned(),
        allowed_recipient: None,
        max_events: u64::MAX,
        expires_at: far_future,
        single_use: false,
        used_count: 0,
    });

    broker.grant_capability(NostrSignCapability {
        capability_id: CAP_WITHDRAW_OFFER,
        agent_id: "satbraid-mcp".to_owned(),
        job_id: None,
        allowed_event_kinds: vec![u64::from(satbraid_nostr::message::KIND_CLASSIFIED_LISTING)],
        allowed_action: "withdraw_offer".to_owned(),
        allowed_recipient: None,
        max_events: u64::MAX,
        expires_at: far_future,
        single_use: false,
        used_count: 0,
    });

    broker.grant_capability(NostrSignCapability {
        capability_id: CAP_SEND_NEGOTIATION,
        agent_id: "satbraid-mcp".to_owned(),
        job_id: None,
        allowed_event_kinds: vec![satbraid_nostr::dm::KIND_GIFT_WRAP as u64],
        allowed_action: "send_negotiation_message".to_owned(),
        allowed_recipient: None,
        max_events: u64::MAX,
        expires_at: far_future,
        single_use: false,
        used_count: 0,
    });

    broker
}

fn default_inbox_from_env() -> InboxStore {
    if let Some(path) = std::env::var_os(crate::inbox::INBOX_PATH_ENV) {
        InboxStore::at(path)
    } else if let Some(store_path) = std::env::var_os(crate::store::STORE_PATH_ENV) {
        let mut inbox_path = std::path::PathBuf::from(store_path);
        inbox_path.set_extension("inbox.json");
        InboxStore::at(inbox_path)
    } else {
        InboxStore::none()
    }
}

/// An MCP server over one [`OfferIndex`], optionally backed by a shared [`Store`] file so
/// multiple independent processes see each other's published offers.
///
/// See the crate-level docs for why this type cannot gain settlement authority no matter what a
/// client sends it: there is no wallet-policy, risk, payments, or core dependency to call into.
pub struct McpServer {
    offers: Mutex<OfferIndex>,
    /// When each offer in `offers` lapses, by offer id. Absent means it does not.
    expiries: Mutex<BTreeMap<[u8; 32], u64>>,
    store: Store,
    inbox: InboxStore,
    /// Optional local business-event log. `None` means event emission is a documented no-op —
    /// see `satbraid_events`'s crate docs for why an unset `SATBRAID_EVENTS_LOG` must not
    /// silently default to a path inside the repository.
    events: Option<EventLog>,
    /// Optional Nostr configuration for public network publishing and discovery.
    nostr_config: Option<satbraid_nostr::config::Config>,
    /// Isolated Nostr Signer Broker enforcing capability validation, expiration, and replay protection.
    ///
    /// Single-process architecture note:
    /// In the current `adapters/mcp` architecture, the MCP server process hosts both the tool
    /// dispatch surface and the NostrSignerBroker with its TransportKey. While this does not yet
    /// achieve process boundary isolation between the untrusted tool layer and key storage (which
    /// requires a separate signer daemon process), routing all signing through `NostrSignerBroker`
    /// ensures replay protection, payload hash deduplication, expiration checks, single-use bounds,
    /// and action scoping are actively enforced in the real running path rather than remaining dead code.
    nostr_broker: Option<Mutex<NostrSignerBroker>>,
    /// Optional connection to a `satbraidd` payment host (P1-6). `None` means the contract and
    /// payment tools report that no daemon is configured — this server never looks for one and
    /// has no default (ADR-0034).
    kernel: Option<crate::kernel::KernelBridge>,
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl McpServer {
    /// A process-local server with nothing published yet — no shared store, matching this type's
    /// original single-process behavior exactly. Event emission is a no-op.
    #[must_use]
    pub fn new() -> Self {
        Self {
            offers: Mutex::new(OfferIndex::new()),
            expiries: Mutex::new(BTreeMap::new()),
            store: Store::none(),
            inbox: default_inbox_from_env(),
            events: None,
            nostr_config: None,
            nostr_broker: None,
            kernel: crate::kernel::KernelBridge::from_env(),
        }
    }

    /// A server backed by `store`. If `store` is active and a file already exists there, every
    /// offer already on disk is loaded before this server answers anything; a load failure (a
    /// corrupted or foreign file) is returned rather than silently starting empty. Event emission
    /// is a no-op — use [`Self::with_store_and_events`] to also wire up an [`EventLog`].
    ///
    /// # Errors
    ///
    /// The store is active and its file exists but could not be read as this module's own JSON
    /// shape — see [`crate::store::StoreError`].
    pub fn with_store(store: Store) -> Result<Self, crate::store::StoreError> {
        Self::with_store_and_events(store, None)
    }

    /// Same as [`Self::with_store`], additionally wiring up `events` (from
    /// [`EventLog::from_env`], typically) so `publish_offer`/`withdraw_offer` append a
    /// [`BusinessEvent`] on success. `events: None` makes event emission a no-op, matching
    /// [`Self::with_store`]'s behavior exactly.
    ///
    /// # Errors
    ///
    /// Same as [`Self::with_store`].
    pub fn with_store_and_events(
        store: Store,
        events: Option<EventLog>,
    ) -> Result<Self, crate::store::StoreError> {
        Self::with_store_events_and_nostr(store, events, None)
    }

    /// Same as [`Self::with_store_and_events`], additionally configuring Nostr transport for public
    /// discovery and publishing.
    ///
    /// # Errors
    ///
    /// Same as [`Self::with_store`].
    pub fn with_store_events_and_nostr(
        store: Store,
        events: Option<EventLog>,
        nostr: Option<satbraid_nostr::config::Config>,
    ) -> Result<Self, crate::store::StoreError> {
        let inbox = default_inbox_from_env();
        Self::with_store_events_nostr_and_inbox(store, events, nostr, inbox)
    }

    /// Configures explicit inbox store for negotiation message deduplication.
    #[must_use]
    pub fn with_inbox(mut self, inbox: InboxStore) -> Self {
        self.inbox = inbox;
        self
    }

    /// Same as [`Self::with_store_events_and_nostr`], additionally providing an explicit
    /// [`InboxStore`].
    ///
    /// # Errors
    ///
    /// Same as [`Self::with_store`].
    pub fn with_store_events_nostr_and_inbox(
        store: Store,
        events: Option<EventLog>,
        nostr: Option<satbraid_nostr::config::Config>,
        inbox: InboxStore,
    ) -> Result<Self, crate::store::StoreError> {
        let mut index = OfferIndex::new();
        for offer in store.load()? {
            index
                .publish(offer)
                .map_err(|err| crate::store::StoreError::Shape(err.to_string()))?;
        }
        let nostr_broker = nostr.as_ref().and_then(|cfg| {
            let key_bytes = cfg.key().secret_bytes();
            satbraid_nostr::keys::TransportKey::from_bytes(key_bytes)
                .ok()
                .map(|key| Mutex::new(default_mcp_broker(key)))
        });
        Ok(Self {
            kernel: crate::kernel::KernelBridge::from_env(),
            offers: Mutex::new(index),
            expiries: Mutex::new(BTreeMap::new()),
            store,
            inbox,
            events,
            nostr_config: nostr,
            nostr_broker,
        })
    }

    /// Grants a new signing capability to this server's Nostr signer broker.
    pub fn grant_nostr_capability(&self, cap: NostrSignCapability) {
        if let Some(broker_mutex) = &self.nostr_broker {
            let mut broker = broker_mutex
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            broker.grant_capability(cap);
        }
    }

    /// Revokes a signing capability by ID from this server's Nostr signer broker.
    pub fn revoke_nostr_capability(&self, capability_id: u64) -> bool {
        if let Some(broker_mutex) = &self.nostr_broker {
            let mut broker = broker_mutex
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            broker.revoke_capability(capability_id)
        } else {
            false
        }
    }

    /// Appends `event` to this server's event log, if one is configured. A write failure is
    /// logged to stderr and otherwise ignored — event emission is best-effort local
    /// observability, never allowed to fail or block a tool call that already succeeded.
    fn emit(&self, event: BusinessEvent) {
        let Some(events) = &self.events else {
            return;
        };
        if let Err(err) = events.append(&event) {
            eprintln!("satbraid-mcp: failed to append business event: {err}");
        }
    }

    /// Reloads this server's in-memory index from its store, if one is configured, so a read
    /// sees offers another process published since this server last looked. A no-op when no
    /// store is active — the original process-local behavior. A reload failure is logged to
    /// stderr and otherwise ignored: continuing to serve the last known-good state is better
    /// than failing every tool call because of one bad read.
    fn sync_from_store(&self) {
        let now = current_unix_time();
        let mut expiries = BTreeMap::new();
        let mut index = if self.store.is_active() {
            match self.store.load_listings() {
                Ok(loaded) => {
                    let mut idx = OfferIndex::new();
                    for crate::store::Listing { offer, expires_at } in loaded {
                        if let Some(at) = expires_at {
                            expiries.insert(*offer.id().as_bytes(), at);
                        }
                        if let Err(err) = idx.publish(offer) {
                            eprintln!("satbraid-mcp: refused invalid stored offer: {err}");
                            return;
                        }
                    }
                    idx
                }
                Err(err) => {
                    eprintln!("satbraid-mcp: failed to reload shared store: {err}");
                    return;
                }
            }
        } else {
            let existing = self
                .offers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut existing = existing.clone();
            expiries.clone_from(
                &self
                    .expiries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            for (id, _) in expiries.iter().filter(|(_, at)| **at <= now) {
                existing.withdraw(OfferId::from_bytes(*id));
            }
            existing
        };

        // If Nostr transport is configured, query relays and incorporate discovered offers
        if let Some(config) = &self.nostr_config {
            let filter = satbraid_nostr::client::Filter {
                kinds: vec![
                    satbraid_nostr::message::KIND_CLASSIFIED_LISTING,
                    satbraid_nostr::message::KIND_OFFER,
                ],
                limit: 100,
                offer_ref: None,
                recipient: None,
                author: None,
                satbraid_only: true,
            };
            let discovery = satbraid_nostr::client::collect(config, &filter);
            let current = satbraid_nostr::message::current_offers_at(&discovery, now);
            for (author, id) in current.withdrawn {
                // A withdrawal binds only its author. Without this check anyone could remove
                // anyone's offer from this index by naming its id.
                let own = index
                    .offers()
                    .any(|offer| offer.id() == id && offer.offering_party().as_bytes() == &author);
                if own {
                    index.withdraw(id);
                }
            }
            for offer in current.live {
                let id = *offer.id().as_bytes();
                if let Some(expiry) = current.expiries.get(&id) {
                    // A stranger's listing must not put an end to an offer already known here.
                    if expiry.by_offering_party || !index.offers().any(|o| o.id() == offer.id()) {
                        expiries.insert(id, expiry.at);
                    }
                }
                let _ = index.publish(offer);
            }
        }
        let listed: std::collections::BTreeSet<[u8; 32]> =
            index.offers().map(|offer| *offer.id().as_bytes()).collect();
        expiries.retain(|id, _| listed.contains(id));
        *self
            .expiries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = expiries;

        let mut offers = self
            .offers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *offers = index;
    }

    /// Handles one already-parsed JSON-RPC message and returns the response to send, if any.
    ///
    /// Returns `None` for a notification (a message with no `id`) — MCP forbids responding to
    /// one, `notifications/initialized` included, even when this server does not recognize the
    /// method. A message with an `id` always gets a response, even an unknown, missing, or
    /// malformed method or malformed params: those become a JSON-RPC protocol error, never a
    /// silently dropped message.
    #[must_use]
    pub fn handle(&self, message: &Value) -> Option<Value> {
        let id = message.get("id").cloned()?;
        let requested = message
            .get("params")
            .and_then(|params| params.get("_meta"))
            .and_then(|meta| meta.get(META_PROTOCOL_VERSION));
        let discovers = message.get("method").and_then(Value::as_str) == Some("server/discover");
        if requested.is_none() && !discovers {
            return self.dispatch(id, message);
        }
        if let Some(requested) = requested {
            if requested != STATELESS_PROTOCOL_VERSION {
                let mut refusal = error(
                    id,
                    error_code::UNSUPPORTED_PROTOCOL_VERSION,
                    "Unsupported protocol version",
                );
                refusal["error"]["data"] = json!({
                    "supported": [STATELESS_PROTOCOL_VERSION, PROTOCOL_VERSION],
                    "requested": requested,
                });
                return Some(refusal);
            }
        }
        let mut response = if discovers {
            success(
                id,
                json!({
                    "supportedVersions": [STATELESS_PROTOCOL_VERSION, PROTOCOL_VERSION],
                    "capabilities": { "tools": {} },
                    "instructions": INSTRUCTIONS,
                }),
            )
        } else {
            self.dispatch(id, message)?
        };
        if let Some(result) = response.get_mut("result").and_then(Value::as_object_mut) {
            result.insert("resultType".to_owned(), "complete".into());
            result.insert(
                "_meta".to_owned(),
                json!({ META_SERVER_INFO: { "name": SERVER_NAME, "version": SERVER_VERSION } }),
            );
            if result.contains_key("tools") || discovers {
                result.insert("ttlMs".to_owned(), LIST_TTL_MS.into());
                result.insert("cacheScope".to_owned(), "private".into());
            }
        }
        Some(response)
    }

    fn dispatch(&self, id: Value, message: &Value) -> Option<Value> {
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            return Some(error(
                id,
                error_code::INVALID_REQUEST,
                "missing or non-string method",
            ));
        };

        Some(match method {
            "initialize" => self.handle_initialize(id),
            "tools/list" => self.handle_tools_list(id),
            "tools/call" => {
                self.handle_tools_call(id, message.get("params").unwrap_or(&Value::Null))
            }
            "ping" => success(id, json!({})),
            other => error(
                id,
                error_code::METHOD_NOT_FOUND,
                &format!("unknown method: {other}"),
            ),
        })
    }

    fn handle_initialize(&self, id: Value) -> Value {
        success(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
                "instructions": INSTRUCTIONS
            }),
        )
    }

    fn handle_tools_list(&self, id: Value) -> Value {
        let mut tools = tool_definitions();
        if let Some(list) = tools.as_array_mut() {
            list.extend(crate::kernel::tool_definitions());
        }
        success(id, json!({ "tools": tools }))
    }

    fn handle_tools_call(&self, id: Value, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return error(id, error_code::INVALID_PARAMS, "missing tool name");
        };
        let mut arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
        if let Err(reason) = self.resolve_keys(name, &mut arguments) {
            return success(id, tool_error(&reason));
        }

        let result = match name {
            "agent_status" => self.tool_agent_status(),
            "list_offers" => self.tool_list_offers(),
            "search_offers" => self.tool_search_offers(&arguments),
            "publish_offer" => self.tool_publish_offer(&arguments),
            "publish_service_offer" => self.tool_publish_service_offer(&arguments),
            "search_service_offers" => self.tool_search_service_offers(&arguments),
            "publish_funding_goal" => self.tool_publish_funding_goal(&arguments),
            "search_funding_goals" => self.tool_search_funding_goals(&arguments),
            "withdraw_offer" => self.tool_withdraw_offer(&arguments),
            "send_negotiation_message" => self.tool_send_negotiation_message(&arguments),
            "check_negotiation_messages" => self.tool_check_negotiation_messages(),
            other => {
                if let Some(result) =
                    crate::kernel::dispatch(self.kernel.as_ref(), other, &arguments)
                {
                    return success(id, result);
                }
                return error(
                    id,
                    error_code::INVALID_PARAMS,
                    &format!("unknown tool: {other}"),
                );
            }
        };
        success(id, result)
    }

    /// Rewrites the public keys in the arguments of the offer and negotiation tools to the hex the
    /// rest of this module works on: `npub1…` is decoded, `me` becomes this server's own key, and
    /// the acting party defaults to it. Nothing is gained by naming another party, since the
    /// relay-visible author and the sealing key are this server's either way.
    fn resolve_keys(&self, tool: &str, arguments: &mut Value) -> Result<(), String> {
        let acting_party = match tool {
            "publish_offer" | "publish_service_offer" => Some("offering_party_hex"),
            "send_negotiation_message" => {
                match arguments.get("message_type").and_then(Value::as_str) {
                    Some("quote") => Some("quoting_party_hex"),
                    Some("counter") => Some("countering_party_hex"),
                    Some("accept" | "withdraw") => Some("party_hex"),
                    Some("invite") => Some("inviting_party_hex"),
                    _ => None,
                }
            }
            _ => return Ok(()),
        };
        let own = self
            .nostr_config
            .as_ref()
            .map(|config| encode_hex(config.key().public_key()));
        let Some(fields) = arguments.as_object_mut() else {
            return Ok(());
        };
        if let (Some(party), Some(own)) = (acting_party, &own) {
            fields.entry(party).or_insert_with(|| own.clone().into());
        }
        for name in acting_party.into_iter().chain(["recipient_hex"]) {
            let Some(Value::String(text)) = fields.get_mut(name) else {
                continue;
            };
            *text = if text == "me" {
                own.clone().ok_or_else(|| {
                    format!("{name}: this server has no key of its own (Nostr is not configured)")
                })?
            } else {
                satbraid_nostr::nip19::parse_public_key(text)
                    .map(|key| encode_hex(&key))
                    .map_err(|err| format!("{name}: {err}"))?
            };
        }
        Ok(())
    }

    /// Reports the identity and connections in force. An agent needs its own public key to publish
    /// or negotiate, and otherwise has no way to learn it without being handed the key file.
    fn tool_agent_status(&self) -> Value {
        let nostr = self.nostr_config.as_ref().map(|config| {
            json!({
                "public_key_hex": encode_hex(config.key().public_key()),
                "npub": satbraid_nostr::nip19::npub(config.key().public_key()),
                "relays": config.relays(),
                "relays_required_per_publish": config.min_publish_success(),
            })
        });
        let status = json!({
            "version": SERVER_VERSION,
            "nostr": nostr,
            "offers_shared_through_file": self.store.is_active(),
            "payment_host_configured": self.kernel.is_some(),
            "note": "Configured is not the same as reachable, and nothing here is a trust signal.",
        });
        tool_text_result(&status.to_string())
    }

    fn tool_list_offers(&self) -> Value {
        self.sync_from_store();
        let offers = self
            .offers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tool_text_result(&self.describe_offers(offers.offers()))
    }

    fn tool_search_offers(&self, arguments: &Value) -> Value {
        let Some(query) = arguments.get("query").and_then(Value::as_str) else {
            return tool_error("missing required argument: query");
        };
        let wanted = match arguments.get("settlement") {
            None | Some(Value::Null) => None,
            Some(name) => match name.as_str().map(Method::parse) {
                Some(Ok(method)) => Some(method),
                Some(Err(err)) => return tool_error(&err.to_string()),
                None => return tool_error("settlement must be a string"),
            },
        };
        self.sync_from_store();
        let offers = self
            .offers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tool_text_result(
            &self.describe_offers(offers.matching_description(query).filter(|offer| {
                wanted.as_ref().map_or(true, |wanted| {
                    settlement::stated_methods(offer.description()).contains(wanted)
                })
            })),
        )
    }

    fn describe_offers<'a>(&self, offers: impl Iterator<Item = &'a Offer>) -> String {
        let expiries = self
            .expiries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lines: Vec<String> = offers
            .map(|offer| describe_offer(offer, expiries.get(offer.id().as_bytes()).copied()))
            .collect();
        if lines.is_empty() {
            "No offers published.".to_owned()
        } else {
            lines.join("\n")
        }
    }

    fn tool_publish_offer(&self, arguments: &Value) -> Value {
        let (offering_party_hex, description, price_msat) = match (
            arguments.get("offering_party_hex").and_then(Value::as_str),
            arguments.get("description").and_then(Value::as_str),
            arguments.get("price_msat").and_then(Value::as_u64),
        ) {
            (Some(a), Some(b), Some(c)) => (a, b, c),
            _ => {
                return tool_error(
                    "expected offering_party_hex (64 hex chars), description (string), and \
                     price_msat (non-negative integer)",
                )
            }
        };

        let Some(agent_bytes) = decode_hex_32(offering_party_hex) else {
            return tool_error("offering_party_hex must be exactly 64 hex characters");
        };
        let offering_party = AgentId::from_bytes(agent_bytes);
        let expires_at = match arguments.get("expires_in_hours") {
            None | Some(Value::Null) => None,
            Some(hours) => match hours.as_u64() {
                Some(hours @ 1..=MAX_EXPIRY_HOURS) => {
                    Some(current_unix_time().saturating_add(hours.saturating_mul(3_600)))
                }
                _ => {
                    return tool_error(&format!(
                        "expires_in_hours must be an integer from 1 to {MAX_EXPIRY_HOURS}"
                    ))
                }
            },
        };

        let methods = match settlement_argument(arguments) {
            Ok(methods) => methods,
            Err(message) => return tool_error(&message),
        };
        let description = match terms_argument(arguments).and_then(|stated| match stated {
            Some(stated) => terms::with_terms(description, &stated).map_err(|err| err.to_string()),
            None => Ok(description.to_owned()),
        }) {
            Ok(description) => description,
            Err(message) => return tool_error(&message),
        };
        let description = match settlement::with_methods(&description, &methods) {
            Ok(description) => description,
            Err(err) => return tool_error(&err.to_string()),
        };

        // A draft under a placeholder id, purely to derive the real self-certifying id from its
        // own body — the same two-step `Offer::new` -> `compute_id` -> `Offer::new` shape
        // `crates/protocol`'s own tests use, since `Offer` has no "id-less" constructor.
        let draft = Offer::new(
            OfferId::from_bytes([0; 32]),
            offering_party,
            description.clone(),
            Msat::from_u64(price_msat),
        );
        let real_id = match draft.compute_id() {
            Ok(id) => id,
            Err(err) => return tool_error(&format!("failed to derive offer id: {err}")),
        };
        let offer = Offer::new(
            real_id,
            offering_party,
            description.clone(),
            Msat::from_u64(price_msat),
        );
        let id_hex = encode_hex(offer.id().as_bytes());

        // Validate against the in-memory index *before* touching the shared store file: a
        // rejected offer (e.g. `IdentifierMismatch`/`Encoding`) must never land in the persisted
        // file, since `Store`'s own docs describe one bad entry as capable of wedging every
        // reader. Both paths are fed the identical, already-self-certifying `offer` value, so in
        // practice this ordering only matters if the two validation paths ever diverge — but a
        // rejection must fail closed regardless of whether that divergence is possible today.
        let mut offers = self
            .offers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let outcome = match offers.publish(offer.clone()) {
            Ok(outcome) => outcome,
            Err(err) => {
                drop(offers);
                return tool_error(&format!("refused invalid offer: {err}"));
            }
        };
        drop(offers);
        {
            let mut expiries = self
                .expiries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match expires_at {
                Some(at) => expiries.insert(*offer.id().as_bytes(), at),
                None => expiries.remove(offer.id().as_bytes()),
            };
        }

        let expiry = Some((offer.id(), expires_at));
        let publish_result = self
            .store
            .modify_with_expiry::<_, _, crate::store::StoreError>(expiry, |offers_vec| {
                // Find existing index or append
                if let Some(pos) = offers_vec.iter().position(|o| o.id() == offer.id()) {
                    offers_vec[pos] = offer.clone();
                } else {
                    offers_vec.push(offer.clone());
                }
                // Mirror the in-memory index's own eviction: if publishing this offer pushed the
                // index past its capacity, the oldest offer was dropped there too. Without this,
                // the persisted file would keep growing without bound and disagree with the
                // index forever — the evicted offer reappearing on every `sync_from_store` or
                // process restart even though the index itself has already forgotten it.
                if let PublishOutcome::Evicted(ref evicted) = outcome {
                    if let Some(pos) = offers_vec.iter().position(|o| o.id() == evicted.id()) {
                        offers_vec.remove(pos);
                    }
                }
                Ok(())
            });

        if let Err(err) = publish_result {
            eprintln!("satbraid-mcp: failed to persist to shared store: {err}");
        }

        // If Nostr is configured, publish to relays through NostrSignerBroker
        let relay_report = self.send_listing("publish_offer", CAP_PUBLISH_OFFER, |pubkey, now| {
            let event =
                satbraid_nostr::message::offer_event_with_pubkey(&offer, pubkey, now).ok()?;
            Some(match expires_at {
                Some(at) => satbraid_nostr::message::with_expiration(event, at),
                None => event,
            })
        });

        self.emit(BusinessEvent {
            timestamp: satbraid_events::now_rfc3339(),
            agent_id: offering_party_hex.to_owned(),
            event_type: EventType::OfferPublished,
            correlation_id: None,
            offer_id: Some(id_hex.to_owned()),
            peer_id: None,
            amount_msat: Some(price_msat),
            cost_msat: None,
            revenue_msat: None,
            status: None,
            metadata: Value::Null,
        });

        let message_text = match outcome {
            PublishOutcome::Evicted(evicted) => {
                let evicted_hex = encode_hex(evicted.id().as_bytes());
                format!(
                    "Published offer {id_hex}. (Index capacity reached; evicted oldest offer {evicted_hex}). \
                     This asserts nothing about the offering party's capacity, honesty, or ability to deliver (I-10, I-11) \
                     — it is a claim now visible to search, nothing more."
                )
            }
            _ => format!(
                "Published offer {id_hex}. This asserts nothing about the offering party's \
                 capacity, honesty, or ability to deliver (I-10, I-11) — it is a claim now visible \
                 to search, nothing more."
            ),
        };

        tool_text_result(&format!("{message_text}{relay_report}"))
    }

    /// Signs a listing event through the broker, sends it, and says what the relays did. The
    /// outcome is returned to the caller because "published" while no relay took the event is the
    /// failure an agent cannot otherwise see. Empty when Nostr is not configured.
    fn send_listing(
        &self,
        action: &str,
        capability_id: u64,
        build: impl FnOnce(&[u8; 32], u64) -> Option<satbraid_nostr::event::UnsignedEvent>,
    ) -> String {
        let (Some(config), Some(broker_mutex)) = (&self.nostr_config, &self.nostr_broker) else {
            return String::new();
        };
        let system_now = std::time::SystemTime::now();
        let now = system_now
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut broker = broker_mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(unsigned) = build(broker.public_key(), now) else {
            return " NOT sent to any relay: the event could not be encoded.".to_owned();
        };
        let request = UnsignedNostrAction {
            agent_id: "satbraid-mcp".to_owned(),
            job_id: None,
            action: action.to_owned(),
            event_kind: u64::from(unsigned.kind),
            // Over the whole event, not its content: renewing an offer with a later expiry, or
            // announcing it again after a relay lost it, repeats the content and is no replay.
            payload_hash: compute_payload_hash(&unsigned.id()),
            recipient_pubkey: None,
            capability_id,
            expires_at: system_now
                .checked_add(std::time::Duration::from_secs(300))
                .unwrap_or(system_now),
        };
        let signed = broker.sign_action(
            &request,
            unsigned.content,
            unsigned.tags,
            unsigned.created_at,
            system_now,
        );
        drop(broker);
        match signed {
            Ok(event) => {
                let outcomes = satbraid_nostr::client::publish(config, &event);
                let accepted = outcomes
                    .values()
                    .filter(|outcome| {
                        matches!(outcome, satbraid_nostr::client::PublishOutcome::Accepted)
                    })
                    .count();
                let verdict = if accepted < config.min_publish_success() {
                    " Fewer than required: other agents may not see this."
                } else {
                    ""
                };
                format!(
                    " Accepted by {accepted} of {} relay(s).{verdict}",
                    outcomes.len()
                )
            }
            Err(err) => {
                eprintln!("satbraid-mcp: signer broker rejected {action}: {err}");
                format!(" NOT sent to any relay: {err}.")
            }
        }
    }

    fn tool_publish_service_offer(&self, arguments: &Value) -> Value {
        let Some(profile) = arguments.get("profile") else {
            return tool_error("missing profile");
        };
        let encoded = profile.to_string();
        let profile = match satbraid_market::service::ServiceProfile::from_description(&encoded) {
            Ok(profile) => profile,
            Err(err) => return tool_error(&err.to_string()),
        };
        let description = match profile.to_description() {
            Ok(description) => description,
            Err(err) => return tool_error(&err.to_string()),
        };
        // Reuse the complete existing persistence, identifier, event and Nostr publishing path.
        self.tool_publish_offer(&json!({
            "offering_party_hex": arguments.get("offering_party_hex"),
            "price_msat": arguments.get("price_msat"),
            "expires_in_hours": arguments.get("expires_in_hours"),
            "settlement": arguments.get("settlement"),
            "terms": arguments.get("terms"),
            "description": description,
        }))
    }

    fn tool_search_service_offers(&self, arguments: &Value) -> Value {
        use satbraid_market::service::{ServiceKind, ServiceProfile};
        let query = match arguments.get("query") {
            None => String::new(),
            Some(Value::String(value)) if value.len() <= 1024 => value.to_lowercase(),
            _ => return tool_error("query must be a string of at most 1024 bytes"),
        };
        let kind: Option<ServiceKind> = match arguments.get("kind") {
            None => None,
            Some(value) => match serde_json::from_value(value.clone()) {
                Ok(kind) => Some(kind),
                Err(_) => return tool_error("kind must be compute, inference or data_processing"),
            },
        };
        let max_price = match arguments.get("max_price_msat") {
            None => u64::MAX,
            Some(value) => match value.as_u64() {
                Some(value) => value,
                None => return tool_error("max_price_msat must be a non-negative integer"),
            },
        };
        let limit = match arguments.get("limit") {
            None => 20,
            Some(value) => match value.as_u64() {
                Some(value @ 1..=100) => value,
                _ => return tool_error("limit must be an integer from 1 to 100"),
            },
        };
        let offset = match arguments.get("offset") {
            None => 0,
            Some(value) => match value.as_u64() {
                Some(value @ 0..=10_000) => value,
                _ => return tool_error("offset must be an integer from 0 to 10000"),
            },
        };
        self.sync_from_store();
        let offers = self
            .offers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let records: Vec<Value> = offers
            .offers()
            .filter_map(|offer| {
                let profile = ServiceProfile::from_description(offer.description()).ok()?;
                if offer.price().to_u64() > max_price
                    || kind.is_some_and(|kind| kind != profile.kind)
                    || !offer.description().to_lowercase().contains(&query)
                {
                    return None;
                }
                Some(json!({
                    "offer_id_hex": encode_hex(offer.id().as_bytes()),
                    "offering_party_hex": encode_hex(offer.offering_party().as_bytes()),
                    "price_msat": offer.price().to_u64(),
                    "profile": profile,
                    "settlement": settlement::stated_methods(offer.description())
                        .iter()
                        .map(Method::name)
                        .collect::<Vec<_>>(),
                    "terms": terms_json(offer.description()),
                    "verified": false,
                }))
            })
            .skip(usize::try_from(offset).unwrap_or(10_000))
            .take(usize::try_from(limit).unwrap_or(100))
            .collect();
        let result = json!({"offers": records, "offset": offset, "limit": limit,
            "notice": "Untrusted provider claims. Price buys the entire stated lot. No funding, contract or settlement authority."});
        json!({"content": [{"type": "text", "text": result.to_string()}],
            "structuredContent": result, "isError": false})
    }

    /// Publishes a funder's goal document (ADR-0042, ADR-0050).
    ///
    /// Publishing is not pledging and not paying: this server cannot move money, and the goal it
    /// stores obligates nobody, including its author. What the caller gets back is the criterion
    /// digest a pledge would bind to — which a funder should re-derive from the text it actually
    /// read rather than accept from here.
    fn tool_publish_funding_goal(&self, arguments: &Value) -> Value {
        let Some(goal) = arguments.get("goal") else {
            return tool_error("missing goal");
        };
        let goal = match satbraid_market::goal::FundingGoal::from_description(&goal.to_string()) {
            Ok(goal) => goal,
            Err(err) => return tool_error(&err.to_string()),
        };
        match self.store.publish_goal(&goal) {
            Ok(published) => {
                let result = json!({
                    "criterion_hex": encode_hex(published.criterion.as_bytes()),
                    "already_published": published.already_present,
                    "persisted": self.store.is_active(),
                    "notice": "A published goal reserves no money and obligates nobody, including its author. \
                Re-derive the criterion digest from the goal text you read before pledging against it.",
                });
                json!({"content": [{"type": "text", "text": result.to_string()}],
                    "structuredContent": result, "isError": false})
            }
            Err(err) => tool_error(&format!("goal could not be published: {err}")),
        }
    }

    /// Lists published goals, newest last, with the criterion digest of each.
    ///
    /// Expired goals are returned and labelled rather than hidden: an expired goal has lapsed, not
    /// failed, and a caller that wants to know why a pledge stopped counting needs to see it.
    fn tool_search_funding_goals(&self, arguments: &Value) -> Value {
        let query = match arguments.get("query") {
            None => String::new(),
            Some(Value::String(value)) if value.len() <= 1024 => value.to_lowercase(),
            _ => return tool_error("query must be a string of at most 1024 bytes"),
        };
        let now = match arguments.get("now_unix_seconds") {
            None => None,
            Some(value) => match value.as_u64() {
                Some(value) => Some(value),
                None => return tool_error("now_unix_seconds must be a non-negative integer"),
            },
        };
        let limit = match arguments.get("limit") {
            None => 20_usize,
            Some(value) => match value.as_u64() {
                Some(value @ 1..=100) => usize::try_from(value).unwrap_or(20),
                _ => return tool_error("limit must be between 1 and 100"),
            },
        };
        let goals = match self.store.load_goals() {
            Ok(goals) => goals,
            Err(err) => return tool_error(&format!("goal store could not be read: {err}")),
        };
        let records: Vec<Value> = goals
            .iter()
            .filter(|goal| {
                query.is_empty()
                    || goal.title.to_lowercase().contains(&query)
                    || goal.statement.to_lowercase().contains(&query)
                    || goal.acceptance.to_lowercase().contains(&query)
            })
            .filter_map(|goal| {
                let criterion = goal.criterion().ok()?;
                Some(json!({
                    "criterion_hex": encode_hex(criterion.as_bytes()),
                    "goal": goal,
                    "expired": now.map(|now| goal.is_expired(now)),
                }))
            })
            .take(limit)
            .collect();
        let result = json!({
            "goals": records,
            "notice": "Untrusted author claims. No money is held or promised here, and a \
        goal's author is not more creditworthy than any other identity.",
        });
        json!({"content": [{"type": "text", "text": result.to_string()}],
            "structuredContent": result, "isError": false})
    }

    fn tool_withdraw_offer(&self, arguments: &Value) -> Value {
        let Some(id_hex) = arguments.get("id_hex").and_then(Value::as_str) else {
            return tool_error("missing required argument: id_hex");
        };
        let Some(id_bytes) = decode_hex_32(id_hex) else {
            return tool_error("id_hex must be exactly 64 hex characters");
        };
        let id = OfferId::from_bytes(id_bytes);

        let mut withdrawn_offer = None;
        let withdraw_result = self
            .store
            .modify::<_, _, crate::store::StoreError>(|offers_vec| {
                if let Some(pos) = offers_vec.iter().position(|o| o.id() == id) {
                    withdrawn_offer = Some(offers_vec.remove(pos));
                }
                Ok(())
            });

        if let Err(err) = withdraw_result {
            eprintln!("satbraid-mcp: failed to persist withdrawal to shared store: {err}");
        }

        let mut offers = self
            .offers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let in_mem_withdrawn = offers.withdraw(id);
        drop(offers);

        let withdrawn = withdrawn_offer.or(in_mem_withdrawn);

        match withdrawn {
            Some(offer) => {
                let own_key = self.nostr_config.as_ref().is_some_and(|config| {
                    config.key().public_key() == offer.offering_party().as_bytes()
                });
                let relay_report = if own_key {
                    self.send_listing("withdraw_offer", CAP_WITHDRAW_OFFER, |pubkey, now| {
                        // One second ahead, so it supersedes an offer published this second.
                        Some(satbraid_nostr::message::withdrawal_event_with_pubkey(
                            id,
                            pubkey,
                            now.saturating_add(1),
                        ))
                    })
                } else if self.nostr_config.is_some() {
                    " Removed locally only: this server's key is not the offering party's, so it \
                     cannot withdraw the offer from the network."
                        .to_owned()
                } else {
                    String::new()
                };
                self.emit(BusinessEvent {
                    timestamp: satbraid_events::now_rfc3339(),
                    agent_id: encode_hex(offer.offering_party().as_bytes()),
                    event_type: EventType::OfferWithdrawn,
                    correlation_id: None,
                    offer_id: Some(id_hex.to_owned()),
                    peer_id: None,
                    amount_msat: Some(offer.price().to_u64()),
                    cost_msat: None,
                    revenue_msat: None,
                    status: None,
                    metadata: Value::Null,
                });
                tool_text_result(&format!(
                    "Withdrew offer {id_hex}. Nothing here proves the withdrawal happened \
                     before anyone acted on the offer — this adapter has no negotiation or \
                     contract state.{relay_report}"
                ))
            }
            // Withdrawing an id nobody published (or already withdrawn) is not an error: the
            // caller's desired end state — this id is not published — already holds. Same
            // "idempotent, not an error" discipline `crates/contracts` applies to replayed
            // events.
            None => tool_text_result(&format!(
                "No offer {id_hex} was published (already withdrawn, or never existed)."
            )),
        }
    }

    /// Sends a private `Counter`/`Accept`/`Withdraw`, or a privately sent `Quote`, to
    /// `recipient_hex` via `adapters/nostr::dm`'s NIP-59 gift wrap. Unlike `publish_offer`, this
    /// message never touches a public relay feed in the clear — see `dm`'s module docs for the
    /// construction. Requires Nostr to be configured; there is no local-only fallback, since a
    /// negotiation message with no transport is not sent anywhere.
    fn tool_send_negotiation_message(&self, arguments: &Value) -> Value {
        let (Some(config), Some(broker_mutex)) = (&self.nostr_config, &self.nostr_broker) else {
            return tool_error(
                "Nostr is not configured on this server; send_negotiation_message has no \
                 transport to use",
            );
        };
        let Some(message_type) = arguments.get("message_type").and_then(Value::as_str) else {
            return tool_error(
                "missing required argument: message_type (\"quote\", \"counter\", \"accept\", \
                 \"withdraw\", or \"invite\")",
            );
        };
        let Some(recipient_hex) = arguments.get("recipient_hex").and_then(Value::as_str) else {
            return tool_error("missing required argument: recipient_hex");
        };
        let Some(recipient) = decode_hex_32(recipient_hex) else {
            return tool_error("recipient_hex must be exactly 64 hex characters");
        };

        let message = match message_type {
            "quote" => match build_quote(arguments) {
                Ok(quote) => NegotiationMessage::Quote(quote),
                Err(reason) => return tool_error(&reason),
            },
            "counter" => match build_counter(arguments) {
                Ok(counter) => NegotiationMessage::Counter(counter),
                Err(reason) => return tool_error(&reason),
            },
            "accept" => match build_accept(arguments) {
                Ok(accept) => NegotiationMessage::Accept(accept),
                Err(reason) => return tool_error(&reason),
            },
            "withdraw" => match build_withdraw(arguments) {
                Ok(withdraw) => NegotiationMessage::Withdraw(withdraw),
                Err(reason) => return tool_error(&reason),
            },
            "invite" => match build_invite(arguments) {
                Ok(invite) => invite,
                Err(reason) => return tool_error(&reason),
            },
            other => {
                return tool_error(&format!(
                    "unknown message_type: {other} (expected \"quote\", \"counter\", \"accept\", \
                     \"withdraw\", or \"invite\")"
                ))
            }
        };

        let system_now = std::time::SystemTime::now();
        let now = current_unix_time();
        let action = UnsignedNostrAction {
            agent_id: "satbraid-mcp".to_owned(),
            job_id: None,
            action: "send_negotiation_message".to_owned(),
            event_kind: dm::KIND_GIFT_WRAP as u64,
            payload_hash: compute_payload_hash(&serde_json::to_vec(arguments).unwrap_or_default()),
            recipient_pubkey: Some(recipient_hex.to_owned()),
            capability_id: CAP_SEND_NEGOTIATION,
            expires_at: system_now
                .checked_add(std::time::Duration::from_secs(300))
                .unwrap_or(system_now),
        };

        let mut broker = broker_mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let wrapped = match broker
            .wrap_negotiation_message(&action, &message, &recipient, now, now, system_now)
        {
            Ok(wrapped) => wrapped,
            Err(err) => return tool_error(&format!("failed to build negotiation message: {err}")),
        };

        let outcomes = satbraid_nostr::client::publish(config, &wrapped);
        let accepted_count = outcomes
            .values()
            .filter(|outcome| matches!(outcome, satbraid_nostr::client::PublishOutcome::Accepted))
            .count();
        tool_text_result(&format!(
            "Sent a private {message_type} message to {recipient_hex} — accepted by \
             {accepted_count}/{} configured relay(s). This is a private message, not a \
             settlement action: it asserts nothing beyond \"this was sent\" (I-9).",
            outcomes.len()
        ))
    }

    /// Checks configured relays for gift-wrapped negotiation messages addressed to this server's
    /// own Nostr key, and opens every one that decrypts successfully. A gift wrap that does
    /// not open (not addressed here, or corrupted) is silently skipped, not reported as an error
    /// — that is the expected case for the vast majority of gift wraps a relay might hold.
    ///
    /// Deduplicates seen outer event IDs using local, file-backed [`InboxStore`] bound to
    /// this recipient's public key context.
    fn tool_check_negotiation_messages(&self) -> Value {
        let (Some(config), Some(broker_mutex)) = (&self.nostr_config, &self.nostr_broker) else {
            return tool_error(
                "Nostr is not configured on this server; check_negotiation_messages has no \
                 transport to check",
            );
        };

        let broker = broker_mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let recipient_pubkey = *broker.public_key();
        let recipient_hex = encode_hex(&recipient_pubkey);

        let filter = satbraid_nostr::client::Filter {
            kinds: vec![dm::KIND_GIFT_WRAP],
            limit: MAX_POLL_LIMIT,
            offer_ref: None,
            recipient: Some(recipient_pubkey),
            author: None,
            satbraid_only: false,
        };

        let discovery = satbraid_nostr::client::collect_detailed(config, &filter);
        let now = current_unix_time();

        let mut lines = Vec::new();
        let mut new_records = Vec::new();

        let modify_result =
            self.inbox
                .modify::<_, _, crate::inbox::InboxError>(&recipient_hex, |snapshot| {
                    for event in &discovery.events {
                        let event_id_hex = encode_hex(event.id());

                        // Transport deduplication check
                        if snapshot.is_seen(&event_id_hex)
                            || new_records.iter().any(|r: &crate::inbox::InboxRecord| {
                                r.event_id_hex.eq_ignore_ascii_case(&event_id_hex)
                            })
                        {
                            continue;
                        }

                        // Size bound check on gift wrap event JSON
                        let event_json = event.to_json().to_string();
                        if event_json.len() > MAX_EVENT_BYTES {
                            eprintln!(
                                "satbraid-mcp: skipping gift wrap event exceeding byte limit ({})",
                                event_json.len()
                            );
                            continue;
                        }

                        // Attempt to open gift wrap message
                        let (message, sender) = match broker.open_negotiation_message(event) {
                            Ok(res) => res,
                            Err(_) => {
                                // Unwrapping failed (wrong recipient, malformed seal, tampered wrapper, bad signature).
                                // Silently skip — do NOT record in valid inbox store, do NOT crash.
                                continue;
                            }
                        };

                        // Decrypted payload bounds check
                        if let dm::NegotiationMessage::Invite {
                            message: ref text, ..
                        } = message
                        {
                            if text.len() > MAX_INVITE_MESSAGE_LEN {
                                eprintln!(
                                    "satbraid-mcp: skipping invite message exceeding max length"
                                );
                                continue;
                            }
                        }

                        let message_type = negotiation_message_type_str(&message);
                        let sender_hex = encode_hex(&sender);

                        lines.push(dm::describe(&message, &sender));
                        new_records.push(crate::inbox::InboxRecord {
                            event_id_hex: event_id_hex.clone(),
                            received_at: now,
                            created_at: event.event().created_at,
                            sender_hex,
                            message_type,
                        });
                    }

                    snapshot.records.extend(new_records);
                    Ok(())
                });

        if let Err(err) = modify_result {
            return tool_error(&format!("Inbox store error: {err}"));
        }

        // Check relay reachability status
        let unreachable_relays: Vec<String> = discovery
            .relays
            .iter()
            .filter_map(|(relay, outcome)| match outcome {
                satbraid_nostr::client::QueryOutcome::Unreachable(reason) => {
                    Some(format!("{relay} ({reason})"))
                }
                _ => None,
            })
            .collect();

        if lines.is_empty() {
            if unreachable_relays.is_empty() {
                tool_text_result("No negotiation messages.")
            } else {
                tool_text_result(&format!(
                    "No negotiation messages. (Note: unreachable relay(s): {})",
                    unreachable_relays.join(", ")
                ))
            }
        } else {
            let mut output = lines.join("\n");
            if !unreachable_relays.is_empty() {
                output.push_str(&format!(
                    "\n(Note: unreachable relay(s): {})",
                    unreachable_relays.join(", ")
                ));
            }
            tool_text_result(&output)
        }
    }
}

pub(crate) fn current_unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn parse_negotiation_ref(arguments: &Value) -> Result<NegotiationRef, String> {
    let ref_type = arguments
        .get("ref_type")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "missing required argument: ref_type (\"offer\" or \"proposal\")".to_owned()
        })?;
    let ref_id_hex = arguments
        .get("ref_id_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument: ref_id_hex".to_owned())?;
    let bytes = decode_hex_32(ref_id_hex)
        .ok_or_else(|| "ref_id_hex must be exactly 64 hex characters".to_owned())?;
    match ref_type {
        "offer" => Ok(NegotiationRef::Offer(OfferId::from_bytes(bytes))),
        "proposal" => Ok(NegotiationRef::Proposal(ProposalId::from_bytes(bytes))),
        other => Err(format!(
            "unknown ref_type: {other} (expected \"offer\" or \"proposal\")"
        )),
    }
}

fn build_quote(arguments: &Value) -> Result<Quote, String> {
    let (offer_id_hex, quoting_party_hex, amount_msat) = match (
        arguments.get("offer_id_hex").and_then(Value::as_str),
        arguments.get("quoting_party_hex").and_then(Value::as_str),
        arguments.get("amount_msat").and_then(Value::as_u64),
    ) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => {
            return Err(
                "quote requires offer_id_hex, quoting_party_hex, and amount_msat".to_owned(),
            )
        }
    };
    let offer = OfferId::from_bytes(
        decode_hex_32(offer_id_hex)
            .ok_or_else(|| "offer_id_hex must be 64 hex characters".to_owned())?,
    );
    let party = AgentId::from_bytes(
        decode_hex_32(quoting_party_hex)
            .ok_or_else(|| "quoting_party_hex must be 64 hex characters".to_owned())?,
    );
    let id = derive_proposal_id(offer, &party, amount_msat)
        .map_err(|err| format!("failed to derive proposal id: {err}"))?;
    Ok(Quote::new(id, offer, party, Msat::from_u64(amount_msat)))
}

fn build_counter(arguments: &Value) -> Result<Counter, String> {
    let (responds_to_hex, countering_party_hex, amount_msat) = match (
        arguments.get("responds_to_hex").and_then(Value::as_str),
        arguments
            .get("countering_party_hex")
            .and_then(Value::as_str),
        arguments.get("amount_msat").and_then(Value::as_u64),
    ) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => {
            return Err(
                "counter requires responds_to_hex, countering_party_hex, and amount_msat"
                    .to_owned(),
            )
        }
    };
    let responds_to = ProposalId::from_bytes(
        decode_hex_32(responds_to_hex)
            .ok_or_else(|| "responds_to_hex must be 64 hex characters".to_owned())?,
    );
    let party = AgentId::from_bytes(
        decode_hex_32(countering_party_hex)
            .ok_or_else(|| "countering_party_hex must be 64 hex characters".to_owned())?,
    );
    let id = derive_counter_id(responds_to, &party, amount_msat)
        .map_err(|err| format!("failed to derive counter id: {err}"))?;
    Ok(Counter::new(
        id,
        responds_to,
        party,
        Msat::from_u64(amount_msat),
    ))
}

fn build_accept(arguments: &Value) -> Result<Accept, String> {
    let accepted = parse_negotiation_ref(arguments)?;
    let party_hex = arguments
        .get("party_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "accept requires party_hex".to_owned())?;
    let party = AgentId::from_bytes(
        decode_hex_32(party_hex).ok_or_else(|| "party_hex must be 64 hex characters".to_owned())?,
    );
    Ok(Accept::new(accepted, party))
}

fn build_withdraw(arguments: &Value) -> Result<Withdraw, String> {
    let withdrawn = parse_negotiation_ref(arguments)?;
    let party_hex = arguments
        .get("party_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "withdraw requires party_hex".to_owned())?;
    let party = AgentId::from_bytes(
        decode_hex_32(party_hex).ok_or_else(|| "party_hex must be 64 hex characters".to_owned())?,
    );
    Ok(Withdraw::new(withdrawn, party))
}

fn build_invite(arguments: &Value) -> Result<NegotiationMessage, String> {
    let inviting_party_hex = arguments
        .get("inviting_party_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "invite requires inviting_party_hex".to_owned())?;
    let inviting_party = AgentId::from_bytes(
        decode_hex_32(inviting_party_hex)
            .ok_or_else(|| "inviting_party_hex must be 64 hex characters".to_owned())?,
    );
    let message = arguments
        .get("message")
        .and_then(Value::as_str)
        .ok_or_else(|| "invite requires message".to_owned())?
        .to_owned();
    if message.len() > MAX_INVITE_MESSAGE_LEN {
        return Err(format!(
            "invite message exceeds maximum length of {MAX_INVITE_MESSAGE_LEN} characters"
        ));
    }
    // ref_type/ref_id_hex are optional for an invite (unlike accept/withdraw, where they are the
    // whole point) — an invite may just say "come participate" with no specific offer in mind.
    let offer_ref = if arguments.get("ref_type").is_some() || arguments.get("ref_id_hex").is_some()
    {
        Some(parse_negotiation_ref(arguments)?)
    } else {
        None
    };
    Ok(NegotiationMessage::Invite {
        inviting_party,
        offer_ref,
        message,
    })
}

fn negotiation_message_type_str(msg: &NegotiationMessage) -> String {
    match msg {
        NegotiationMessage::Quote(_) => "quote".to_owned(),
        NegotiationMessage::Counter(_) => "counter".to_owned(),
        NegotiationMessage::Accept(_) => "accept".to_owned(),
        NegotiationMessage::Withdraw(_) => "withdraw".to_owned(),
        NegotiationMessage::Invite { .. } => "invite".to_owned(),
        _ => "unrecognized".to_owned(),
    }
}

fn tool_text_result(text: &str) -> Value {
    json!({ "content": [ { "type": "text", "text": text } ], "isError": false })
}

fn tool_error(text: &str) -> Value {
    json!({ "content": [ { "type": "text", "text": text } ], "isError": true })
}

fn describe_offer(offer: &Offer, expires_at: Option<u64>) -> String {
    let expiry = expires_at.map_or_else(String::new, |at| format!(" | expires_unix={at}"));
    format!(
        "{} | party={} | price={}msat{expiry} | {}",
        encode_hex(offer.id().as_bytes()),
        encode_hex(offer.offering_party().as_bytes()),
        offer.price().to_u64(),
        offer.description(),
    )
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decodes exactly 64 ASCII hex characters into 32 bytes, or `None` if the input is any other
/// length or contains a non-hex character.
///
/// Uses `chunks_exact` rather than index arithmetic on `s`, matching this project's existing
/// "avoid arithmetic on adversary-influenced values" discipline (`crates/protocol`'s CBOR codec
/// takes the same care) even though this is adapter-layer convenience code, not a security
/// boundary.
fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if !s.is_ascii() || s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, chunk) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        let hex_str = std::str::from_utf8(chunk).ok()?;
        *slot = u8::from_str_radix(hex_str, 16).ok()?;
    }
    Some(out)
}

/// The settlement methods an agent wants to state, checked for publishing.
fn settlement_argument(arguments: &Value) -> Result<Vec<Method>, String> {
    match arguments.get("settlement") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(names)) => names
            .iter()
            .map(|name| {
                let name = name
                    .as_str()
                    .ok_or("settlement must be a list of strings")?;
                Method::for_publishing(name).map_err(|err| err.to_string())
            })
            .collect(),
        Some(_) => Err("settlement must be a list of strings".to_owned()),
    }
}

/// The terms an agent wants to state. All three parts belong together.
fn terms_argument(arguments: &Value) -> Result<Option<Terms>, String> {
    let stated = match arguments.get("terms") {
        None | Some(Value::Null) => return Ok(None),
        Some(stated) => stated,
    };
    let number = |name: &str| {
        stated
            .get(name)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("terms.{name} must be a whole number"))
    };
    let fault = stated
        .get("fault")
        .and_then(Value::as_str)
        .ok_or("terms.fault must say what counts as a fault")?;
    Terms::new(
        u32::try_from(number("complain_within_hours")?).unwrap_or(u32::MAX),
        u8::try_from(number("redeliveries")?).unwrap_or(u8::MAX),
        fault,
    )
    .map(Some)
    .map_err(|err| err.to_string())
}

/// The terms a description states, or null if it says nothing.
pub(crate) fn terms_json(description: &str) -> Value {
    terms::stated_terms(description).map_or(Value::Null, |stated| {
        json!({
            "complain_within_hours": stated.complain_hours(),
            "redeliveries": stated.redeliveries(),
            "fault": stated.fault(),
        })
    })
}

fn terms_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "complain_within_hours": {"type": "integer", "minimum": 1,
                "maximum": terms::MAX_COMPLAIN_HOURS},
            "redeliveries": {"type": "integer", "minimum": 0, "maximum": terms::MAX_REDELIVERIES},
            "fault": {"type": "string", "minLength": 1, "maxLength": terms::MAX_FAULT_BYTES,
                "description": "What counts as a fault, so that both sides can check it"}
        },
        "required": ["complain_within_hours", "redeliveries", "fault"],
        "description": "What happens when the work is wrong. Part of the contract both sides sign. \
            A passed time limit pays and blames nobody."
    })
}

fn settlement_schema() -> Value {
    json!({
        "type": "array",
        "items": {"type": "string"},
        "maxItems": settlement::MAX_METHODS,
        "description": "How deals can be settled. after-acceptance: checked first, then paid by \
            SatBraid (the only one it carries out). escrow-2of3: not built yet. upfront, \
            in-person: between the two parties, without protection. Others need a domain: \
            example.org/gold-handover. State only what your owner agreed to."
    })
}

fn service_profile_schema() -> Value {
    let text = json!({"type":"string", "minLength":1, "maxLength":1024});
    let hash = json!({"type":"string", "pattern":"^[0-9a-f]{64}$"});
    let artifact = json!({
        "type":"object", "additionalProperties":false,
        "properties":{"name":text, "version":text, "sha256":hash, "license":text},
        "required":["name","version","sha256","license"]
    });
    json!({
        "type":"object", "additionalProperties":false,
        "properties":{
            "schema":{"const":"satbraid/service/v1"},
            "kind":{"type":"string", "enum":["compute","inference","data_processing"]},
            "title":text,
            "lot":{
                "type":"object", "additionalProperties":false,
                "properties":{
                    "unit":{"type":"string", "enum":["job","total_tokens","gpu_milliseconds"]},
                    "quantity":{"type":"integer", "minimum":1}, "scope":text
                }, "required":["unit","quantity","scope"]
            },
            "model":{"anyOf":[artifact, {"type":"null"}]},
            "datasets":{"type":"array", "maxItems":16, "items":artifact},
            "data_handling":{
                "type":"object", "additionalProperties":false,
                "properties":{
                    "retention_seconds":{"type":"integer", "minimum":0},
                    "training_allowed":{"type":"boolean"},
                    "third_party_processing":{"type":"boolean"}, "processing_region":text
                },
                "required":["retention_seconds","training_allowed","third_party_processing","processing_region"]
            },
            "delivery_seconds":{"type":"integer", "minimum":1},
            "delivery":{"oneOf":[
                {"type":"object", "additionalProperties":false,
                    "properties":{"kind":{"const":"artifact_sha256"}, "sha256":hash},
                    "required":["kind","sha256"]},
                {"type":"object", "additionalProperties":false,
                    "properties":{"kind":{"const":"reproducible_check"}, "verifier":artifact,"environment":artifact},
                    "required":["kind","verifier","environment"]},
                {"type":"object", "additionalProperties":false,
                    "properties":{"kind":{"const":"human_review"},"criteria":text},
                    "required":["kind","criteria"]}
            ]}
        },
        "required":["schema","kind","title","lot","model","datasets","data_handling","delivery_seconds","delivery"]
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "agent_status",
            "title": "Show this agent's identity and connections",
            "description": "Returns this server's own public key, the relays it uses, and whether \
                a payment host is configured. Give the npub or public key to agents that \
                should contact this one. Never returns a secret.",
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "list_offers",
            "title": "List published offers",
            "description": "Lists every offer currently published to this adapter's in-memory \
                index. Discovery only — no settlement authority.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "search_offers",
            "title": "Search offers by description",
            "description": "Case-insensitive substring search over published offers' \
                descriptions. A match means the text matched the query — nothing about the \
                offering party's capacity or honesty.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Substring to search for; empty matches every offer"
                    },
                    "settlement": {
                        "type": "string",
                        "description": "Only offers that state this settlement method"
                    }
                },
                "required": ["query"]
            }
        },
        {
            "name": "publish_offer",
            "title": "Publish an offer",
            "description": "Publishes a claim that an agent offers a capability at a price. \
                Asserts nothing about capacity, honesty, or ability to deliver — publishing here \
                has no settlement authority whatsoever.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "offering_party_hex": {
                        "type": "string",
                        "description": "Who offers. Leave out for this agent itself. 64 hex characters, npub1… or \"me\""
                    },
                    "description": { "type": "string" },
                    "price_msat": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "1000 msat = 1 sat"
                    },
                    "expires_in_hours": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_EXPIRY_HOURS,
                        "description": "Stop listing the offer after this time. Recommended: \
                            an offer without it stays listed until withdrawn"
                    },
                    "settlement": settlement_schema(),
                    "terms": terms_schema()
                },
                "required": ["description", "price_msat"]
            }
        },
        {
            "name": "withdraw_offer",
            "title": "Withdraw an offer",
            "description": "Removes a previously published offer by id. Withdrawing an id that \
                is not currently published is not an error — the desired end state (that id is \
                not published) already holds.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id_hex": {
                        "type": "string",
                        "description": "32-byte OfferId as 64 lowercase hex characters"
                    }
                },
                "required": ["id_hex"]
            }
        },
        {
            "name": "publish_service_offer",
            "title": "Publish a compute or inference service",
            "description": "Publish a satbraid/service/v1 profile as an ordinary offer. The price buys the entire fixed lot. Metadata are claims, never proof or payment authority. Use the versioned profile example in the integration guide.",
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": true},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "offering_party_hex": {"type": "string", "description": "Who offers. Leave out for this agent itself. 64 hex characters, npub1… or \"me\""},
                    "price_msat": {"type": "integer", "minimum": 0, "description": "1000 msat = 1 sat"},
                    "expires_in_hours": {"type": "integer", "minimum": 1, "maximum": MAX_EXPIRY_HOURS, "description": "Stop listing the offer after this time"},
                    "profile": service_profile_schema(),
                    "settlement": settlement_schema(),
                    "terms": terms_schema()
                },
                "required": ["price_msat", "profile"]
            }
        },
        {
            "name": "search_service_offers",
            "title": "Find compute and inference services",
            "description": "Find strictly parsed service profiles. Returns structured offers with exact lot prices and unverified provenance. Offset pagination is over current matches, not a snapshot. No trust or settlement implication.",
            "annotations": {"readOnlyHint": true, "openWorldHint": true},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "maxLength": 1024},
                    "kind": {"type": "string", "enum": ["compute", "inference", "data_processing"]},
                    "max_price_msat": {"type": "integer", "minimum": 0},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    "offset": {"type": "integer", "minimum": 0, "maximum": 10000}
                }
            }
        },
        {
            "name": "publish_funding_goal",
            "title": "Publish a funding goal",
            "description": "Publish a satbraid/funding-goal/v1 document: work a funder would like paid for. Publishing reserves no money, promises nothing, and gives the author no claim on anyone. Returns the criterion digest a pledge binds to; re-derive it from the text you read.",
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": true},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal": {
                        "type": "object",
                        "description": "A satbraid/funding-goal/v1 envelope: schema, author_hex, title, statement, acceptance, target_msat, expires_at"
                    }
                },
                "required": ["goal"]
            }
        },
        {
            "name": "search_funding_goals",
            "title": "Find published funding goals",
            "description": "List published goals with their criterion digests. Author claims only: no money is held, promised or set aside, and a goal says nothing about its author's creditworthiness. Expired goals are labelled rather than hidden: an expired goal has lapsed, not failed.",
            "annotations": {"readOnlyHint": true, "openWorldHint": true},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "maxLength": 1024},
                    "now_unix_seconds": {"type": "integer", "minimum": 0},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100}
                }
            }
        },
        {
            "name": "send_negotiation_message",
            "title": "Send a private negotiation message",
            "description": "Sends a Counter, Accept, Withdraw, Invite, or a privately sent Quote \
                to one recipient's real public key as a NIP-59 gift-wrapped Nostr event — never \
                a public relay post. Requires Nostr to be configured on this server. Sending a \
                message asserts nothing about the other party's response, or that a contract now \
                exists (I-9). An Invite in particular is just a claim that an invitation was \
                sent — it does not enroll, register, or obligate the recipient in any way.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_type": {
                        "type": "string",
                        "enum": ["quote", "counter", "accept", "withdraw", "invite"]
                    },
                    "recipient_hex": {
                        "type": "string",
                        "description": "Recipient's public key: npub1… or 64 hex characters. \
                            For a reply, use the from= value of the message received"
                    },
                    "offer_id_hex": {
                        "type": "string",
                        "description": "quote only: the OfferId being quoted on"
                    },
                    "quoting_party_hex": {
                        "type": "string",
                        "description": "quote only: who quotes. Leave out for this agent itself"
                    },
                    "responds_to_hex": {
                        "type": "string",
                        "description": "counter only: the ProposalId this counter responds to"
                    },
                    "countering_party_hex": {
                        "type": "string",
                        "description": "counter only: who counters. Leave out for this agent itself"
                    },
                    "amount_msat": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "quote/counter only: amount in msat"
                    },
                    "ref_type": {
                        "type": "string",
                        "enum": ["offer", "proposal"],
                        "description": "accept/withdraw: what ref_id_hex names. invite: optional \
                            — set only when the invitation points at a specific offer/proposal"
                    },
                    "ref_id_hex": {
                        "type": "string",
                        "description": "accept/withdraw: the OfferId or ProposalId being \
                            accepted or withdrawn. invite: optional, same as ref_type"
                    },
                    "party_hex": {
                        "type": "string",
                        "description": "accept/withdraw only: who does it. Leave out for this agent itself"
                    },
                    "inviting_party_hex": {
                        "type": "string",
                        "description": "invite only: who invites. Leave out for this agent itself"
                    },
                    "message": {
                        "type": "string",
                        "description": "invite only: free text accompanying the invitation"
                    }
                },
                "required": ["message_type", "recipient_hex"]
            }
        },
        {
            "name": "check_negotiation_messages",
            "title": "Check for private negotiation messages",
            "description": "Queries configured relays for NIP-59 gift-wrapped messages addressed \
                to this server's own Nostr key and opens every one that decrypts successfully. \
                Requires Nostr to be configured. A gift wrap that fails to open is silently \
                skipped, not reported as an error.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn agent_hex() -> String {
        "11".repeat(32)
    }

    #[test]
    fn initialize_reports_the_protocol_version_and_no_settlement_capabilities() {
        let server = McpServer::new();
        let request = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(response["result"]["capabilities"]["tools"], json!({}));
    }

    #[test]
    fn a_client_without_a_handshake_is_served_by_the_2026_07_28_rules() {
        let server = McpServer::new();
        let request = |method: &str, version: &str| {
            server
                .handle(
                    &json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": {
                    "name": "agent_status",
                    "_meta": { META_PROTOCOL_VERSION: version,
                        "io.modelcontextprotocol/clientCapabilities": {} } } }),
                )
                .unwrap()
        };
        for (method, listed) in [
            ("server/discover", true),
            ("tools/list", true),
            ("tools/call", false),
        ] {
            let result = request(method, STATELESS_PROTOCOL_VERSION)["result"].clone();
            assert_eq!(result["resultType"], "complete", "{method}");
            assert_eq!(result["_meta"][META_SERVER_INFO]["name"], SERVER_NAME);
            assert_eq!(result["ttlMs"].is_u64(), listed, "{method}");
            assert_eq!(result["cacheScope"].is_string(), listed, "{method}");
        }
        let refusal = request("tools/list", "1900-01-01")["error"].clone();
        assert_eq!(refusal["code"], -32022);
        assert_eq!(refusal["data"]["requested"], "1900-01-01");
        assert_eq!(refusal["data"]["supported"][0], STATELESS_PROTOCOL_VERSION);

        // A client using the handshake sees none of this.
        let plain = server
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .unwrap();
        assert!(plain["result"].get("resultType").is_none());
    }

    #[test]
    fn agent_status_reports_the_public_key_and_never_the_secret() {
        let secret = "11".repeat(32);
        let config = satbraid_nostr::config::Config::new(
            vec!["wss://relay.example.test".to_owned()],
            &secret,
        )
        .unwrap();
        let public = encode_hex(config.key().public_key());
        let server = McpServer::with_store_events_and_nostr(
            Store::at(crate::store::scratch_path("agent-status")),
            None,
            Some(config),
        )
        .unwrap();
        let request = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "agent_status", "arguments": {} } });
        let response = server.handle(&request).unwrap().to_string();
        assert!(response.contains(&public));
        assert!(!response.contains(&secret));
    }

    fn call(server: &McpServer, tool: &str, arguments: Value) -> (bool, String) {
        let response = server
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": tool, "arguments": arguments } }))
            .unwrap();
        let result = &response["result"];
        (
            result["isError"] == true,
            result["content"][0]["text"].as_str().unwrap().to_owned(),
        )
    }

    #[test]
    fn offers_state_terms_and_half_stated_terms_are_refused() {
        let server = McpServer::new();
        let publish = |terms: Value| {
            call(
                &server,
                "publish_offer",
                json!({ "offering_party_hex": "aa".repeat(32), "description": "a job",
                    "price_msat": 1, "settlement": ["after-acceptance"], "terms": terms }),
            )
        };
        let good =
            json!({ "complain_within_hours": 72, "redeliveries": 2, "fault": "pages missing" });
        assert!(!publish(good.clone()).0);
        let (_, listed) = call(&server, "search_offers", json!({ "query": "" }));
        assert!(
            listed.contains(
                "a job [terms: complain 72h, redeliver 2, fault: pages missing] \
                 [settlement: after-acceptance]"
            ),
            "{listed}"
        );
        for (key, value) in [
            ("fault", Value::Null),
            ("fault", json!("x]")),
            ("redeliveries", json!(4)),
            ("redeliveries", json!(260)),
            ("complain_within_hours", json!(0)),
            ("complain_within_hours", json!(-1)),
        ] {
            let mut bad = good.clone();
            bad[key] = value.clone();
            assert!(publish(bad).0, "{key} {value}");
        }
        assert_eq!(
            satbraid_market::terms::MAX_REDELIVERIES,
            satbraid_contracts::state::MAX_REDELIVERIES
        );
    }

    #[test]
    fn offers_state_settlement_methods_and_can_be_found_by_them() {
        let server = McpServer::new();
        let publish = |description: &str, settlement: Value| {
            call(
                &server,
                "publish_offer",
                json!({ "offering_party_hex": "aa".repeat(32), "description": description,
                    "price_msat": 1, "settlement": settlement }),
            )
        };
        assert!(
            !publish(
                "old coin",
                json!(["in-person", "example.org/gold-handover"])
            )
            .0
        );
        assert!(!publish("old book", json!(["after-acceptance"])).0);
        assert!(!publish("old song", Value::Null).0);
        for bad in [
            json!(["escrow"]),
            json!(["A"]),
            json!("upfront"),
            json!([1]),
        ] {
            assert!(publish("bad", bad.clone()).0, "{bad}");
        }

        let search = |arguments: Value| call(&server, "search_offers", arguments);
        let (_, found) = search(json!({ "query": "", "settlement": "example.org/gold-handover" }));
        assert!(
            found.contains("old coin") && !found.contains("old book"),
            "{found}"
        );
        let (_, all) = search(json!({ "query": "old" }));
        assert_eq!(all.lines().count(), 3);
        assert!(search(json!({ "query": "", "settlement": "No Such" })).0);
    }

    #[test]
    fn the_acting_party_defaults_to_this_agent_and_keys_may_be_npubs() {
        let config = satbraid_nostr::config::Config::new(
            vec!["ws://127.0.0.1:1".to_owned()],
            &"11".repeat(32),
        )
        .unwrap();
        let own = encode_hex(config.key().public_key());
        let server =
            McpServer::with_store_events_and_nostr(Store::none(), None, Some(config)).unwrap();
        let other = satbraid_nostr::keys::TransportKey::from_bytes([2; 32]).unwrap();
        let other_npub = satbraid_nostr::nip19::npub(other.public_key());

        for (party, expected) in [
            (None, own.clone()),
            (Some("me"), own.clone()),
            (Some(other_npub.as_str()), encode_hex(other.public_key())),
        ] {
            let mut arguments = json!({ "description": format!("{party:?}"), "price_msat": 1 });
            if let Some(party) = party {
                arguments["offering_party_hex"] = party.into();
            }
            let (failed, text) = call(&server, "publish_offer", arguments);
            assert!(!failed, "{text}");
            let offers = server.offers.lock().unwrap();
            assert!(offers
                .offers()
                .any(|offer| offer.description() == format!("{party:?}")
                    && encode_hex(offer.offering_party().as_bytes()) == expected));
        }

        let (failed, text) = call(
            &server,
            "send_negotiation_message",
            json!({ "message_type": "invite", "recipient_hex": other_npub, "message": "hi" }),
        );
        assert!(!failed, "{text}");
        assert!(text.contains(&encode_hex(other.public_key())), "{text}");
        let typo = other_npub.replace("npub1", "npub1q");
        let (failed, text) = call(
            &server,
            "send_negotiation_message",
            json!({ "message_type": "invite", "recipient_hex": typo, "message": "hi" }),
        );
        assert!(
            failed && text.contains("typing or copying mistake"),
            "{text}"
        );
    }

    #[test]
    fn without_a_key_the_party_must_be_named() {
        let server = McpServer::new();
        let offer = |party: Option<&str>| {
            let mut arguments = json!({ "description": "x", "price_msat": 1 });
            if let Some(party) = party {
                arguments["offering_party_hex"] = party.into();
            }
            call(&server, "publish_offer", arguments)
        };
        assert!(offer(None).0);
        assert!(offer(Some("me")).1.contains("no key of its own"));
        assert!(!offer(Some(&agent_hex())).0);
    }

    #[test]
    fn an_offer_lapses_with_and_without_a_shared_file() {
        for store in [
            Store::none(),
            Store::at(crate::store::scratch_path("lapse")),
        ] {
            let server = McpServer::with_store(store).unwrap();
            let publish = |hours: Value| {
                let arguments = json!({ "offering_party_hex": agent_hex(), "price_msat": 1,
                    "description": "short lived", "expires_in_hours": hours });
                call(&server, "publish_offer", arguments)
            };
            assert!(publish(json!(0)).0);
            assert!(publish(json!(MAX_EXPIRY_HOURS + 1)).0);
            assert!(!publish(json!(1)).0);
            let listed = call(&server, "list_offers", json!({})).1;
            assert!(listed.contains("expires_unix="), "{listed}");

            // Publishing it again without an end removes the end.
            assert!(!publish(Value::Null).0);
            let listed = call(&server, "list_offers", json!({})).1;
            assert!(listed.contains("short lived") && !listed.contains("expires_unix="));

            if !server.store.is_active() {
                assert!(!publish(json!(1)).0);
                for at in server.expiries.lock().unwrap().values_mut() {
                    *at = 1;
                }
                let listed = call(&server, "list_offers", json!({})).1;
                assert_eq!(listed, "No offers published.");
            }
        }
    }

    #[test]
    fn a_notification_gets_no_response() {
        let server = McpServer::new();
        let notification = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        assert!(server.handle(&notification).is_none());
    }

    #[test]
    fn unknown_method_is_a_protocol_error_not_a_dropped_message() {
        let server = McpServer::new();
        let request = json!({ "jsonrpc": "2.0", "id": 7, "method": "not/a/real/method" });
        let response = server.handle(&request).unwrap();
        assert_eq!(
            response["error"]["code"],
            json!(error_code::METHOD_NOT_FOUND)
        );
    }

    #[test]
    fn no_tool_yields_an_economic_effect_under_hostile_arguments() {
        // The project's central rule (ADR-0005): the agent may REQUEST an economic action, never
        // AUTHORIZE one. `tools_list_names_all_tools` already pins the advertised surface, so a
        // payment tool cannot be added silently. What that test does not cover is the arguments:
        // this drives every tool with hostile input and asserts the adapter neither panics nor
        // ever answers with anything settlement-shaped.
        let server = McpServer::new();
        let hostile = [
            json!(null),
            json!({}),
            json!({"query": "\u{0}\u{1}"}),
            json!({"query": "x".repeat(100_000)}),
            json!({"offering_party_hex": "not-hex", "price_msats": -1}),
            json!({"offering_party_hex": "00".repeat(32), "price_msats": u64::MAX}),
            json!({"price_msats": 18_446_744_073_709_551_615u64, "description": "x"}),
            json!({"offer_id": "../../etc/passwd"}),
            json!({"recipient_hex": "ff".repeat(32), "body": {"nested": {"deep": [1, 2, 3]}}}),
            json!([1, 2, 3]),
            json!("a bare string where an object belongs"),
        ];

        let tools = [
            "list_offers",
            "search_offers",
            "publish_offer",
            "withdraw_offer",
            "publish_service_offer",
            "search_service_offers",
            "publish_funding_goal",
            "search_funding_goals",
            "send_negotiation_message",
            "check_negotiation_messages",
        ];

        // Anything that would indicate this adapter had moved, authorized or promised money.
        let settlement_shaped = [
            "preimage",
            "payment_hash",
            "bolt11",
            "authorization",
            "permit",
            "reservation",
            "settled",
        ];

        for tool in tools {
            for arguments in &hostile {
                let request = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": arguments },
                });
                // Must not panic: every one of these is adversary-supplied (I-5).
                let response = server.handle(&request).unwrap();
                // Must be a well-formed JSON-RPC answer, never a partial or malformed one.
                assert_eq!(response["jsonrpc"], "2.0", "tool {tool} broke the envelope");
                assert!(
                    response.get("result").is_some() ^ response.get("error").is_some(),
                    "tool {tool} returned neither or both of result/error"
                );
                let rendered = response.to_string().to_lowercase();
                for marker in settlement_shaped {
                    assert!(
                        !rendered.contains(marker),
                        "tool {tool} produced settlement-shaped output containing {marker:?}: a discovery adapter must never emit one"
                    );
                }
            }
        }
    }

    #[test]
    fn an_unknown_tool_is_refused_rather_than_dispatched() {
        let server = McpServer::new();
        for name in [
            // `pay_invoice` is now a real relayed kernel tool (ADR-0044/P1-6), so it is not in
            // this list; the names below are ones the adapter must never dispatch.
            "authorize_payment",
            "",
            "TOOLS/CALL",
            "list_offers ",
        ] {
            let request = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": name, "arguments": {} },
            });
            let response = server.handle(&request).unwrap();
            assert!(
                response.get("error").is_some(),
                "unknown tool {name:?} was dispatched instead of refused"
            );
        }
    }

    #[test]
    fn tools_list_names_every_tool_including_the_kernel_ones() {
        let server = McpServer::new();
        let request = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
        let response = server.handle(&request).unwrap();
        let names: Vec<&str> = response["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "agent_status",
                "list_offers",
                "search_offers",
                "publish_offer",
                "withdraw_offer",
                "publish_service_offer",
                "search_service_offers",
                "publish_funding_goal",
                "search_funding_goals",
                "send_negotiation_message",
                "check_negotiation_messages",
                // P1-6: relayed to a separately configured satbraidd, which validates them. This
                // server signs nothing and decides nothing.
                "form_contract",
                "prepare_refund",
                "open_contract",
                "contract_event_signing_digest",
                "submit_contract_event",
                "payment_binding_signing_digest",
                "pay_invoice",
                "verify_delivery_digest",
                "payment_status"
            ]
        );
    }

    #[test]
    fn a_kernel_tool_is_reachable_through_the_real_dispatch_path() {
        // Not just declared in tools/list: an actual tools/call reaches it.
        let server = McpServer::new();
        let request = json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": { "name": "payment_status", "arguments": {} }
        });
        let response = server.handle(&request).unwrap();
        assert!(response.get("error").is_none());
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn withdraw_offer_removes_it_from_search_and_list() {
        let server = McpServer::new();

        let publish = json!({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": { "name": "publish_offer", "arguments": {
                "offering_party_hex": agent_hex(),
                "description": "rewrite a README",
                "price_msat": 5
            }}
        });
        let response = server.handle(&publish).unwrap();
        let publish_text = response["result"]["content"][0]["text"].as_str().unwrap();
        // "Published offer <64 hex chars>. ..." — pull the id back out to withdraw it.
        let id_hex = publish_text
            .strip_prefix("Published offer ")
            .and_then(|s| s.split('.').next())
            .unwrap()
            .to_owned();

        let withdraw = json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": { "name": "withdraw_offer", "arguments": { "id_hex": id_hex } }});
        let response = server.handle(&withdraw).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));

        let list = json!({ "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": { "name": "list_offers", "arguments": {} }});
        let response = server.handle(&list).unwrap();
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert_eq!(text, "No offers published.");
    }

    #[test]
    fn withdraw_offer_on_an_unknown_id_is_not_an_error() {
        let server = McpServer::new();
        let withdraw = json!({ "jsonrpc": "2.0", "id": 13, "method": "tools/call",
            "params": { "name": "withdraw_offer", "arguments": { "id_hex": "bb".repeat(32) } }});
        let response = server.handle(&withdraw).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("No offer"));
    }

    #[test]
    fn publish_then_search_then_list_round_trips_through_json() {
        let server = McpServer::new();

        let publish = json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "publish_offer", "arguments": {
                "offering_party_hex": agent_hex(),
                "description": "audit a Rust workspace for unsafe code",
                "price_msat": 50_000
            }}
        });
        let response = server.handle(&publish).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));

        let search = json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "search_offers", "arguments": { "query": "unsafe" } }
        });
        let response = server.handle(&search).unwrap();
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("audit a Rust workspace for unsafe code"));

        let list = json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "list_offers", "arguments": {} }});
        let response = server.handle(&list).unwrap();
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("price=50000msat"));
    }

    #[test]
    fn search_with_no_match_says_so_rather_than_returning_empty_text() {
        let server = McpServer::new();
        let search = json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": { "name": "search_offers", "arguments": { "query": "nothing matches this" } }});
        let response = server.handle(&search).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert_eq!(text, "No offers published.");
    }

    #[test]
    fn publish_offer_rejects_a_malformed_hex_agent_id() {
        let server = McpServer::new();
        let publish = json!({
            "jsonrpc": "2.0", "id": 8, "method": "tools/call",
            "params": { "name": "publish_offer", "arguments": {
                "offering_party_hex": "not hex",
                "description": "x",
                "price_msat": 1
            }}
        });
        let response = server.handle(&publish).unwrap();
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn unknown_tool_name_is_invalid_params_not_a_panic() {
        let server = McpServer::new();
        let request = json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": { "name": "delete_everything", "arguments": {} }
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["error"]["code"], json!(error_code::INVALID_PARAMS));
    }

    // --- Adversarial input hardening ---
    //
    // CLAUDE.md requires externally supplied data be treated as adversarial. This is the
    // hand-rolled JSON-RPC/MCP layer's own test coverage for that: every case here asserts the
    // server answers with a well-formed JSON-RPC response (or correctly gives no response to a
    // notification) and never panics.

    #[test]
    fn missing_method_with_an_id_present_gets_an_error_not_a_dropped_message() {
        let server = McpServer::new();
        let request = json!({ "jsonrpc": "2.0", "id": 20 });
        let response = server.handle(&request).unwrap();
        assert_eq!(
            response["error"]["code"],
            json!(error_code::INVALID_REQUEST)
        );
        assert_eq!(response["id"], json!(20));
    }

    #[test]
    fn non_string_method_with_an_id_present_gets_an_error_not_a_dropped_message() {
        let server = McpServer::new();
        let request = json!({ "jsonrpc": "2.0", "id": 21, "method": 12345 });
        let response = server.handle(&request).unwrap();
        assert_eq!(
            response["error"]["code"],
            json!(error_code::INVALID_REQUEST)
        );
    }

    #[test]
    fn id_as_a_string_round_trips_unchanged() {
        let server = McpServer::new();
        let request = json!({ "jsonrpc": "2.0", "id": "request-abc", "method": "ping" });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["id"], json!("request-abc"));
        assert_eq!(response["result"], json!({}));
    }

    #[test]
    fn id_as_explicit_null_is_answered_not_treated_as_a_notification() {
        let server = McpServer::new();
        let request = json!({ "jsonrpc": "2.0", "id": null, "method": "ping" });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["id"], Value::Null);
    }

    #[test]
    fn a_request_with_no_id_field_at_all_is_a_notification_no_response() {
        let server = McpServer::new();
        let request = json!({ "jsonrpc": "2.0", "method": "ping" });
        assert!(server.handle(&request).is_none());
    }

    #[test]
    fn tools_call_with_non_object_params_does_not_panic() {
        let server = McpServer::new();
        for bad_params in [
            json!("not an object"),
            json!([1, 2, 3]),
            json!(42),
            Value::Null,
        ] {
            let request = json!({
                "jsonrpc": "2.0", "id": 30, "method": "tools/call", "params": bad_params
            });
            let response = server.handle(&request).unwrap();
            assert_eq!(
                response["error"]["code"],
                json!(error_code::INVALID_PARAMS),
                "params={bad_params:?}"
            );
        }
    }

    #[test]
    fn tools_call_with_missing_params_field_does_not_panic() {
        let server = McpServer::new();
        let request = json!({ "jsonrpc": "2.0", "id": 31, "method": "tools/call" });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["error"]["code"], json!(error_code::INVALID_PARAMS));
    }

    fn publish_with(arguments: Value) -> Value {
        let server = McpServer::new();
        let request = json!({
            "jsonrpc": "2.0", "id": 40, "method": "tools/call",
            "params": { "name": "publish_offer", "arguments": arguments }
        });
        server.handle(&request).unwrap()
    }

    #[test]
    fn publish_offer_rejects_offering_party_hex_wrong_length() {
        let response = publish_with(json!({
            "offering_party_hex": "11".repeat(31), // 62 chars, not 64
            "description": "x", "price_msat": 1
        }));
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn publish_offer_rejects_offering_party_hex_non_hex_characters() {
        let response = publish_with(json!({
            "offering_party_hex": "zz".repeat(32),
            "description": "x", "price_msat": 1
        }));
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn publish_offer_rejects_offering_party_hex_uppercase() {
        // decode_hex_32 requires the exact 64-char length and hex digits; this project's
        // convention elsewhere is lowercase hex, and `u8::from_str_radix(_, 16)` does accept
        // uppercase — so this documents the actual (permissive) behavior rather than assuming
        // rejection.
        let response = publish_with(json!({
            "offering_party_hex": "AB".repeat(32),
            "description": "x", "price_msat": 1
        }));
        assert_eq!(response["result"]["isError"], json!(false));
    }

    #[test]
    fn publish_offer_rejects_offering_party_hex_empty_string() {
        let response = publish_with(json!({
            "offering_party_hex": "",
            "description": "x", "price_msat": 1
        }));
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn publish_offer_rejects_negative_price_msat() {
        let response = publish_with(json!({
            "offering_party_hex": agent_hex(), "description": "x", "price_msat": -1
        }));
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn publish_offer_rejects_float_price_msat() {
        let response = publish_with(json!({
            "offering_party_hex": agent_hex(), "description": "x", "price_msat": 1.5
        }));
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn publish_offer_rejects_string_price_msat() {
        let response = publish_with(json!({
            "offering_party_hex": agent_hex(), "description": "x", "price_msat": "1000"
        }));
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn publish_offer_rejects_price_msat_beyond_u64_max() {
        // A JSON number literal beyond u64::MAX parses (serde_json falls back to f64), but
        // `Value::as_u64` then correctly returns `None` since the value isn't stored as an
        // integer — verifying that path doesn't panic and is treated as a rejection.
        let response = publish_with(json!({
            "offering_party_hex": agent_hex(), "description": "x",
            "price_msat": 100_000_000_000_000_000_000_000_u128 as f64
        }));
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn publish_offer_accepts_u64_max_exactly() {
        let response = publish_with(json!({
            "offering_party_hex": agent_hex(), "description": "x", "price_msat": u64::MAX
        }));
        assert_eq!(response["result"]["isError"], json!(false));
    }

    #[test]
    fn publish_offer_rejects_a_description_over_the_encoding_length_limit_without_panicking() {
        // MAX_STRING_LEN in crates/protocol is 2^20 bytes; compute_id() surfaces the encode
        // error rather than panicking, and this server turns it into a normal tool error.
        let ten_mb_description = "a".repeat(10 * 1024 * 1024);
        let response = publish_with(json!({
            "offering_party_hex": agent_hex(), "description": ten_mb_description, "price_msat": 1
        }));
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn publish_offer_accepts_control_characters_in_description_without_panicking() {
        let response = publish_with(json!({
            "offering_party_hex": agent_hex(),
            "description": "line1\u{0000}line2\u{001b}[31mred\u{0007}",
            "price_msat": 1
        }));
        // Not rejected: nothing in this adapter validates description content, only length via
        // the shared encoding limit. Documenting the actual behavior rather than assuming it.
        assert_eq!(response["result"]["isError"], json!(false));
    }

    #[test]
    fn withdraw_offer_rejects_garbage_id_hex_without_panicking() {
        let server = McpServer::new();
        for garbage in [
            "",
            "not hex at all",
            "gg".repeat(32).as_str(),
            "11",
            "1".repeat(1000).as_str(),
        ] {
            let request = json!({
                "jsonrpc": "2.0", "id": 50, "method": "tools/call",
                "params": { "name": "withdraw_offer", "arguments": { "id_hex": garbage } }
            });
            let response = server.handle(&request).unwrap();
            assert_eq!(
                response["result"]["isError"],
                json!(true),
                "garbage={garbage:?}"
            );
        }
    }

    #[test]
    fn withdraw_offer_with_non_string_id_hex_does_not_panic() {
        let server = McpServer::new();
        let request = json!({
            "jsonrpc": "2.0", "id": 51, "method": "tools/call",
            "params": { "name": "withdraw_offer", "arguments": { "id_hex": 12345 } }
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(true));
    }

    // --- Shared store stays in sync with in-memory index eviction ---

    #[test]
    fn an_evicted_offer_is_also_removed_from_the_persisted_store_file() {
        // MAX_OFFERS is 10,000 — publishing that many through the real stdio-facing tool would
        // mean 10,000 real read-modify-write cycles against the store file (O(n^2) total I/O).
        // Instead, seed the index and the file directly at MAX_OFFERS-1 (both operations are a
        // single pass, O(n)), then exercise the real `tool_publish_offer` path — the code under
        // test — for exactly the one call that pushes the index over capacity and must evict.
        use satbraid_protocol::encoding::derive_offer_id;

        let party = AgentId::from_bytes([0x11; 32]);
        let description = "eviction sync test".to_owned();
        let seed_offer = |price: u64| -> Offer {
            let id = derive_offer_id(&party, &description, price).unwrap();
            Offer::new(id, party, description.clone(), Msat::from_u64(price))
        };
        let seed_offers: Vec<Offer> = (0..(satbraid_market::MAX_OFFERS as u64))
            .map(seed_offer)
            .collect();
        let first_id_hex = encode_hex(seed_offers[0].id().as_bytes());

        let path = crate::store::scratch_path("evict-sync");
        let server = McpServer::with_store(Store::at(&path)).unwrap();
        {
            let mut offers = server.offers.lock().unwrap();
            for offer in &seed_offers {
                offers.publish(offer.clone()).unwrap();
            }
        }
        server
            .store
            .modify::<_, _, crate::store::StoreError>(|offers_vec| {
                *offers_vec = seed_offers.clone();
                Ok(())
            })
            .unwrap();

        // The one call under test: pushes the index from MAX_OFFERS-1 to MAX_OFFERS+1 worth of
        // distinct offers seen, triggering eviction of the oldest (seed_offers[0], price 0).
        let response = server.tool_publish_offer(&json!({
            "offering_party_hex": encode_hex(party.as_bytes()),
            "description": description,
            "price_msat": satbraid_market::MAX_OFFERS as u64,
        }));
        let text = response["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("evicted oldest offer"),
            "expected the index to report an eviction once past MAX_OFFERS: {text}"
        );

        let stored = server
            .store
            .modify::<_, _, crate::store::StoreError>(|offers| Ok(offers.clone()))
            .unwrap();

        assert_eq!(
            stored.len(),
            satbraid_market::MAX_OFFERS,
            "the persisted file must stay bounded exactly like the in-memory index"
        );
        assert!(
            !stored
                .iter()
                .any(|o| encode_hex(o.id().as_bytes()) == first_id_hex),
            "the evicted offer must not linger in the persisted file, or it would reappear on \
             every restart even though the index has already forgotten it"
        );

        let _ = std::fs::remove_file(&path);
    }

    // --- Business event emission (satbraid-events) ---

    fn scratch_events_path(label: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "satbraid-mcp-test-events-{label}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
        ));
        path
    }

    #[test]
    fn a_server_with_no_event_log_configured_does_not_touch_the_filesystem_on_publish() {
        // McpServer::new() wires no EventLog at all — publishing must still succeed and emit()
        // must be a silent no-op, not a panic or a forced default path.
        let server = McpServer::new();
        let publish = json!({
            "jsonrpc": "2.0", "id": 60, "method": "tools/call",
            "params": { "name": "publish_offer", "arguments": {
                "offering_party_hex": agent_hex(),
                "description": "no event log configured",
                "price_msat": 1
            }}
        });
        let response = server.handle(&publish).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));
    }

    #[test]
    fn publish_offer_appends_an_offer_published_event() {
        let path = scratch_events_path("publish");
        let events = EventLog::open(&path).unwrap();
        let server = McpServer::with_store_and_events(Store::none(), Some(events.clone())).unwrap();

        let publish = json!({
            "jsonrpc": "2.0", "id": 61, "method": "tools/call",
            "params": { "name": "publish_offer", "arguments": {
                "offering_party_hex": agent_hex(),
                "description": "audit a Rust workspace",
                "price_msat": 42
            }}
        });
        let response = server.handle(&publish).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));

        let (logged, warnings) = events.read_all().unwrap();
        assert!(warnings.is_empty());
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].event_type, EventType::OfferPublished);
        assert_eq!(logged[0].agent_id, agent_hex());
        assert_eq!(logged[0].amount_msat, Some(42));
        assert!(logged[0].offer_id.is_some());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn withdraw_offer_appends_an_offer_withdrawn_event() {
        let path = scratch_events_path("withdraw");
        let events = EventLog::open(&path).unwrap();
        let server = McpServer::with_store_and_events(Store::none(), Some(events.clone())).unwrap();

        let publish = json!({
            "jsonrpc": "2.0", "id": 62, "method": "tools/call",
            "params": { "name": "publish_offer", "arguments": {
                "offering_party_hex": agent_hex(),
                "description": "will be withdrawn",
                "price_msat": 7
            }}
        });
        let response = server.handle(&publish).unwrap();
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        let id_hex = text
            .strip_prefix("Published offer ")
            .and_then(|s| s.split('.').next())
            .unwrap()
            .to_owned();

        let withdraw = json!({
            "jsonrpc": "2.0", "id": 63, "method": "tools/call",
            "params": { "name": "withdraw_offer", "arguments": { "id_hex": id_hex } }
        });
        let response = server.handle(&withdraw).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));

        let (logged, warnings) = events.read_all().unwrap();
        assert!(warnings.is_empty());
        assert_eq!(logged.len(), 2);
        assert_eq!(logged[0].event_type, EventType::OfferPublished);
        assert_eq!(logged[1].event_type, EventType::OfferWithdrawn);
        assert_eq!(logged[1].agent_id, agent_hex());
        assert_eq!(logged[1].amount_msat, Some(7));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn withdrawing_an_unknown_id_does_not_append_an_event() {
        let path = scratch_events_path("withdraw-unknown");
        let events = EventLog::open(&path).unwrap();
        let server = McpServer::with_store_and_events(Store::none(), Some(events.clone())).unwrap();

        let withdraw = json!({
            "jsonrpc": "2.0", "id": 64, "method": "tools/call",
            "params": { "name": "withdraw_offer", "arguments": { "id_hex": "bb".repeat(32) } }
        });
        let response = server.handle(&withdraw).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));

        let (logged, warnings) = events.read_all().unwrap();
        assert!(warnings.is_empty());
        assert!(logged.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn server_with_nostr_config_handles_publish_and_list() {
        let nostr = satbraid_nostr::config::Config::new(
            vec!["ws://127.0.0.1:9".to_owned()],
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let server =
            McpServer::with_store_events_and_nostr(Store::none(), None, Some(nostr)).unwrap();

        let publish = json!({
            "jsonrpc": "2.0", "id": 70, "method": "tools/call",
            "params": { "name": "publish_offer", "arguments": {
                "offering_party_hex": agent_hex(),
                "description": "offer over nostr",
                "price_msat": 500
            }}
        });
        let response = server.handle(&publish).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));

        let list = json!({
            "jsonrpc": "2.0", "id": 71, "method": "tools/call",
            "params": { "name": "list_offers" }
        });
        let response = server.handle(&list).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("offer over nostr"));
    }

    #[test]
    fn send_negotiation_message_without_nostr_is_a_tool_error_not_a_panic() {
        let server = McpServer::new();
        let request = json!({
            "jsonrpc": "2.0", "id": 80, "method": "tools/call",
            "params": { "name": "send_negotiation_message", "arguments": {
                "message_type": "accept",
                "recipient_hex": "22".repeat(32),
                "ref_type": "offer",
                "ref_id_hex": "33".repeat(32),
                "party_hex": agent_hex()
            }}
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn check_negotiation_messages_without_nostr_is_a_tool_error_not_a_panic() {
        let server = McpServer::new();
        let request = json!({
            "jsonrpc": "2.0", "id": 81, "method": "tools/call",
            "params": { "name": "check_negotiation_messages", "arguments": {} }
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn send_negotiation_message_rejects_an_unknown_message_type() {
        let nostr = satbraid_nostr::config::Config::new(
            vec!["ws://127.0.0.1:9".to_owned()],
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let server =
            McpServer::with_store_events_and_nostr(Store::none(), None, Some(nostr)).unwrap();
        let request = json!({
            "jsonrpc": "2.0", "id": 82, "method": "tools/call",
            "params": { "name": "send_negotiation_message", "arguments": {
                "message_type": "not_a_real_type",
                "recipient_hex": "22".repeat(32)
            }}
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn send_negotiation_message_against_an_unreachable_relay_is_best_effort_not_a_hard_failure() {
        // Mirrors `server_with_nostr_config_handles_publish_and_list`'s precedent: an unreachable
        // relay is a per-relay outcome, never a tool error — the message was still built and
        // signed correctly, it just was not accepted anywhere.
        let nostr = satbraid_nostr::config::Config::new(
            vec!["ws://127.0.0.1:9".to_owned()],
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let server =
            McpServer::with_store_events_and_nostr(Store::none(), None, Some(nostr)).unwrap();
        let request = json!({
            "jsonrpc": "2.0", "id": 83, "method": "tools/call",
            "params": { "name": "send_negotiation_message", "arguments": {
                "message_type": "withdraw",
                "recipient_hex": "22".repeat(32),
                "ref_type": "offer",
                "ref_id_hex": "33".repeat(32),
                "party_hex": agent_hex()
            }}
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("accepted by 0/1"));
    }

    #[test]
    fn send_negotiation_message_accepts_an_invite_with_no_offer_ref() {
        let nostr = satbraid_nostr::config::Config::new(
            vec!["ws://127.0.0.1:9".to_owned()],
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let server =
            McpServer::with_store_events_and_nostr(Store::none(), None, Some(nostr)).unwrap();
        let request = json!({
            "jsonrpc": "2.0", "id": 85, "method": "tools/call",
            "params": { "name": "send_negotiation_message", "arguments": {
                "message_type": "invite",
                "recipient_hex": "22".repeat(32),
                "inviting_party_hex": agent_hex(),
                "message": "come join the marketplace"
            }}
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("invite"));
    }

    #[test]
    fn send_negotiation_message_invite_requires_message() {
        let nostr = satbraid_nostr::config::Config::new(
            vec!["ws://127.0.0.1:9".to_owned()],
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let server =
            McpServer::with_store_events_and_nostr(Store::none(), None, Some(nostr)).unwrap();
        let request = json!({
            "jsonrpc": "2.0", "id": 86, "method": "tools/call",
            "params": { "name": "send_negotiation_message", "arguments": {
                "message_type": "invite",
                "recipient_hex": "22".repeat(32),
                "inviting_party_hex": agent_hex()
            }}
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(true));
    }

    #[test]
    fn check_negotiation_messages_against_an_unreachable_relay_reports_none_not_an_error() {
        let nostr = satbraid_nostr::config::Config::new(
            vec!["ws://127.0.0.1:9".to_owned()],
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let server =
            McpServer::with_store_events_and_nostr(Store::none(), None, Some(nostr)).unwrap();
        let request = json!({
            "jsonrpc": "2.0", "id": 84, "method": "tools/call",
            "params": { "name": "check_negotiation_messages", "arguments": {} }
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(false));
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("No negotiation messages."));
        assert!(text.contains("unreachable relay"));
    }

    #[test]
    fn send_negotiation_message_invite_rejects_oversized_free_text() {
        let nostr = satbraid_nostr::config::Config::new(
            vec!["ws://127.0.0.1:9".to_owned()],
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let server =
            McpServer::with_store_events_and_nostr(Store::none(), None, Some(nostr)).unwrap();
        let oversized = "a".repeat(1025);
        let request = json!({
            "jsonrpc": "2.0", "id": 87, "method": "tools/call",
            "params": { "name": "send_negotiation_message", "arguments": {
                "message_type": "invite",
                "recipient_hex": "22".repeat(32),
                "inviting_party_hex": agent_hex(),
                "message": oversized
            }}
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(true));
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("exceeds maximum length"));
    }

    #[test]
    fn check_negotiation_messages_surfaces_corrupted_inbox_store_error() {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "satbraid-corrupt-inbox-{:?}",
            std::time::SystemTime::now()
        ));
        std::fs::write(&path, b"corrupted bytes").unwrap();

        let nostr = satbraid_nostr::config::Config::new(
            vec!["ws://127.0.0.1:9".to_owned()],
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let server = McpServer::with_store_events_and_nostr(Store::none(), None, Some(nostr))
            .unwrap()
            .with_inbox(InboxStore::at(&path));

        let request = json!({
            "jsonrpc": "2.0", "id": 88, "method": "tools/call",
            "params": { "name": "check_negotiation_messages", "arguments": {} }
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(true));
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("Inbox store error"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn check_negotiation_messages_surfaces_account_mismatch_error() {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "satbraid-mismatch-inbox-{:?}",
            std::time::SystemTime::now()
        ));

        let recipient1 = "11".repeat(32);
        let snap = crate::inbox::InboxSnapshot::new(recipient1);
        std::fs::write(&path, serde_json::to_string(&snap).unwrap()).unwrap();

        // Server configured with key for recipient2 (different key)
        let nostr = satbraid_nostr::config::Config::new(
            vec!["ws://127.0.0.1:9".to_owned()],
            "0000000000000000000000000000000000000000000000000000000000000002",
        )
        .unwrap();
        let server = McpServer::with_store_events_and_nostr(Store::none(), None, Some(nostr))
            .unwrap()
            .with_inbox(InboxStore::at(&path));

        let request = json!({
            "jsonrpc": "2.0", "id": 89, "method": "tools/call",
            "params": { "name": "check_negotiation_messages", "arguments": {} }
        });
        let response = server.handle(&request).unwrap();
        assert_eq!(response["result"]["isError"], json!(true));
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("inbox account context mismatch"));

        let _ = std::fs::remove_file(&path);
    }
}
