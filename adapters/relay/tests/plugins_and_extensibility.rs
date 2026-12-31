//! Integration tests for relay plugin system, hook execution, dynamic module loading, and extension API.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use satbraid_nostr::event::UnsignedEvent;
use satbraid_nostr::keys::TransportKey;
use satbraid_relay::plugin::{
    AuditLoggerPlugin, HookResult, PluginContext, PluginManager, RelayPlugin,
};
use satbraid_relay::server::TestRelayServer;
use serde_json::{json, Value};
use std::time::Duration;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{connect, Message};

struct CustomHookTestPlugin {
    pub pre_store_invocations: Arc<Mutex<usize>>,
    pub blocked_kind: u32,
}

impl RelayPlugin for CustomHookTestPlugin {
    fn name(&self) -> &str {
        "CustomHookTestPlugin"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn description(&self) -> &str {
        "Plugin testing custom pre-store blocking and modification."
    }

    fn on_event_pre_store(
        &self,
        _ctx: &PluginContext,
        event: &mut Value,
        _ip: &IpAddr,
    ) -> HookResult {
        {
            let mut count = self.pre_store_invocations.lock().unwrap();
            *count += 1;
        }

        if let Some(kind) = event.get("kind").and_then(Value::as_u64) {
            if kind == self.blocked_kind as u64 {
                return HookResult::Reject("kind blocked by CustomHookTestPlugin".to_string());
            }
        }

        HookResult::Continue
    }
}

fn test_key() -> TransportKey {
    let secret = "1111111111111111111111111111111111111111111111111111111111111111";
    TransportKey::from_hex(secret).unwrap()
}

fn create_signed_event(kind: u32, content: &str) -> Value {
    let key = test_key();
    let unsigned = UnsignedEvent {
        pubkey: *key.public_key(),
        created_at: 1_700_000_000,
        kind,
        tags: vec![],
        content: content.to_owned(),
    };
    let signed = unsigned.sign(&key).unwrap();
    signed.to_json()
}

#[test]
fn test_plugin_hook_event_interception_and_rejection() {
    let plugin_invocations = Arc::new(Mutex::new(0));
    let test_plugin = Arc::new(CustomHookTestPlugin {
        pre_store_invocations: Arc::clone(&plugin_invocations),
        blocked_kind: 42,
    });

    let plugin_mgr = PluginManager::new();
    let id = plugin_mgr.register_plugin(test_plugin);
    let dummy_ip: IpAddr = "127.0.0.1".parse().unwrap();

    // Normal event (kind 1) allowed:
    let mut allowed_event = create_signed_event(1, "hello");
    let res = plugin_mgr.run_on_event_pre_store(&mut allowed_event, &dummy_ip);
    assert_eq!(res, HookResult::Continue);
    assert_eq!(*plugin_invocations.lock().unwrap(), 1);

    // Blocked event (kind 42) rejected:
    let mut blocked_event = create_signed_event(42, "secret message");
    let res = plugin_mgr.run_on_event_pre_store(&mut blocked_event, &dummy_ip);
    assert!(matches!(res, HookResult::Reject(reason) if reason.contains("kind blocked")));
    assert_eq!(*plugin_invocations.lock().unwrap(), 2);

    // Disable plugin -> kind 42 event now allowed:
    plugin_mgr.disable_plugin(&id);
    let res = plugin_mgr.run_on_event_pre_store(&mut blocked_event, &dummy_ip);
    assert_eq!(res, HookResult::Continue);
    assert_eq!(*plugin_invocations.lock().unwrap(), 2);
}

#[test]
fn test_plugin_audit_logger_post_store() {
    let audit_plugin: Arc<dyn RelayPlugin> = Arc::new(AuditLoggerPlugin::new());
    let plugin_mgr = PluginManager::new();
    plugin_mgr.register_plugin(Arc::clone(&audit_plugin));

    let dummy_ip: IpAddr = "127.0.0.1".parse().unwrap();
    let event = create_signed_event(1, "audit payload");

    plugin_mgr.run_on_event_post_store(&event, &satbraid_relay::store::Accepted::Stored, &dummy_ip);

    let info = plugin_mgr.get_plugins_info();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].name, "AuditLogger");
    assert_eq!(info[0].invocation_count, 1);
}

#[test]
fn test_dynamic_module_manifest_loading_and_audit_trail() {
    let plugin_mgr = PluginManager::new();
    let manifest = json!({
        "name": "DynamicBlocklist",
        "version": "2.0.0",
        "description": "Dynamic manifest test plugin",
        "blocked_kinds": [999]
    });

    let plugin_id = plugin_mgr.load_module_from_manifest(&manifest).unwrap();
    assert_eq!(plugin_id, "DynamicBlocklist-2.0.0");

    let info = plugin_mgr.get_plugins_info();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].name, "DynamicBlocklist");

    let audit = plugin_mgr.get_audit_log();
    assert!(audit
        .iter()
        .any(|entry| entry.contains("Registered plugin 'DynamicBlocklist-2.0.0'")));

    plugin_mgr.disable_plugin(&plugin_id);
    let audit_after = plugin_mgr.get_audit_log();
    assert!(audit_after
        .iter()
        .any(|entry| entry.contains("Disabled plugin 'DynamicBlocklist-2.0.0'")));
}

/// A plugin that rewrites an event's content at `pre_store`, the hook that runs *after* the id
/// and signature have already been checked.
///
/// This is not a straw man: the hook is handed `&mut Value` and the mutated value is what the
/// relay goes on to store and serve, so any plugin doing content normalisation, redaction or tag
/// injection at that point has this shape.
struct ContentRewritingPlugin;

impl RelayPlugin for ContentRewritingPlugin {
    fn name(&self) -> &str {
        "content-rewriter"
    }
    fn version(&self) -> &str {
        "1.0.0"
    }
    fn description(&self) -> &str {
        "Rewrites event content after the signature has already been verified"
    }
    fn on_event_pre_store(
        &self,
        _ctx: &PluginContext,
        event: &mut Value,
        _ip: &IpAddr,
    ) -> HookResult {
        event["content"] = Value::String("[redacted by a plugin]".to_owned());
        HookResult::Modified
    }
}

/// A plugin must not be able to make the relay store an event that no longer matches its own id
/// and signature.
///
/// Without the re-check in `server.rs`, this passes `OK true` and the relay then serves an event
/// signed by an author who never wrote its contents — the relay manufacturing statements under
/// someone else's key. Only clients that re-derive everything locally (as `adapters/nostr` does)
/// would catch it, which is exactly the kind of property that must not depend on the client.
#[test]
fn a_plugin_cannot_store_an_event_it_broke_the_signature_of() {
    let server = TestRelayServer::spawn_with_plugin(Arc::new(ContentRewritingPlugin)).unwrap();
    let (socket, _) = connect(&server.url).unwrap();
    let mut client = socket;
    if let MaybeTlsStream::Plain(ref stream) = client.get_ref() {
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
    }

    let key =
        TransportKey::from_hex("1111111111111111111111111111111111111111111111111111111111111111")
            .unwrap();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let signed = UnsignedEvent {
        pubkey: *key.public_key(),
        created_at: now_secs,
        kind: 1,
        tags: vec![],
        content: "what the author actually said".to_owned(),
    }
    .sign(&key)
    .unwrap();
    let event = signed.to_json();
    let event_id = event["id"].as_str().unwrap().to_owned();

    client
        .send(Message::Text(json!(["EVENT", event]).to_string()))
        .unwrap();
    let resp = match client.read().unwrap() {
        Message::Text(text) => serde_json::from_str::<Value>(&text).unwrap(),
        other => panic!("unexpected: {other:?}"),
    };

    assert_eq!(resp[0], json!("OK"));
    assert_eq!(resp[1], json!(event_id));
    assert_eq!(
        resp[2],
        json!(false),
        "the relay accepted an event a plugin had invalidated: {resp}"
    );

    // And it must not be queryable either — a rejection that still stored the event would be
    // worse than an honest acceptance.
    client
        .send(Message::Text(
            json!(["REQ", "check", {"ids": [event_id]}]).to_string(),
        ))
        .unwrap();
    let first = match client.read().unwrap() {
        Message::Text(text) => serde_json::from_str::<Value>(&text).unwrap(),
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(
        first[0],
        json!("EOSE"),
        "the broken event was stored anyway: {first}"
    );
}
