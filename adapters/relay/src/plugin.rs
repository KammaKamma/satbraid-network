//! Relay Plugin System & Extensibility Framework
//!
//! Provides a plugin architecture for custom relay behaviors, hooks for event processing,
//! dynamic module loading, and a relay extension API.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::filter::Filter;
use crate::store::Accepted;

/// Result returned by plugin hook invocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HookResult {
    /// Proceed with standard relay processing.
    Continue,
    /// Data was modified by the plugin in-place; proceed with modified payload.
    Modified,
    /// Reject the operation with a reason message.
    Reject(String),
    /// Operation was handled directly by the plugin.
    Handled,
}

/// Context provided to plugin hook execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginContext {
    pub timestamp: u64,
    pub client_ip: String,
}

impl PluginContext {
    pub fn new(ip: &IpAddr) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            timestamp,
            client_ip: ip.to_string(),
        }
    }
}

/// Information metadata describing a registered plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub enabled: bool,
    pub invocation_count: u64,
}

/// Interface for custom relay extension plugins.
pub trait RelayPlugin: Send + Sync {
    /// Unique identifier / name of the plugin.
    fn name(&self) -> &str;

    /// Plugin version.
    fn version(&self) -> &str;

    /// Description of the plugin behavior.
    fn description(&self) -> &str;

    /// Hook executed on new client connection.
    fn on_connect(&self, _ctx: &PluginContext, _ip: &IpAddr) -> HookResult {
        HookResult::Continue
    }

    /// Hook executed when client disconnects.
    fn on_disconnect(&self, _ctx: &PluginContext, _ip: &IpAddr) {}

    /// Hook executed when an raw event JSON message is received (before parsing).
    fn on_event_received(
        &self,
        _ctx: &PluginContext,
        _event: &mut Value,
        _ip: &IpAddr,
    ) -> HookResult {
        HookResult::Continue
    }

    /// Hook executed before event is inserted into relay storage.
    fn on_event_pre_store(
        &self,
        _ctx: &PluginContext,
        _event: &mut Value,
        _ip: &IpAddr,
    ) -> HookResult {
        HookResult::Continue
    }

    /// Hook executed after event insertion attempt into relay storage.
    fn on_event_post_store(
        &self,
        _ctx: &PluginContext,
        _event: &Value,
        _outcome: &Accepted,
        _ip: &IpAddr,
    ) {
    }

    /// Hook executed before a subscription query filter is executed.
    fn on_query_pre_execute(
        &self,
        _ctx: &PluginContext,
        _subscription_id: &str,
        _filters: &mut Vec<Filter>,
        _ip: &IpAddr,
    ) -> HookResult {
        HookResult::Continue
    }
}

struct PluginRegistration {
    id: String,
    enabled: bool,
    invocation_count: Arc<Mutex<u64>>,
    plugin: Arc<dyn RelayPlugin>,
}

/// Central manager for relay plugins and extension execution.
pub struct PluginManager {
    plugins: RwLock<Vec<PluginRegistration>>,
    audit_log: Arc<Mutex<Vec<String>>>,
}

impl PluginManager {
    pub fn new() -> Self {
        Self {
            plugins: RwLock::new(Vec::new()),
            audit_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Registers a new plugin with the manager.
    pub fn register_plugin(&self, plugin: Arc<dyn RelayPlugin>) -> String {
        let id = format!("{}-{}", plugin.name(), plugin.version());
        let mut plugins = self.plugins.write().unwrap_or_else(|p| p.into_inner());

        // Remove existing registration with same id if present
        plugins.retain(|p| p.id != id);

        plugins.push(PluginRegistration {
            id: id.clone(),
            enabled: true,
            invocation_count: Arc::new(Mutex::new(0)),
            plugin,
        });

        self.log_audit(&format!("Registered plugin '{id}'"));
        id
    }

    /// Unregisters a plugin by ID.
    pub fn unregister_plugin(&self, plugin_id: &str) -> bool {
        let mut plugins = self.plugins.write().unwrap_or_else(|p| p.into_inner());
        let prev_len = plugins.len();
        plugins.retain(|p| p.id != plugin_id);
        let removed = plugins.len() < prev_len;
        if removed {
            self.log_audit(&format!("Unregistered plugin '{plugin_id}'"));
        }
        removed
    }

    /// Enables a registered plugin.
    pub fn enable_plugin(&self, plugin_id: &str) -> bool {
        let mut plugins = self.plugins.write().unwrap_or_else(|p| p.into_inner());
        if let Some(reg) = plugins.iter_mut().find(|p| p.id == plugin_id) {
            reg.enabled = true;
            self.log_audit(&format!("Enabled plugin '{plugin_id}'"));
            true
        } else {
            false
        }
    }

    /// Disables a registered plugin.
    pub fn disable_plugin(&self, plugin_id: &str) -> bool {
        let mut plugins = self.plugins.write().unwrap_or_else(|p| p.into_inner());
        if let Some(reg) = plugins.iter_mut().find(|p| p.id == plugin_id) {
            reg.enabled = false;
            self.log_audit(&format!("Disabled plugin '{plugin_id}'"));
            true
        } else {
            false
        }
    }

    /// Returns metadata list of all registered plugins.
    pub fn get_plugins_info(&self) -> Vec<PluginInfo> {
        let plugins = self.plugins.read().unwrap_or_else(|p| p.into_inner());
        plugins
            .iter()
            .map(|reg| {
                let count = *reg
                    .invocation_count
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                PluginInfo {
                    id: reg.id.clone(),
                    name: reg.plugin.name().to_string(),
                    version: reg.plugin.version().to_string(),
                    description: reg.plugin.description().to_string(),
                    enabled: reg.enabled,
                    invocation_count: count,
                }
            })
            .collect()
    }

    /// Dynamic module loading helper: parses a JSON manifest into a dynamic rule plugin.
    pub fn load_module_from_manifest(&self, manifest_json: &Value) -> Result<String, String> {
        let name = manifest_json
            .get("name")
            .and_then(Value::as_str)
            .ok_or("Manifest missing 'name' string")?;
        let version = manifest_json
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("1.0.0");
        let description = manifest_json
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("Dynamic module manifest plugin");

        let blocked_kinds: Vec<u64> = manifest_json
            .get("blocked_kinds")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default();

        let required_tags: Vec<String> = manifest_json
            .get("required_tags")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let plugin = DynamicRulePlugin {
            name: name.to_string(),
            version: version.to_string(),
            description: description.to_string(),
            blocked_kinds,
            required_tags,
        };

        Ok(self.register_plugin(Arc::new(plugin)))
    }

    /// Retrieves audit log entries recorded by plugin manager.
    pub fn get_audit_log(&self) -> Vec<String> {
        self.audit_log
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn log_audit(&self, msg: &str) {
        let mut log = self.audit_log.lock().unwrap_or_else(|p| p.into_inner());
        let entry = format!(
            "[{}] {}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            msg
        );
        log.push(entry);
        if log.len() > 1000 {
            log.remove(0);
        }
    }

    // --- Hook execution functions ---

    pub fn run_on_connect(&self, ip: &IpAddr) -> HookResult {
        let ctx = PluginContext::new(ip);
        let plugins = self.plugins.read().unwrap_or_else(|p| p.into_inner());
        for reg in plugins.iter() {
            if !reg.enabled {
                continue;
            }
            {
                let mut count = reg
                    .invocation_count
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *count = count.saturating_add(1);
            }
            let res = reg.plugin.on_connect(&ctx, ip);
            if matches!(res, HookResult::Reject(_) | HookResult::Handled) {
                return res;
            }
        }
        HookResult::Continue
    }

    pub fn run_on_disconnect(&self, ip: &IpAddr) {
        let ctx = PluginContext::new(ip);
        let plugins = self.plugins.read().unwrap_or_else(|p| p.into_inner());
        for reg in plugins.iter() {
            if !reg.enabled {
                continue;
            }
            {
                let mut count = reg
                    .invocation_count
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *count = count.saturating_add(1);
            }
            reg.plugin.on_disconnect(&ctx, ip);
        }
    }

    pub fn run_on_event_received(&self, event: &mut Value, ip: &IpAddr) -> HookResult {
        let ctx = PluginContext::new(ip);
        let plugins = self.plugins.read().unwrap_or_else(|p| p.into_inner());
        let mut modified = false;

        for reg in plugins.iter() {
            if !reg.enabled {
                continue;
            }
            {
                let mut count = reg
                    .invocation_count
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *count = count.saturating_add(1);
            }
            let res = reg.plugin.on_event_received(&ctx, event, ip);
            match res {
                HookResult::Reject(_) | HookResult::Handled => return res,
                HookResult::Modified => modified = true,
                HookResult::Continue => {}
            }
        }

        if modified {
            HookResult::Modified
        } else {
            HookResult::Continue
        }
    }

    pub fn run_on_event_pre_store(&self, event: &mut Value, ip: &IpAddr) -> HookResult {
        let ctx = PluginContext::new(ip);
        let plugins = self.plugins.read().unwrap_or_else(|p| p.into_inner());
        let mut modified = false;

        for reg in plugins.iter() {
            if !reg.enabled {
                continue;
            }
            {
                let mut count = reg
                    .invocation_count
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *count = count.saturating_add(1);
            }
            let res = reg.plugin.on_event_pre_store(&ctx, event, ip);
            match res {
                HookResult::Reject(_) | HookResult::Handled => return res,
                HookResult::Modified => modified = true,
                HookResult::Continue => {}
            }
        }

        if modified {
            HookResult::Modified
        } else {
            HookResult::Continue
        }
    }

    pub fn run_on_event_post_store(&self, event: &Value, outcome: &Accepted, ip: &IpAddr) {
        let ctx = PluginContext::new(ip);
        let plugins = self.plugins.read().unwrap_or_else(|p| p.into_inner());

        for reg in plugins.iter() {
            if !reg.enabled {
                continue;
            }
            {
                let mut count = reg
                    .invocation_count
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *count = count.saturating_add(1);
            }
            reg.plugin.on_event_post_store(&ctx, event, outcome, ip);
        }
    }

    pub fn run_on_query_pre_execute(
        &self,
        subscription_id: &str,
        filters: &mut Vec<Filter>,
        ip: &IpAddr,
    ) -> HookResult {
        let ctx = PluginContext::new(ip);
        let plugins = self.plugins.read().unwrap_or_else(|p| p.into_inner());
        let mut modified = false;

        for reg in plugins.iter() {
            if !reg.enabled {
                continue;
            }
            {
                let mut count = reg
                    .invocation_count
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *count = count.saturating_add(1);
            }
            let res = reg
                .plugin
                .on_query_pre_execute(&ctx, subscription_id, filters, ip);
            match res {
                HookResult::Reject(_) | HookResult::Handled => return res,
                HookResult::Modified => modified = true,
                HookResult::Continue => {}
            }
        }

        if modified {
            HookResult::Modified
        } else {
            HookResult::Continue
        }
    }
}

impl Default for PluginManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Built-in plugin: DynamicRulePlugin driven by JSON manifest config.
pub struct DynamicRulePlugin {
    pub name: String,
    pub version: String,
    pub description: String,
    pub blocked_kinds: Vec<u64>,
    pub required_tags: Vec<String>,
}

impl RelayPlugin for DynamicRulePlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn version(&self) -> &str {
        &self.version
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn on_event_pre_store(
        &self,
        _ctx: &PluginContext,
        event: &mut Value,
        _ip: &IpAddr,
    ) -> HookResult {
        if let Some(kind) = event.get("kind").and_then(Value::as_u64) {
            if self.blocked_kinds.contains(&kind) {
                return HookResult::Reject(format!("kind {kind} is blocked by plugin rules"));
            }
        }

        if !self.required_tags.is_empty() {
            let tags = event.get("tags").and_then(Value::as_array);
            for req_tag in &self.required_tags {
                let mut found = false;
                if let Some(tags_array) = tags {
                    for tag in tags_array {
                        if let Some(first) = tag
                            .as_array()
                            .and_then(|t| t.first())
                            .and_then(Value::as_str)
                        {
                            if first == req_tag {
                                found = true;
                                break;
                            }
                        }
                    }
                }
                if !found {
                    return HookResult::Reject(format!("event missing required tag '{req_tag}'"));
                }
            }
        }

        HookResult::Continue
    }
}

/// Sample built-in plugin: AuditLoggerPlugin logs stored events into a thread-safe audit buffer.
pub struct AuditLoggerPlugin {
    pub logs: Arc<Mutex<Vec<String>>>,
}

impl AuditLoggerPlugin {
    pub fn new() -> Self {
        Self {
            logs: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl Default for AuditLoggerPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayPlugin for AuditLoggerPlugin {
    fn name(&self) -> &str {
        "AuditLogger"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn description(&self) -> &str {
        "Logs event storage outcomes for auditing."
    }

    fn on_event_post_store(
        &self,
        ctx: &PluginContext,
        event: &Value,
        outcome: &Accepted,
        _ip: &IpAddr,
    ) {
        let id = event.get("id").and_then(Value::as_str).unwrap_or("unknown");
        let entry = format!(
            "[{}] event {id} from {}: {:?}",
            ctx.timestamp, ctx.client_ip, outcome
        );
        let mut logs = self.logs.lock().unwrap_or_else(|p| p.into_inner());
        logs.push(entry);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_plugin_registration_and_lifecycle() {
        let manager = PluginManager::new();
        assert_eq!(manager.get_plugins_info().len(), 0);

        let audit_plugin = Arc::new(AuditLoggerPlugin::new());
        let id = manager.register_plugin(audit_plugin);

        let info = manager.get_plugins_info();
        assert_eq!(info.len(), 1);
        assert_eq!(info[0].name, "AuditLogger");
        assert!(info[0].enabled);

        assert!(manager.disable_plugin(&id));
        assert!(!manager.get_plugins_info()[0].enabled);

        assert!(manager.enable_plugin(&id));
        assert!(manager.get_plugins_info()[0].enabled);

        assert!(manager.unregister_plugin(&id));
        assert_eq!(manager.get_plugins_info().len(), 0);
    }

    #[test]
    fn test_dynamic_module_loading_manifest() {
        let manager = PluginManager::new();
        let manifest = json!({
            "name": "BlockKind4",
            "version": "1.2.0",
            "description": "Blocks kind 4 encrypted direct messages",
            "blocked_kinds": [4],
            "required_tags": ["p"]
        });

        let _id = manager.load_module_from_manifest(&manifest).unwrap();
        let info = manager.get_plugins_info();
        assert_eq!(info.len(), 1);
        assert_eq!(info[0].name, "BlockKind4");

        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // Kind 4 event should be rejected
        let mut kind4_event = json!({
            "id": "1111",
            "kind": 4,
            "tags": [["p", "pubkey"]]
        });
        let res = manager.run_on_event_pre_store(&mut kind4_event, &ip);
        assert!(matches!(res, HookResult::Reject(_)));

        // Event missing 'p' tag should be rejected
        let mut missing_tag_event = json!({
            "id": "2222",
            "kind": 1,
            "tags": []
        });
        let res = manager.run_on_event_pre_store(&mut missing_tag_event, &ip);
        assert!(matches!(res, HookResult::Reject(_)));

        // Valid kind 1 event with 'p' tag should continue
        let mut valid_event = json!({
            "id": "3333",
            "kind": 1,
            "tags": [["p", "pubkey"]]
        });
        let res = manager.run_on_event_pre_store(&mut valid_event, &ip);
        assert_eq!(res, HookResult::Continue);
    }
}
