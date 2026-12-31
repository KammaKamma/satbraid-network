//! CDN caching, HTTP header generation, and static content distribution for `satbraid-relay`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use sha2::{Digest, Sha256};

/// CDN caching policy configuration.
#[derive(Debug, Clone)]
pub struct CdnConfig {
    pub enabled: bool,
    pub nip11_ttl_secs: u32,
    pub static_ttl_secs: u32,
    pub stale_while_revalidate_secs: u32,
    pub surrogate_key_prefix: String,
}

impl Default for CdnConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            nip11_ttl_secs: 300,
            static_ttl_secs: 86400,
            stale_while_revalidate_secs: 60,
            surrogate_key_prefix: "satbraid-relay".to_string(),
        }
    }
}

/// Cached static item with body and computed ETag.
#[derive(Debug, Clone)]
pub struct CachedContent {
    pub body: String,
    pub etag: String,
    pub content_type: String,
    pub version: u64,
}

/// CDN cache manager for static endpoints (NIP-11 information, metadata, regional node maps).
#[derive(Debug)]
pub struct CdnCache {
    config: CdnConfig,
    cache: RwLock<HashMap<String, CachedContent>>,
    cache_version: AtomicU64,
}

impl CdnCache {
    pub fn new(config: CdnConfig) -> Self {
        Self {
            config,
            cache: RwLock::new(HashMap::new()),
            cache_version: AtomicU64::new(1),
        }
    }

    pub fn config(&self) -> &CdnConfig {
        &self.config
    }

    /// Computes a strong ETag for a content payload using SHA-256 digest.
    pub fn calculate_etag(content: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content);
        let result = hasher.finalize();
        format!("\"{:x}\"", result)
    }

    /// Evaluates `If-None-Match` header against current ETag for conditional GET handling (HTTP 304).
    pub fn check_conditional_request(if_none_match: Option<&str>, current_etag: &str) -> bool {
        let Some(header_val) = if_none_match else {
            return false;
        };

        let trimmed_header = header_val.trim();
        if trimmed_header == "*" {
            return true;
        }

        for candidate in trimmed_header.split(',') {
            let candidate = candidate.trim();
            if candidate == current_etag
                || candidate.trim_matches('"') == current_etag.trim_matches('"')
            {
                return true;
            }
        }

        false
    }

    /// Generates compliant CDN and HTTP caching response headers.
    pub fn build_response_headers(
        &self,
        content_type: &str,
        etag: &str,
        is_nip11: bool,
    ) -> Vec<(String, String)> {
        let ttl = if is_nip11 {
            self.config.nip11_ttl_secs
        } else {
            self.config.static_ttl_secs
        };
        let swr = self.config.stale_while_revalidate_secs;
        let surrogate_key = if is_nip11 {
            format!("{}-nip11", self.config.surrogate_key_prefix)
        } else {
            format!("{}-static", self.config.surrogate_key_prefix)
        };

        vec![
            ("Content-Type".to_string(), content_type.to_string()),
            (
                "Cache-Control".to_string(),
                format!("public, max-age={ttl}, stale-while-revalidate={swr}"),
            ),
            ("ETag".to_string(), etag.to_string()),
            (
                "Vary".to_string(),
                "Accept, Accept-Encoding, X-Geo-Region, CF-IPCountry".to_string(),
            ),
            (
                "CDN-Cache-Control".to_string(),
                format!("public, max-age={ttl}"),
            ),
            (
                "Cloudflare-CDN-Cache-Control".to_string(),
                format!("public, max-age={ttl}"),
            ),
            ("Surrogate-Control".to_string(), format!("max-age={ttl}")),
            ("Surrogate-Key".to_string(), surrogate_key),
            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
        ]
    }

    /// Gets cached content by key or computes, caches, and returns it.
    pub fn get_or_compute<F>(&self, key: &str, content_type: &str, compute: F) -> CachedContent
    where
        F: FnOnce() -> String,
    {
        if let Ok(read_guard) = self.cache.read() {
            if let Some(cached) = read_guard.get(key) {
                return cached.clone();
            }
        }

        let body = compute();
        let etag = Self::calculate_etag(body.as_bytes());
        let version = self.cache_version.load(Ordering::Relaxed);

        let cached = CachedContent {
            body,
            etag,
            content_type: content_type.to_string(),
            version,
        };

        if let Ok(mut write_guard) = self.cache.write() {
            write_guard.insert(key.to_string(), cached.clone());
        }

        cached
    }

    /// Invalidates all cached content in memory.
    pub fn invalidate_all(&self) {
        self.cache_version.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut write_guard) = self.cache.write() {
            write_guard.clear();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn calculate_etag_reproducible() {
        let content = b"hello satbraid cdn";
        let etag1 = CdnCache::calculate_etag(content);
        let etag2 = CdnCache::calculate_etag(content);
        assert_eq!(etag1, etag2);
        assert!(etag1.starts_with('"') && etag1.ends_with('"'));
    }

    #[test]
    fn check_conditional_request_matching() {
        let etag = "\"123456789abcdef\"";
        assert!(CdnCache::check_conditional_request(
            Some("\"123456789abcdef\""),
            etag
        ));
        assert!(CdnCache::check_conditional_request(
            Some("123456789abcdef"),
            etag
        ));
        assert!(CdnCache::check_conditional_request(Some("*"), etag));
        assert!(!CdnCache::check_conditional_request(
            Some("\"different\""),
            etag
        ));
        assert!(!CdnCache::check_conditional_request(None, etag));
    }

    #[test]
    fn build_response_headers_contains_required_cdn_fields() {
        let cache = CdnCache::new(CdnConfig::default());
        let headers = cache.build_response_headers("application/nostr+json", "\"etag123\"", true);

        let map: HashMap<String, String> = headers.into_iter().collect();
        assert_eq!(map.get("Content-Type").unwrap(), "application/nostr+json");
        assert!(map.get("Cache-Control").unwrap().contains("max-age=300"));
        assert_eq!(map.get("ETag").unwrap(), "\"etag123\"");
        assert!(map
            .get("Surrogate-Key")
            .unwrap()
            .contains("satbraid-relay-nip11"));
        assert_eq!(map.get("Access-Control-Allow-Origin").unwrap(), "*");
    }

    #[test]
    fn cdn_cache_get_or_compute_and_invalidate() {
        let cache = CdnCache::new(CdnConfig::default());

        let content1 = cache.get_or_compute("test_key", "application/json", || {
            "{\"status\":\"ok\"}".to_string()
        });
        assert_eq!(content1.body, "{\"status\":\"ok\"}");

        // Second call should return cached item
        let content2 = cache.get_or_compute("test_key", "application/json", || {
            "{\"status\":\"changed\"}".to_string()
        });
        assert_eq!(content2.body, "{\"status\":\"ok\"}");

        // Invalidate and re-compute
        cache.invalidate_all();
        let content3 = cache.get_or_compute("test_key", "application/json", || {
            "{\"status\":\"changed\"}".to_string()
        });
        assert_eq!(content3.body, "{\"status\":\"changed\"}");
    }
}
