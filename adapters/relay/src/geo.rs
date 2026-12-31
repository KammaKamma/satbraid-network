//! Geolocation-based routing and regional node management for `satbraid-relay`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// Geographic coordinates and region information.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoLocation {
    pub region: String,
    pub country: String,
    pub latitude: f64,
    pub longitude: f64,
}

impl GeoLocation {
    pub fn new(
        region: impl Into<String>,
        country: impl Into<String>,
        latitude: f64,
        longitude: f64,
    ) -> Self {
        Self {
            region: region.into(),
            country: country.into(),
            latitude,
            longitude,
        }
    }

    pub fn unknown() -> Self {
        Self {
            region: "unknown".to_string(),
            country: "XX".to_string(),
            latitude: 0.0,
            longitude: 0.0,
        }
    }

    /// Provides default geographic coordinates for well-known region codes.
    pub fn default_for_region(region: &str) -> Self {
        let (country, lat, lon) = match region.to_lowercase().as_str() {
            "us-east" => ("US", 38.8951, -77.0364),
            "us-west" => ("US", 37.7749, -122.4194),
            "eu-central" => ("DE", 50.1109, 8.6821),
            "eu-west" => ("GB", 51.5074, -0.1278),
            "ap-southeast" => ("SG", 1.3521, 103.8198),
            "ap-northeast" => ("JP", 35.6762, 139.6503),
            "sa-east" => ("BR", -23.5505, -46.6333),
            _ => ("XX", 0.0, 0.0),
        };
        Self::new(region, country, lat, lon)
    }

    /// Calculates the spherical distance in kilometers between two geographic locations
    /// using the Haversine formula.
    pub fn haversine_distance_km(&self, other: &GeoLocation) -> f64 {
        const EARTH_RADIUS_KM: f64 = 6371.0;

        let lat1_rad = self.latitude.to_radians();
        let lat2_rad = other.latitude.to_radians();
        let delta_lat = (other.latitude - self.latitude).to_radians();
        let delta_lon = (other.longitude - self.longitude).to_radians();

        let a = (delta_lat / 2.0).sin().powi(2)
            + lat1_rad.cos() * lat2_rad.cos() * (delta_lon / 2.0).sin().powi(2);
        let c = 2.0 * a.sqrt().atan2((1.0 - a).sqrt());

        EARTH_RADIUS_KM * c
    }
}

impl Default for GeoLocation {
    fn default() -> Self {
        Self::unknown()
    }
}

/// Geolocation resolver for client connections based on HTTP/CDN headers or IP subnets.
#[derive(Debug, Clone)]
pub struct GeoIpResolver {
    subnet_map: HashMap<String, GeoLocation>,
    default_region: String,
}

impl GeoIpResolver {
    pub fn new(default_region: impl Into<String>) -> Self {
        Self {
            subnet_map: HashMap::new(),
            default_region: default_region.into(),
        }
    }

    /// Registers a CIDR IP prefix or subnet string to a specific `GeoLocation`.
    pub fn register_subnet(&mut self, subnet_prefix: impl Into<String>, location: GeoLocation) {
        self.subnet_map.insert(subnet_prefix.into(), location);
    }

    /// Resolves client `GeoLocation` from request headers (e.g. `CF-IPCountry`, `X-Geo-Region`) or IP.
    pub fn resolve_from_headers_or_ip(
        &self,
        headers: &HashMap<String, String>,
        ip: IpAddr,
    ) -> GeoLocation {
        // Check Cloudflare / CDN region header
        if let Some(region) = headers
            .get("x-geo-region")
            .or_else(|| headers.get("X-Geo-Region"))
        {
            if !region.is_empty() {
                let _country = headers
                    .get("cf-ipcountry")
                    .or_else(|| headers.get("CF-IPCountry"))
                    .cloned()
                    .unwrap_or_else(|| "XX".to_string());
                return GeoLocation::default_for_region(region);
            }
        }

        // Check Cloudflare / CDN country header
        if let Some(country) = headers
            .get("cf-ipcountry")
            .or_else(|| headers.get("CF-IPCountry"))
        {
            if country.len() == 2 && country != "XX" {
                let region = country_to_region(country);
                let mut loc = GeoLocation::default_for_region(&region);
                loc.country = country.to_uppercase();
                return loc;
            }
        }

        // Check subnet mappings
        let ip_str = ip.to_string();
        for (prefix, loc) in &self.subnet_map {
            if ip_str.starts_with(prefix) {
                return loc.clone();
            }
        }

        // Fallback to default region
        GeoLocation::default_for_region(&self.default_region)
    }
}

fn country_to_region(country: &str) -> String {
    match country.to_uppercase().as_str() {
        "US" | "CA" | "MX" => "us-east".to_string(),
        "DE" | "FR" | "GB" | "NL" | "IT" | "ES" | "CH" | "SE" => "eu-central".to_string(),
        "SG" | "IN" | "ID" | "MY" | "TH" | "VN" | "AU" | "NZ" => "ap-southeast".to_string(),
        "JP" | "KR" | "CN" | "TW" | "HK" => "ap-northeast".to_string(),
        "BR" | "AR" | "CL" | "CO" => "sa-east".to_string(),
        _ => "us-east".to_string(),
    }
}

/// Information about a regional relay node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionalNode {
    pub node_id: String,
    pub address: String,
    pub region: String,
    pub geo_location: GeoLocation,
    pub active_connections: usize,
    pub is_healthy: bool,
    pub weight: u32,
}

impl RegionalNode {
    pub fn new(
        node_id: impl Into<String>,
        address: impl Into<String>,
        region: impl Into<String>,
    ) -> Self {
        let r_str = region.into();
        let geo = GeoLocation::default_for_region(&r_str);
        Self {
            node_id: node_id.into(),
            address: address.into(),
            region: r_str,
            geo_location: geo,
            active_connections: 0,
            is_healthy: true,
            weight: 100,
        }
    }
}

/// Geolocation-based router for selecting nearest / optimal regional relay.
#[derive(Debug, Clone)]
pub struct GeoRouter {
    local_region: String,
    local_location: GeoLocation,
    nodes: HashMap<String, RegionalNode>,
}

impl GeoRouter {
    pub fn new(local_region: impl Into<String>) -> Self {
        let region = local_region.into();
        let location = GeoLocation::default_for_region(&region);
        Self {
            local_region: region,
            local_location: location,
            nodes: HashMap::new(),
        }
    }

    pub fn local_region(&self) -> &str {
        &self.local_region
    }

    pub fn local_location(&self) -> &GeoLocation {
        &self.local_location
    }

    pub fn register_node(&mut self, node: RegionalNode) {
        self.nodes.insert(node.node_id.clone(), node);
    }

    pub fn update_health(&mut self, node_id: &str, is_healthy: bool, active_conns: usize) {
        if let Some(node) = self.nodes.get_mut(node_id) {
            node.is_healthy = is_healthy;
            node.active_connections = active_conns;
        }
    }

    /// Selects the nearest healthy regional node for a client's location.
    pub fn find_nearest_node(&self, client_loc: &GeoLocation) -> Option<RegionalNode> {
        let healthy_nodes: Vec<&RegionalNode> =
            self.nodes.values().filter(|n| n.is_healthy).collect();

        if healthy_nodes.is_empty() {
            return None;
        }

        // Try exact region match first
        if let Some(same_region_node) = healthy_nodes
            .iter()
            .find(|n| n.region.eq_ignore_ascii_case(&client_loc.region))
        {
            return Some((*same_region_node).clone());
        }

        // Fall back to node with minimum Haversine distance
        healthy_nodes
            .into_iter()
            .min_by(|a, b| {
                let dist_a = client_loc.haversine_distance_km(&a.geo_location);
                let dist_b = client_loc.haversine_distance_km(&b.geo_location);
                dist_a
                    .partial_cmp(&dist_b)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned()
    }

    pub fn all_nodes(&self) -> Vec<RegionalNode> {
        self.nodes.values().cloned().collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn haversine_distance_calculation() {
        let us_east = GeoLocation::default_for_region("us-east");
        let eu_central = GeoLocation::default_for_region("eu-central");

        let distance = us_east.haversine_distance_km(&eu_central);
        // Distance between Washington DC and Frankfurt is ~6300-6400 km
        assert!(
            distance > 6000.0 && distance < 6800.0,
            "distance: {}",
            distance
        );

        let same_dist = us_east.haversine_distance_km(&us_east);
        assert!(same_dist < 1.0);
    }

    #[test]
    fn geoip_resolver_header_parsing() {
        let resolver = GeoIpResolver::new("us-east");
        let mut headers = HashMap::new();
        headers.insert("cf-ipcountry".to_string(), "DE".to_string());

        let loc =
            resolver.resolve_from_headers_or_ip(&headers, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(loc.country, "DE");
        assert_eq!(loc.region, "eu-central");
    }

    #[test]
    fn geo_router_nearest_node_selection() {
        let mut router = GeoRouter::new("us-east");

        let node_us = RegionalNode::new("node-us", "10.0.0.1:7447", "us-east");
        let node_eu = RegionalNode::new("node-eu", "10.0.0.2:7447", "eu-central");
        let node_ap = RegionalNode::new("node-ap", "10.0.0.3:7447", "ap-southeast");

        router.register_node(node_us.clone());
        router.register_node(node_eu.clone());
        router.register_node(node_ap.clone());

        // Client in Germany should select EU node
        let client_de = GeoLocation::default_for_region("eu-central");
        let nearest = router.find_nearest_node(&client_de).unwrap();
        assert_eq!(nearest.node_id, "node-eu");

        // Client in Singapore should select AP node
        let client_sg = GeoLocation::default_for_region("ap-southeast");
        let nearest_ap = router.find_nearest_node(&client_sg).unwrap();
        assert_eq!(nearest_ap.node_id, "node-ap");
    }
}
