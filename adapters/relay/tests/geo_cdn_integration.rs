use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use satbraid_relay::cdn::{CdnCache, CdnConfig};
use satbraid_relay::cluster::{ClusterCoordinator, LoadBalanceStrategy, PeerNode};
use satbraid_relay::geo::{GeoIpResolver, GeoLocation, GeoRouter, RegionalNode};
use satbraid_relay::server::TestRelayServer;

#[test]
fn test_geo_location_and_haversine_routing() {
    let mut router = GeoRouter::new("us-east");

    let node_us = RegionalNode::new("us-1", "10.0.0.1:7447", "us-east");
    let node_eu = RegionalNode::new("eu-1", "10.0.0.2:7447", "eu-central");
    let node_ap = RegionalNode::new("ap-1", "10.0.0.3:7447", "ap-southeast");

    router.register_node(node_us);
    router.register_node(node_eu);
    router.register_node(node_ap);

    // Client in Germany should route to eu-central
    let client_de = GeoLocation::default_for_region("eu-central");
    let nearest = router.find_nearest_node(&client_de).unwrap();
    assert_eq!(nearest.node_id, "eu-1");
    assert_eq!(nearest.region, "eu-central");

    // Client in Japan should route to nearest AP/US node
    let client_jp = GeoLocation::default_for_region("ap-northeast");
    let nearest_jp = router.find_nearest_node(&client_jp).unwrap();
    assert!(nearest_jp.node_id == "ap-1" || nearest_jp.node_id == "us-1");
}

#[test]
fn test_geoip_resolver_headers() {
    let resolver = GeoIpResolver::new("us-east");
    let mut headers = HashMap::new();
    headers.insert("cf-ipcountry".to_string(), "SG".to_string());

    let client_loc =
        resolver.resolve_from_headers_or_ip(&headers, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(client_loc.country, "SG");
    assert_eq!(client_loc.region, "ap-southeast");
}

#[test]
fn test_cdn_cache_headers_and_etag_conditional_get() {
    let cache = CdnCache::new(CdnConfig::default());
    let body = "{\"name\":\"satbraid-relay\",\"version\":\"0.0.0\"}";
    let etag = CdnCache::calculate_etag(body.as_bytes());

    let headers = cache.build_response_headers("application/nostr+json", &etag, true);
    let map: HashMap<String, String> = headers.into_iter().collect();

    assert_eq!(map.get("Content-Type").unwrap(), "application/nostr+json");
    assert!(map.get("Cache-Control").unwrap().contains("max-age=300"));
    assert_eq!(map.get("ETag").unwrap(), &etag);
    assert_eq!(map.get("Access-Control-Allow-Origin").unwrap(), "*");

    // Conditional GET match returns true (304 Not Modified)
    assert!(CdnCache::check_conditional_request(Some(&etag), &etag));
    // Mismatched ETag returns false
    assert!(!CdnCache::check_conditional_request(
        Some("\"other_etag\""),
        &etag
    ));
}

#[test]
fn test_cluster_geographic_and_latency_aware_selection() {
    let coordinator = ClusterCoordinator::new_with_region(
        "us-node".to_string(),
        "127.0.0.1:7447".to_string(),
        "us-east".to_string(),
        true,
        LoadBalanceStrategy::Geographic,
        30,
        1000,
    );

    let mut p1 = PeerNode::new_with_region(
        "eu-node".to_string(),
        "127.0.0.1:7448".to_string(),
        "eu-central".to_string(),
    );
    p1.rtt_ms = 80;

    let mut p2 = PeerNode::new_with_region(
        "ap-node".to_string(),
        "127.0.0.1:7449".to_string(),
        "ap-southeast".to_string(),
    );
    p2.rtt_ms = 15;

    {
        let mut disc = coordinator.discovery.lock().unwrap();
        disc.register_peer(p1);
        disc.register_peer(p2);
    }

    let eu_client = GeoLocation::default_for_region("eu-central");
    let selected_geo = coordinator.select_best_peer_geo(Some(&eu_client)).unwrap();
    assert_eq!(selected_geo.node_id, "eu-node");

    // Change load balancer strategy to LatencyAware
    {
        let mut lb = coordinator.load_balancer.lock().unwrap();
        lb.set_strategy(LoadBalanceStrategy::LatencyAware);
    }

    let selected_la = coordinator.select_best_peer_geo(None).unwrap();
    assert_eq!(selected_la.node_id, "ap-node");
}

#[test]
fn test_in_process_relay_server_spawn() {
    let server = TestRelayServer::spawn_in_memory().expect("spawn relay server");
    assert!(server.url.starts_with("ws://127.0.0.1:"));
}
