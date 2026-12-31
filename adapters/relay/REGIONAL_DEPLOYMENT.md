# Regional Relay Deployment & CDN Integration Guide

This guide describes how to deploy `satbraid-relay` in a globally distributed multi-region topology with CDN caching, geolocation-based client routing, inter-region event replication, and global latency optimization.

---

## 1. Architecture Overview

```
                        +----------------------------+
                        |   CDN / Edge Proxy         |
                        | (Cloudflare / CloudFront)  |
                        +--------------+-------------+
                                       |
                 +---------------------+---------------------+
                 | (Geo-DNS / Anycast / Edge Headers)        |
                 v                                           v
     +-----------------------+                   +-----------------------+
     |  Regional Relay Node  |                   |  Regional Relay Node  |
     |      (us-east)        |<=================>|     (eu-central)      |
     +-----------------------+ Inter-Region Sync +-----------------------+
                 ^                                           ^
                 |                                           |
                 v                                           v
     +-----------------------+                   +-----------------------+
     | Regional Data Volume  |                   | Regional Data Volume  |
     +-----------------------+                   +-----------------------+
```

### Components
1. **Regional Relay Nodes**: Independent instances running in target geographic regions (e.g., `us-east`, `eu-central`, `ap-southeast`).
2. **Geolocation-Based Router**: Evaluates client location (via `CF-IPCountry`, `X-Geo-Region`, IP subnets) and routes clients to the nearest healthy regional relay using the Haversine distance formula.
3. **CDN Caching Layer**: Serves static metadata and NIP-11 information with strong SHA-256 ETags, `Cache-Control`, `CDN-Cache-Control`, `Surrogate-Key`, and HTTP 304 Not Modified conditional GET handling.
4. **Inter-Region Event Replication**: Replicates NIP-01 events across regional nodes with loop detection and deduplication.

---

## 2. Configuration Parameters & Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `SATBRAID_RELAY_BIND` | `127.0.0.1:7447` | Network interface and port to listen on |
| `SATBRAID_RELAY_REGION` | `us-east` | Geographic region identifier (e.g. `us-east`, `us-west`, `eu-central`, `ap-southeast`) |
| `SATBRAID_RELAY_GEO_ENABLE` | `true` | Enables geolocation-based client request routing |
| `SATBRAID_RELAY_CDN_ENABLE` | `true` | Enables CDN edge caching header generation & ETags |
| `SATBRAID_RELAY_CDN_TTL` | `300` | NIP-11 and static metadata CDN cache TTL in seconds |
| `SATBRAID_RELAY_NODE_ID` | *(none)* | Unique node identifier for cluster coordination |
| `SATBRAID_RELAY_CLUSTER_PEERS` | *(none)* | Comma-separated list of peer relay addresses |
| `SATBRAID_RELAY_LOAD_STRATEGY` | `round_robin` | Load balancing strategy: `geographic`, `latency_aware`, `least_connections`, `least_loaded`, `round_robin` |

---

## 3. Regional Relay Endpoints

- **NIP-11 Relay Info**: `GET /` (with `Accept: application/nostr+json` header) or `GET /.well-known/nostr.json`
  - Returns NIP-11 relay metadata including supported NIPs, current node region, and registered regional node topology.
  - Cached via CDN with ETag and conditional GET (`If-None-Match`).
- **Regional Discovery & Routing Query**: `GET /regional-nodes` or `GET /geo`
  - Returns client's resolved geolocation, current server region, recommended closest node, and active regional cluster nodes.

---

## 4. Deploying Multi-Region Cluster

Use the provided regional compose file:

```bash
docker compose -f adapters/relay/docker-compose.regional.yml up -d --build
```

This launches:
- `relay-us-east` listening on port `7447`
- `relay-eu-central` listening on port `7448`
- `relay-ap-southeast` listening on port `7449`

Nodes communicate over the cluster network to replicate events and exchange health heartbeats.

---

## 5. Latency & Network Optimization Practices

1. **Geo-DNS / Anycast Routing**: Configure a global DNS provider (e.g. Cloudflare, AWS Route 53 GeoDNS) to resolve client domain queries to the nearest regional relay IP.
2. **CDN Cache Revalidation**: Static responses return `Cache-Control: public, max-age=300, stale-while-revalidate=60` and `ETag`. CDN edge proxies cache responses globally and perform lightweight background revalidations.
3. **Latency-Aware Clustering**: Setting `SATBRAID_RELAY_LOAD_STRATEGY=latency_aware` dynamically measures peer round-trip-times (RTT) to prefer ultra-low latency peer channels.
