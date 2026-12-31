# SatBraid Relay Deployment Guide

This guide covers deploying `satbraid-relay` for operators who want to contribute discovery capacity to the SatBraid network.

## Quick Start

### Binary Deployment

```bash
# Build the relay
cd adapters/relay
cargo build --release

# Run with default settings (loopback only, memory storage)
./target/release/satbraid-relay

# Run with persistence and network exposure
SATBRAID_RELAY_BIND=0.0.0.0:7447 \
SATBRAID_RELAY_STORE=/var/lib/satbraid-relay/events.json \
./target/release/satbraid-relay
```

### Container Deployment

```bash
# Build and run with Docker Compose
docker compose -f adapters/relay/docker-compose.yml up -d --build

# Or run directly with Docker
docker build -f adapters/relay/Dockerfile -t satbraid-relay .
docker run -d --name satbraid-relay \
  -p 7447:7447 \
  -v satbraid-relay-data:/data \
  satbraid-relay
```

## Production Configuration

### Environment Variables

| Variable | Default | Production Recommendation |
| --- | --- | --- |
| `SATBRAID_RELAY_BIND` | `127.0.0.1:7447` | `0.0.0.0:7447` (behind reverse proxy) |
| `SATBRAID_RELAY_STORE` | *(none)* | `/var/lib/satbraid-relay/events.json` |
| `SATBRAID_RELAY_DURATION` | *(none)* | Set only for short-lived deployments |
| `SATBRAID_RELAY_MAX_CONNECTIONS` | `100` | Adjust based on hardware (500-1000 for typical VPS) |
| `SATBRAID_RELAY_MAX_STORE_EVENTS` | `10,000` | Adjust based on storage capacity |
| `SATBRAID_RELAY_MAX_STORE_BYTES` | `10 MiB` | Adjust based on disk availability |

### Resource Requirements

**Minimum (personal/community use):**
- CPU: 1 core
- RAM: 128 MB
- Disk: 100 MB
- Network: ~10 Mbps

**Recommended (small public relay):**
- CPU: 2 cores
- RAM: 512 MB
- Disk: 1 GB
- Network: 100 Mbps

**High-capacity (public relay):**
- CPU: 4+ cores
- RAM: 2 GB
- Disk: 10+ GB
- Network: 1 Gbps

## Security Hardening

### 1. Run as Non-Privileged User

```bash
# Create dedicated user
sudo useradd --system --create-home --shell /usr/sbin/nologin satbraid

# Set ownership
sudo chown -R satbraid:satbraid /var/lib/satbraid-relay

# Run as that user
sudo -u satbraid ./target/release/satbraid-relay
```

### 2. TLS Termination

Use a reverse proxy for production deployments:

**nginx example:**
```nginx
server {
    listen 443 ssl http2;
    server_name relay.example.com;

    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    location / {
        proxy_pass http://127.0.0.1:7447;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

**Caddy example:**
```
relay.example.com {
    reverse_proxy 127.0.0.1:7447
}
```

### 3. Firewall Configuration

```bash
# Allow only necessary ports
sudo ufw allow 22/tcp    # SSH
sudo ufw allow 443/tcp   # HTTPS
sudo ufw allow 80/tcp    # HTTP (for Let's Encrypt)
sudo ufw enable
```

### 4. Process Monitoring

**systemd service:**
```ini
[Unit]
Description=SatBraid Relay
After=network.target

[Service]
Type=simple
User=satbraid
Group=satbraid
Environment="SATBRAID_RELAY_BIND=127.0.0.1:7447"
Environment="SATBRAID_RELAY_STORE=/var/lib/satbraid-relay/events.json"
Environment="SATBRAID_RELAY_MAX_CONNECTIONS=500"
Environment="SATBRAID_RELAY_MAX_STORE_EVENTS=50000"
Environment="SATBRAID_RELAY_MAX_STORE_BYTES=52428800"
ExecStart=/usr/local/bin/satbraid-relay
Restart=always
RestartSec=10

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/satbraid-relay

[Install]
WantedBy=multi-user.target
```

Install:
```bash
sudo cp satbraid-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable satbraid-relay
sudo systemctl start satbraid-relay
```

## Monitoring and Maintenance

### Log Monitoring

The relay logs to stderr with structured messages. Monitor for:

- **Connection patterns**: Sudden spikes may indicate abuse
- **Storage warnings**: Approaching capacity limits
- **Error rates**: High rejection rates may indicate configuration issues

**Log aggregation setup:**
```bash
# Redirect to journald (systemd)
StandardOutput=journal
StandardError=journal

# Or log to file
ExecStart=/usr/local/bin/satbraid-relay 2>> /var/log/satbraid-relay.log
```

### Health Checks

The container image includes a built-in health check. For non-container deployments:

```bash
# Simple TCP check
timeout 5s bash -c 'cat < /dev/null > /dev/tcp/127.0.0.1:7447'

# Or use monitoring tools
# - Prometheus node_exporter
# - Nagios/Icinga
# - Zabbix
```

### Backup Strategy

For persistent deployments:

```bash
# Backup script
#!/bin/bash
BACKUP_DIR="/var/backups/satbraid-relay"
DATE=$(date +%Y%m%d_%H%M%S)
mkdir -p "$BACKUP_DIR"
cp /var/lib/satbraid-relay/events.json "$BACKUP_DIR/events_$DATE.json"
# Keep last 7 days
find "$BACKUP_DIR" -name "events_*.json" -mtime +7 -delete
```

### Capacity Planning

Monitor these metrics:

- **Connection count**: Current vs. max
- **Storage usage**: Current events and bytes vs. limits
- **Event throughput**: Events per second
- **Memory usage**: Process RSS

Scale up when:
- Consistently hitting 80% of connection limit
- Storage approaching 80% of capacity
- Memory usage exceeding 80% of available RAM

## Maintenance Tasks

### Regular Updates

```bash
# Stop service
sudo systemctl stop satbraid-relay

# Backup current state
cp /var/lib/satbraid-relay/events.json /var/lib/satbraid-relay/events.json.backup

# Update binary
cargo build --release
sudo cp target/release/satbraid-relay /usr/local/bin/

# Restart service
sudo systemctl start satbraid-relay
```

### Storage Cleanup

The relay automatically manages storage within limits, but you may want to manually archive old events:

```bash
# Stop relay
sudo systemctl stop satbraid-relay

# Archive old events (manual intervention)
# The relay doesn't provide built-in pruning tools

# Restart
sudo systemctl start satbraid-relay
```

## Troubleshooting

### High Memory Usage

- Reduce `SATBRAID_RELAY_MAX_STORE_EVENTS`
- Reduce `SATBRAID_RELAY_MAX_STORE_BYTES`
- Monitor for memory leaks

### Connection Refusals

- Check `SATBRAID_RELAY_MAX_CONNECTIONS` limit
- Review firewall rules
- Check system resource limits (`ulimit -n`)

### Storage Issues

- Verify disk space: `df -h /var/lib/satbraid-relay`
- Check file permissions: `ls -la /var/lib/satbraid-relay`
- Review storage limits in configuration

### Performance Issues

- Monitor CPU usage: `top` or `htop`
- Check network bandwidth: `iftop` or `nethogs`
- Review event throughput in logs

## Network Integration

### Connecting SatBraid Clients

Point your `adapters/nostr` configuration at your relay:

```bash
export SATBRAID_NOSTR_RELAYS="wss://your-relay.example.com"
export SATBRAID_NOSTR_SECRET="$(openssl rand -hex 32)"
```

### Multiple Relays

For redundancy, run multiple relay instances:

```bash
# Different ports
SATBRAID_RELAY_BIND=127.0.0.1:7447 ./satbraid-relay
SATBRAID_RELAY_BIND=127.0.0.1:7448 ./satbraid-relay

# Different hosts
# Deploy on separate VPS instances
```

Clients can specify multiple relays for redundancy.

## Legal and Operational Considerations

### Data Privacy

- Relays store all events they receive
- Consider data retention policies
- Be aware of local data protection laws
- Implement appropriate access controls

### Terms of Service

Consider publishing a clear terms of service for your relay:

- Content policy (if any)
- Data retention policy
- Availability commitments
- Contact information for abuse reports

### Jurisdiction

- Choose hosting jurisdiction carefully
- Consider legal requirements for data storage
- Plan for jurisdiction-specific compliance

## Community Guidelines

Per ADR-0034:

- **Never required**: Your relay is optional infrastructure
- **Never a trust signal**: Operating a relay confers no economic weight
- **Availability only**: The only measurable property is uptime
- **Adversarial model**: Assume clients may attempt to abuse your relay

## Support and Resources

- Project documentation: See main repository README
- Security issues: Follow project security policy
- Community discussions: Project communication channels

## Contributing

Improvements to deployment tooling, monitoring scripts, and documentation are welcome contributions to the SatBraid project.
