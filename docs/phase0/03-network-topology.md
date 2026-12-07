# 03 — Network Topology

Status: DRAFT — Phase 0. **No production network changes will be made without written authorization.**

## 1. Physical / logical layout

```
Internet
   │
   ▼
Perimeter Firewall / NAT ── DNAT 443/tcp, 443/udp, 80/tcp → WAF public IP
   │
   ▼
[VLAN 10  DMZ-WAF]     WAF node  eth0  (public-facing)
   │
[VLAN 20  ORIGIN]      WAF node  eth1  → Web1, Web2, App, API   (origins accept only from WAF eth1 IPs)
   │
[VLAN 30  MGMT]        WAF node  eth2  ← admins via WireGuard / jump host only
```

If the host has only one NIC, use 802.1Q sub-interfaces. If even that is not possible, use host firewall rules (nftables). The separation is then logical only and weaker. That is recorded in KNOWN_LIMITATIONS.

## 2. Port matrix

| Source | Destination | Port | Purpose |
|--------|-------------|------|---------|
| Internet | WAF eth0 | 80/tcp | HTTP → HTTPS redirect, ACME HTTP-01 |
| Internet | WAF eth0 | 443/tcp | HTTPS (HTTP/1.1, HTTP/2) |
| Internet | WAF eth0 | 443/udp | HTTP/3 (QUIC), optional per site |
| WAF eth1 | Origins | site-specific (e.g. 80/443/8080) | Proxied traffic |
| WAF eth0 | Internet | 443/tcp | ACME, threat feeds, OS updates (egress allow-list) |
| WAF eth0 | DNS resolvers | 53/udp+tcp | Resolution |
| WAF eth0 | NTP | 123/udp | Time sync (TOTP, logs, certificates) |
| Admin VPN | WAF eth2 | 8443/tcp | Dashboard + API |
| Admin VPN | WAF eth2 | 22/tcp | SSH (key-only) |
| Admin VPN | WAF eth2 | 3000/tcp | Grafana (optional) |
| WAF eth2 | SIEM | 514/6514, 1514 (Wazuh), 9200 | Optional exports |
| **Everything else** | — | — | **DENY** (PostgreSQL 5432, Valkey 6379, OpenSearch 9200, Prometheus 9090, and Caddy admin are never published) |

## 3. Docker networks

| Network | `internal:` | Members | Host port bindings |
|---------|-------------|---------|--------------------|
| `edge` | no | waf-proxy | `PUBLIC_IP:80`, `PUBLIC_IP:443/tcp+udp` |
| `origin` | no (macvlan/host route to VLAN 20) | waf-proxy | none |
| `ctrl` | **yes** | api, ingestor, intel-worker, learning, postgres, valkey, waf-agent, prometheus, opensearch | none |
| `mgmt` | no | api (dashboard), grafana | `MGMT_IP:8443`, `MGMT_IP:3000` only |
| `feeds` | no | intel-worker | egress only, via an allow-list proxy or nftables |

Port bindings name the explicit interface IP, never `0.0.0.0`. Docker bypasses UFW/firewalld by writing its own iptables rules. The install guide therefore uses the `DOCKER-USER` chain, plus `"iptables": true` and explicit bind IPs.

## 4. Origin protection (direct-access prevention)

1. **Network ACL**: origins accept the application ports only from the WAF eth1 address(es). Configure this at the origin host firewall **and** at the VLAN ACL.
2. **Remove origin public exposure**: no DNAT to origins. Remove old DNS records that point at origin IPs. Check certificate-transparency logs and historic DNS for leaked origin IPs.
3. **Optional mTLS WAF→origin**: the origin requires a client certificate issued by the WAF's private CA.
4. **Optional shared-secret header** (`X-WAF-Auth`, rotated). This is defense in depth only and never the sole control.

## 5. DNS changes

For each protected domain:
- Point `A`/`AAAA` at the WAF public IP (through the NAT).
- Lower the TTL to 300 s at least 48 h before cutover.
- Set CAA records permitting the chosen ACME CA.
- For DNS-01 (wildcards), use a scoped API token for the DNS provider.

## 6. TLS policy

- TLS 1.2 minimum, TLS 1.3 preferred, Caddy's modern default cipher suites.
- HSTS per site (opt-in, staged `max-age`).
- OCSP stapling is on (Caddy default).
- Backend TLS: verify by default, with a per-origin custom CA. `insecure_skip_verify` is forbidden by policy validation.
