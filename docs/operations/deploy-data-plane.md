# Deploying the data plane (Phase 1)

The data plane is `waf-proxy` (Caddy + Coraza + CRS 4.25.2 + own modules) and `waf-agent`. The proxy starts **fail-closed**: every host answers 503 and nothing is proxied until the agent applies a signed bundle. Configuration changes only arrive as Ed25519-signed bundles (ADR-0003). There is no admin API on TCP; it exists only as a Unix socket shared with the agent.

## 1. Requirements

- Linux host with Docker Engine and Compose v2 (`docs/operations/reference-benchmark-host.md` §2–3 shows the installation).
- One address for the WAF (`PUBLIC_IP`) configured on the host. Nothing else is published.
- Origins reachable from the host on a dedicated network. Origins outside Docker must accept traffic only from the WAF: see `deploy/nftables/origin-protect.nft.sample`.

## 2. Install

```bash
cd deploy
cp .env.example .env          # set PUBLIC_IP
bash scripts/install.sh       # preflight, build, key pair, start fail-closed
```

`install.sh` generates `secrets/bundle.key` and `secrets/bundle.pub` once. Only the public key is mounted into `waf-agent`. In production, keep `bundle.key` on the administration side and not on the WAF host. From Phase 3 the API signs bundles.

## 3. Configure sites and publish a bundle

Write a site list (format: `dataplane/sitecfg/sitecfg.go`; example: `deploy/lab/sites.json`):

```json
{
  "acme": { "email": "ops@example.org" },
  "sites": [
    { "name": "shop", "hosts": ["shop.example.org"], "origin": { "url": "http://10.20.0.5:8080" },
      "mode": "block", "tls": "acme", "paranoia_level": 1, "max_body_bytes": 1048576, "max_args": 1000, "inspect_max": 16 }
  ]
}
```

- `mode`: `block` (CRS blocking), `detect` (DetectionOnly) or `maintenance` (503, nothing proxied).
- `tls`: `acme` (Let's Encrypt by default, or `acme.ca`) or `internal`.
- Defaults: PL1, 1 MB body, 1,000 arguments, 16 concurrent inspections per site. Values are validated strictly, so unknown fields or unsafe hostnames, origins or paths are refused.

```bash
bash scripts/publish-bundle.sh sites.json ../rules/custom
docker exec wafteledata-waf-agent-1 /usr/local/bin/waf-agent status
```

The agent then:
1. verifies the signature and every file hash;
2. refuses versions that are not newer than the current one;
3. copies the bundle to `releases/` and verifies it again;
4. loads it through the admin socket;
5. runs probes: each site must answer, and a blocking site must block a SQLi probe.

On any failure it rolls back to the last good bundle, or to the fail-closed bootstrap if there is none. After a proxy restart it re-applies the current bundle within one interval (5 s).

## 4. Backup and restore

```bash
bash scripts/backup.sh                           # backups/waf-backup-<UTC>.tar.gz (+ .sha256), mode 0600
bash scripts/restore.sh backups/waf-backup-<UTC>.tar.gz
```

The backup holds the bundles (releases and state), Caddy data (certificates and ACME account) and `secrets/`. Because it **contains the signing key**, store it encrypted and off-host. A restore verifies the checksums before touching anything.

## 5. Lab

`deploy/lab/compose.lab.yaml` adds two origins, Pebble (ACME test CA) and its DNS. `bash scripts/install.sh --lab`, then `bash scripts/publish-bundle.sh lab/sites.json ../rules/custom lab/pebble-minica.pem` (copy `/test/certs/pebble.minica.pem` from the Pebble container first). Acceptance tests: `tests/phase1/e2e-client.sh` (from another machine) and `tests/phase1/e2e-host.sh` (in `deploy/`).

Pebble generates a new root CA every time it starts. Certificates restored from a backup were signed by the previous Pebble root, so delete `caddy/certificates/pebble*` in the `caddy_data` volume to re-issue them in the lab. With a real ACME CA this does not apply.
