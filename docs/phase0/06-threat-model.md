# 06 — Security Threat Model

Status: DRAFT — Phase 0 · Method: STRIDE per trust boundary, plus abuse cases specific to the ML/intel subsystems.

## 1. Assets

| Asset | Why it matters |
|-------|----------------|
| A1 Origin availability & integrity | The primary mission |
| A2 TLS private keys / ACME account | Impersonation of protected sites |
| A3 WAF policy & rules (bundles) | Tampering = silent bypass |
| A4 Bundle signing key | Equivalent to full control of enforcement |
| A5 Admin credentials / sessions / MFA seeds | Full control |
| A6 Security events (may contain PII fragments) | Privacy, legal |
| A7 Threat-intel DB | Poisoning → blocking legitimate users |
| A8 Audit log | Accountability |
| A9 Origin IP addresses | Direct-origin bypass |

## 2. Adversaries

- **External attacker**: web exploitation, scanning, credential stuffing, L7 DoS, WAF evasion.
- **Volumetric attacker**: saturates the uplink. This is out of the WAF's reach (see §5).
- **Poisoner**: crafts traffic or feeds so the learning/intel engines block legitimate users or whitelist attacks.
- **Malicious or compromised admin**.
- **Supply-chain attacker**: a compromised dependency, image or CRS release.
- **Future tenant**: tries to reach another tenant's data (Stage 2).

## 3. Threats and controls

| ID | Boundary | STRIDE | Threat | Control |
|----|----------|--------|--------|---------|
| T-EVA-1 | Internet→proxy | Tampering | Encoding/obfuscation evasion (double URL, Unicode, case, comments) | CRS transformation pipeline. Run the CRS regression suite and `go-ftw` in CI. Run the bypass corpus every release. |
| T-EVA-2 | Internet→proxy | Tampering | Request smuggling (CL.TE / TE.CL / H2 downgrade) | Go `net/http` rejects ambiguous CL+TE. Normalize to HTTP/1.1 toward origin with a fresh framing. Smuggling test suite in Phase 2. Origins must not be reached by any other path. |
| T-EVA-3 | Internet→proxy | Tampering | Body larger than the inspection limit gets passed uninspected | `SecRequestBodyLimitAction Reject`. Explicit per-site limits. Never `ProcessPartial` in blocking mode. |
| T-EVA-4 | Internet→proxy | Tampering | Unsupported content type skips body parsing | CRS 920420 (allowed content types). JSON/XML/multipart processors enabled. Unknown types are rejected in blocking mode. |
| T-DOS-1 | Internet→proxy | DoS | L7 flood / slowloris / expensive regex (ReDoS) | Caddy timeouts (read header, read, idle). Connection caps. Rate limits before Coraza. Coraza uses Go RE2 regexes (linear time). |
| T-DOS-2 | Internet→proxy | DoS | Event flood fills the disk | Bounded spool, sampling of repetitive events, drop counter. |
| T-BYP-1 | Internet→origin | Elevation | Direct origin access | Origin ACLs, mTLS optional, leaked-IP audit (see network doc §4). |
| T-BYP-2 | Ops | Elevation | Inspection silently disabled (mode off, emergency fail-open forgotten) | The policy diff is shown at approval. Emergency fail-open auto-expires, triggers a dashboard banner and alerts. A probe checks that the canary attack is blocked after each apply. |
| T-CFG-1 | ctrl→data | Tampering | Forged or modified bundle | Ed25519 signature, per-file hashes, a signing key only in `api` (file secret, 0400). The agent pins the public key. |
| T-CFG-2 | ctrl→data | DoS | Broken config takes down all sites | `caddy validate`, staged apply, synthetic probes, automatic rollback. |
| T-ADM-1 | admin→ctrl | Spoofing | Credential theft / stuffing on the admin UI | Management network/VPN only, argon2id, mandatory MFA (TOTP, WebAuthn preferred), lockout plus rate limit, short sessions. |
| T-ADM-2 | admin→ctrl | Tampering | CSRF / XSS in the dashboard | SameSite=Strict cookies plus a CSRF token, strict CSP (no inline scripts), React auto-escaping. Event payloads are always rendered as text. |
| T-ADM-3 | admin→ctrl | Repudiation | An admin denies a change | Hash-chained, insert-only audit log. Optional export to the SIEM. |
| T-ADM-4 | ctrl | Elevation | SSRF through admin-configured URLs (feeds, webhooks, origin health checks) | An egress allow-list. Block link-local/metadata/loopback targets in the URL validator unless they are explicitly an origin. Separate egress network for `intel-worker`. |
| T-POI-1 | feeds→intel | Tampering | A poisoned or erroneous feed blocks legitimate ranges | Source reliability weights. Corroboration is needed for a block. Protected ranges (own nets, CDNs, search engines, monitors) can never be auto-blocked. Max prefix length. Max auto-blocks per hour. Every block entry expires. |
| T-POI-2 | traffic→learning | Tampering | An attacker trains the baseline ("boiling frog"), or floods benign-looking traffic so attacks are labeled normal | Robust statistics (median/MAD). Baselines are capped against drift rates. Training windows exclude flagged sources. Baseline changes above a threshold need review. |
| T-POI-3 | traffic→learning | Tampering | Crafted payloads cause generated rules that block legitimate users | Candidate rules require replay against a legit corpus, an FP estimate and human approval. Post-deploy FP monitoring triggers auto-rollback. |
| T-PI-1 | traffic→LLM | Elevation | Prompt injection embedded in payloads/UA influences LLM analysis | The LLM is optional and advisory only. Its output is a draft that flows through the same approval gate. It has no tool or deploy permissions. Payloads are passed as quoted data with delimiters, and the output is validated (SecLang parse plus a policy linter). |
| T-SUP-1 | build | Tampering | A malicious dependency or image | Pinned versions plus checksums (`go.sum`, lockfiles), image digests, SBOM (Syft), vulnerability scan (Grype/Trivy/govulncheck), CRS release-signature verification. |
| T-TEN-1 | tenant→tenant | Info disclosure | Cross-tenant read via an IDOR in the API | `org_id` comes from the session, never from the request. RLS with `FORCE`. Automated cross-tenant tests in CI (Phase 9 gate). |
| T-LOG-1 | events | Info disclosure | Credentials or PII in logs | Redaction at the source (data plane), key-name rules, truncation, hashing. No bodies by default. |
| T-KEY-1 | host | Info disclosure | TLS keys / signing key stolen from the host | File permissions, a separate volume, no keys in the DB or images, encrypted backups, host hardening (CIS baseline), SSH key-only through the VPN. |

## 4. Residual risks (accepted for Stage 1)

- A single node is a single point of failure for availability.
- Host compromise equals full compromise (no HSM in Stage 1; HSM/TPM storage of the signing key is a Stage 2 option).
- CRS false negatives exist, as with any signature WAF. The WAF reduces risk and does not replace secure coding or patching.

## 5. Explicit non-goals / limits

- **Volumetric DDoS**: if the uplink is saturated, nothing on-prem helps. Use upstream ISP blackholing/scrubbing or an optional CDN/scrubbing provider (an optional integration, never mandatory).
- **Authorization flaws (BOLA/IDOR)**: only risk *indicators* (e.g. sequential object-ID enumeration by one principal). Detection is not possible without application authorization context.
